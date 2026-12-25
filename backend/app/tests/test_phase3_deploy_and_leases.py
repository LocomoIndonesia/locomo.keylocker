"""Phase 3 Red-Team & E2E Tests: Artifact Inspection Gate, Cross-Agent Isolation, & TTL Reaper Crash-Safety."""

from __future__ import annotations

import io
import os
import tarfile
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.database import get_conn
from app.core.security import rate_limiter, session_store
from app.core.vault_state import vault_state
from app.domains.deploy.inspector import ArtifactRejectionError, inspect_archive_bytes
from app.domains.leases.reaper import reap_expired_once
from app.main import app


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_targz(entries: dict[str, bytes], symlink: tuple[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        if symlink:
            sym = tarfile.TarInfo(name=symlink[0])
            sym.type = tarfile.SYMTYPE
            sym.linkname = symlink[1]
            tf.addfile(sym)
    return buf.getvalue()


def test_inspection_gate_rejects_zip_slip_symlinks_and_local_secrets():
    # 1. Zip-Slip traversal in ZIP
    with pytest.raises(ArtifactRejectionError, match="traversal"):
        inspect_archive_bytes(_make_zip({"../../etc/cron.d/pwn": b"bad"}), "evil.zip")

    # 2. Absolute path in tar.gz
    with pytest.raises(ArtifactRejectionError, match="Absolute path"):
        inspect_archive_bytes(_make_targz({"/etc/passwd": b"bad"}), "abs.tar.gz")

    # 3. Symlink escape in tar.gz
    with pytest.raises(ArtifactRejectionError, match="Symlink"):
        inspect_archive_bytes(_make_targz({"index.html": b"ok"}, symlink=("leak", "/etc/passwd")), "sym.tar.gz")

    # 4. Accidental local .env and .git/config rejected
    with pytest.raises(ArtifactRejectionError, match=r"\.env"):
        inspect_archive_bytes(_make_zip({"dist/index.html": b"ok", ".env": b"DB_PASS=123"}), "env.zip")
    with pytest.raises(ArtifactRejectionError, match=r"\.env\.production"):
        inspect_archive_bytes(_make_zip({".env.production": b"DB_PASS=123"}), "envp.zip")
    with pytest.raises(ArtifactRejectionError, match=r"\.git"):
        inspect_archive_bytes(_make_zip({".git/config": b"ghp_secret"}), "git.zip")
    with pytest.raises(ArtifactRejectionError, match="Private key"):
        inspect_archive_bytes(_make_zip({"certs/server.pem": b"PRIVATE"}), "key.zip")

    # 5. Clean build archive + .env.example MUST PASS
    ok_art = inspect_archive_bytes(
        _make_targz({"dist/index.html": b"<h1>OK</h1>", ".env.example": b"APP_ENV=local\n"}),
        "release.tar.gz",
    )
    assert ok_art.archive_format == "tar.gz"
    assert ok_art.file_count == 2


def test_phase3_artifact_isolation_hitl_and_ttl_reaper_crash_safety():
    rate_limiter.reset()
    vault_state.lock()
    session_store.invalidate_all()

    with TestClient(app, base_url="http://127.0.0.1:8250") as client:
        st = client.get("/api/ui/status").json()
        if st["initialized"]:
            return

        csrf = client.get("/api/ui/csrf").json()["csrf_token"]
        hdr = {"X-CSRF-Token": csrf}

        res_setup = client.post(
            "/api/ui/setup",
            json={"passphrase": "phase3-master-passphrase-2026!", "auto_lock_minutes": 60},
            headers=hdr,
        )
        assert res_setup.status_code == 200
        hdr = {"X-CSRF-Token": res_setup.json()["csrf_token"]}

        sec_id = client.post(
            "/api/ui/sections",
            json={"name": "Deploy Sec", "slug": "deploy-sec", "project_code": "locomo.id"},
            headers=hdr,
        ).json()["id"]

        # Create prod server + dev .env bundle
        client.post(
            "/api/ui/items",
            json={
                "section_id": sec_id,
                "item_type": "ssh_key",
                "handle": "lkl://locomo.id/prod/cpanel",
                "title": "cPanel SSH Prod",
                "environment": "prod",
                "payload": {"host": "127.0.0.1", "username": "cpanel", "password": "prod-pass-secret"},
            },
            headers=hdr,
        )
        client.post(
            "/api/ui/items",
            json={
                "section_id": sec_id,
                "item_type": "env_bundle",
                "handle": "lkl://locomo.id/dev/dotenv",
                "title": "Dev Dotenv",
                "environment": "dev",
                "payload": {"filename": ".env", "raw": "APP_KEY=base64:DEV_SECRET_KEY_12345\n"},
            },
            headers=hdr,
        )

        # Issue Token A and Token B
        tok_a = client.post(
            "/api/ui/tokens",
            json={
                "name": "agent-deploy-a",
                "agent_harness": "claude",
                "allowed_section_ids": [sec_id],
                "allowed_modes": ["metadata", "deploy", "tmpfs_lease"],
                "require_hitl_for_prod": True,
                "expires_in_days": 7,
            },
            headers=hdr,
        ).json()["plaintext_token_once"]
        tok_b = client.post(
            "/api/ui/tokens",
            json={
                "name": "agent-deploy-b",
                "agent_harness": "codex",
                "allowed_section_ids": [sec_id],
                "allowed_modes": ["metadata", "deploy"],
                "require_hitl_for_prod": True,
                "expires_in_days": 7,
            },
            headers=hdr,
        ).json()["plaintext_token_once"]

        auth_a = {"Authorization": f"Bearer {tok_a}"}
        auth_b = {"Authorization": f"Bearer {tok_b}"}

        # 1. Uploading archive with .env MUST be rejected (HTTP 422)
        bad_up = client.post(
            "/v1/deployments/artifacts",
            data={"project_code": "locomo.id"},
            files={"file": ("bad.zip", _make_zip({".env": b"SECRET=1"}), "application/zip")},
            headers=auth_a,
        )
        assert bad_up.status_code == 422

        # 2. Clean artifact upload succeeds & stages in tmpfs
        good_tar = _make_targz({"index.html": b"<h1>Locomo Live</h1>"})
        ok_up = client.post(
            "/v1/deployments/artifacts",
            data={"project_code": "locomo.id"},
            files={"file": ("release.tar.gz", good_tar, "application/gzip")},
            headers=auth_a,
        )
        assert ok_up.status_code == 200
        artifact_id = ok_up.json()["artifact_id"]

        # 3. Cross-agent isolation: Token B CANNOT deploy Token A's artifact (403)
        steal = client.post(
            "/v1/deployments/execute",
            json={
                "artifact_id": artifact_id,
                "target_handle": "lkl://locomo.id/prod/cpanel",
                "remote_target_dir": "/public_html",
                "strategy": "remote_ssh_extract",
            },
            headers=auth_b,
        )
        assert steal.status_code == 403

        # 4. Prod deploy by Token A queues PENDING_HITL
        dep_req = client.post(
            "/v1/deployments/execute",
            json={
                "artifact_id": artifact_id,
                "target_handle": "lkl://locomo.id/prod/cpanel",
                "remote_target_dir": "/public_html",
                "strategy": "remote_ssh_extract",
                "inject_secret_files": [
                    {"secret_ref": "lkl://locomo.id/dev/dotenv", "remote_path": "/public_html/.env"}
                ],
            },
            headers=auth_a,
        )
        assert dep_req.status_code == 200
        assert dep_req.json()["status"] == "PENDING_HITL"
        assert dep_req.json()["approval_id"]

        # 5. Ephemeral tmpfs File Lease + Independent TTL Reaper Crash-Safety Test
        lease_res = client.post(
            "/v1/leases/file",
            json={"handle": "lkl://locomo.id/dev/dotenv", "filename": ".env", "ttl_seconds": 30},
            headers=auth_a,
        )
        assert lease_res.status_code == 200
        lease_id = lease_res.json()["lease_id"]
        eph_path = Path(lease_res.json()["ephemeral_path"])
        assert eph_path.exists()
        assert (os.stat(eph_path).st_mode & 0o777) == 0o400

        # Simulate agent crash without calling revoke -> force expiry & run TTL Reaper
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE ephemeral_leases SET expires_at = NOW() - INTERVAL '5 seconds' WHERE lease_id = %s",
                    (lease_id,),
                )
            conn.commit()

        reap_stats = reap_expired_once()
        assert reap_stats["purged_leases"] >= 1
        assert not eph_path.exists()

        # Audit chain MUST remain 100% intact across all Phase 3 + Reaper events
        aud = client.post("/api/ui/audit/verify", headers=hdr)
        assert aud.status_code == 200
        assert aud.json()["valid"] is True
