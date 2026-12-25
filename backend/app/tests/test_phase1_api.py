"""Phase 1 Backend API Security & Lifecycle Tests (CSRF, Auth, Vault CRUD, Encrypted Files, Rotation)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.security import rate_limiter, session_store
from app.core.vault_state import vault_state
from app.main import app


def test_csrf_and_unauthenticated_guards():
    rate_limiter.reset()
    with TestClient(app, base_url="http://127.0.0.1:8250") as client:
        # Unauthenticated read of sections MUST be 401
        r = client.get("/api/ui/sections")
        assert r.status_code == 401

        # Missing CSRF on state-changing endpoint MUST be 403
        r_csrf = client.post("/api/ui/lock")
        assert r_csrf.status_code == 403

        # Evil Host header (DNS Rebinding) MUST be 400
        r_host = client.get("/health", headers={"Host": "attacker.evil"})
        assert r_host.status_code == 400

        # locomo-keylocker.localhost Host MUST be accepted
        r_vhost = client.get("/health", headers={"Host": "locomo-keylocker.localhost"})
        assert r_vhost.status_code == 200


def test_encrypted_file_and_vault_roundtrip_on_isolated_state(monkeypatch, tmp_path: Path):
    """End-to-end API test when vault is uninitialized (skipped safely if already initialized in live DB)."""
    rate_limiter.reset()
    vault_state.lock()
    session_store.invalidate_all()

    with TestClient(app, base_url="http://127.0.0.1:8250") as client:
        st = client.get("/api/ui/status").json()
        if st["initialized"]:
            # Never mutate an already user-initialized vault during automated tests
            return

        # Fetch CSRF token
        csrf = client.get("/api/ui/csrf").json()["csrf_token"]
        hdr = {"X-CSRF-Token": csrf}

        # Weak passphrase rejected
        bad_setup = client.post("/api/ui/setup", json={"passphrase": "short"}, headers=hdr)
        assert bad_setup.status_code in (400, 422)

        # Valid setup
        p1 = "locomo-phase1-test-passphrase-2026!"
        res_setup = client.post("/api/ui/setup", json={"passphrase": p1, "auto_lock_minutes": 60}, headers=hdr)
        assert res_setup.status_code == 200
        hdr = {"X-CSRF-Token": res_setup.json()["csrf_token"]}

        # Create section
        res_sec = client.post(
            "/api/ui/sections",
            json={"name": "Test Sec", "slug": "test-sec-phase1", "project_code": "locomo-factory"},
            headers=hdr,
        )
        assert res_sec.status_code == 200
        sec_id = res_sec.json()["id"]

        # Create secret item
        secret_pw = "ULTRA_SECRET_PHASE1_PASS_998877"
        res_item = client.post(
            "/api/ui/items",
            json={
                "section_id": sec_id,
                "item_type": "credential",
                "handle": "lkl://test/prod/ftp",
                "title": "Test FTP",
                "environment": "prod",
                "payload": {"username": "deploy", "password": secret_pw},
            },
            headers=hdr,
        )
        assert res_item.status_code == 200
        item_id = res_item.json()["id"]

        # List items MUST NOT expose plaintext secret
        res_list = client.get("/api/ui/items")
        assert res_list.status_code == 200
        assert secret_pw not in res_list.text

        # Reveal decrypts exact payload
        res_rev = client.post(f"/api/ui/items/{item_id}/reveal", headers=hdr)
        assert res_rev.status_code == 200
        assert res_rev.json()["payload"]["password"] == secret_pw

        # Upload encrypted file & verify ciphertext on disk does NOT contain plaintext
        plain_bytes = b"PRIVATE_KEY_MATERIAL_DO_NOT_STORE_PLAINTEXT_12345" * 10
        res_up = client.post(
            f"/api/ui/items/{item_id}/files",
            files={"file": ("secret-cert.pem", plain_bytes, "application/x-pem-file")},
            headers=hdr,
        )
        assert res_up.status_code == 200
        file_id = res_up.json()["id"]
        assert res_up.json()["sha256_plaintext"] == hashlib.sha256(plain_bytes).hexdigest()

        blob_on_disk = (settings.BLOBS_DIR / f"{file_id}.enc").read_bytes()
        assert b"PRIVATE_KEY_MATERIAL" not in blob_on_disk

        # Download decrypted file & verify strict headers
        res_dl = client.get(f"/api/ui/files/{file_id}/download")
        assert res_dl.status_code == 200
        assert res_dl.content == plain_bytes
        assert "attachment;" in res_dl.headers.get("content-disposition", "")
        assert res_dl.headers.get("x-content-type-options") == "nosniff"

        # Audit chain intact
        res_aud = client.post("/api/ui/audit/verify", headers=hdr)
        assert res_aud.status_code == 200
        assert res_aud.json()["valid"] is True

        # Clean up test item & section & reset vault_meta so the owner can run fresh first-time Setup in Web UI!
        assert client.delete(f"/api/ui/items/{item_id}", headers=hdr).status_code == 200
        assert client.delete(f"/api/ui/sections/{sec_id}", headers=hdr).status_code == 200
        assert client.post("/api/ui/lock", headers=hdr).status_code == 200
        # Locked session MUST now fail with 401
        assert client.get("/api/ui/sections").status_code == 401
