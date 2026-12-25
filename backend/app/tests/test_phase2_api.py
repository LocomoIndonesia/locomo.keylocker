"""Phase 2 E2E API tests: Scoped Agent Tokens, Cross-Section Isolation, HITL Approval, Kill Switch, & OpenSSH CA."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.security import rate_limiter, session_store
from app.core.vault_state import vault_state
from app.main import app


def test_phase2_tokens_hitl_ssh_killswitch_and_ca_lifecycle():
    rate_limiter.reset()
    vault_state.lock()
    session_store.invalidate_all()

    with TestClient(app, base_url="http://127.0.0.1:8250") as client:
        st = client.get("/api/ui/status").json()
        if st["initialized"]:
            return

        csrf = client.get("/api/ui/csrf").json()["csrf_token"]
        hdr = {"X-CSRF-Token": csrf}

        # 1. Setup vault
        res_setup = client.post(
            "/api/ui/setup",
            json={"passphrase": "phase2-master-passphrase-2026!", "auto_lock_minutes": 60},
            headers=hdr,
        )
        assert res_setup.status_code == 200
        hdr = {"X-CSRF-Token": res_setup.json()["csrf_token"]}

        # 2. Create two isolated sections: sec_a (allowed) & sec_b (forbidden to agent A)
        sec_a = client.post(
            "/api/ui/sections",
            json={"name": "Project A", "slug": "proj-a", "project_code": "proj-a"},
            headers=hdr,
        ).json()["id"]
        sec_b = client.post(
            "/api/ui/sections",
            json={"name": "Project B", "slug": "proj-b", "project_code": "proj-b"},
            headers=hdr,
        ).json()["id"]

        # 3. Create items in each section
        secret_a = "SECRET_VPS_A_PASS_887766"
        secret_b = "SECRET_VPS_B_PASS_112233"
        client.post(
            "/api/ui/items",
            json={
                "section_id": sec_a,
                "item_type": "ssh_key",
                "handle": "lkl://proj-a/prod/vps",
                "title": "VPS A Prod",
                "environment": "prod",
                "payload": {"host": "127.0.0.1", "username": "locomo-agent", "password": secret_a},
            },
            headers=hdr,
        )
        client.post(
            "/api/ui/items",
            json={
                "section_id": sec_a,
                "item_type": "ssh_key",
                "handle": "lkl://proj-a/dev/vps",
                "title": "VPS A Dev",
                "environment": "dev",
                "payload": {"host": "127.0.0.1", "username": "locomo-agent", "password": secret_a},
            },
            headers=hdr,
        )
        client.post(
            "/api/ui/items",
            json={
                "section_id": sec_b,
                "item_type": "ssh_key",
                "handle": "lkl://proj-b/prod/vps",
                "title": "VPS B Secret",
                "environment": "prod",
                "payload": {"host": "10.0.0.2", "username": "admin", "password": secret_b},
            },
            headers=hdr,
        )

        # 4. Issue Agent Token scoped ONLY to sec_a
        tok_res = client.post(
            "/api/ui/tokens",
            json={
                "name": "agent-a",
                "agent_harness": "antigravity",
                "allowed_section_ids": [sec_a],
                "allowed_modes": ["metadata", "ssh_session", "ssh_cert"],
                "require_hitl_for_prod": True,
                "expires_in_days": 7,
            },
            headers=hdr,
        )
        assert tok_res.status_code == 200
        agent_bearer = {"Authorization": f"Bearer {tok_res.json()['plaintext_token_once']}"}

        # 5. Agent metadata discovery MUST only return sec_a handles and ZERO plaintext secrets
        meta_res = client.get("/v1/secrets/metadata", headers=agent_bearer)
        assert meta_res.status_code == 200
        handles = [i["handle"] for i in meta_res.json()["items"]]
        assert "lkl://proj-a/prod/vps" in handles
        assert "lkl://proj-b/prod/vps" not in handles
        assert secret_a not in meta_res.text
        assert secret_b not in meta_res.text

        # 6. Cross-section access MUST be rejected (403)
        cross = client.post(
            "/v1/ssh/sessions/request",
            json={"target_handle": "lkl://proj-b/prod/vps", "policy_profile": "readonly_diag"},
            headers=agent_bearer,
        )
        assert cross.status_code == 403

        # 7. Prod SSH session request triggers PENDING_HITL
        req_prod = client.post(
            "/v1/ssh/sessions/request",
            json={"target_handle": "lkl://proj-a/prod/vps", "policy_profile": "guarded_prod", "reason": "deploy"},
            headers=agent_bearer,
        )
        assert req_prod.status_code == 200
        assert req_prod.json()["status"] == "PENDING_HITL"
        sess_id = req_prod.json()["session_id"]
        approval_id = req_prod.json()["approval_id"]

        # Executing BEFORE HITL approval MUST fail (403)
        pre_exec = client.post(
            "/v1/ssh/exec",
            json={"session_id": sess_id, "command": "ls -la"},
            headers=agent_bearer,
        )
        assert pre_exec.status_code == 403

        # Human approves HITL -> session becomes ACTIVE
        dec = client.post(
            f"/api/ui/approvals/{approval_id}/decide",
            json={"decision": "APPROVED"},
            headers=hdr,
        )
        assert dec.status_code == 200

        # Hard denylist command (`cat .env`) MUST STILL be blocked (403) even on active session!
        blocked = client.post(
            "/v1/ssh/exec",
            json={"session_id": sess_id, "command": "cat .env"},
            headers=agent_bearer,
        )
        assert blocked.status_code == 403

        # 1-Click Kill Switch revokes active session immediately
        kill = client.post(f"/api/ui/ssh-sessions/{sess_id}/revoke", headers=hdr)
        assert kill.status_code == 200
        post_kill = client.post(
            "/v1/ssh/exec",
            json={"session_id": sess_id, "command": "ls -la"},
            headers=agent_bearer,
        )
        assert post_kill.status_code == 403

        # 8. OpenSSH CA init + short-lived cert issuance on dev target
        ca_res = client.post(
            "/api/ui/ssh-ca/init",
            json={"ca_name": "locomo-vps-ca", "allowed_principals": ["locomo-agent"]},
            headers=hdr,
        )
        assert ca_res.status_code == 200
        cert_res = client.post(
            "/v1/ssh/certificates/issue",
            json={
                "ca_name": "locomo-vps-ca",
                "target_handle": "lkl://proj-a/dev/vps",
                "principal": "locomo-agent",
                "ttl_seconds": 300,
            },
            headers=agent_bearer,
        )
        assert cert_res.status_code == 200
        assert cert_res.json()["certificate_openssh"].startswith("ssh-ed25519-cert-v01@openssh.com ")

        # Unauthorized principal MUST be blocked (403)
        bad_p = client.post(
            "/v1/ssh/certificates/issue",
            json={
                "ca_name": "locomo-vps-ca",
                "target_handle": "lkl://proj-a/dev/vps",
                "principal": "root",
                "ttl_seconds": 300,
            },
            headers=agent_bearer,
        )
        assert bad_p.status_code == 403

        # Audit chain MUST remain 100% valid across all Phase 2 events
        aud = client.post("/api/ui/audit/verify", headers=hdr)
        assert aud.status_code == 200
        assert aud.json()["valid"] is True
