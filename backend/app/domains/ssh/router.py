"""SSH Access Gateway: Pola 1 (Scoped Session Broker) & Pola 2 (OpenSSH CA Certificates)."""

from __future__ import annotations

import io
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import paramiko
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.core.audit import append_audit_event
from app.core.crypto import (
    CryptoError,
    aead_decrypt,
    aead_encrypt,
    build_aad,
    decrypt_json_payload,
    unwrap_key,
    zero_bytearray,
)
from app.core.database import get_conn
from app.core.policy import evaluate_ssh_command
from app.core.scrubber import extract_secrets_from_payload, scrub_text
from app.core.security import require_authenticated_csrf, require_authenticated_session
from app.core.ssh_ca import generate_ca_keypair, issue_ephemeral_ssh_certificate
from app.core.vault_state import vault_state
from app.domains.hitl.router import create_hitl_approval, hitl_hub
from app.domains.tokens.router import AuthenticatedAgentToken, require_agent_token

ui_router = APIRouter(prefix="/api/ui", tags=["SSH Gateway & CA (UI)"])
machine_router = APIRouter(prefix="/v1/ssh", tags=["SSH Gateway (Agent API)"])

PolicyProfile = Literal["readonly_diag", "guarded_prod", "free_dev"]


class SSHCaInitPayload(BaseModel):
    ca_name: str = Field(default="locomo-vps-ca", min_length=2, max_length=128)
    allowed_principals: list[str] = Field(default_factory=lambda: ["locomo-agent"])
    default_ttl_seconds: int = Field(default=3600, ge=60, le=14400)
    max_ttl_seconds: int = Field(default=14400, ge=60, le=28800)


class HumanCreateSessionPayload(BaseModel):
    token_id: str
    target_item_id: str
    policy_profile: PolicyProfile = "guarded_prod"
    ttl_minutes: int = Field(default=60, ge=5, le=480)
    extra_denylist: list[str] = Field(default_factory=list)


class AgentSessionRequestPayload(BaseModel):
    target_handle: str = Field(..., min_length=6, max_length=255)
    policy_profile: PolicyProfile = "guarded_prod"
    ttl_minutes: int = Field(default=60, ge=5, le=240)
    reason: str = Field(default="", max_length=300)


class AgentSSHExecPayload(BaseModel):
    session_id: str
    command: str = Field(..., min_length=1, max_length=4096)
    timeout_seconds: int = Field(default=30, ge=3, le=180)


class AgentCertIssuePayload(BaseModel):
    ca_name: str = Field(default="locomo-vps-ca", min_length=2, max_length=128)
    target_handle: str = Field(..., min_length=6, max_length=255)
    principal: str = Field(..., min_length=1, max_length=32)
    ttl_seconds: int = Field(default=3600, ge=60, le=14400)


def _decrypt_item_for_internal_use(conn: Any, item_id: str) -> tuple[str, str, dict[str, Any]]:
    """Decrypt a target vault item strictly in RAM for broker execution. Returns (handle, env, payload)."""
    vrk = vault_state.get_vrk_copy()
    sec_key = None
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT i.id, i.section_id, i.handle, i.environment,
                       i.wrapped_dek, i.dek_nonce, i.ciphertext, i.data_nonce, i.key_version,
                       s.wrapped_section_key, s.key_nonce, s.key_version
                FROM vault_items i
                JOIN vault_sections s ON s.id = i.section_id
                WHERE i.id = %s
                """,
                (item_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Target server item not found.")

        sec_aad = build_aad("vault_sections", str(row[1]), int(row[11]), purpose="section_key")
        sec_key = unwrap_key(vrk, bytes(row[9]), bytes(row[10]), sec_aad)
        payload = decrypt_json_payload(
            sec_key,
            str(row[0]),
            bytes(row[4]),
            bytes(row[5]),
            bytes(row[6]),
            bytes(row[7]),
            key_version=int(row[8]),
        )
        return row[2], row[3], payload
    finally:
        zero_bytearray(vrk)
        zero_bytearray(sec_key)


def _load_paramiko_pkey(private_key_pem: str, passphrase: str | None = None) -> paramiko.PKey:
    """Parse Ed25519, RSA, or ECDSA PEM private key strictly in memory."""
    pw = passphrase or None
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return cls.from_private_key(io.StringIO(private_key_pem), password=pw)
        except Exception:
            continue
    raise HTTPException(status_code=400, detail="Unsupported or invalid SSH private key format in vault item.")


def _execute_remote_ssh(payload: dict[str, Any], command: str, timeout_seconds: int) -> tuple[int, str, str]:
    """Execute a single command over SSH via Paramiko using in-memory credentials."""
    host = str(payload.get("host") or "").strip()
    username = str(payload.get("username") or "").strip()
    port = int(payload.get("port") or 22)
    private_key_pem = str(payload.get("private_key") or "").strip()
    passphrase = str(payload.get("passphrase") or "").strip() or None
    password = str(payload.get("password") or "").strip() or None

    if not host or not username:
        raise HTTPException(status_code=400, detail="Target SSH item must contain 'host' and 'username'.")
    if not private_key_pem and not password:
        raise HTTPException(status_code=400, detail="Target SSH item must contain 'private_key' or 'password'.")

    client = paramiko.SSHClient()
    # TODO(security): Support pinned server host keys (known_hosts per item) in Phase 3.
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        connect_kwargs: dict[str, Any] = {
            "hostname": host,
            "port": port,
            "username": username,
            "timeout": min(15, timeout_seconds),
            "look_for_keys": False,
            "allow_agent": False,
        }
        if private_key_pem:
            connect_kwargs["pkey"] = _load_paramiko_pkey(private_key_pem, passphrase)
        else:
            connect_kwargs["password"] = password

        client.connect(**connect_kwargs)
        _stdin, stdout, stderr = client.exec_command(command, timeout=timeout_seconds)
        exit_code = stdout.channel.recv_exit_status()
        out_str = stdout.read(262144).decode("utf-8", errors="replace")
        err_str = stderr.read(131072).decode("utf-8", errors="replace")
        return exit_code, out_str, err_str
    except paramiko.AuthenticationException as exc:
        raise HTTPException(status_code=502, detail="SSH authentication to remote host failed.") from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"SSH connection/execution failed: {type(exc).__name__}") from exc
    finally:
        client.close()


# ── UI: OpenSSH CA Management (Pola 2 — Ubuntu VPS) ───────────────────────────

@ui_router.get("/ssh-ca")
def list_ssh_cas(_sess=Depends(require_authenticated_session)) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, ca_name, key_type, public_key_openssh,
                       default_ttl_seconds, max_ttl_seconds, allowed_principals,
                       created_at, rotated_at
                FROM ssh_ca_keys
                ORDER BY created_at DESC
                """
            )
            rows = cur.fetchall()
    return {
        "cas": [
            {
                "id": str(r[0]),
                "ca_name": r[1],
                "key_type": r[2],
                "public_key_openssh": r[3],
                "default_ttl_seconds": int(r[4]),
                "max_ttl_seconds": int(r[5]),
                "allowed_principals": r[6] or [],
                "created_at": r[7].isoformat(),
                "rotated_at": r[8].isoformat() if r[8] else None,
            }
            for r in rows
        ]
    }


@ui_router.post("/ssh-ca/init")
def init_ssh_ca(
    data: SSHCaInitPayload,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    """Generate and store an Ed25519 OpenSSH CA keypair encrypted under VRK."""
    ca_id = str(uuid.uuid4())
    try:
        pub_key, priv_bytes = generate_ca_keypair(comment=f"locomo-keylocker:{data.ca_name}")
    except CryptoError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    vrk = vault_state.get_vrk_copy()
    priv_buf = bytearray(priv_bytes)
    try:
        ca_aad = build_aad("ssh_ca_keys", ca_id, 1, purpose="ca_private_key")
        wrapped_priv, nonce = aead_encrypt(vrk, bytes(priv_buf), ca_aad)
    finally:
        zero_bytearray(vrk)
        zero_bytearray(priv_buf)

    with get_conn() as conn:
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO ssh_ca_keys
                        (id, ca_name, key_type, public_key_openssh, wrapped_private_key, key_nonce,
                         default_ttl_seconds, max_ttl_seconds, allowed_principals)
                    VALUES (%s, %s, 'ed25519', %s, %s, %s, %s, %s, %s::jsonb)
                    RETURNING created_at
                    """,
                    (
                        ca_id,
                        data.ca_name.strip(),
                        pub_key,
                        wrapped_priv,
                        nonce,
                        data.default_ttl_seconds,
                        data.max_ttl_seconds,
                        json.dumps(data.allowed_principals),
                    ),
                )
                created_at = cur.fetchone()[0]
            conn.commit()
        except Exception as exc:
            conn.rollback()
            if "unique" in str(exc).lower():
                raise HTTPException(status_code=409, detail="SSH CA name already exists.") from exc
            raise HTTPException(status_code=400, detail="Could not initialize SSH CA.") from exc

        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="SSH_CA_INIT",
            target_handle=f"ca:{data.ca_name.strip()}",
            metadata={"ca_id": ca_id, "allowed_principals": data.allowed_principals},
        )

    return {
        "id": ca_id,
        "ca_name": data.ca_name.strip(),
        "public_key_openssh": pub_key,
        "allowed_principals": data.allowed_principals,
        "created_at": created_at.isoformat(),
    }


# ── UI: SSH Sessions & 1-Click Kill Switch ────────────────────────────────────

@ui_router.get("/ssh-sessions")
def list_ssh_sessions(_sess=Depends(require_authenticated_session)) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE ssh_sessions
                SET status = 'EXPIRED'
                WHERE status IN ('ACTIVE', 'PENDING_HITL') AND expires_at <= NOW()
                """
            )
            cur.execute(
                """
                SELECT s.session_id, s.token_id, t.name, t.agent_harness,
                       s.target_item_id, i.title, i.handle, i.environment,
                       s.mode, s.policy_profile, s.status, s.principals,
                       s.cert_serial, s.expires_at, s.revoked_at, s.created_at
                FROM ssh_sessions s
                JOIN agent_tokens t ON t.id = s.token_id
                JOIN vault_items i ON i.id = s.target_item_id
                ORDER BY
                    CASE WHEN s.status = 'ACTIVE' THEN 0 WHEN s.status = 'PENDING_HITL' THEN 1 ELSE 2 END,
                    s.created_at DESC
                LIMIT 100
                """
            )
            rows = cur.fetchall()
        conn.commit()

    return {
        "sessions": [
            {
                "session_id": str(r[0]),
                "token_id": str(r[1]),
                "token_name": r[2],
                "agent_harness": r[3],
                "target_item_id": str(r[4]),
                "target_title": r[5],
                "target_handle": r[6],
                "environment": r[7],
                "mode": r[8],
                "policy_profile": r[9],
                "status": r[10],
                "principals": r[11] or [],
                "cert_serial": r[12],
                "expires_at": r[13].isoformat(),
                "revoked_at": r[14].isoformat() if r[14] else None,
                "created_at": r[15].isoformat(),
            }
            for r in rows
        ]
    }


@ui_router.post("/ssh-sessions")
def create_ssh_session_human(
    data: HumanCreateSessionPayload,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    """Owner directly authorizes a time-boxed SSH session for an agent token (no HITL wait)."""
    session_id = str(uuid.uuid4())
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=data.ttl_minutes)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT name FROM agent_tokens WHERE id = %s AND revoked_at IS NULL", (data.token_id,))
            tok = cur.fetchone()
            if not tok:
                raise HTTPException(status_code=404, detail="Active agent token not found.")
            cur.execute("SELECT handle FROM vault_items WHERE id = %s", (data.target_item_id,))
            itm = cur.fetchone()
            if not itm:
                raise HTTPException(status_code=404, detail="Target server vault item not found.")

            cur.execute(
                """
                INSERT INTO ssh_sessions
                    (session_id, token_id, target_item_id, mode, policy_profile,
                     command_denylist, status, expires_at)
                VALUES (%s, %s, %s, 'broker_token', %s, %s::jsonb, 'ACTIVE', %s)
                RETURNING created_at
                """,
                (
                    session_id,
                    data.token_id,
                    data.target_item_id,
                    data.policy_profile,
                    json.dumps(data.extra_denylist),
                    expires_at,
                ),
            )
            created_at = cur.fetchone()[0]
        conn.commit()
        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="SSH_SESSION_START",
            target_handle=itm[0],
            metadata={
                "session_id": session_id,
                "token_name": tok[0],
                "policy_profile": data.policy_profile,
                "ttl_minutes": data.ttl_minutes,
            },
        )

    hitl_hub.broadcast("session_updated", {"session_id": session_id, "status": "ACTIVE"})
    return {
        "session_id": session_id,
        "status": "ACTIVE",
        "policy_profile": data.policy_profile,
        "expires_at": expires_at.isoformat(),
        "created_at": created_at.isoformat(),
    }


@ui_router.post("/ssh-sessions/{session_id}/revoke")
def revoke_ssh_session(
    session_id: str,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    """1-Click Kill Switch: immediately terminate an active/pending SSH session."""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE ssh_sessions
                SET status = 'REVOKED', revoked_at = NOW()
                WHERE session_id = %s
                RETURNING target_item_id
                """,
                (session_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="SSH session not found.")
        conn.commit()
        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="SSH_SESSION_REVOKE",
            metadata={"session_id": session_id},
        )
    hitl_hub.broadcast("session_updated", {"session_id": session_id, "status": "REVOKED"})
    return {"session_id": session_id, "status": "REVOKED"}


# ── Machine / Agent Endpoints (Pola 1 & Pola 2) ───────────────────────────────

@machine_router.post("/sessions/request")
def agent_request_ssh_session(
    data: AgentSessionRequestPayload,
    agent: AuthenticatedAgentToken = Depends(require_agent_token),
) -> dict[str, Any]:
    """Agent requests a timed SSH session; triggers live HITL approval if target is prod."""
    agent.check_mode("ssh_session")

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, section_id, title, environment FROM vault_items WHERE handle = %s",
                (data.target_handle,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Target server handle not found.")
            item_id, section_id, title, env = str(row[0]), str(row[1]), row[2], row[3]

        agent.check_item_access(section_id, data.target_handle)

        needs_hitl = (env == "prod" and agent.require_hitl_for_prod) or data.policy_profile == "free_dev"
        session_id = str(uuid.uuid4())
        status = "PENDING_HITL" if needs_hitl else "ACTIVE"
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=data.ttl_minutes)

        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO ssh_sessions
                    (session_id, token_id, target_item_id, mode, policy_profile, status, expires_at)
                VALUES (%s, %s, %s, 'broker_token', %s, %s, %s)
                """,
                (session_id, agent.token_id, item_id, data.policy_profile, status, expires_at),
            )
        conn.commit()

        approval_id = None
        if needs_hitl:
            approval = create_hitl_approval(
                conn=conn,
                action_type="SSH_SESSION_REQUEST",
                actor_agent=f"{agent.agent_harness}:{agent.name}",
                target_ref=data.target_handle,
                summary={
                    "session_id": session_id,
                    "target_title": title,
                    "environment": env,
                    "policy_profile": data.policy_profile,
                    "ttl_minutes": data.ttl_minutes,
                    "reason": data.reason,
                },
            )
            approval_id = approval["approval_id"]

        append_audit_event(
            conn=conn,
            actor_type="agent",
            actor_id=f"{agent.agent_harness}:{agent.name}",
            action="SSH_SESSION_REQUEST",
            target_handle=data.target_handle,
            result="PENDING" if needs_hitl else "OK",
            metadata={"session_id": session_id, "policy_profile": data.policy_profile, "approval_id": approval_id},
        )

    return {
        "session_id": session_id,
        "status": status,
        "approval_id": approval_id,
        "policy_profile": data.policy_profile,
        "expires_at": expires_at.isoformat(),
    }


@machine_router.post("/exec")
def agent_ssh_exec(
    data: AgentSSHExecPayload,
    agent: AuthenticatedAgentToken = Depends(require_agent_token),
) -> dict[str, Any]:
    """Pola 1: Execute an SSH command via active Session Token with guardrails & Output Scrubber."""
    agent.check_mode("ssh_session")

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT s.token_id, s.target_item_id, s.policy_profile, s.command_denylist,
                       s.status, s.expires_at, i.section_id, i.handle
                FROM ssh_sessions s
                JOIN vault_items i ON i.id = s.target_item_id
                WHERE s.session_id = %s
                """,
                (data.session_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="SSH session not found.")

            sess_token_id, item_id, profile, extra_deny, status, expires_at, section_id, handle = row
            if str(sess_token_id) != agent.token_id:
                raise HTTPException(status_code=403, detail="SSH session belongs to a different agent token.")
            if status != "ACTIVE":
                raise HTTPException(status_code=403, detail=f"SSH session is not active (status={status}).")
            if expires_at <= datetime.now(timezone.utc):
                cur.execute("UPDATE ssh_sessions SET status = 'EXPIRED' WHERE session_id = %s", (data.session_id,))
                conn.commit()
                raise HTTPException(status_code=403, detail="SSH session has expired.")

        agent.check_item_access(str(section_id), handle)

        # Enforce hard denylist + policy profile allowlist
        decision = evaluate_ssh_command(data.command, profile, extra_deny or [])
        if not decision.allowed:
            append_audit_event(
                conn=conn,
                actor_type="agent",
                actor_id=f"{agent.agent_harness}:{agent.name}",
                action="SSH_EXEC",
                target_handle=handle,
                result="DENIED",
                metadata={"session_id": data.session_id, "rule": decision.rule, "command_preview": data.command[:120]},
            )
            raise HTTPException(status_code=403, detail=decision.reason)

        # Decrypt credentials strictly in RAM, execute SSH, and scrub output
        _handle, _env, payload = _decrypt_item_for_internal_use(conn, str(item_id))
        active_secrets = extract_secrets_from_payload(payload)
        exit_code, raw_out, raw_err = _execute_remote_ssh(payload, data.command, data.timeout_seconds)

        clean_out = scrub_text(raw_out, active_secrets)
        clean_err = scrub_text(raw_err, active_secrets)

        audit = append_audit_event(
            conn=conn,
            actor_type="agent",
            actor_id=f"{agent.agent_harness}:{agent.name}",
            action="SSH_EXEC",
            target_handle=handle,
            result="OK" if exit_code == 0 else "ERROR",
            metadata={
                "session_id": data.session_id,
                "exit_code": exit_code,
                "policy_profile": profile,
                "command_preview": data.command[:120],
            },
        )

    return {
        "session_id": data.session_id,
        "target_handle": handle,
        "exit_code": exit_code,
        "stdout": clean_out,
        "stderr": clean_err,
        "audit_seq_id": audit["seq_id"],
    }


@machine_router.post("/certificates/issue")
def agent_issue_ssh_certificate(
    data: AgentCertIssuePayload,
    agent: AuthenticatedAgentToken = Depends(require_agent_token),
) -> dict[str, Any]:
    """Pola 2: Mint a short-lived OpenSSH CA certificate for an Ubuntu VPS."""
    agent.check_mode("ssh_cert")

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, section_id, environment FROM vault_items WHERE handle = %s",
                (data.target_handle,),
            )
            item_row = cur.fetchone()
            if not item_row:
                raise HTTPException(status_code=404, detail="Target server handle not found.")
            item_id, section_id, env = str(item_row[0]), str(item_row[1]), item_row[2]

            agent.check_item_access(section_id, data.target_handle)
            if env == "prod" and agent.require_hitl_for_prod:
                raise HTTPException(
                    status_code=403,
                    detail="Direct prod SSH certificate issuance requires a non-prod target or explicit HITL override.",
                )

            cur.execute(
                """
                SELECT id, wrapped_private_key, key_nonce, max_ttl_seconds, allowed_principals
                FROM ssh_ca_keys WHERE ca_name = %s
                """,
                (data.ca_name,),
            )
            ca_row = cur.fetchone()
            if not ca_row:
                raise HTTPException(status_code=404, detail=f"SSH CA '{data.ca_name}' not found.")

            ca_id, wrapped_ca_priv, ca_nonce, max_ttl, allowed_principals = ca_row
            if data.ttl_seconds > int(max_ttl):
                raise HTTPException(status_code=400, detail=f"Requested TTL exceeds CA max ({max_ttl}s).")
            if allowed_principals and data.principal not in allowed_principals:
                raise HTTPException(
                    status_code=403,
                    detail=f"Principal '{data.principal}' is not allowed by CA '{data.ca_name}'.",
                )

        vrk = vault_state.get_vrk_copy()
        ca_priv_buf = None
        try:
            ca_aad = build_aad("ssh_ca_keys", str(ca_id), 1, purpose="ca_private_key")
            ca_priv_buf = bytearray(aead_decrypt(vrk, bytes(wrapped_ca_priv), bytes(ca_nonce), ca_aad))
            serial = secrets.randbits(62)
            key_id = f"{agent.agent_harness}:{agent.name}:{data.principal}"
            issued = issue_ephemeral_ssh_certificate(
                ca_private_key=bytes(ca_priv_buf),
                principals=[data.principal],
                key_id=key_id,
                serial=serial,
                ttl_seconds=data.ttl_seconds,
            )
        except CryptoError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            zero_bytearray(vrk)
            zero_bytearray(ca_priv_buf)

        session_id = str(uuid.uuid4())
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=data.ttl_seconds)
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO ssh_sessions
                    (session_id, token_id, target_item_id, mode, cert_serial, principals,
                     policy_profile, status, expires_at)
                VALUES (%s, %s, %s, 'openssh_ca_cert', %s, %s::jsonb, 'free_dev', 'ACTIVE', %s)
                """,
                (session_id, agent.token_id, item_id, issued.serial, json.dumps([data.principal]), expires_at),
            )
        conn.commit()
        append_audit_event(
            conn=conn,
            actor_type="agent",
            actor_id=f"{agent.agent_harness}:{agent.name}",
            action="SSH_CERT_ISSUE",
            target_handle=data.target_handle,
            metadata={"session_id": session_id, "serial": issued.serial, "principal": data.principal, "ttl_seconds": data.ttl_seconds},
        )

    return {
        "session_id": session_id,
        "ca_name": data.ca_name,
        "serial": issued.serial,
        "principals": issued.principals,
        "valid_after": issued.valid_after,
        "valid_before": issued.valid_before,
        "ephemeral_private_key": issued.ephemeral_private_key,
        "ephemeral_public_key": issued.ephemeral_public_key,
        "certificate_openssh": issued.certificate_openssh,
    }
