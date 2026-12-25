"""Agent Capability Tokens CRUD, Rotation, Revocation, Auth Dependency, and Zero-Plaintext Metadata API."""

from __future__ import annotations

import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app.core.audit import append_audit_event
from app.core.database import get_conn
from app.core.security import (
    rate_limiter,
    require_authenticated_csrf,
    require_authenticated_session,
)
from app.core.vault_state import vault_state

ui_router = APIRouter(prefix="/api/ui/tokens", tags=["Agent Tokens (UI)"])
machine_router = APIRouter(prefix="/v1", tags=["Machine Metadata API"])

_token_hasher = PasswordHasher(time_cost=2, memory_cost=16384, parallelism=2)

AllowedMode = Literal[
    "metadata",
    "deploy",
    "ssh_session",
    "ssh_cert",
    "http_proxy",
    "git_proxy",
    "db_proxy",
    "exec_broker",
    "tmpfs_lease",
]
RotationPolicy = Literal["manual", "auto_7d", "auto_30d", "single_shot"]


@dataclass(frozen=True)
class AuthenticatedAgentToken:
    token_id: str
    name: str
    agent_harness: str
    token_prefix: str
    allowed_section_ids: tuple[str, ...]
    allowed_handles: tuple[str, ...]
    allowed_modes: tuple[str, ...]
    require_hitl_for_prod: bool

    def check_mode(self, mode: str) -> None:
        if mode not in self.allowed_modes:
            raise HTTPException(
                status_code=403,
                detail=f"Agent token '{self.name}' is not authorized for mode '{mode}'.",
            )

    def check_item_access(self, section_id: str, handle: str) -> None:
        in_section = str(section_id) in self.allowed_section_ids
        in_handle = handle in self.allowed_handles
        if not (in_section or in_handle):
            raise HTTPException(
                status_code=403,
                detail=f"Agent token '{self.name}' does not have scope for handle '{handle}'.",
            )


class TokenCreatePayload(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    agent_harness: str = Field(..., min_length=2, max_length=64)
    allowed_section_ids: list[str] = Field(default_factory=list)
    allowed_handles: list[str] = Field(default_factory=list)
    allowed_modes: list[AllowedMode] = Field(default_factory=lambda: ["metadata", "ssh_session", "deploy"])
    require_hitl_for_prod: bool = True
    rotation_policy: RotationPolicy = "manual"
    expires_in_days: int = Field(default=30, ge=1, le=365)


def _generate_agent_token_pair() -> tuple[str, str, str]:
    """Generate (token_prefix, plaintext_full_token, argon2_secret_hash)."""
    prefix = f"lkl_tok_{secrets.token_hex(6)}"
    secret = secrets.token_urlsafe(32)
    full_token = f"{prefix}.{secret}"
    secret_hash = _token_hasher.hash(secret)
    return prefix, full_token, secret_hash


def require_agent_token(
    request: Request,
    authorization: str | None = Header(default=None),
) -> AuthenticatedAgentToken:
    """Authenticate an AI agent/MCP client via `Authorization: Bearer lkl_tok_<prefix>.<secret>`."""
    client_ip = request.client.host if request.client else "local"
    rate_limiter.check(f"machine:{client_ip}", max_requests=180, window_seconds=60)

    if not vault_state.is_unlocked():
        raise HTTPException(status_code=503, detail="KeyLocker vault is currently locked by owner.")

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer agent capability token.")

    raw_token = authorization[7:].strip()
    if "." not in raw_token or not raw_token.startswith("lkl_tok_"):
        raise HTTPException(status_code=401, detail="Malformed agent capability token.")

    prefix, secret = raw_token.split(".", 1)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, name, agent_harness, token_prefix, auth_secret_hash,
                       allowed_section_ids, allowed_handles, allowed_modes,
                       require_hitl_for_prod, expires_at, revoked_at
                FROM agent_tokens
                WHERE token_prefix = %s
                """,
                (prefix,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=401, detail="Invalid agent capability token.")

            (
                token_id,
                name,
                harness,
                db_prefix,
                secret_hash,
                allowed_sec,
                allowed_handles,
                allowed_modes,
                req_hitl,
                expires_at,
                revoked_at,
            ) = row

            if revoked_at is not None:
                raise HTTPException(status_code=401, detail="Agent capability token has been revoked.")
            if expires_at <= datetime.now(timezone.utc):
                raise HTTPException(status_code=401, detail="Agent capability token has expired.")

            try:
                _token_hasher.verify(secret_hash, secret)
            except VerifyMismatchError:
                append_audit_event(
                    conn=conn,
                    actor_type="agent",
                    actor_id=f"prefix:{prefix}",
                    action="TOKEN_AUTH",
                    result="DENIED",
                    metadata={"reason": "bad_secret"},
                )
                raise HTTPException(status_code=401, detail="Invalid agent capability token.")

            cur.execute("UPDATE agent_tokens SET last_used_at = NOW() WHERE id = %s", (token_id,))
        conn.commit()

    return AuthenticatedAgentToken(
        token_id=str(token_id),
        name=name,
        agent_harness=harness,
        token_prefix=db_prefix,
        allowed_section_ids=tuple(str(x) for x in (allowed_sec or [])),
        allowed_handles=tuple(str(x) for x in (allowed_handles or [])),
        allowed_modes=tuple(str(x) for x in (allowed_modes or [])),
        require_hitl_for_prod=bool(req_hitl),
    )


# ── Human UI Endpoints ────────────────────────────────────────────────────────

@ui_router.get("")
def list_tokens(_sess=Depends(require_authenticated_session)) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, name, agent_harness, token_prefix, allowed_section_ids,
                       allowed_handles, allowed_modes, require_hitl_for_prod,
                       rotation_policy, expires_at, revoked_at, last_used_at, created_at
                FROM agent_tokens
                ORDER BY created_at DESC
                """
            )
            rows = cur.fetchall()
    return {
        "tokens": [
            {
                "id": str(r[0]),
                "name": r[1],
                "agent_harness": r[2],
                "token_prefix": r[3],
                "allowed_section_ids": r[4] or [],
                "allowed_handles": r[5] or [],
                "allowed_modes": r[6] or [],
                "require_hitl_for_prod": bool(r[7]),
                "rotation_policy": r[8],
                "expires_at": r[9].isoformat(),
                "revoked_at": r[10].isoformat() if r[10] else None,
                "last_used_at": r[11].isoformat() if r[11] else None,
                "created_at": r[12].isoformat(),
            }
            for r in rows
        ]
    }


@ui_router.post("")
def create_token(
    data: TokenCreatePayload,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    """Issue a new scoped Agent Capability Token (plaintext shown ONCE)."""
    token_id = str(uuid.uuid4())
    prefix, full_token, secret_hash = _generate_agent_token_pair()
    expires_at = datetime.now(timezone.utc) + timedelta(days=data.expires_in_days)

    modes = list(dict.fromkeys(["metadata", *data.allowed_modes]))
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO agent_tokens
                    (id, name, agent_harness, token_prefix, auth_secret_hash,
                     allowed_section_ids, allowed_handles, allowed_modes,
                     require_hitl_for_prod, rotation_policy, expires_at)
                VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, %s, %s, %s)
                RETURNING created_at
                """,
                (
                    token_id,
                    data.name.strip(),
                    data.agent_harness.strip().lower(),
                    prefix,
                    secret_hash,
                    json.dumps(data.allowed_section_ids),
                    json.dumps(data.allowed_handles),
                    json.dumps(modes),
                    data.require_hitl_for_prod,
                    data.rotation_policy,
                    expires_at,
                ),
            )
            created_at = cur.fetchone()[0]
        conn.commit()
        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="TOKEN_CREATE",
            target_handle=f"token:{data.name.strip()}",
            metadata={
                "token_id": token_id,
                "harness": data.agent_harness,
                "modes": modes,
                "expires_in_days": data.expires_in_days,
            },
        )

    return {
        "id": token_id,
        "name": data.name.strip(),
        "token_prefix": prefix,
        "plaintext_token_once": full_token,
        "expires_at": expires_at.isoformat(),
        "created_at": created_at.isoformat(),
    }


@ui_router.post("/{token_id}/rotate")
def rotate_token(
    token_id: str,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    """Rotate token secret and prefix immediately; returns new plaintext token ONCE."""
    prefix, full_token, secret_hash = _generate_agent_token_pair()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE agent_tokens
                SET token_prefix = %s, auth_secret_hash = %s, revoked_at = NULL
                WHERE id = %s
                RETURNING name
                """,
                (prefix, secret_hash, token_id),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Agent token not found.")
        conn.commit()
        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="TOKEN_ROTATE",
            target_handle=f"token:{row[0]}",
            metadata={"token_id": token_id, "new_prefix": prefix},
        )
    return {"id": token_id, "token_prefix": prefix, "plaintext_token_once": full_token}


@ui_router.post("/{token_id}/revoke")
def revoke_token(
    token_id: str,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    """Instantly revoke an agent token AND terminate all its active SSH sessions."""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE agent_tokens SET revoked_at = NOW() WHERE id = %s RETURNING name",
                (token_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Agent token not found.")
            cur.execute(
                """
                UPDATE ssh_sessions
                SET status = 'REVOKED', revoked_at = NOW()
                WHERE token_id = %s AND status IN ('ACTIVE', 'PENDING_HITL')
                """,
                (token_id,),
            )
            revoked_sessions = cur.rowcount
        conn.commit()
        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="TOKEN_REVOKE",
            target_handle=f"token:{row[0]}",
            metadata={"token_id": token_id, "revoked_ssh_sessions": revoked_sessions},
        )
    return {"status": "revoked", "id": token_id, "revoked_ssh_sessions": revoked_sessions}


# ── Machine / Agent Zero-Plaintext Discovery Endpoint ─────────────────────────

@machine_router.get("/secrets/metadata")
def list_scoped_secret_metadata(
    project_code: str | None = Query(default=None),
    agent: AuthenticatedAgentToken = Depends(require_agent_token),
) -> dict[str, Any]:
    """Return ONLY symbolic handles & non-sensitive metadata authorized for this agent token."""
    agent.check_mode("metadata")
    if not agent.allowed_section_ids and not agent.allowed_handles:
        return {"agent": agent.name, "items": []}

    with get_conn() as conn:
        with conn.cursor() as cur:
            sql = """
                SELECT i.id, i.section_id, s.name, s.project_code, i.item_type, i.handle,
                       i.title, i.service_name, i.environment, i.tags, i.meta_public
                FROM vault_items i
                JOIN vault_sections s ON s.id = i.section_id
                WHERE (i.section_id::text = ANY(%s) OR i.handle = ANY(%s))
            """
            params: list[Any] = [list(agent.allowed_section_ids), list(agent.allowed_handles)]
            if project_code:
                sql += " AND (s.project_code = %s OR s.project_code IS NULL)"
                params.append(project_code)
            sql += " ORDER BY i.handle ASC LIMIT 200"
            cur.execute(sql, tuple(params))
            rows = cur.fetchall()

        append_audit_event(
            conn=conn,
            actor_type="agent",
            actor_id=f"{agent.agent_harness}:{agent.name}",
            action="METADATA_LIST",
            metadata={"project_code": project_code, "returned_count": len(rows)},
        )

    return {
        "agent": agent.name,
        "harness": agent.agent_harness,
        "allowed_modes": list(agent.allowed_modes),
        "items": [
            {
                "id": str(r[0]),
                "section_id": str(r[1]),
                "section_name": r[2],
                "project_code": r[3],
                "item_type": r[4],
                "handle": r[5],
                "title": r[6],
                "service_name": r[7],
                "environment": r[8],
                "tags": r[9] or [],
                "meta_public": r[10] or {},
            }
            for r in rows
        ],
    }
