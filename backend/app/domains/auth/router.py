"""Web UI authentication, Vault Setup/Unlock/Lock, and Master Passphrase Rotation."""

from __future__ import annotations

import json
import secrets
import uuid
from typing import Any

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from app.core.audit import append_audit_event
from app.core.config import settings
from app.core.crypto import (
    Argon2Params,
    DecryptionError,
    WeakPassphraseError,
    build_aad,
    generate_key,
    rotate_vrk_wrapping,
    validate_passphrase_strength,
    wrap_key,
    zero_bytearray,
)
from app.core.database import get_conn
from app.core.security import (
    CSRF_COOKIE_NAME,
    clear_session_cookies,
    rate_limiter,
    require_authenticated_csrf,
    require_csrf,
    session_store,
    set_csrf_cookie,
    set_session_cookies,
)
from app.core.vault_state import vault_state

router = APIRouter(prefix="/api/ui", tags=["Auth & Vault Lifecycle"])


class SetupPayload(BaseModel):
    passphrase: str = Field(..., min_length=12, max_length=256)
    auto_lock_minutes: int = Field(default=120, ge=1, le=1440)


class UnlockPayload(BaseModel):
    passphrase: str = Field(..., min_length=1, max_length=256)


class RotatePassphrasePayload(BaseModel):
    current_passphrase: str = Field(..., min_length=1, max_length=256)
    new_passphrase: str = Field(..., min_length=12, max_length=256)


@router.get("/csrf")
def get_csrf_token(
    request: Request,
    response: Response,
    kl_session: str | None = Cookie(default=None),
    kl_csrf: str | None = Cookie(default=None),
) -> dict[str, str]:
    """Issue or return the current CSRF token for double-submit verification."""
    sess = session_store.get(kl_session)
    token = sess.csrf_token if sess else (kl_csrf or secrets.token_urlsafe(32))
    set_csrf_cookie(response, request, token)
    return {"csrf_token": token}


@router.get("/status")
def ui_status(kl_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    """Return non-sensitive vault lock/initialization & session status."""
    initialized = False
    auto_lock_minutes = settings.AUTO_LOCK_MINUTES
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT auto_lock_minutes FROM vault_meta WHERE id = 1")
            row = cur.fetchone()
            if row:
                initialized = True
                auto_lock_minutes = int(row[0])
    sess = session_store.get(kl_session)
    return {
        "initialized": initialized,
        "authenticated": sess is not None,
        "auto_lock_minutes": auto_lock_minutes,
        **vault_state.status(),
    }


@router.post("/setup")
def setup_vault(
    payload: SetupPayload,
    request: Request,
    response: Response,
    _csrf: str = Depends(require_csrf),
) -> dict[str, Any]:
    """Initialize a brand-new Zero-Knowledge vault with Master Passphrase."""
    client_ip = request.client.host if request.client else "local"
    rate_limiter.check(f"setup:{client_ip}", max_requests=5, window_seconds=60)

    try:
        validate_passphrase_strength(payload.passphrase)
    except WeakPassphraseError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    vrk = bytearray(generate_key())
    try:
        wrapped = rotate_vrk_wrapping(
            vrk=vrk,
            new_passphrase=payload.passphrase,
            new_key_version=1,
            params=Argon2Params(),
        )
        default_sec_id = str(uuid.uuid4())
        default_sec_key = bytearray(generate_key())
        try:
            sec_aad = build_aad("vault_sections", default_sec_id, 1, purpose="section_key")
            wrapped_sk, sk_nonce = wrap_key(vrk, bytes(default_sec_key), sec_aad)
        finally:
            zero_bytearray(default_sec_key)

        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM vault_meta WHERE id = 1")
                if cur.fetchone():
                    raise HTTPException(status_code=409, detail="Vault is already initialized.")

                cur.execute(
                    """
                    INSERT INTO vault_meta
                        (id, kdf_algo, kdf_params, kdf_salt, wrapped_vrk, vrk_nonce, key_version, auto_lock_minutes)
                    VALUES (1, %s, %s::jsonb, %s, %s, %s, %s, %s)
                    """,
                    (
                        wrapped["kdf_algo"],
                        json.dumps(wrapped["kdf_params"]),
                        wrapped["kdf_salt"],
                        wrapped["wrapped_vrk"],
                        wrapped["vrk_nonce"],
                        1,
                        payload.auto_lock_minutes,
                    ),
                )
                cur.execute(
                    """
                    INSERT INTO vault_sections
                        (id, slug, name, project_code, icon, wrapped_section_key, key_nonce, key_version)
                    VALUES (%s, 'general', 'General Vault', NULL, 'shield', %s, %s, 1)
                    """,
                    (default_sec_id, wrapped_sk, sk_nonce),
                )
            conn.commit()
            append_audit_event(
                conn=conn,
                actor_type="human",
                actor_id="owner",
                action="VAULT_SETUP",
                result="OK",
                metadata={"auto_lock_minutes": payload.auto_lock_minutes},
            )

        vault_state.configure_auto_lock(payload.auto_lock_minutes)
        vault_state.unlock_with_vrk(vrk, key_version=1)
        sess = session_store.create()
        set_session_cookies(response, request, sess)
        return {"status": "initialized", "unlocked": True, "csrf_token": sess.csrf_token}
    finally:
        zero_bytearray(vrk)


@router.post("/unlock")
def unlock_vault(
    payload: UnlockPayload,
    request: Request,
    response: Response,
    _csrf: str = Depends(require_csrf),
) -> dict[str, Any]:
    """Unlock the vault using Master Passphrase and start an authenticated Web UI session."""
    client_ip = request.client.host if request.client else "local"
    rate_limiter.check(f"unlock:{client_ip}", max_requests=10, window_seconds=60)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT kdf_salt, kdf_params, wrapped_vrk, vrk_nonce, key_version, auto_lock_minutes
                FROM vault_meta WHERE id = 1
                """
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=400, detail="Vault has not been initialized yet.")

        kdf_salt, kdf_params, wrapped_vrk, vrk_nonce, key_version, auto_lock_minutes = row
        try:
            vault_state.unlock_from_meta(
                passphrase=payload.passphrase,
                kdf_salt=bytes(kdf_salt),
                kdf_params=kdf_params,
                wrapped_vrk=bytes(wrapped_vrk),
                vrk_nonce=bytes(vrk_nonce),
                key_version=int(key_version),
            )
        except DecryptionError:
            append_audit_event(
                conn=conn,
                actor_type="human",
                actor_id="owner",
                action="VAULT_UNLOCK",
                result="DENIED",
                metadata={"reason": "invalid_passphrase"},
            )
            raise HTTPException(status_code=401, detail="Invalid master passphrase.")

        vault_state.configure_auto_lock(int(auto_lock_minutes))
        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="VAULT_UNLOCK",
            result="OK",
            metadata={"key_version": int(key_version)},
        )

    sess = session_store.create()
    set_session_cookies(response, request, sess)
    return {"status": "unlocked", "unlocked": True, "csrf_token": sess.csrf_token}


@router.post("/lock")
def lock_vault(
    response: Response,
    _csrf: str = Depends(require_csrf),
) -> dict[str, Any]:
    """Immediately zero VRK in RAM and invalidate all active Web UI sessions."""
    vault_state.lock()
    session_store.invalidate_all()
    clear_session_cookies(response)
    with get_conn() as conn:
        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="VAULT_LOCK",
            result="OK",
        )
    return {"status": "locked", "unlocked": False}


@router.post("/passphrase/rotate")
def rotate_master_passphrase(
    payload: RotatePassphrasePayload,
    request: Request,
    response: Response,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    """Re-wrap VRK under a new Master Passphrase without re-encrypting vault items."""
    client_ip = request.client.host if request.client else "local"
    rate_limiter.check(f"rotate:{client_ip}", max_requests=5, window_seconds=60)

    try:
        validate_passphrase_strength(payload.new_passphrase)
    except WeakPassphraseError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT kdf_salt, kdf_params, wrapped_vrk, vrk_nonce, key_version FROM vault_meta WHERE id = 1"
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=400, detail="Vault not initialized.")

        kdf_salt, kdf_params, wrapped_vrk, vrk_nonce, key_version = row
        # Re-verify current passphrase before rotating
        try:
            vault_state.unlock_from_meta(
                passphrase=payload.current_passphrase,
                kdf_salt=bytes(kdf_salt),
                kdf_params=kdf_params,
                wrapped_vrk=bytes(wrapped_vrk),
                vrk_nonce=bytes(vrk_nonce),
                key_version=int(key_version),
            )
        except DecryptionError:
            append_audit_event(
                conn=conn,
                actor_type="human",
                actor_id="owner",
                action="MASTER_KEY_ROTATE",
                result="DENIED",
                metadata={"reason": "invalid_current_passphrase"},
            )
            raise HTTPException(status_code=401, detail="Current passphrase is incorrect.")

        new_kv = int(key_version) + 1
        vrk = vault_state.get_vrk_copy()
        try:
            rotated = rotate_vrk_wrapping(vrk, payload.new_passphrase, new_kv, Argon2Params())
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE vault_meta
                    SET kdf_params = %s::jsonb,
                        kdf_salt = %s,
                        wrapped_vrk = %s,
                        vrk_nonce = %s,
                        key_version = %s,
                        updated_at = NOW()
                    WHERE id = 1
                    """,
                    (
                        json.dumps(rotated["kdf_params"]),
                        rotated["kdf_salt"],
                        rotated["wrapped_vrk"],
                        rotated["vrk_nonce"],
                        new_kv,
                    ),
                )
            conn.commit()
            vault_state.unlock_with_vrk(vrk, key_version=new_kv)
        finally:
            zero_bytearray(vrk)

        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="MASTER_KEY_ROTATE",
            result="OK",
            metadata={"new_key_version": new_kv},
        )

    # Rotate active sessions after passphrase change
    session_store.invalidate_all()
    new_sess = session_store.create()
    set_session_cookies(response, request, new_sess)
    return {"status": "rotated", "key_version": new_kv, "csrf_token": new_sess.csrf_token}
