"""Vault CRUD API: Sections, 8-Type Encrypted Items, .env Import, Encrypted Files, & Audit."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import uuid
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from app.core.audit import append_audit_event, verify_audit_chain
from app.core.config import settings
from app.core.crypto import (
    DEFAULT_CHUNK_SIZE,
    aead_decrypt,
    aead_encrypt,
    build_aad,
    decrypt_json_payload,
    decrypt_stream_chunked,
    encrypt_json_payload,
    encrypt_stream_chunked,
    generate_key,
    unwrap_key,
    wrap_key,
    zero_bytearray,
)
from app.core.database import get_conn
from app.core.security import (
    require_authenticated_csrf,
    require_authenticated_session,
    validate_uuid,
)
from app.core.vault_state import VaultLockedError, vault_state

router = APIRouter(prefix="/api/ui", tags=["Vault Management"])

ItemType = Literal[
    "credential",
    "api_key",
    "env_bundle",
    "ssh_key",
    "pii",
    "contact",
    "secure_file",
    "secure_note",
]
EnvironmentType = Literal["dev", "staging", "prod", "personal"]

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,126}$")
HANDLE_RE = re.compile(r"^lkl://[a-zA-Z0-9._/-]{2,240}$")
SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._ -]+")


class SectionCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    slug: str = Field(..., min_length=1, max_length=128)
    project_code: str | None = Field(default=None, max_length=100)
    parent_id: str | None = None
    icon: str = Field(default="folder", max_length=64)


class SectionUpdate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    project_code: str | None = Field(default=None, max_length=100)
    icon: str = Field(default="folder", max_length=64)


class ItemCreate(BaseModel):
    section_id: str
    item_type: ItemType
    handle: str = Field(..., min_length=6, max_length=255)
    title: str = Field(..., min_length=1, max_length=255)
    service_name: str | None = Field(default=None, max_length=150)
    environment: EnvironmentType = "personal"
    tags: list[str] = Field(default_factory=list, max_length=30)
    meta_public: dict[str, Any] = Field(default_factory=dict)
    payload: dict[str, Any] = Field(default_factory=dict)
    rotation_interval_days: int | None = Field(default=None, ge=1, le=3650)


class ItemUpdate(BaseModel):
    section_id: str | None = None
    title: str | None = Field(default=None, min_length=1, max_length=255)
    service_name: str | None = Field(default=None, max_length=150)
    environment: EnvironmentType | None = None
    tags: list[str] | None = None
    meta_public: dict[str, Any] | None = None
    payload: dict[str, Any] | None = None
    rotation_interval_days: int | None = Field(default=None, ge=1, le=3650)


class EnvImportPayload(BaseModel):
    section_id: str
    handle: str = Field(..., min_length=6, max_length=255)
    title: str = Field(..., min_length=1, max_length=255)
    service_name: str | None = Field(default=None, max_length=150)
    environment: EnvironmentType = "prod"
    filename: str = Field(default=".env", max_length=100)
    raw_env_text: str = Field(..., min_length=1, max_length=200000)


def _sanitize_download_filename(name: str) -> str:
    base = os.path.basename(name.replace("\\", "/")).strip()
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip(". ")
    return cleaned[:180] or "vault_file.bin"


def _resolve_blob_path(blob_name: str) -> Path:
    """Strictly validate that a blob path remains inside settings.BLOBS_DIR."""
    base_dir = settings.BLOBS_DIR.resolve()
    safe_name = os.path.basename(blob_name.replace("\\", "/"))
    if not safe_name or safe_name != blob_name or "/" in blob_name or "\\" in blob_name:
        raise HTTPException(status_code=400, detail="Invalid blob identifier.")
    target = (base_dir / safe_name).resolve()
    if not str(target).startswith(str(base_dir) + os.sep):
        raise HTTPException(status_code=400, detail="Blob path boundary violation.")
    return target


def _unwrap_section_key(conn: Any, section_id: str) -> bytearray:
    vrk = vault_state.get_vrk_copy()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT wrapped_section_key, key_nonce, key_version FROM vault_sections WHERE id = %s",
                (section_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Section not found.")
        sec_aad = build_aad("vault_sections", str(section_id), int(row[2]), purpose="section_key")
        return unwrap_key(vrk, bytes(row[0]), bytes(row[1]), sec_aad)
    finally:
        zero_bytearray(vrk)


# ── Sections CRUD ─────────────────────────────────────────────────────────────

@router.get("/sections")
def list_sections(_sess=Depends(require_authenticated_session)) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT s.id, s.parent_id, s.slug, s.name, s.project_code, s.icon,
                       s.created_at, s.updated_at, COUNT(i.id) AS item_count
                FROM vault_sections s
                LEFT JOIN vault_items i ON i.section_id = s.id
                GROUP BY s.id
                ORDER BY s.name ASC
                """
            )
            rows = cur.fetchall()
    return {
        "sections": [
            {
                "id": str(r[0]),
                "parent_id": str(r[1]) if r[1] else None,
                "slug": r[2],
                "name": r[3],
                "project_code": r[4],
                "icon": r[5],
                "created_at": r[6].isoformat(),
                "updated_at": r[7].isoformat(),
                "item_count": int(r[8]),
            }
            for r in rows
        ]
    }


@router.post("/sections")
def create_section(
    data: SectionCreate,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    slug = data.slug.strip().lower()
    if not SLUG_RE.match(slug):
        raise HTTPException(status_code=400, detail="Slug must use lowercase letters, digits, '.', '_', or '-'.")

    sec_id = str(uuid.uuid4())
    vrk = vault_state.get_vrk_copy()
    sec_key = bytearray(generate_key())
    try:
        sec_aad = build_aad("vault_sections", sec_id, 1, purpose="section_key")
        wrapped_sk, sk_nonce = wrap_key(vrk, bytes(sec_key), sec_aad)
    finally:
        zero_bytearray(vrk)
        zero_bytearray(sec_key)

    with get_conn() as conn:
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO vault_sections
                        (id, parent_id, slug, name, project_code, icon, wrapped_section_key, key_nonce, key_version)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 1)
                    RETURNING id, created_at
                    """,
                    (
                        sec_id,
                        data.parent_id,
                        slug,
                        data.name.strip(),
                        data.project_code.strip() if data.project_code else None,
                        data.icon.strip(),
                        wrapped_sk,
                        sk_nonce,
                    ),
                )
                row = cur.fetchone()
            conn.commit()
        except Exception as exc:
            conn.rollback()
            if "unique" in str(exc).lower():
                raise HTTPException(status_code=409, detail="Section slug already exists.") from exc
            raise HTTPException(status_code=400, detail="Could not create section.") from exc

        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="SECTION_CREATE",
            target_handle=f"section:{slug}",
            metadata={"section_id": sec_id, "project_code": data.project_code},
        )
    return {"id": str(row[0]), "slug": slug, "name": data.name.strip(), "created_at": row[1].isoformat()}


@router.put("/sections/{section_id}")
def update_section(
    section_id: str,
    data: SectionUpdate,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    section_id = validate_uuid(section_id, "section_id")
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE vault_sections
                SET name = %s, project_code = %s, icon = %s, updated_at = NOW()
                WHERE id = %s
                RETURNING slug
                """,
                (
                    data.name.strip(),
                    data.project_code.strip() if data.project_code else None,
                    data.icon.strip(),
                    section_id,
                ),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Section not found.")
        conn.commit()
        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="SECTION_UPDATE",
            target_handle=f"section:{row[0]}",
            metadata={"section_id": section_id},
        )
    return {"status": "updated", "id": section_id}


@router.delete("/sections/{section_id}")
def delete_section(
    section_id: str,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    section_id = validate_uuid(section_id, "section_id")
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT slug FROM vault_sections WHERE id = %s", (section_id,))
            sec = cur.fetchone()
            if not sec:
                raise HTTPException(status_code=404, detail="Section not found.")
            cur.execute("SELECT COUNT(*) FROM vault_items WHERE section_id = %s", (section_id,))
            if int(cur.fetchone()[0]) > 0:
                raise HTTPException(status_code=409, detail="Cannot delete section that still contains items.")
            cur.execute("DELETE FROM vault_sections WHERE id = %s", (section_id,))
        conn.commit()
        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="SECTION_DELETE",
            target_handle=f"section:{sec[0]}",
            metadata={"section_id": section_id},
        )
    return {"status": "deleted", "id": section_id}


# ── Items CRUD (Metadata-Only List + Explicit Reveal) ─────────────────────────

@router.get("/items")
def list_items(
    section_id: str | None = Query(default=None),
    item_type: str | None = Query(default=None),
    environment: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=120),
    _sess=Depends(require_authenticated_session),
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []
    if section_id:
        clauses.append("i.section_id = %s")
        params.append(section_id)
    if item_type:
        clauses.append("i.item_type = %s")
        params.append(item_type)
    if environment:
        clauses.append("i.environment = %s")
        params.append(environment)
    if q:
        like = f"%{q.strip()}%"
        clauses.append("(i.title ILIKE %s OR i.handle ILIKE %s OR COALESCE(i.service_name, '') ILIKE %s)")
        params.extend([like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT i.id, i.section_id, s.name AS section_name, i.item_type, i.handle,
               i.title, i.service_name, i.environment, i.tags, i.meta_public,
               i.key_version, i.rotation_interval_days, i.last_rotated_at,
               i.created_at, i.updated_at, COUNT(f.id) AS file_count
        FROM vault_items i
        JOIN vault_sections s ON s.id = i.section_id
        LEFT JOIN vault_files f ON f.item_id = i.id
        {where_sql}
        GROUP BY i.id, s.name
        ORDER BY i.updated_at DESC
        LIMIT 500
    """
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, tuple(params))
            rows = cur.fetchall()

    return {
        "items": [
            {
                "id": str(r[0]),
                "section_id": str(r[1]),
                "section_name": r[2],
                "item_type": r[3],
                "handle": r[4],
                "title": r[5],
                "service_name": r[6],
                "environment": r[7],
                "tags": r[8] or [],
                "meta_public": r[9] or {},
                "key_version": int(r[10]),
                "rotation_interval_days": r[11],
                "last_rotated_at": r[12].isoformat() if r[12] else None,
                "created_at": r[13].isoformat(),
                "updated_at": r[14].isoformat(),
                "file_count": int(r[15]),
            }
            for r in rows
        ]
    }


@router.post("/items")
def create_item(
    data: ItemCreate,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    handle = data.handle.strip()
    if not HANDLE_RE.match(handle):
        raise HTTPException(
            status_code=400,
            detail="Handle must start with 'lkl://' and contain only safe path characters.",
        )

    item_id = str(uuid.uuid4())
    with get_conn() as conn:
        sec_key = _unwrap_section_key(conn, data.section_id)
        try:
            enc = encrypt_json_payload(sec_key, item_id, data.payload, key_version=1)
        finally:
            zero_bytearray(sec_key)

        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO vault_items
                        (id, section_id, item_type, handle, title, service_name, environment,
                         tags, meta_public, wrapped_dek, dek_nonce, ciphertext, data_nonce,
                         key_version, rotation_interval_days)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s, %s, 1, %s)
                    RETURNING id, created_at
                    """,
                    (
                        item_id,
                        data.section_id,
                        data.item_type,
                        handle,
                        data.title.strip(),
                        data.service_name.strip() if data.service_name else None,
                        data.environment,
                        json.dumps([t.strip() for t in data.tags if t.strip()]),
                        json.dumps(data.meta_public),
                        enc["wrapped_dek"],
                        enc["dek_nonce"],
                        enc["ciphertext"],
                        enc["data_nonce"],
                        data.rotation_interval_days,
                    ),
                )
                row = cur.fetchone()
            conn.commit()
        except Exception as exc:
            conn.rollback()
            if "unique" in str(exc).lower():
                raise HTTPException(status_code=409, detail="Item handle already exists.") from exc
            raise HTTPException(status_code=400, detail="Could not create vault item.") from exc

        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="ITEM_CREATE",
            target_handle=handle,
            metadata={"item_id": item_id, "item_type": data.item_type, "environment": data.environment},
        )
    return {"id": str(row[0]), "handle": handle, "created_at": row[1].isoformat()}


@router.post("/items/import-env")
def import_env_bundle(
    data: EnvImportPayload,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    """Parse raw .env text into an encrypted env_bundle item."""
    variables: dict[str, str] = {}
    for raw_line in data.raw_env_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
            v = v[1:-1]
        if k:
            variables[k] = v
    if not variables:
        raise HTTPException(status_code=400, detail="No valid KEY=VALUE pairs found in .env input.")

    item = ItemCreate(
        section_id=data.section_id,
        item_type="env_bundle",
        handle=data.handle,
        title=data.title,
        service_name=data.service_name,
        environment=data.environment,
        tags=["dotenv", data.environment],
        meta_public={"filename": _sanitize_download_filename(data.filename), "var_count": len(variables)},
        payload={"filename": data.filename, "variables": variables, "raw": data.raw_env_text},
    )
    return create_item(item, _sess)


@router.post("/items/{item_id}/reveal")
def reveal_item(
    item_id: str,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    """Explicitly decrypt an item payload for authenticated human viewing (audited)."""
    item_id = validate_uuid(item_id, "item_id")
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT i.id, i.section_id, i.item_type, i.handle, i.title, i.service_name,
                       i.environment, i.tags, i.meta_public, i.wrapped_dek, i.dek_nonce,
                       i.ciphertext, i.data_nonce, i.key_version, i.rotation_interval_days,
                       i.created_at, i.updated_at
                FROM vault_items i
                WHERE i.id = %s
                """,
                (item_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Item not found.")

        sec_key = _unwrap_section_key(conn, str(row[1]))
        try:
            payload = decrypt_json_payload(
                sec_key,
                str(row[0]),
                bytes(row[9]),
                bytes(row[10]),
                bytes(row[11]),
                bytes(row[12]),
                key_version=int(row[13]),
            )
            # Also list attached files (decrypt filenames only)
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, filename_enc, filename_nonce, mime_type, size_bytes, sha256_plaintext, created_at
                    FROM vault_files
                    WHERE item_id = %s
                    ORDER BY created_at DESC
                    """,
                    (item_id,),
                )
                file_rows = cur.fetchall()
            files = []
            for f in file_rows:
                fname_aad = build_aad("vault_files", str(f[0]), 1, purpose="filename")
                fname = aead_decrypt(sec_key, bytes(f[1]), bytes(f[2]), fname_aad).decode("utf-8")
                files.append(
                    {
                        "id": str(f[0]),
                        "filename": fname,
                        "mime_type": f[3],
                        "size_bytes": int(f[4]),
                        "sha256_plaintext": f[5],
                        "created_at": f[6].isoformat(),
                    }
                )
        finally:
            zero_bytearray(sec_key)

        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="ITEM_REVEAL",
            target_handle=row[3],
            metadata={"item_id": item_id, "item_type": row[2]},
        )

    return {
        "id": str(row[0]),
        "section_id": str(row[1]),
        "item_type": row[2],
        "handle": row[3],
        "title": row[4],
        "service_name": row[5],
        "environment": row[6],
        "tags": row[7] or [],
        "meta_public": row[8] or {},
        "key_version": int(row[13]),
        "rotation_interval_days": row[14],
        "created_at": row[15].isoformat(),
        "updated_at": row[16].isoformat(),
        "payload": payload,
        "files": files,
    }


@router.put("/items/{item_id}")
def update_item(
    item_id: str,
    data: ItemUpdate,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT section_id, handle, title, service_name, environment, tags, meta_public,
                       wrapped_dek, dek_nonce, ciphertext, data_nonce, key_version, rotation_interval_days
                FROM vault_items WHERE id = %s
                """,
                (item_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Item not found.")

        old_section_id = str(row[0])
        target_section_id = data.section_id or old_section_id
        handle = row[1]
        old_kv = int(row[11])
        new_kv = old_kv

        wrapped_dek = bytes(row[7])
        dek_nonce = bytes(row[8])
        ciphertext = bytes(row[9])
        data_nonce = bytes(row[10])

        # Re-encrypt if payload changed or item moved to another section
        if data.payload is not None or target_section_id != old_section_id:
            if data.payload is not None:
                plain_payload = data.payload
            else:
                old_sk = _unwrap_section_key(conn, old_section_id)
                try:
                    plain_payload = decrypt_json_payload(
                        old_sk, item_id, wrapped_dek, dek_nonce, ciphertext, data_nonce, key_version=old_kv
                    )
                finally:
                    zero_bytearray(old_sk)

            new_kv = old_kv + 1
            new_sk = _unwrap_section_key(conn, target_section_id)
            try:
                enc = encrypt_json_payload(new_sk, item_id, plain_payload, key_version=new_kv)
                wrapped_dek = enc["wrapped_dek"]
                dek_nonce = enc["dek_nonce"]
                ciphertext = enc["ciphertext"]
                data_nonce = enc["data_nonce"]
            finally:
                zero_bytearray(new_sk)

        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE vault_items
                SET section_id = %s,
                    title = %s,
                    service_name = %s,
                    environment = %s,
                    tags = %s::jsonb,
                    meta_public = %s::jsonb,
                    wrapped_dek = %s,
                    dek_nonce = %s,
                    ciphertext = %s,
                    data_nonce = %s,
                    key_version = %s,
                    rotation_interval_days = %s,
                    last_rotated_at = CASE WHEN %s > %s THEN NOW() ELSE last_rotated_at END,
                    updated_at = NOW()
                WHERE id = %s
                """,
                (
                    target_section_id,
                    data.title.strip() if data.title is not None else row[2],
                    data.service_name.strip() if data.service_name is not None else row[3],
                    data.environment or row[4],
                    json.dumps(data.tags if data.tags is not None else (row[5] or [])),
                    json.dumps(data.meta_public if data.meta_public is not None else (row[6] or {})),
                    wrapped_dek,
                    dek_nonce,
                    ciphertext,
                    data_nonce,
                    new_kv,
                    data.rotation_interval_days if data.rotation_interval_days is not None else row[12],
                    new_kv,
                    old_kv,
                    item_id,
                ),
            )
        conn.commit()
        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="ITEM_UPDATE",
            target_handle=handle,
            metadata={"item_id": item_id, "key_version": new_kv},
        )
    return {"status": "updated", "id": item_id, "key_version": new_kv}


@router.delete("/items/{item_id}")
def delete_item(
    item_id: str,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT handle FROM vault_items WHERE id = %s", (item_id,))
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Item not found.")
            handle = row[0]
            cur.execute("SELECT blob_path FROM vault_files WHERE item_id = %s", (item_id,))
            blobs = [r[0] for r in cur.fetchall()]
            cur.execute("DELETE FROM vault_items WHERE id = %s", (item_id,))
        conn.commit()

        for blob_name in blobs:
            try:
                p = _resolve_blob_path(blob_name)
                if p.exists():
                    p.unlink()
            except Exception:
                pass

        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="ITEM_DELETE",
            target_handle=handle,
            metadata={"item_id": item_id, "removed_blobs": len(blobs)},
        )
    return {"status": "deleted", "id": item_id}


# ── Encrypted Binary File Attachments ─────────────────────────────────────────

@router.post("/items/{item_id}/files")
async def upload_encrypted_file(
    item_id: str,
    file: UploadFile = File(...),
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    """Encrypt uploaded file stream chunk-by-chunk with a unique File DEK outside web root."""
    # TODO(security): Integrate optional ClamAV sandbox scanning hook in Phase 3 for untrusted documents.
    raw = await file.read(settings.MAX_UPLOAD_BYTES + 1)
    if len(raw) > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds maximum allowed size ({settings.MAX_UPLOAD_BYTES // (1024 * 1024)} MB).",
        )
    orig_name = _sanitize_download_filename(file.filename or "attachment.bin")
    mime_type = (file.content_type or "application/octet-stream").split(";")[0].strip()[:150]
    sha256_hex = hashlib.sha256(raw).hexdigest()

    file_id = str(uuid.uuid4())
    blob_name = f"{file_id}.enc"
    settings.BLOBS_DIR.mkdir(parents=True, exist_ok=True)
    blob_target = _resolve_blob_path(blob_name)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT section_id, handle FROM vault_items WHERE id = %s", (item_id,))
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Parent vault item not found.")
        section_id, handle = str(row[0]), row[1]

        sec_key = _unwrap_section_key(conn, section_id)
        file_dek = bytearray(generate_key())
        try:
            fname_aad = build_aad("vault_files", file_id, 1, purpose="filename")
            filename_enc, filename_nonce = aead_encrypt(sec_key, orig_name.encode("utf-8"), fname_aad)
            fdek_aad = build_aad("vault_files", file_id, 1, purpose="file_dek")
            wrapped_fdek, dek_nonce = wrap_key(sec_key, bytes(file_dek), fdek_aad)

            with open(blob_target, "wb") as dst:
                _, size_bytes = encrypt_stream_chunked(
                    file_dek, file_id, io.BytesIO(raw), dst, chunk_size=DEFAULT_CHUNK_SIZE
                )
            os.chmod(blob_target, 0o600)
        finally:
            zero_bytearray(sec_key)
            zero_bytearray(file_dek)

        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO vault_files
                    (id, item_id, filename_enc, filename_nonce, mime_type, size_bytes,
                     sha256_plaintext, blob_path, wrapped_file_dek, dek_nonce, chunk_size)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING created_at
                """,
                (
                    file_id,
                    item_id,
                    filename_enc,
                    filename_nonce,
                    mime_type,
                    size_bytes,
                    sha256_hex,
                    blob_name,
                    wrapped_fdek,
                    dek_nonce,
                    DEFAULT_CHUNK_SIZE,
                ),
            )
            created_at = cur.fetchone()[0]
        conn.commit()

        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="FILE_UPLOAD",
            target_handle=handle,
            metadata={"file_id": file_id, "size_bytes": size_bytes, "sha256": sha256_hex},
        )

    return {
        "id": file_id,
        "item_id": item_id,
        "filename": orig_name,
        "mime_type": mime_type,
        "size_bytes": size_bytes,
        "sha256_plaintext": sha256_hex,
        "created_at": created_at.isoformat(),
    }


@router.get("/files/{file_id}/download")
def download_encrypted_file(
    file_id: str,
    _sess=Depends(require_authenticated_session),
) -> StreamingResponse:
    """Decrypt and stream a stored vault file with strict download headers."""
    file_id = validate_uuid(file_id, "file_id")
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT f.id, f.item_id, i.section_id, i.handle, f.filename_enc, f.filename_nonce,
                       f.mime_type, f.blob_path, f.wrapped_file_dek, f.dek_nonce
                FROM vault_files f
                JOIN vault_items i ON i.id = f.item_id
                WHERE f.id = %s
                """,
                (file_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="File not found.")

        blob_path = _resolve_blob_path(row[7])
        if not blob_path.exists():
            raise HTTPException(status_code=404, detail="Encrypted file blob missing on storage.")

        sec_key = _unwrap_section_key(conn, str(row[2]))
        file_dek = None
        out_buf = io.BytesIO()
        try:
            fname_aad = build_aad("vault_files", str(row[0]), 1, purpose="filename")
            orig_name = _sanitize_download_filename(
                aead_decrypt(sec_key, bytes(row[4]), bytes(row[5]), fname_aad).decode("utf-8")
            )
            fdek_aad = build_aad("vault_files", str(row[0]), 1, purpose="file_dek")
            file_dek = unwrap_key(sec_key, bytes(row[8]), bytes(row[9]), fdek_aad)
            with open(blob_path, "rb") as src:
                decrypt_stream_chunked(file_dek, str(row[0]), src, out_buf)
        finally:
            zero_bytearray(sec_key)
            zero_bytearray(file_dek)

        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="FILE_DOWNLOAD",
            target_handle=row[3],
            metadata={"file_id": file_id},
        )

    out_buf.seek(0)
    return StreamingResponse(
        out_buf,
        media_type=row[6] or "application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{orig_name}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store, max-age=0",
        },
    )


@router.delete("/files/{file_id}")
def delete_encrypted_file(
    file_id: str,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    file_id = validate_uuid(file_id, "file_id")
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT f.blob_path, i.handle
                FROM vault_files f
                JOIN vault_items i ON i.id = f.item_id
                WHERE f.id = %s
                """,
                (file_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="File not found.")
            blob_name, handle = row[0], row[1]
            cur.execute("DELETE FROM vault_files WHERE id = %s", (file_id,))
        conn.commit()

        blob_path = _resolve_blob_path(blob_name)
        if blob_path.exists():
            blob_path.unlink()

        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action="FILE_DELETE",
            target_handle=handle,
            metadata={"file_id": file_id},
        )
    return {"status": "deleted", "id": file_id}


# ── Audit Viewer & Verifier ───────────────────────────────────────────────────

@router.get("/audit")
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    _sess=Depends(require_authenticated_session),
) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT seq_id, timestamp, actor_type, actor_id, action,
                       target_handle, result, metadata_safe, prev_hash, entry_hash
                FROM audit_logs
                ORDER BY seq_id DESC
                LIMIT %s
                """,
                (limit,),
            )
            rows = cur.fetchall()
    return {
        "logs": [
            {
                "seq_id": int(r[0]),
                "timestamp": r[1].isoformat(),
                "actor_type": r[2],
                "actor_id": r[3],
                "action": r[4],
                "target_handle": r[5],
                "result": r[6],
                "metadata_safe": r[7] or {},
                "prev_hash": r[8],
                "entry_hash": r[9],
            }
            for r in rows
        ]
    }


@router.post("/audit/verify")
def verify_audit_chain_endpoint(
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT seq_id, timestamp, actor_type, actor_id, action,
                       target_handle, result, metadata_safe, prev_hash, entry_hash
                FROM audit_logs
                ORDER BY seq_id ASC
                """
            )
            for r in cur.fetchall():
                records.append(
                    {
                        "seq_id": r[0],
                        "timestamp": r[1],
                        "actor_type": r[2],
                        "actor_id": r[3],
                        "action": r[4],
                        "target_handle": r[5],
                        "result": r[6],
                        "metadata_safe": r[7],
                        "prev_hash": r[8],
                        "entry_hash": r[9],
                    }
                )
    valid, checked, detail = verify_audit_chain(records)
    return {"valid": valid, "checked_records": checked, "detail": detail}
