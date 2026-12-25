"""Append-only SHA-256 hash-chained audit logger (OWASP MCP08).

Structurally incapable of storing secret values: forbidden keys are stripped/rejected
before serialization and hashing.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Iterable

from app.core.crypto import constant_time_equals

GENESIS_HASH = "0" * 64

FORBIDDEN_METADATA_KEYS = frozenset(
    {
        "password",
        "passphrase",
        "secret",
        "token",
        "private_key",
        "ciphertext",
        "plaintext",
        "api_key",
        "vrk",
        "dek",
        "kek",
        "master_key",
    }
)


def sanitize_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    """Recursively strip any forbidden secret-bearing keys from audit metadata."""
    if not metadata:
        return {}
    clean: dict[str, Any] = {}
    for k, v in metadata.items():
        key_lower = str(k).lower()
        if any(bad in key_lower for bad in FORBIDDEN_METADATA_KEYS):
            clean[str(k)] = "[OMITTED_BY_AUDIT_POLICY]"
        elif isinstance(v, dict):
            clean[str(k)] = sanitize_metadata(v)
        elif isinstance(v, list):
            clean[str(k)] = [sanitize_metadata(x) if isinstance(x, dict) else x for x in v]
        else:
            clean[str(k)] = v
    return clean


def compute_entry_hash(
    prev_hash: str,
    timestamp_iso: str,
    actor_type: str,
    actor_id: str,
    action: str,
    target_handle: str | None,
    result: str,
    metadata_safe: dict[str, Any],
) -> str:
    """Compute canonical SHA-256 chain hash for an audit record."""
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "timestamp": timestamp_iso,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "action": action,
            "target_handle": target_handle,
            "result": result,
            "metadata_safe": metadata_safe,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_audit_chain(records: Iterable[dict[str, Any]]) -> tuple[bool, int, str]:
    """Verify an ordered sequence of audit log dicts from seq_id=1 onward.

    Returns (is_valid, checked_count, detail_message).
    """
    expected_prev = GENESIS_HASH
    checked = 0
    for rec in records:
        checked += 1
        seq_id = rec.get("seq_id", checked)
        prev_hash = str(rec.get("prev_hash", ""))
        entry_hash = str(rec.get("entry_hash", ""))
        if not constant_time_equals(prev_hash, expected_prev):
            return False, checked, f"Chain link broken at seq_id={seq_id}: prev_hash mismatch."

        ts = rec["timestamp"]
        ts_iso = ts.astimezone(timezone.utc).isoformat() if isinstance(ts, datetime) else str(ts)
        recomputed = compute_entry_hash(
            prev_hash=prev_hash,
            timestamp_iso=ts_iso,
            actor_type=str(rec["actor_type"]),
            actor_id=str(rec["actor_id"]),
            action=str(rec["action"]),
            target_handle=rec.get("target_handle"),
            result=str(rec["result"]),
            metadata_safe=rec.get("metadata_safe") or {},
        )
        if not constant_time_equals(entry_hash, recomputed):
            return False, checked, f"Tampering detected at seq_id={seq_id}: entry_hash mismatch."
        expected_prev = entry_hash

    return True, checked, f"Verified {checked} audit record(s) with intact SHA-256 chain."


def append_audit_event(
    conn: Any,
    actor_type: str,
    actor_id: str,
    action: str,
    result: str = "OK",
    target_handle: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Insert a hash-chained audit entry atomically (locked against concurrent chain forks)."""
    safe_meta = sanitize_metadata(metadata)
    now_utc = datetime.now(timezone.utc)
    ts_iso = now_utc.isoformat()

    with conn.cursor() as cur:
        # Advisory transaction lock serializes hash-chain appends cleanly without full table lock
        cur.execute("SELECT pg_advisory_xact_lock(8250001)")
        cur.execute("SELECT entry_hash FROM audit_logs ORDER BY seq_id DESC LIMIT 1")
        row = cur.fetchone()
        prev_hash = row[0] if row else GENESIS_HASH
        entry_hash = compute_entry_hash(
            prev_hash=prev_hash,
            timestamp_iso=ts_iso,
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            target_handle=target_handle,
            result=result,
            metadata_safe=safe_meta,
        )
        cur.execute(
            """
            INSERT INTO audit_logs
                (timestamp, actor_type, actor_id, action, target_handle, result, metadata_safe, prev_hash, entry_hash)
            VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
            RETURNING seq_id, timestamp, prev_hash, entry_hash
            """,
            (
                now_utc,
                actor_type,
                actor_id,
                action,
                target_handle,
                result,
                json.dumps(safe_meta),
                prev_hash,
                entry_hash,
            ),
        )
        inserted = cur.fetchone()
    conn.commit()
    return {
        "seq_id": inserted[0],
        "timestamp": inserted[1].astimezone(timezone.utc).isoformat(),
        "prev_hash": inserted[2],
        "entry_hash": inserted[3],
    }
