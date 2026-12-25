"""Unit tests for SHA-256 hash-chained audit logs & secret metadata stripping."""

from __future__ import annotations

from datetime import datetime, timezone

from app.core.audit import (
    GENESIS_HASH,
    compute_entry_hash,
    sanitize_metadata,
    verify_audit_chain,
)


def test_sanitize_metadata_strips_secret_keys():
    dirty = {
        "project": "locomo.id",
        "password": "plain-secret-password",
        "nested": {"api_key": "sk-12345", "safe_note": "deploy ok"},
        "session_token": "tok-xyz",
    }
    clean = sanitize_metadata(dirty)
    assert clean["project"] == "locomo.id"
    assert clean["password"] == "[OMITTED_BY_AUDIT_POLICY]"
    assert clean["nested"]["api_key"] == "[OMITTED_BY_AUDIT_POLICY]"
    assert clean["nested"]["safe_note"] == "deploy ok"
    assert clean["session_token"] == "[OMITTED_BY_AUDIT_POLICY]"


def test_hash_chain_verification_and_tamper_detection():
    records = []
    prev = GENESIS_HASH
    for i in range(1, 5):
        ts = datetime(2026, 12, 25, 12, 0, i, tzinfo=timezone.utc)
        meta = {"step": i}
        eh = compute_entry_hash(
            prev_hash=prev,
            timestamp_iso=ts.isoformat(),
            actor_type="agent",
            actor_id="antigravity",
            action="SSH_EXEC",
            target_handle="lkl://locomo.id/prod/vps",
            result="OK",
            metadata_safe=meta,
        )
        records.append(
            {
                "seq_id": i,
                "timestamp": ts,
                "actor_type": "agent",
                "actor_id": "antigravity",
                "action": "SSH_EXEC",
                "target_handle": "lkl://locomo.id/prod/vps",
                "result": "OK",
                "metadata_safe": meta,
                "prev_hash": prev,
                "entry_hash": eh,
            }
        )
        prev = eh

    valid, count, _ = verify_audit_chain(records)
    assert valid is True
    assert count == 4

    # Mutate 1 character in record #2 -> MUST be caught immediately
    tampered = [dict(r) for r in records]
    tampered[1]["result"] = "DENIED"
    valid_t, _, detail_t = verify_audit_chain(tampered)
    assert valid_t is False
    assert "seq_id=2" in detail_t
