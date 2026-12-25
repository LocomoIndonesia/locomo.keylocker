"""Red-team tests for Real-Time Output Scrubber (plaintext, Base64, URL, Hex, rev, generic patterns)."""

from __future__ import annotations

import base64
from urllib.parse import quote

from app.core.scrubber import REDACTED_TOKEN, scrub_text


def test_scrub_direct_and_encoded_exfiltration_attempts():
    secret = "Sup3rS3cr3t!ProdPass#2026"
    b64 = base64.b64encode(secret.encode()).decode()
    b64_nopad = b64.rstrip("=")
    hex_str = secret.encode().hex()
    url_enc = quote(secret, safe="")
    reversed_s = secret[::-1]

    attacker_output = (
        f"plain={secret}\n"
        f"b64={b64}\n"
        f"b64_nopad={b64_nopad}\n"
        f"hex={hex_str}\n"
        f"url={url_enc}\n"
        f"rev={reversed_s}\n"
        "safe_line=42 files uploaded successfully"
    )

    clean = scrub_text(attacker_output, active_secrets=[secret])
    for leaked in (secret, b64, b64_nopad, hex_str, url_enc, reversed_s):
        assert leaked not in clean
    assert "safe_line=42 files uploaded successfully" in clean
    assert clean.count(REDACTED_TOKEN) >= 6


def test_scrub_generic_tokens_and_pem_keys():
    raw = (
        "ghp_1234567890abcdef1234567890abcdef1234\n"
        "AIzaSyDummyTestKey1234567890abcdefghijk\n"
        "postgres://locomo:SuperPass99@pgvector-db:5432/locomo_memory\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig\n"
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
    )
    clean = scrub_text(raw)
    assert "ghp_" not in clean
    assert "AIzaSy" not in clean
    assert "SuperPass99" not in clean
    assert "eyJhbGci" not in clean
    assert "BEGIN OPENSSH PRIVATE KEY" not in clean
