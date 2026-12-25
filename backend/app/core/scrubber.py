"""Real-Time Output Scrubber for Zero-Exposure AI Agent Execution.

Redacts known decrypted secret values AND common encoding/exfiltration transforms
(Base64, URL-safe Base64, URL-encoded, Hex, reversed strings) plus generic
high-confidence secret patterns before any output reaches an LLM context window.
"""

from __future__ import annotations

import base64
import re
from typing import Iterable
from urllib.parse import quote, quote_plus

REDACTED_TOKEN = "[REDACTED:KEYLOCKER]"

GENERIC_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # PEM private keys (RSA, EC, OpenSSH, DSA, generic)
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.MULTILINE,
    ),
    # GitHub personal access / fine-grained tokens
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
    # Google / Gemini API keys
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    # OpenAI / OpenRouter / Stripe-style sk- keys
    re.compile(r"\bsk-(?:proj-|live-|test-|or-v1-)?[A-Za-z0-9_-]{20,}\b"),
    # Locomo KeyLocker agent/session tokens
    re.compile(r"\blkl_(?:tok|sess)_[A-Za-z0-9._-]{16,}\b"),
    # Database connection URIs with embedded passwords
    re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:[^@\s]+@[^\s]+"),
    # Authorization Bearer headers leaked in verbose curl/http logs
    re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)[^\s\"']+"),
)


def _expand_secret_variants(secret: str) -> list[str]:
    """Generate direct and encoded exfiltration variants for a secret string."""
    s = secret.strip()
    if len(s) < 4:
        return []
    raw = s.encode("utf-8", errors="ignore")
    variants: set[str] = {s}

    # Base64 & URL-safe Base64 (both padded and unpadded, plus newline-free chunks)
    b64_std = base64.b64encode(raw).decode("ascii")
    b64_url = base64.urlsafe_b64encode(raw).decode("ascii")
    variants.add(b64_std)
    variants.add(b64_std.rstrip("="))
    variants.add(b64_url)
    variants.add(b64_url.rstrip("="))

    # URL-encoded variants
    q1 = quote(s, safe="")
    q2 = quote_plus(s)
    if q1 != s:
        variants.add(q1)
    if q2 != s:
        variants.add(q2)

    # Hex variants (defeats `xxd -p` / `od`)
    hex_lower = raw.hex()
    variants.add(hex_lower)
    variants.add(hex_lower.upper())

    # Reversed string (defeats `echo $SECRET | rev` for secrets >= 6 chars)
    if len(s) >= 6:
        variants.add(s[::-1])

    # Sort longest-first to avoid partial replacement leaving fragments
    return sorted((v for v in variants if len(v) >= 4), key=len, reverse=True)


def scrub_text(text: str, active_secrets: Iterable[str] = ()) -> str:
    """Scrub all active secrets (plus encoded variants) and generic patterns from text."""
    if not text:
        return text

    out = text

    # 1. Exact & transformed active secret redaction (longest-first)
    all_variants: set[str] = set()
    for sec in active_secrets:
        if not sec:
            continue
        # Also scrub each non-trivial line of multi-line secrets (e.g., PEM keys or .env values)
        for part in [sec, *sec.splitlines()]:
            p = part.strip()
            if len(p) >= 6 and not p.startswith("-----"):
                all_variants.update(_expand_secret_variants(p))
        if len(sec.strip()) >= 4:
            all_variants.update(_expand_secret_variants(sec))

    for variant in sorted(all_variants, key=len, reverse=True):
        if variant in out:
            out = out.replace(variant, REDACTED_TOKEN)

    # 2. Generic high-confidence secret regexes
    for pat in GENERIC_SECRET_PATTERNS:
        if pat.groups == 1:
            out = pat.sub(rf"\1{REDACTED_TOKEN}", out)
        else:
            out = pat.sub(REDACTED_TOKEN, out)

    return out


def extract_secrets_from_payload(payload: dict) -> list[str]:
    """Recursively collect string values from a decrypted vault payload for scrubbing."""
    vals: list[str] = []
    for k, v in payload.items():
        if isinstance(v, str):
            key_l = str(k).lower()
            # Avoid scrubbing tiny non-secret labels like port "22" or host "localhost"
            if len(v.strip()) >= 6 and any(
                hint in key_l
                for hint in ("pass", "secret", "token", "key", "raw", "auth", "dsn", "uri", "url", "env")
            ):
                vals.append(v)
        elif isinstance(v, dict):
            vals.extend(extract_secrets_from_payload(v))
    return vals
