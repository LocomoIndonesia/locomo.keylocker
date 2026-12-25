"""Optional SSH Server Host Key Fingerprint Pinning (SHA-256) for Paramiko.

If a vault item defines `host_key_fingerprint` (e.g. `SHA256:abcd...`), connections
are strictly verified and aborted on mismatch (MITM-proof).
If omitted, falls back to AutoAddPolicy with an explicit warning log so existing
items continue working until the owner pins their server's fingerprint.
"""

from __future__ import annotations

import base64
import hashlib
import logging
from typing import Any

import paramiko

from app.core.crypto import constant_time_equals

logger = logging.getLogger("locomo.keylocker.ssh_hostkey")


def compute_sha256_fingerprint(key: paramiko.PKey) -> str:
    """Return OpenSSH-format SHA256:<base64-no-pad> fingerprint for a server host key."""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


class PinnedHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """Rejects SSH connections if the presented host key fingerprint does not match."""

    def __init__(self, expected_fingerprint: str) -> None:
        self._expected = expected_fingerprint.strip()

    def missing_host_key(self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey) -> None:
        actual = compute_sha256_fingerprint(key)
        if not constant_time_equals(actual, self._expected):
            raise paramiko.SSHException(
                f"SSH host key fingerprint mismatch for '{hostname}'! "
                f"Expected {self._expected}, got {actual}. Connection aborted (possible MITM)."
            )


def apply_host_key_policy(client: paramiko.SSHClient, payload: dict[str, Any], host: str) -> None:
    """Apply strict SHA-256 fingerprint pinning when configured, else warn & AutoAdd."""
    expected = str(payload.get("host_key_fingerprint") or "").strip()
    if expected:
        client.set_missing_host_key_policy(PinnedHostKeyPolicy(expected))
    else:
        logger.warning(
            "SSH target '%s' has no pinned 'host_key_fingerprint'; falling back to AutoAddPolicy. "
            "Pin it in the vault item payload to prevent MITM.",
            host,
        )
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
