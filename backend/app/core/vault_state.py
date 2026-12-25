"""In-memory Vault Root Key (VRK) session manager with idle auto-lock."""

from __future__ import annotations

import threading
import time
from typing import Optional

from app.core.crypto import (
    Argon2Params,
    CryptoError,
    build_aad,
    derive_master_key,
    unwrap_key,
    zero_bytearray,
)


class VaultLockedError(CryptoError):
    """Raised when an operation requires an unlocked vault."""


class VaultStateManager:
    """Holds the Vault Root Key exclusively in RAM while unlocked.

    Automatically zeros and discards the VRK after `auto_lock_minutes` of inactivity.
    """

    def __init__(self, auto_lock_minutes: int = 120) -> None:
        self._lock = threading.RLock()
        self._vrk: Optional[bytearray] = None
        self._key_version: int = 0
        self._unlocked_at: float = 0.0
        self._last_activity_at: float = 0.0
        self._auto_lock_seconds: int = max(60, int(auto_lock_minutes) * 60)

    def configure_auto_lock(self, minutes: int) -> None:
        with self._lock:
            self._auto_lock_seconds = max(60, int(minutes) * 60)

    def set_auto_lock_seconds_for_test(self, seconds: float) -> None:
        """Allow sub-minute timeouts strictly in unit tests."""
        with self._lock:
            self._auto_lock_seconds = max(0.05, float(seconds))  # type: ignore[assignment]

    def _expire_if_idle_locked(self) -> None:
        if self._vrk is not None and (time.monotonic() - self._last_activity_at) >= self._auto_lock_seconds:
            self._lock_vault_unlocked()

    def _lock_vault_unlocked(self) -> None:
        zero_bytearray(self._vrk)
        self._vrk = None
        self._unlocked_at = 0.0
        self._last_activity_at = 0.0

    def is_unlocked(self) -> bool:
        with self._lock:
            self._expire_if_idle_locked()
            return self._vrk is not None

    def lock(self) -> None:
        """Immediately zero and discard the in-memory VRK."""
        with self._lock:
            self._lock_vault_unlocked()

    def unlock_with_vrk(self, vrk: bytearray, key_version: int = 1) -> None:
        """Store an already unwrapped VRK in RAM (takes ownership and zeros previous)."""
        with self._lock:
            self._lock_vault_unlocked()
            self._vrk = bytearray(vrk)
            self._key_version = key_version
            now = time.monotonic()
            self._unlocked_at = now
            self._last_activity_at = now

    def unlock_from_meta(
        self,
        passphrase: str,
        kdf_salt: bytes,
        kdf_params: dict,
        wrapped_vrk: bytes,
        vrk_nonce: bytes,
        key_version: int,
    ) -> None:
        """Derive Master Key via Argon2id, unwrap VRK, and store VRK in RAM."""
        params = Argon2Params.from_dict(kdf_params)
        mk = derive_master_key(passphrase, kdf_salt, params)
        try:
            vrk_aad = build_aad("vault_meta", "1", key_version, purpose="vrk")
            vrk = unwrap_key(mk, wrapped_vrk, vrk_nonce, vrk_aad)
            try:
                self.unlock_with_vrk(vrk, key_version=key_version)
            finally:
                zero_bytearray(vrk)
        finally:
            zero_bytearray(mk)

    def get_vrk_copy(self) -> bytearray:
        """Return a mutable copy of the VRK (caller MUST zero it in a finally block)."""
        with self._lock:
            self._expire_if_idle_locked()
            if self._vrk is None:
                raise VaultLockedError("Vault is locked. Unlock via Web UI first.")
            self._last_activity_at = time.monotonic()
            return bytearray(self._vrk)

    def status(self) -> dict:
        with self._lock:
            self._expire_if_idle_locked()
            unlocked = self._vrk is not None
            remaining = 0
            if unlocked:
                elapsed = time.monotonic() - self._last_activity_at
                remaining = max(0, int(self._auto_lock_seconds - elapsed))
            return {
                "unlocked": unlocked,
                "key_version": self._key_version if unlocked else None,
                "auto_lock_seconds": int(self._auto_lock_seconds),
                "idle_remaining_seconds": remaining,
            }


vault_state = VaultStateManager()
