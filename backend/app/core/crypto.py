"""Zero-Knowledge Cryptography Core for locomo.keylocker (AD-017).

Implements:
- Strong Master Passphrase validation (min 12 chars, no arbitrary upper limit <= 256).
- Memory-hard Argon2id KDF (64 MiB, t=3, p=4) with unique random 16-byte salt.
- 3-Tier Envelope Encryption using AES-256-GCM with strict AAD binding:
    Master Key (RAM) -> wraps Vault Root Key (VRK)
    VRK (RAM)        -> wraps Section Key
    Section Key      -> wraps Item DEK / File DEK
    Item/File DEK    -> encrypts secret JSON payload or chunked binary file stream.
- Master Passphrase rotation via VRK re-wrapping (zero re-encryption of vault items).
- Chunked AEAD file encryption with per-chunk derived nonces & finality AAD flag.
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import struct
from dataclasses import dataclass
from typing import Any, BinaryIO

from argon2.low_level import Type as Argon2Type
from argon2.low_level import hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_LEN = 32  # 256-bit AES-GCM keys
NONCE_LEN = 12  # 96-bit standard GCM nonce
SALT_LEN = 16
DEFAULT_CHUNK_SIZE = 65536  # 64 KiB
MIN_PASSPHRASE_LENGTH = 12
MAX_PASSPHRASE_LENGTH = 256


class CryptoError(Exception):
    """Base error for cryptographic failures (never leaks key material)."""


class WeakPassphraseError(CryptoError):
    """Raised when a master passphrase does not satisfy minimum strength policy."""


class DecryptionError(CryptoError):
    """Raised when AEAD authentication fails (wrong key, tampered ciphertext, or AAD mismatch)."""


@dataclass(frozen=True)
class Argon2Params:
    time_cost: int = 3
    memory_cost: int = 65536  # 64 MiB
    parallelism: int = 4
    hash_len: int = KEY_LEN

    def to_dict(self) -> dict[str, int]:
        return {
            "time_cost": self.time_cost,
            "memory_cost": self.memory_cost,
            "parallelism": self.parallelism,
            "hash_len": self.hash_len,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Argon2Params":
        return cls(
            time_cost=int(data["time_cost"]),
            memory_cost=int(data["memory_cost"]),
            parallelism=int(data["parallelism"]),
            hash_len=int(data.get("hash_len", KEY_LEN)),
        )


def zero_bytearray(buf: bytearray | None) -> None:
    """Best-effort in-place overwrite of sensitive mutable byte buffers."""
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


def validate_passphrase_strength(passphrase: str) -> None:
    """Enforce NIST/OWASP-aligned passphrase policy without brittle composition bans."""
    if not isinstance(passphrase, str):
        raise WeakPassphraseError("Passphrase must be a string.")
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise WeakPassphraseError(
            f"Master passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters long."
        )
    if len(passphrase) > MAX_PASSPHRASE_LENGTH:
        raise WeakPassphraseError(
            f"Master passphrase must be at most {MAX_PASSPHRASE_LENGTH} characters long."
        )
    if len(set(passphrase)) < 4:
        raise WeakPassphraseError("Master passphrase has insufficient character diversity.")
    # TODO(security): Integrate offline breached-passphrase bloom filter check in Phase 1.


def generate_key() -> bytes:
    """Generate a 256-bit cryptographically secure random key from OS CSPRNG."""
    return secrets.token_bytes(KEY_LEN)


def generate_salt() -> bytes:
    """Generate a 128-bit random salt for Argon2id."""
    return secrets.token_bytes(SALT_LEN)


def derive_master_key(
    passphrase: str,
    salt: bytes,
    params: Argon2Params | None = None,
) -> bytearray:
    """Derive a 256-bit Master Key from passphrase + salt via Argon2id."""
    p = params or Argon2Params()
    if len(salt) < SALT_LEN:
        raise CryptoError("KDF salt must be at least 16 bytes.")
    raw = hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=p.time_cost,
        memory_cost=p.memory_cost,
        parallelism=p.parallelism,
        hash_len=p.hash_len,
        type=Argon2Type.ID,
    )
    return bytearray(raw)


def aead_encrypt(key: bytes | bytearray, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt bytes using AES-256-GCM with fresh 96-bit random nonce and AAD."""
    if len(key) != KEY_LEN:
        raise CryptoError("AES-256-GCM requires a 32-byte key.")
    nonce = secrets.token_bytes(NONCE_LEN)
    ct = AESGCM(bytes(key)).encrypt(nonce, plaintext, aad)
    return ct, nonce


def aead_decrypt(
    key: bytes | bytearray,
    ciphertext: bytes,
    nonce: bytes,
    aad: bytes,
) -> bytes:
    """Decrypt AES-256-GCM ciphertext verifying AAD integrity."""
    if len(key) != KEY_LEN:
        raise CryptoError("AES-256-GCM requires a 32-byte key.")
    if len(nonce) != NONCE_LEN:
        raise DecryptionError("Invalid nonce length.")
    try:
        return AESGCM(bytes(key)).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise DecryptionError("Authentication failed: invalid key, ciphertext, or AAD.") from exc


def build_aad(table: str, record_id: str, key_version: int = 1, purpose: str = "data") -> bytes:
    """Build deterministic AAD to prevent ciphertext swapping across records/versions."""
    return f"locomo.keylocker:v1:{table}:{record_id}:kv{key_version}:{purpose}".encode("utf-8")


# ── Envelope Helpers ──────────────────────────────────────────────────────────

def wrap_key(
    kek: bytes | bytearray,
    target_key: bytes,
    aad: bytes,
) -> tuple[bytes, bytes]:
    """Wrap a 256-bit key (VRK, Section Key, or DEK) with a Key Encryption Key."""
    return aead_encrypt(kek, target_key, aad)


def unwrap_key(
    kek: bytes | bytearray,
    wrapped_key: bytes,
    nonce: bytes,
    aad: bytes,
) -> bytearray:
    """Unwrap a 256-bit key into a mutable bytearray so callers can zero it after use."""
    raw = aead_decrypt(kek, wrapped_key, nonce, aad)
    if len(raw) != KEY_LEN:
        raise DecryptionError("Unwrapped key has invalid length.")
    return bytearray(raw)


def encrypt_json_payload(
    section_key: bytes | bytearray,
    item_id: str,
    payload: dict[str, Any],
    key_version: int = 1,
) -> dict[str, bytes]:
    """Generate fresh Item DEK, encrypt JSON payload, and wrap DEK with Section Key."""
    dek = bytearray(generate_key())
    try:
        dek_aad = build_aad("vault_items", item_id, key_version, purpose="dek")
        data_aad = build_aad("vault_items", item_id, key_version, purpose="payload")
        wrapped_dek, dek_nonce = wrap_key(section_key, bytes(dek), dek_aad)
        raw_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ciphertext, data_nonce = aead_encrypt(dek, raw_json, data_aad)
        return {
            "wrapped_dek": wrapped_dek,
            "dek_nonce": dek_nonce,
            "ciphertext": ciphertext,
            "data_nonce": data_nonce,
        }
    finally:
        zero_bytearray(dek)


def decrypt_json_payload(
    section_key: bytes | bytearray,
    item_id: str,
    wrapped_dek: bytes,
    dek_nonce: bytes,
    ciphertext: bytes,
    data_nonce: bytes,
    key_version: int = 1,
) -> dict[str, Any]:
    """Unwrap Item DEK and decrypt JSON payload verifying AAD."""
    dek_aad = build_aad("vault_items", item_id, key_version, purpose="dek")
    data_aad = build_aad("vault_items", item_id, key_version, purpose="payload")
    dek = unwrap_key(section_key, wrapped_dek, dek_nonce, dek_aad)
    try:
        raw_json = aead_decrypt(dek, ciphertext, data_nonce, data_aad)
        return json.loads(raw_json.decode("utf-8"))
    finally:
        zero_bytearray(dek)


def rotate_vrk_wrapping(
    vrk: bytes | bytearray,
    new_passphrase: str,
    new_key_version: int,
    params: Argon2Params | None = None,
) -> dict[str, Any]:
    """Re-wrap an existing VRK with a new Master Passphrase without re-encrypting vault items."""
    validate_passphrase_strength(new_passphrase)
    p = params or Argon2Params()
    new_salt = generate_salt()
    new_mk = derive_master_key(new_passphrase, new_salt, p)
    try:
        vrk_aad = build_aad("vault_meta", "1", new_key_version, purpose="vrk")
        wrapped_vrk, vrk_nonce = wrap_key(new_mk, bytes(vrk), vrk_aad)
        return {
            "kdf_algo": "argon2id",
            "kdf_params": p.to_dict(),
            "kdf_salt": new_salt,
            "wrapped_vrk": wrapped_vrk,
            "vrk_nonce": vrk_nonce,
            "key_version": new_key_version,
        }
    finally:
        zero_bytearray(new_mk)


# ── Chunked Binary File Encryption ────────────────────────────────────────────

def _derive_chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    """Derive a unique 96-bit nonce per chunk by XORing the lower 8 bytes with chunk_index."""
    idx_bytes = struct.pack(">Q", chunk_index)
    prefix = base_nonce[:4]
    suffix = bytes(a ^ b for a, b in zip(base_nonce[4:], idx_bytes))
    return prefix + suffix


def encrypt_stream_chunked(
    file_dek: bytes | bytearray,
    file_id: str,
    src: BinaryIO,
    dst: BinaryIO,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> tuple[bytes, int]:
    """Encrypt a binary stream into length-prefixed AEAD chunks.

    Wire format:
      [12-byte base_nonce]
      repeated: [4-byte big-endian ct_len][1-byte is_final (0|1)][ct bytes]
    Returns (base_nonce, total_plaintext_bytes).
    """
    if len(file_dek) != KEY_LEN:
        raise CryptoError("AES-256-GCM requires a 32-byte key.")
    aes = AESGCM(bytes(file_dek))
    base_nonce = secrets.token_bytes(NONCE_LEN)
    dst.write(base_nonce)

    total_bytes = 0
    chunk_idx = 0
    current = src.read(chunk_size)

    # Even empty files emit 1 final empty authenticated chunk to prevent truncation attacks.
    while True:
        nxt = src.read(chunk_size)
        is_final = 1 if not nxt else 0
        total_bytes += len(current)
        chunk_nonce = _derive_chunk_nonce(base_nonce, chunk_idx)
        chunk_aad = build_aad("vault_files", file_id, chunk_idx, purpose=f"chunk_final_{is_final}")
        ct = aes.encrypt(chunk_nonce, current, chunk_aad)
        dst.write(struct.pack(">IB", len(ct), is_final))
        dst.write(ct)
        if is_final:
            break
        current = nxt
        chunk_idx += 1

    return base_nonce, total_bytes


def decrypt_stream_chunked(
    file_dek: bytes | bytearray,
    file_id: str,
    src: BinaryIO,
    dst: BinaryIO,
) -> int:
    """Decrypt a chunked AEAD stream, verifying chunk order and finality flag."""
    if len(file_dek) != KEY_LEN:
        raise CryptoError("AES-256-GCM requires a 32-byte key.")
    base_nonce = src.read(NONCE_LEN)
    if len(base_nonce) != NONCE_LEN:
        raise DecryptionError("Truncated encrypted file header.")

    aes = AESGCM(bytes(file_dek))
    chunk_idx = 0
    total_bytes = 0
    saw_final = False

    while True:
        hdr = src.read(5)
        if not hdr:
            break
        if len(hdr) != 5:
            raise DecryptionError("Truncated chunk header.")
        ct_len, is_final = struct.unpack(">IB", hdr)
        if is_final not in (0, 1):
            raise DecryptionError("Invalid finality marker.")
        ct = src.read(ct_len)
        if len(ct) != ct_len:
            raise DecryptionError("Truncated chunk payload.")

        chunk_nonce = _derive_chunk_nonce(base_nonce, chunk_idx)
        chunk_aad = build_aad("vault_files", file_id, chunk_idx, purpose=f"chunk_final_{is_final}")
        try:
            pt = aes.decrypt(chunk_nonce, ct, chunk_aad)
        except InvalidTag as exc:
            raise DecryptionError(f"File chunk {chunk_idx} authentication failed.") from exc

        dst.write(pt)
        total_bytes += len(pt)
        chunk_idx += 1

        if is_final == 1:
            saw_final = True
            if src.read(1):
                raise DecryptionError("Unexpected trailing data after final chunk.")
            break

    if not saw_final:
        raise DecryptionError("Encrypted file truncated before final authenticated chunk.")
    return total_bytes


def constant_time_equals(a: str | bytes, b: str | bytes) -> bool:
    """Constant-time equality check to resist timing side-channels."""
    ab = a.encode("utf-8") if isinstance(a, str) else a
    bb = b.encode("utf-8") if isinstance(b, str) else b
    return hmac.compare_digest(ab, bb)
