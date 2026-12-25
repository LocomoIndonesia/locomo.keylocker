"""Unit tests for locomo.keylocker Cryptography Core & Vault State Manager."""

from __future__ import annotations

import io
import time

import pytest

from app.core.crypto import (
    Argon2Params,
    DecryptionError,
    WeakPassphraseError,
    build_aad,
    decrypt_json_payload,
    decrypt_stream_chunked,
    derive_master_key,
    encrypt_json_payload,
    encrypt_stream_chunked,
    generate_key,
    generate_salt,
    rotate_vrk_wrapping,
    unwrap_key,
    validate_passphrase_strength,
    wrap_key,
    zero_bytearray,
)
from app.core.vault_state import VaultLockedError, VaultStateManager

# Fast Argon2id params strictly for unit test speed (production uses 64 MiB, t=3, p=4)
FAST_TEST_PARAMS = Argon2Params(time_cost=1, memory_cost=8192, parallelism=1)


def test_passphrase_strength_validation():
    with pytest.raises(WeakPassphraseError):
        validate_passphrase_strength("short123")
    with pytest.raises(WeakPassphraseError):
        validate_passphrase_strength("aaaaaaaaaaaa")
    validate_passphrase_strength("correct-horse-battery-staple!")


def test_3_tier_envelope_and_aad_swap_resistance():
    passphrase = "my-strong-locomo-vault-passphrase!"
    salt = generate_salt()
    mk = derive_master_key(passphrase, salt, FAST_TEST_PARAMS)
    vrk = generate_key()
    section_key = generate_key()

    vrk_aad = build_aad("vault_meta", "1", 1, "vrk")
    wrapped_vrk, vrk_nonce = wrap_key(mk, vrk, vrk_aad)

    unwrapped_vrk = unwrap_key(mk, wrapped_vrk, vrk_nonce, vrk_aad)
    assert bytes(unwrapped_vrk) == vrk

    sec_aad = build_aad("vault_sections", "sec-1", 1, "section_key")
    wrapped_sk, sk_nonce = wrap_key(unwrapped_vrk, section_key, sec_aad)
    unwrapped_sk = unwrap_key(unwrapped_vrk, wrapped_sk, sk_nonce, sec_aad)
    assert bytes(unwrapped_sk) == section_key

    secret_payload = {"host": "vps.locomo.id", "username": "deploy", "password": "s3cr3t!value"}
    enc = encrypt_json_payload(unwrapped_sk, "item-100", secret_payload, key_version=1)
    dec = decrypt_json_payload(
        unwrapped_sk,
        "item-100",
        enc["wrapped_dek"],
        enc["dek_nonce"],
        enc["ciphertext"],
        enc["data_nonce"],
        key_version=1,
    )
    assert dec == secret_payload

    # Ciphertext transplantation to a different item_id MUST fail AAD verification
    with pytest.raises(DecryptionError):
        decrypt_json_payload(
            unwrapped_sk,
            "item-999",
            enc["wrapped_dek"],
            enc["dek_nonce"],
            enc["ciphertext"],
            enc["data_nonce"],
            key_version=1,
        )

    zero_bytearray(mk)
    zero_bytearray(unwrapped_vrk)
    zero_bytearray(unwrapped_sk)
    assert all(b == 0 for b in mk)


def test_master_passphrase_rotation_without_reencrypting_items():
    old_pass = "initial-master-passphrase-2026"
    new_pass = "rotated-master-passphrase-2027!"
    vrk = generate_key()
    section_key = generate_key()

    # Encrypt an item under section_key
    item_data = {"api_key": "AIzaSyExampleRotatedTestKey"}
    enc_item = encrypt_json_payload(section_key, "item-rot", item_data)

    # Wrap VRK with old passphrase
    old_meta = rotate_vrk_wrapping(vrk, old_pass, new_key_version=1, params=FAST_TEST_PARAMS)
    # Rotate to new passphrase (only VRK is re-wrapped!)
    new_meta = rotate_vrk_wrapping(vrk, new_pass, new_key_version=2, params=FAST_TEST_PARAMS)

    mgr = VaultStateManager()
    # Old passphrase cannot unlock new_meta
    with pytest.raises(DecryptionError):
        mgr.unlock_from_meta(
            old_pass,
            new_meta["kdf_salt"],
            new_meta["kdf_params"],
            new_meta["wrapped_vrk"],
            new_meta["vrk_nonce"],
            new_meta["key_version"],
        )

    # New passphrase unlocks the exact same VRK and decrypts the untouched item
    mgr.unlock_from_meta(
        new_pass,
        new_meta["kdf_salt"],
        new_meta["kdf_params"],
        new_meta["wrapped_vrk"],
        new_meta["vrk_nonce"],
        new_meta["key_version"],
    )
    vrk_copy = mgr.get_vrk_copy()
    assert bytes(vrk_copy) == vrk
    assert decrypt_json_payload(
        section_key,
        "item-rot",
        enc_item["wrapped_dek"],
        enc_item["dek_nonce"],
        enc_item["ciphertext"],
        enc_item["data_nonce"],
    ) == item_data
    zero_bytearray(vrk_copy)
    assert old_meta["kdf_salt"] != new_meta["kdf_salt"]


def test_chunked_file_encryption_and_tamper_defenses():
    file_dek = generate_key()

    # 1. Empty file round-trip
    enc_empty = io.BytesIO()
    dec_empty = io.BytesIO()
    _, size_empty = encrypt_stream_chunked(file_dek, "file-empty", io.BytesIO(b""), enc_empty, chunk_size=16)
    assert size_empty == 0
    enc_empty.seek(0)
    assert decrypt_stream_chunked(file_dek, "file-empty", enc_empty, dec_empty) == 0
    assert dec_empty.getvalue() == b""

    # 2. Multi-chunk file round-trip
    raw_content = b"LOCOMO_SECRET_FILE_BLOCK_" * 100  # 2500 bytes across many 64-byte chunks
    enc_buf = io.BytesIO()
    dec_buf = io.BytesIO()
    _, written = encrypt_stream_chunked(file_dek, "file-1", io.BytesIO(raw_content), enc_buf, chunk_size=64)
    assert written == len(raw_content)

    enc_buf.seek(0)
    read_back = decrypt_stream_chunked(file_dek, "file-1", enc_buf, dec_buf)
    assert read_back == len(raw_content)
    assert dec_buf.getvalue() == raw_content

    # 3. Wrong file_id AAD fails
    enc_buf.seek(0)
    with pytest.raises(DecryptionError):
        decrypt_stream_chunked(file_dek, "file-other", enc_buf, io.BytesIO())

    # 4. Truncation attack (drop last chunk) fails
    truncated = io.BytesIO(enc_buf.getvalue()[:-30])
    with pytest.raises(DecryptionError):
        decrypt_stream_chunked(file_dek, "file-1", truncated, io.BytesIO())

    # 5. Trailing garbage after final chunk fails
    with_trailing = io.BytesIO(enc_buf.getvalue() + b"\x00")
    with pytest.raises(DecryptionError):
        decrypt_stream_chunked(file_dek, "file-1", with_trailing, io.BytesIO())


def test_vault_state_idle_auto_lock():
    mgr = VaultStateManager()
    mgr.set_auto_lock_seconds_for_test(0.15)
    vrk = bytearray(generate_key())
    mgr.unlock_with_vrk(vrk, key_version=1)
    assert mgr.is_unlocked() is True

    time.sleep(0.22)
    assert mgr.is_unlocked() is False
    with pytest.raises(VaultLockedError):
        mgr.get_vrk_copy()
