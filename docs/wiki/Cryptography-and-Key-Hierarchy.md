# 02 — Cryptography & Key Hierarchy

Seluruh primitif kriptografi diimplementasikan di `backend/app/core/crypto.py`, `vault_state.py`, dan `audit.py` menggunakan library teraudit berbasis Rust/C (`cryptography` OpenSSL AEAD & `argon2-cffi`).

## 1. Hierarki Kunci 3-Tier (*Envelope Encryption*)

```mermaid
flowchart LR
    MP["Master Passphrase (Input Manusia, >=12 char)"]
    MK["Master Key (256-bit, Argon2id 64 MiB — RAM Only)"]
    VRK["Vault Root Key / VRK (256-bit Random — RAM while Unlocked)"]
    SK["Section Key (256-bit per Section)"]
    DEK["Item DEK / File DEK (256-bit per Item/File)"]
    CT["AEAD Ciphertext (AES-256-GCM + AAD)"]

    MP -- "Argon2id (t=3, m=64MiB, p=4, 16B salt)" --> MK
    MK -- "Wraps (AES-256-GCM + AAD)" --> VRK
    VRK -- "Wraps (AES-256-GCM + AAD)" --> SK
    SK -- "Wraps (AES-256-GCM + AAD)" --> DEK
    DEK -- "Encrypts JSON / 64KiB Chunks" --> CT
```

### Keuntungan Desain Ini
1. **Rotasi Master Passphrase Instan (`POST /api/ui/passphrase/rotate`):** Hanya membungkus ulang `VRK` dengan salt Argon2id baru (`key_version + 1`) — **nol re-enkripsi** terhadap ribuan item maupun file besar.
2. **Isolasi AAD (*Additional Authenticated Data*):** Setiap operasi AEAD mengikat konteks `locomo.keylocker:v1:<table>:<record_id>:kv<ver>:<purpose>`. Memindahkan ciphertext dari baris DB A ke baris DB B langsung gagal verifikasi tag GCM (`DecryptionError`).
3. **Fresh 96-bit Nonce:** Setiap enkripsi menghasilkan nonce 12 byte baru dari OS CSPRNG (`secrets.token_bytes(12)`).

## 2. Chunked Binary File Encryption (`vault_files`)

Lampiran file sensitif (sertifikat `.pem`/`.p12`, dokumen pribadi, PDF, `.env`, maks 25 MB) dienkripsi dalam potongan **64 KiB** dan disimpan sebagai blob UUID acak di `/var/lib/keylocker/blobs/<uuid>.enc` (`chmod 0600`, di luar web root):

- **Format Wire:** `[12-byte base_nonce]` diikuti blok berulang `[4-byte ct_len][1-byte is_final (0|1)][ciphertext]`.
- **Nonce Deterministik per Chunk:** `base_nonce[:4] || (base_nonce[4:] XOR chunk_index_u64)`.
- **Proteksi Truncation & Reordering:** AAD tiap chunk memuat `file_id`, `chunk_index`, dan `chunk_final_{0|1}`. File terpotong, disisipi data tambahan, atau diubah urutan chunk-nya pasti ditolak saat dekripsi.

## 3. Lifecycle RAM & Auto-Lock (`vault_state.py`)

- `VRK` disimpan sebagai `bytearray` di memori proses selama brankas berstatus *Unlocked*.
- Setiap salinan kunci sementara (`MK`, `VRK copy`, `Section Key`, `DEK`, `CA Private Key`) ditimpa angka nol (`zero_bytearray()`) di dalam blok `finally:`.
- **Auto-Lock Idle:** Jika tidak ada aktivitas melewati `auto_lock_minutes` (default 120 menit) atau tombol **Lock Vault Now** ditekan, `VRK` langsung di-zero dan seluruh sesi Web UI diinvalidasi.

## 4. Append-Only SHA-256 Hash-Chained Audit Log (`audit.py`)

- Menggunakan `pg_advisory_xact_lock(8250001)` agar penulisan konkuren tidak memecah rantai hash.
- Setiap entri menghitung `entry_hash = SHA256(canonical_json(prev_hash, timestamp, actor_type, actor_id, action, target_handle, result, metadata_safe))`.
- Fungsi `sanitize_metadata()` secara rekursif membuang kunci berbahaya (`password`, `token`, `secret`, `api_key`, `private_key`, `vrk`, `dek`) dan menggantinya dengan `[OMITTED_BY_AUDIT_POLICY]`.
- Endpoint `POST /api/ui/audit/verify` memvalidasi seluruh rantai dari `seq_id = 1` hingga entri terbaru dan langsung mendeteksi perubahan sekecil 1 karakter pun di database.
