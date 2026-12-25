# `locomo.keylocker` — Zero-Exposure Vault & Sensitive-Tool Courier

**Dedicated Security Plane** (`AD-017`) untuk ekosistem **Locomo Agent OS**.

## Prinsip Inti
- **Zero-Knowledge at Rest:** Argon2id + 3-tier Envelope Encryption (`AES-256-GCM` + `AAD`) + Chunked File Encryption.
- **Zero-Mount Security Boundary:** Tidak pernah me-mount direktori proyek WSL/Windows; artefak deploy dikirim via *Sealed Artifact Push* (HTTP streaming).
- **Conditional DB Auto-Fallback:** Otomatis memakai database & role terisolasi (`locomo_keylocker` / `keylocker_user`) di container `locomo-pgvector-db` jika tersedia, atau otomatis menyalakan container Postgres dedicated (`locomo-keylocker-db`) saat berdiri mandiri.
- **Localhost Exclusive:** Hanya mendengarkan pada `127.0.0.1:8250`.

## Quick Start (Fase 0)
```bash
./scripts/start.sh
curl http://127.0.0.1:8250/health
```
