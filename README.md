# `locomo.keylocker`

**Zero-Exposure Vault, OpenSSH CA & Sensitive-Tool Courier for AI Coding Agents**  
*(Dedicated Security Plane for [Locomo Agent OS](https://github.com/LocomoIndonesia/locomo-agent-os) — `AD-017`)*

[![License](https://img.shields.io/badge/License-Apache_2.0-teal.svg)](./LICENSE)
[![Python](https://img.shields.io/badge/Python-3.12-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688.svg)](https://fastapi.tiangolo.com/)
[![Security Tests](https://img.shields.io/badge/Red--Team_Tests-19%2F19_PASS-brightgreen.svg)](#verifikasi-keamanan-red-team-suite)

---

## Mengapa `locomo.keylocker` Dibangun?

AI coding agent modern (Claude Code, Antigravity, Codex, OpenCode, Cursor) membutuhkan akses ke server FTP/SFTP/SSH, database, Git privat, dan API pihak ketiga untuk menyelesaikan pekerjaan nyata. Namun **mengetik kredensial di chat atau menyimpan file `.env` produksi secara plaintext di direktori proyek** menciptakan risiko kritis:

1. **LLM Context Leak Paradox:** Plaintext yang dicetak di chat atau output terminal masuk ke *context window* model, transkrip sesi lokal, dan log API penyedia LLM cloud.
2. **Ambient Authority & Prompt Injection:** File `.env` atau `.git/config` di workspace dapat dibaca atau dieksfiltrasi bila agen terkena *indirect prompt injection*.
3. **Accidental Git Commit & Disk Forensics:** File temporer di folder proyek/scratch rawan ikut `git add .` dan meninggalkan jejak di blok SSD.

**Prinsip Inti `locomo.keylocker` — Pola "Asisten & Kurir":**
- **AI Agent = Sutradara/Asisten:** Menulis kode, membangun artefak, dan hanya memegang **handle simbolik** (`lkl://locomo.id/prod/ssh`). **0 byte plaintext pernah menyentuh LLM.**
- **`locomo.keylocker` = Penjaga Brankas & Kurir Terpercaya:** Menahan kunci di RAM terenkripsi, memeriksa paket (*Artifact Inspection Gate*), meminta persetujuan **HITL 1-klik**, mendekripsi kredensial secara tertutup di RAM, mengeksekusi deploy/SSH/HTTP/Git/DB, lalu menyaring seluruh output (*Real-Time Output Scrubber*) sebelum melapor balik ke agen.

---

## Arsitektur Tingkat Tinggi

```mermaid
flowchart TB
    subgraph Human["Human Control Plane (127.0.0.1:8250 / http://locomo-keylocker.localhost)"]
        WebUI["Offline React+Vite+Tailwind Web Vault UI (Zero External CDN)"]
    end

    subgraph KeyLocker["locomo.keylocker (Isolated Non-Root Docker Security Plane)"]
        API["FastAPI Vault & Policy Engine"]
        Crypto["Argon2id + 3-Tier Envelope AES-256-GCM + AAD"]
        SSHCA["SSH Broker (Pola 1) & OpenSSH CA Ed25519 (Pola 2)"]
        Deploy["Zero-Mount Artifact Inspector & 4-Strategy Deployer"]
        Gateways["HTTP Anti-SSRF • Git • Read-Only DB • CLI Broker"]
        Scrubber["Real-Time Output Scrubber (Plain/B64/Hex/URL/Rev)"]
        Reaper["Independent TTL Reaper Daemon (10s Tick)"]
        TmpFS[("RAM-Only tmpfs 128MB (/run/keylocker, noexec)")]
        DB[("Isolated DB: locomo_keylocker (Ciphertext + SHA-256 Audit Chain)")]
    end

    subgraph AgentOS["Locomo Agent OS & Coding Harnesses"]
        MCP["locomo.agent MCP Bridge (8 keylocker_* Tools + DLP Scrubber)"]
        CLI["Host CLI: cli/lkl.py (WSL & Windows, Zero Docker Mount)"]
        Agents["Claude Code • Antigravity • Codex • OpenCode"]
    end

    WebUI -- "HttpOnly Cookie + CSRF + Live HITL WebSocket" --> API
    Agents --> MCP
    Agents --> CLI
    MCP -- "Scoped Bearer Token (lkl_tok_...)" --> API
    CLI -- "Sealed tar.gz/zip Stream" --> Deploy
    API --> Crypto
    API --> DB
    API --> SSHCA
    API --> Deploy
    API --> Gateways
    SSHCA --> Scrubber
    Deploy --> TmpFS
    Reaper -- "Zero-Fill & Unlink" --> TmpFS
```

---

## Fitur Utama

- **Zero-Knowledge Web Vault UI Lokal (100% Offline / Zero-CDN):**
  - Kelola **Sections** hierarkis dan **8 tipe rahasia**: `credential`, `api_key`, `env_bundle`, `ssh_key`, `pii`, `contact`, `secure_file`, `secure_note`.
  - **Import `.env`** langsung & **Drag-and-Drop Encrypted File Attachments** (enkripsi chunked `AES-256-GCM` 64 KiB, maks 25 MB, nama blob UUID acak di luar web root).
  - **Unlock / Lock Vault Now** (zeroing VRK di RAM + putus seluruh sesi), **Auto-Lock Idle**, dan **Rotasi Master Passphrase** tanpa re-encrypt item.
- **Scoped Agent Capability Tokens & Live HITL Approval (WebSocket):**
  - Token format `lkl_tok_<prefix>.<secret>` (disimpan hash Argon2id, tampil 1x saja), terikat ketat pada Section & Mode akses, dengan 1-klik **Rotate** & **Revoke**.
  - Notifikasi **HITL Approval real-time** via WebSocket sebelum agen menyentuh target `prod`.
- **SSH Access Gateway (Pola 1 + Pola 2):**
  - **Pola 1 (`keylocker_ssh_exec` / `lkl ssh`):** Sesi kerja SSH berbatas waktu untuk **cPanel SSH & VPS Ubuntu** tanpa ekspos private key, dilengkapi **1-Click Kill Switch**, *Hard Denylist* (`rm -rf /`, `cat .env`, `printenv`, `DROP DATABASE`), dan 3 profil kebijakan (`readonly_diag`, `guarded_prod`, `free_dev`).
  - **Pola 2 (`keylocker_request_ssh_cert` / `lkl cert`):** **OpenSSH CA Ed25519** khusus VPS Ubuntu (`TrustedUserCAKeys`) yang menerbitkan sertifikat SSH sementara (`-V -1m:+<ttl>s`) yang kedaluwarsa otomatis di level server VPS.
- **Zero-Mount Sealed Artifact Push Deployer:**
  - **Zero Host Project Mount:** Container tidak pernah me-mount folder proyek WSL/Windows; banyak agen dapat men-deploy banyak proyek secara paralel tanpa konflik.
  - **Artifact Inspection Gate:** Otomatis menolak **Zip-Slip** (`../`, path absolut), **symlink/hardlink escape**, **Zip/Tar bomb**, serta **file sensitif lokal** (`.env`, `.env.production`, `.git/`, `*.pem`, `*.key`).
  - **4 Strategi Deploy + Injeksi `.env` Prod RAM-Only:** `remote_ssh_extract` (cPanel SSH/VPS), `atomic_ssh` (VPS zero-downtime symlink), `remote_panel_extract` (cPanel UAPI), dan `stream_direct_ftp` (streaming dari RAM tanpa temp folder).
  - **Ephemeral `tmpfs` File Leases + Independent TTL Reaper (10s):** Pembersihan crash-safe (*zero-fill* + `unlink`).
- **Sensitive Tool Gateways:**
  - **HTTP/API Secret Proxy** (wajib HTTPS, anti-SSRF blokir `127.0.0.1`/`169.254.169.254`/IP privat, domain allowlist fail-closed, `follow_redirects=False`).
  - **Git Remote Proxy** (akses repo privat via `http.extraHeader`, nol `ghp_` di `.git/config`).
  - **Database Read-Only Proxy** (`SET TRANSACTION READ ONLY`, blokir DDL/DML/multi-statement).
  - **Whitelisted CLI Broker** (`shell=False`, allowlist binary ketat, RAM env injection + scrubber).
- **Tamper-Evident Audit Log:** *Append-only SHA-256 hash-chained* (OWASP `MCP08`) yang secara struktural membuang nilai rahasia + tombol verifikasi rantai 1-klik.

---

## Quick Start

### 1. Jalankan dengan Smart Launcher (Conditional DB Auto-Fallback)
```bash
git clone https://github.com/LocomoIndonesia/locomo.keylocker.git
cd locomo.keylocker

# Build frontend offline (Zero-CDN)
cd frontend && npm install && npm run build && cd ..

# Jalankan stack (otomatis mendeteksi locomo-pgvector-db atau fallback membuat locomo-keylocker-db)
./scripts/start.sh
```
- **Web Vault UI:** `http://127.0.0.1:8250` (atau `http://locomo-keylocker.localhost` bila memakai Nginx vhost).
- Pada pembukaan pertama, buat **Master Passphrase** (minimal 12 karakter kuat).

### 2. Gunakan Host Helper CLI (`cli/lkl.py`) — Zero Dependencies
```bash
export KEYLOCKER_TOKEN="lkl_tok_..."

# Lihat daftar handle simbolik yang diizinkan (0 plaintext)
python3 cli/lkl.py refs --project locomo.id

# Bungkus & kirim artefak build bersih (otomatis mengecualikan .git, .env*, node_modules)
python3 cli/lkl.py push ./dist --project locomo.id --format tar.gz

# Deploy ke cPanel SSH / VPS + injeksi .env prod langsung dari RAM
python3 cli/lkl.py deploy \
  --artifact <artifact_id> \
  --target lkl://locomo.id/prod/cpanel \
  --remote-dir /home/user/public_html \
  --strategy remote_ssh_extract \
  --inject-env lkl://locomo.id/prod/dotenv:/home/user/public_html/.env \
  --post-cmd "php artisan migrate --force && php artisan optimize"

# Eksekusi SSH via sesi aktif (Pola 1)
python3 cli/lkl.py ssh --session <session_id> "docker compose ps"
```

---

## Verifikasi Keamanan (Red-Team Suite)

Jalankan seluruh 19 pengujian kriptografi, integrasi, dan red-team di dalam container:
```bash
docker exec locomo-keylocker python3 -m pytest -v app/tests
```
Mencakup uji: Argon2id + 3-tier AAD swap resistance, Master Key rotation, chunked file truncation/tamper defense, CSRF/Host DNS-rebinding guards, plaintext/Base64/Hex/URL/rev scrubber redaction, Zip-Slip & symlink escape rejection, `.env`/`.git` archive blocking, cross-agent isolation, crash-safe TTL Reaper, SSRF `169.254.169.254` blocking, SQL destructive blocking, dan verifikasi `ssh-keygen -L` pada sertifikat OpenSSH CA Ed25519.

---

## Dokumentasi Arsitektur (Wiki)

Seluruh kerangka arsitektur, spesifikasi kriptografi, dan panduan operasional terdokumentasi rinci di [`docs/wiki/`](./docs/wiki/Home.md):

1. [Home & Orientasi](./docs/wiki/Home.md)
2. [Arsitektur & Threat Model (Zero-Exposure & OWASP MCP Top 10)](./docs/wiki/Architecture-and-Threat-Model.md)
3. [Kriptografi, Hierarki Kunci 3-Tier & Audit Hash-Chain](./docs/wiki/Cryptography-and-Key-Hierarchy.md)
4. [SSH Access Gateway (Pola 1 Broker) & OpenSSH CA (Pola 2 VPS Ubuntu)](./docs/wiki/SSH-Gateway-and-OpenSSH-CA.md)
5. [Zero-Mount Sealed Artifact Deployer, 4 Strategi & TTL Reaper](./docs/wiki/Zero-Mount-Artifact-Deployer.md)
6. [Sensitive Tool Gateways, CLI `lkl` & Integrasi MCP `locomo.agent`](./docs/wiki/Sensitive-Tool-Gateways-and-MCP.md)
7. [Operasional Docker, Conditional DB Fallback & Nginx VHost](./docs/wiki/Operations-Docker-and-DB-Fallback.md)

---

## Lisensi

Dirilis di bawah lisensi [Apache License 2.0](./LICENSE) — **LocomoIndonesia**.
