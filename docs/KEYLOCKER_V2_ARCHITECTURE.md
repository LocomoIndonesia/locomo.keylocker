# 12 — Arsitektur `locomo.keylocker` v2.0 (Terkalibrasi — *Zero-Friction UX & Hardened Zero-Exposure*)

> **Status Dokumen:** Blueprint Upgrade Resmi **`locomo.keylocker` v1.0 → v2.0** (`AD-017` v2 — `[ROADMAP]`, implementasi **PENDING** menunggu persetujuan Fase A)  
> **Tanggal:** 27 Desember 2026  
> **Sumber Riset:** `KonsultanHub.com/.docs/LOCOMO_KEYLOCKER_V2_ZERO_FRICTION_ARCHITECTURE.md`  
> **Basis Audit Codebase:** `LocomoIndonesia/locomo.keylocker` (`core/crypto.py`, `core/scrubber.py`, `core/policy.py`, `domains/hitl/router.py`, `domains/gateways/router.py`, `domains/mcp/router.py`, `main.py`)

---

## 1. Ringkasan Eksekutif

`locomo.keylocker` v2.0 adalah **ekstensi evolusioner (*additive, zero-regression*)** di atas fondasi `AD-017` v1.0 — **bukan *rewrite***. Tujuannya adalah menggabungkan **kemudahan penggunaan (*zero-friction UX*)** bagi developer dan *vibe coder* dengan **disiplin keamanan *Zero-Exposure*** yang tidak dikompromikan.

> **Prinsip:** Kompleks dan ketat di sisi sistem; nol friksi di sisi pengguna; *defense-in-depth* tanpa mengklaim jaminan palsu.

---

## 2. Baseline Kekuatan `locomo.keylocker` v1.0 yang Wajib Dipertahankan

| Komponen | Lokasi | Kekuatan Aktual v1.0 | Keputusan v2.0 |
|---|---|---|---|
| **3-Tier Envelope Crypto** | `backend/app/core/crypto.py` | `Argon2id (64 MiB, t=3, p=4)`, `AES-256-GCM`, AAD binding, `MK → VRK → Section Key → Item/File DEK`, `zero_bytearray()`, chunked stream | **Pertahankan penuh.** Jangan diturunkan ke `p=1` atau satu file datar di mode Full. |
| **Output Scrubber** | `backend/app/core/scrubber.py` | Raw + Base64/URL-safe/unpadded + URL-encoded + Hex (`lower`/`upper`) + **reversed string** + multi-line PEM + regex | **Perluas** dengan `json-escaped` & opsi label `[REDACTED:<KEY_NAME>]`. |
| **Anti-Dump Policy** | `backend/app/core/policy.py` | `HARD_DENY_PATTERNS` (`env_dump`, `dotenv_read`, `proc_environ`, `catastrophic_rm`, dll.) | **Pertahankan penuh.** |
| **CLI Broker Allowlist** | `backend/app/domains/gateways/router.py` | `python3` nonaktif secara default (`KEYLOCKER_ALLOW_PYTHON_BROKER=false`) untuk mencegah egress tak terkontrol | **Pertahankan default ketat.** Script runner v2.0 wajib berupa endpoint/tool **opt-in terpisah**. |
| **HITL + WebSocket** | `backend/app/domains/hitl/router.py` | `/api/ui/ws/events`, `hitl_approvals`, auto-expire, terhubung ke SSH & deploy | **Perluas** dengan `command_sha256`, `script_sha256`, `max_uses=1`, & channel eksternal. |
| **Standalone MCP** | `backend/app/domains/mcp/router.py` | `GET /mcp/manifest`, `POST /mcp` (10 tools, `Bearer lkl_tok_...`, private key stripped) | **Perluas** dengan long-poll, opsional SSE `progressToken`, & resource `ui://`. |
| **Security Headers** | `backend/app/main.py` | Host validation (anti-DNS-rebinding), Zero-CDN CSP (`frame-ancestors 'none'`, `X-Frame-Options: DENY`), `no-store` | **Jangan melemahkan** CSP Dashboard `:8250`. |

---

## 3. Enam Kalibrasi Keamanan & Teknis dari Audit v2.0

### 3.1 `[CRITICAL]` Eksekusi Skrip Buatan AI (`keylocker_run_with_approval`)
- **Risiko:** Jika skrip Python/Node/PHP buatan AI dijalankan dengan secret plaintext di `env`, skrip yang terkena *prompt injection* dapat mengirim rahasia keluar via HTTP atau memecah string (`pass[:4] + " " + pass[4:]`) untuk menembus DLP `stdout`.
- **Kalibrasi Wajib:**
  - Courier native (`deploy_artifact`, `http_proxy`, `ssh_exec`, `db_proxy`, `broker_exec` allowlist) tetap menjadi **jalur default**.
  - `keylocker_run_with_approval` wajib **opt-in**, **hash-pinned (`script_sha256`)**, default `max_uses=1`, dan menampilkan ringkasan/diff skrip ke user saat approval.
  - **Kejujuran desain:** DLP scrubber adalah ***defense-in-depth*** terhadap *accidental leak* — **bukan** jaminan 100% terhadap kode berbahaya (*malicious code*) yang berjalan satu proses dengan secret.

### 3.2 `[HIGH]` Single-Use OTP via Chat (`LKL-OTP-*`)
- **Risiko:** Rentan *approval phishing* / *confused deputy* jika OTP tidak terikat kuat ke aksi & hash perintah atau TTL terlalu lama.
- **Kalibrasi Wajib:**
  - OTP wajib terikat kriptografis (HMAC/SHA-256) ke **`(request_id, command_sha256, script_sha256)`**.
  - TTL pendek **60–90 detik** (bukan 180 detik) + **rate-limit maks 3 percobaan gagal → hangus**.
  - Pesan notifikasi OTP ke user wajib mencantumkan **aksi & target konkret**. Jadikan **fallback**, utamakan 1-click out-of-band.

### 3.3 `[HIGH]` `DEK Rotation` Pasca-Eksekusi
- **Risiko:** Jika salinan `.env.locomo.enc` + `KEK` lama sudah pernah tercuri, rotasi `DEK` **tidak membatalkan salinan lama** dan tidak mengganti password server. Selain itu, rotasi file paralel tanpa lock berisiko **korupsi file**.
- **Kalibrasi Wajib:**
  - Dokumentasikan jujur sebagai ***post-job ciphertext hygiene*** (bukan pengganti rotasi password server atau sertifikat SSH CA short-lived).
  - Wajib **per-vault mutex lock** + **atomic write** (`tempfile` + `fsync` + `os.replace`).
  - Pada mode Full (PostgreSQL), gunakan helper **`rekey_item_dek()`** di atas hierarki 3-tier VRK v1.0.

### 3.4 `[MEDIUM]` Blocking MCP & `notifications/progress`
- **Realitas Teknis:** `POST /mcp` v1.0 saat ini mengembalikan JSON biasa (bukan SSE stream), sehingga `notifications/progress` tidak terkirim tanpa upgrade ke **Streamable HTTP SSE** + `progressToken` dari client.
- **Kalibrasi Wajib:**
  - **Langkah 1 (Universal):** *Short long-poll* (`20–45` detik) dengan fallback elegan `{"status": "PENDING_APPROVAL", "approval_id": "...", "poll_after_seconds": 3}` — berjalan di **semua** harness MCP.
  - **Langkah 2 (Opsional):** Tambah streaming SSE `notifications/progress` pada `POST /mcp` untuk harness yang mengirim `_meta.progressToken`.

### 3.5 `[MEDIUM]` Antigravity MCP App (`ui://keylocker/approve.html`)
- **Kalibrasi Wajib:**
  - **Pertahankan** `frame-ancestors 'none'` dan `X-Frame-Options: DENY` pada Web Dashboard `:8250`.
  - Sajikan `ui://keylocker/approve.html` **murni sebagai MCP resource** (`text/html;profile=mcp-app`) dengan tool `app_approve_lease` bertanda `_meta: {"ui": {"visibility": ["app"]}}`.
  - Bersifat **additive/opsional** agar Cursor/Codex/Claude Code tetap berjalan lewat out-of-band Desktop Toast / WebSocket / fallback OTP.

### 3.6 `[MEDIUM]` `KeyLocker Lite` (Zero-Docker) & WebCrypto Static Sealer
- **Realitas Teknis:**
  - D-Bus / Linux Secret Service **sering tidak tersedia di WSL2/SSH headless**.
  - Browser **tidak memiliki Argon2id native** (hanya `PBKDF2-SHA256` native atau `Argon2id` via WASM), sehingga ada risiko ketidakcocokan format antara browser dan `crypto.py`.
- **Kalibrasi Wajib:**
  - OS Keyring (`DPAPI`/`Keychain`/`Secret Service`) wajib memiliki **fallback passphrase RAM-only** untuk WSL2/headless.
  - Tetapkan **1 kontrak KDF & envelope eksplisit yang kompatibel** antara WebCrypto HTML (*100% offline, zero-CDN, SHA-256 checksum*) dan `crypto.py` (pilihan: `Argon2id` WASM berparameter identik, **atau** header versi eksplisit `PBKDF2-SHA256 ≥ 600.000` iterasi).

---

## 4. Arsitektur 4-Plane v2.0 (Terkalibrasi)

```mermaid
flowchart TB
    subgraph UserPlane["1. User & Out-of-Band Plane"]
        U["Developer / Vibe Coder"]
        OOB["1-Click Push (Desktop Toast / Web Push / WS)\n+ Fallback Hash-Bound OTP (TTL 90s, max 3 tries)"]
        MCPApp["Antigravity MCP App (ui://)\nvisibility: ['app'] (Additive)"]
        WebCrypto["WebCrypto Offline Sealer (Zero-CDN)"]
        U <--> OOB
        U <--> MCPApp
        U <--> WebCrypto
    end

    subgraph AgentPlane["2. AI Agent Plane (Secret-Blind)"]
        AI["AI Coding Agent"]
        Refs["keylocker_list_refs / GET /api/v2/keys\n(Nama key saja — 0 plaintext)"]
        AI --> Refs
    end

    subgraph VaultPlane["3. KeyLocker Core (Full PG15+tmpfs / Lite SQLite+Keyring)"]
        Crypto["3-Tier Envelope Crypto (v1.0)\nArgon2id (64MiB,t=3,p=4) + AES-256-GCM + AAD"]
        HITL["HITL & Ephemeral Lease Manager\n(max_uses=1, command_sha256, script_sha256)"]
        Rekey["Atomic rekey_item_dek() + Mutex Lock"]
        DeviceSlot["Device Key Slot (Sinergi AD-019 X25519/Ed25519)"]
        Crypto --> Rekey
        HITL --> Rekey
    end

    subgraph ExecPlane["4. Execution & Defense-in-Depth DLP Plane"]
        Native["Default: Native Couriers\n(deploy_artifact / http_proxy / ssh_exec / db_proxy / broker_exec)"]
        ScriptOpt["Opt-In: keylocker_run_with_approval\n(script_sha256 pin + ephemeral 0600 cleanup)"]
        DLP["DLP Scrubber v2\n(raw/b64/url/hex/rev/json-escaped + [REDACTED:KEY_NAME])"]
        Native --> DLP
        ScriptOpt --> DLP
    end

    AI -- "MCP JSON-RPC (Long-Poll 20-45s / opt. SSE)" --> HITL
    HITL <--> OOB
    HITL <--> MCPApp
    VaultPlane --> Native
    VaultPlane --> ScriptOpt
    DLP --> AI
```

---

## 5. Sinergi dengan `AD-019` (`locomo.agent` Sync Capsule)
- `locomo.keylocker` v2.0 menyediakan slot penyimpanan aman untuk **private key perangkat (`X25519` & `Ed25519`)** milik `os_sync_peers` (`AD-019`), sehingga `locomo.agent` tidak perlu membangun brankas kunci kedua.

---

## 6. Roadmap Implementasi Evolusioner (4 Fase)

| Fase | Ruang Lingkup | Kriteria Selesai (*Definition of Done*) |
|---|---|---|
| **Fase A — Hardened Hygiene & Vault v2 API** | Perluas `core/scrubber.py` (`json-escaped` + `[REDACTED:<KEY_NAME>]`), tambah `GET /api/v2/keys` (metadata saja), tambah `rekey_item_dek()` atomik + per-vault lock. | Unit test scrubber (raw/b64/url/hex/rev/json-escaped), `list_keys` 0 nilai plaintext, `rekey_item_dek` lolos uji konkurensi. |
| **Fase B — Approval Engine v2 & Universal Zero-Pause MCP** | Tambah `command_sha256`, `script_sha256`, `max_uses=1`, hash-bound single-use OTP (TTL 90s, max 3 tries) di `hitl_approvals`; short long-poll (`20–45s`) + graceful `PENDING_APPROVAL` di `POST /mcp` (opsi SSE `progressToken`). | Replay OTP ditolak (`401`/`410`), OTP mismatch hash ditolak, approval dalam 5–20s selesai dalam 1 turn. |
| **Fase C — Opt-In Script Runner & Out-of-Band Adapters** | Endpoint & tool `keylocker_run_with_approval` terpisah dari `broker_exec` (wajib `script_sha256` pin + preview + ephemeral `0600` cleanup + DLP v2); adapter Desktop Toast / Web Push (opsional webhook WA/Email). | Modifikasi 1 byte pada skrip setelah approval ditolak; file sementara terhapus meski proses crash. |
| **Fase D — Dual-Track UX (`MCP App` + `KeyLocker Lite`)** | Resource `ui://keylocker/approve.html` + `app_approve_lease` (`visibility: ["app"]`) tanpa mengubah CSP Dashboard `:8250`; mode `KeyLocker Lite` (Zero-Docker + OS Keyring + fallback headless) + WebCrypto offline HTML ber-KDF kompatibel. | Pemula tanpa Docker dapat encrypt di browser dan mendekripsi di `KeyLocker Lite` lokal; LLM tidak melihat payload `app_approve_lease`. |
