# 01 — Architecture & Threat Model

## 1. The LLM Context Leak Paradox

Pada alur kerja AI coding agent konvensional, rahasia (password FTP/SSH, API key, file `.env` produksi) sering terekspos melalui empat jalur utama:
1. **Chat & Transkrip Lokal:** Kredensial yang diketik di chat atau tercetak di output terminal masuk ke *context window* LLM dan log penyedia API cloud.
2. **Ambient Authority di Workspace:** File `.env` atau `.git/config` plaintext dibaca oleh IDE indexer, watcher, atau agen lain di mesin yang sama.
3. **Indirect Prompt Injection:** Instruksi tersembunyi di README/issue/log memaksa agen membocorkan file rahasia.
4. **Accidental Git Commit & SSD Forensics:** File `.env` temporer di folder kerja/scratch ikut ter-commit atau tersisa di blok disk SSD.

## 2. Mengapa Project Terpisah (*Isolated Security Plane*)?

`locomo.keylocker` dipisahkan sepenuhnya dari `locomo.agent` OS untuk meminimalkan *Trusted Computing Base (TCB)* dan *blast radius*:
- **Zero LLM Code:** Tidak menjalankan inferensi atau routing LLM di dalam container vault.
- **Zero Host Project Mounts:** Container tidak pernah me-mount folder proyek WSL/Windows; pertukaran artefak hanya melalui HTTP streaming (*Sealed Artifact Push*).
- **Independent Enforcement:** Policy, HITL approval, TTL Reaper, dan audit log *hash-chained* tetap berjalan independen meskipun `locomo.agent` atau salah satu sesi agen terkompromi.

## 3. Model Akses 3-Tier (Zero-Exposure First)

| Tier | Mekanisme | Siapa yang Melihat Plaintext? | Kegunaan |
| :--- | :--- | :--- | :--- |
| **Tier 1 (Default Agen)** | **Secret-Blind Broker** (`ssh/exec`, `deploy`, `http`, `git`, `db`, `broker/exec`) | **Hanya proses target di RAM** (LLM tidak pernah melihat 1 byte pun plaintext). | Deploy cPanel/VPS, API call, Git privat, DB read-only, CLI ter-whitelist. |
| **Tier 2 (Fallback File)** | **Ephemeral `tmpfs` File Lease** (`/run/keylocker/leases/<id>/`, `0400`) | Hanya proses lokal terotorisasi selama TTL (10–900s); dimusnahkan otomatis oleh **TTL Reaper**. | Tool khusus yang wajib argumen path file (diblokir default untuk `prod`). |
| **Tier 3 (Human Only)** | **Web Vault UI Reveal** (`POST /api/ui/items/{id}/reveal`) | **Pemilik manusia** di browser lokal (session `HttpOnly` + CSRF + audited). | Manajemen brankas, rotasi kunci, unduh dokumen pribadi. **Diblokir total untuk agen.** |

## 4. Pemetaan Pertahanan OWASP MCP Top 10 & Ancaman Nyata

| Ancaman | Pertahanan Terimplementasi di `locomo.keylocker` |
| :--- | :--- |
| **Token/Key Exposure (`MCP01`)** | Zero plaintext in `GET /v1/secrets/metadata`; DLP Scrubber di `locomo.agent` menyensor `keylocker_token` dari `tool_usage_log`. |
| **Privilege Escalation (`MCP02`)** | Agent Capability Token terikat pada `allowed_section_ids`, `allowed_handles`, dan `allowed_modes`; isolasi kepemilikan `artifact_id`/`session_id`/`lease_id`. |
| **Command Injection (`MCP05`)** | `shell=False` wajib di `broker/exec` & `ssh_ca`; *Hard Denylist* anti-bencana + `shlex.quote` pada perintah deploy. |
| **Prompt Injection Exfiltration (`MCP06`)** | Output Scrubber menyensor plaintext + Base64 + Hex + URL-encoded + string terbalik (`rev`); domain allowlist fail-closed di `http_proxy`. |
| **Audit Tampering (`MCP08`)** | Tabel `audit_logs` memakai rantai hash SHA-256 (`entry_hash = SHA256(prev_hash \|\| canonical_json)`) dengan advisory transaction lock & endpoint verifikasi. |
| **DNS Rebinding & XSS/CSRF** | Allowlist header `Host`, CSP `script-src 'self'` (Zero CDN), `X-Frame-Options: DENY`, `Cache-Control: no-store`, cookie `HttpOnly; SameSite=Strict`, + CSRF synchronizer token. |
