# 05 — Sensitive Tool Gateways, CLI `lkl` & Integrasi MCP `locomo.agent`

## 1. Empat Sensitive Tool Gateways (`domains/gateways/`)

### A. HTTP / API Secret Proxy (`POST /v1/gateways/http`)
- **Strict Anti-SSRF (`ssrf.py`):** Mewajibkan skema `https://`, memblokir IP privat/loopback/link-local/metadata cloud (`127.0.0.0/8`, `169.254.169.254`, `10/8`, `172.16/12`, `192.168/16`, `::1`, `::ffff:127.0.0.1`), memblokir `.local`/`.internal`, dan memaksa **domain allowlist fail-closed** dari `meta_public.allowed_domains` atau host `endpoint` item vault.
- **Transport-Layer Injection & Anti-Redirect Leak:** Menyuntikkan `Authorization: Bearer`, custom header (`X-API-Key`), atau Basic Auth tepat sebelum kirim; mematikan redirect otomatis (`follow_redirects=False`) agar token tidak pernah bocor pada `302` lintas domain; menyensor respons via *Output Scrubber*.

### B. Git Remote Proxy (`POST /v1/gateways/git`)
- Menjalankan operasi remote Git (`ls-remote`) ke repo privat menggunakan PAT/token dari Vault melalui `git -c http.extraHeader="Authorization: Basic ..."` di RAM (`GIT_TERMINAL_PROMPT=0`), sehingga tidak ada token `ghp_` yang pernah tertulis di `.git/config` atau URL remote.

### C. Database Read-Only & Schema Proxy (`POST /v1/gateways/db`)
- Membuka koneksi PostgreSQL memakai `database_url` / kredensial dari Vault dengan `SET TRANSACTION READ ONLY` + `SET LOCAL statement_timeout = '10s'`.
- Memblokir multi-statement `;` dan seluruh kata kunci DDL/DML/berbahaya (`DROP`, `TRUNCATE`, `DELETE`, `UPDATE`, `INSERT`, `ALTER`, `GRANT`, `COPY`, `PG_READ_FILE`).

### D. Whitelisted CLI Broker (`POST /v1/broker/exec`)
- Eksekusi `shell=False` terbatas pada allowlist binary (`git`, `python3`, `ssh-keygen`, `tar`, `gzip` — memblokir `bash`, `sh`, `printenv`, `cat`).
- Menyuntikkan `secret_bindings` (`{"ENV_VAR": "lkl://handle#field"}`) ke environment child process di RAM dan menyensor seluruh `stdout`/`stderr` (plaintext, Base64, Hex, URL-encoded, dan terbalik `rev`).

---

## 2. Host Helper CLI (`cli/lkl.py`)

Ditulis murni dengan **Python 3 Standard Library (zero external dependencies)** agar berjalan langsung di WSL maupun Windows tanpa Docker mount:

| Perintah | Fungsi |
| :--- | :--- |
| `lkl refs [--project <code>]` | Melihat daftar handle simbolik `lkl://...` yang diizinkan (0 plaintext). |
| `lkl push <dir> --project <code> [--delta HEAD~1] [--format tar.gz\|zip]` | Membungkus folder (atau delta git diff), otomatis mengecualikan `.git`, `.env*`, `node_modules`, `*.pem`, `*.key`, lalu mengunggah ke `/v1/deployments/artifacts`. |
| `lkl deploy --artifact <id> --target <lkl://...> --remote-dir <path> [--inject-env lkl://...:/path/.env]` | Mengeksekusi (atau mengantrekan HITL prod) deployment artefak terverifikasi. |
| `lkl ssh --session <id> "<cmd>"` | Menjalankan perintah SSH melalui sesi aktif Pola 1 dan menampilkan output tersensor. |
| `lkl cert --target <lkl://...> --principal <user> --ttl 3600` | Meminta sertifikat OpenSSH CA Ed25519 sementara untuk VPS Ubuntu (Pola 2). |

---

## 3. Standalone MCP Server (`/mcp` & `/mcp/manifest`) — Fully Decoupled

`locomo.keylocker` memiliki **server MCP native miliknya sendiri** (`backend/app/domains/mcp/router.py`), sepenuhnya terpisah dari codebase `locomo.agent` OS sehingga dapat dipakai oleh agen atau aplikasi apa pun (di dalam maupun luar ekosistem Locomo):

- **Manifest Discovery (Publik, non-sensitif):** `GET http://locomo-keylocker.localhost/mcp/manifest`
- **JSON-RPC 2.0 Streamable HTTP:** `POST http://locomo-keylocker.localhost/mcp` (`initialize`, `notifications/initialized`, `tools/list`, `tools/call`)
- **Autentikasi:** `tools/call` wajib menyertakan `Authorization: Bearer lkl_tok_<prefix>.<secret>` (gagal-tertutup tanpa token).
- **10 Tool MCP Mandiri:**
  1. `keylocker_list_refs`
  2. `keylocker_ssh_session`
  3. `keylocker_ssh_exec`
  4. `keylocker_request_ssh_cert` *(dengan proteksi otomatis menyensor `ephemeral_private_key` dari respons MCP)*
  5. `keylocker_deploy_artifact`
  6. `keylocker_http_proxy`
  7. `keylocker_git_remote`
  8. `keylocker_db_proxy`
  9. `keylocker_broker_exec`
  10. `keylocker_manage_lease`

**Fail-Safe DLP Scrubber (`core/dlp.py` di `locomo.agent`):**
Secara independen, `locomo.agent` mempertahankan DLP scrubber generik untuk menyensor pola rahasia (`PEM`, `ghp_`, `github_pat_`, `AIza`, `sk-`, `lkl_tok_`, DB URI) pada `changelog`, `error-traces`, `cognitive_memories`, dan log panggilan MCP.
