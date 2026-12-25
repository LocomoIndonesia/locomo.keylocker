# `locomo.keylocker` Architecture Wiki

Selamat datang di dokumentasi arsitektur lengkap **`locomo.keylocker`** — *Zero-Exposure Vault, OpenSSH CA & Sensitive-Tool Courier* untuk ekosistem **Locomo Agent OS (`AD-017`)**.

## Daftar Halaman Wiki

| Halaman | Topik yang Dibahas |
| :--- | :--- |
| **[01 — Architecture & Threat Model](./Architecture-and-Threat-Model.md)** | Akar masalah *LLM Context Leak Paradox*, pemisahan *Security Plane*, perbandingan solusi OSS (Bitwarden/Vaultwarden/Infisical/OpenBao/SOPS), 3-Tier Access Model, dan pemetaan OWASP MCP Top 10 (`MCP01`–`MCP10`). |
| **[02 — Cryptography & Key Hierarchy](./Cryptography-and-Key-Hierarchy.md)** | `Argon2id` (64 MiB), 3-Tier Envelope Encryption (`AES-256-GCM` + `AAD`), Chunked Binary File Encryption (64 KiB), rotasi Master Passphrase tanpa re-encrypt item, RAM auto-lock zeroing, dan *SHA-256 Hash-Chained Audit Log*. |
| **[03 — SSH Gateway & OpenSSH CA](./SSH-Gateway-and-OpenSSH-CA.md)** | Pola 1 (*Scoped SSH Session Broker* + Kill Switch + *Hard Denylist* + 3 Policy Profiles untuk cPanel & VPS) dan Pola 2 (*OpenSSH CA Ed25519 Short-Lived Certificates*) beserta panduan konfigurasi VPS Ubuntu non-root & `sudoers`. |
| **[04 — Zero-Mount Artifact Deployer](./Zero-Mount-Artifact-Deployer.md)** | Pola *Sealed Artifact Push*, *Artifact Inspection Gate* (anti Zip-Slip, symlink escape, `.env`/`.git` lokal), 4 strategi deploy (`remote_ssh_extract`, `atomic_ssh`, `remote_panel_extract`, `stream_direct_ftp`), injeksi `.env` prod RAM-only, dan *Ephemeral `tmpfs` Leases* + *TTL Reaper*. |
| **[05 — Sensitive Tool Gateways & MCP](./Sensitive-Tool-Gateways-and-MCP.md)** | HTTP/API Secret Proxy anti-SSRF, Git Remote Proxy, Read-Only DB Proxy, Whitelisted CLI Broker, Host Helper CLI (`cli/lkl.py`), integrasi 8 tool MCP di `locomo.agent`, dan Fail-Safe DLP Scrubber. |
| **[06 — Operations, Docker & DB Fallback](./Operations-Docker-and-DB-Fallback.md)** | Topologi Docker hardened non-root, *Conditional Database Auto-Fallback* (`locomo-pgvector-db` vs `locomo-keylocker-db`), isolasi PostgreSQL `keylocker_user`, Nginx vhost `locomo-keylocker.localhost`, backup, dan troubleshooting. |

## Ringkasan 12 Tabel Inti Database

Seluruh status dan ciphertext disimpan pada database terisolasi `locomo_keylocker`:
`vault_meta`, `vault_sections`, `vault_items`, `vault_files`, `agent_tokens`, `ssh_ca_keys`, `ssh_sessions`, `deployment_artifacts`, `deployment_jobs`, `ephemeral_leases`, `hitl_approvals`, dan `audit_logs` (+ `schema_migrations`).
