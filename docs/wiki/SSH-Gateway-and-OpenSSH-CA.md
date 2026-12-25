# 03 — SSH Gateway & OpenSSH CA

`locomo.keylocker` menyediakan dua pola akses SSH agar agen AI dapat bekerja secara produktif pada **cPanel SSH** maupun **VPS Ubuntu** tanpa pernah memegang SSH Private Key permanen.

---

## 1. Pola 1 — Scoped SSH Session Broker (cPanel SSH & VPS Ubuntu)

Pada Pola 1, agen AI **tidak membuka koneksi SSH sendiri** — agen hanya memegang `session_id` berbatas waktu, sedangkan **`locomo.keylocker`** membuka koneksi SSH menggunakan `paramiko` dengan kunci privat yang didekripsi di RAM.

```mermaid
sequenceDiagram
    participant Agent as AI Agent / CLI `lkl ssh`
    participant KL as locomo.keylocker (Policy + Paramiko + Scrubber)
    participant Owner as Developer (Web UI Live HITL)
    participant Srv as cPanel SSH / VPS Ubuntu

    Agent->>KL: POST /v1/ssh/sessions/request (target_handle, profile, ttl)
    alt environment == prod atau free_dev
        KL->>Owner: WebSocket Push HITL Approval Request
        Owner->>KL: Klik Setujui (status -> ACTIVE)
    end
    Agent->>KL: POST /v1/ssh/exec (session_id, command)
    KL->>KL: Evaluasi Hard Denylist + Policy Profile
    KL->>Srv: SSH Exec (Private Key di RAM)
    Srv-->>KL: stdout / stderr mentah
    KL->>KL: Output Scrubber (plaintext, Base64, Hex, URL, rev)
    KL-->>Agent: Output bersih + exit_code + audit_seq_id
```

### 3 Policy Profiles & Hard Denylist (`core/policy.py`)
1. **`Hard Denylist` (Aktif di SEMUA profil, termasuk `free_dev`):**
   - Memblokir mutlak: `rm -rf /`, `rm -rf ~`, `mkfs`, `dd of=/dev/...`, fork bomb, `shutdown`/`reboot`, `iptables -F`, `cat/grep .env`, `cat /etc/shadow`, `cat id_ed25519`/`*.pem`, `printenv`, `/proc/*/environ`, `DROP DATABASE`/`TABLE`, `TRUNCATE TABLE`.
2. **`readonly_diag`:** Hanya perintah baca/diagnostik (`ls`, `df`, `du`, `ps`, `docker ps/logs`, `systemctl status`, `nginx -t`, `git status/log`, `tail`/`head`). Memblokir redirect `>` dan subshell `$(...)`.
3. **`guarded_prod`:** `readonly_diag` + operasi deploy aman (`php artisan`, `ea-php*`, `composer`, `git pull`, `tar`, `unzip`, `systemctl reload`, `uapi`, `mysqldump`, `pg_dump`, `docker compose up/restart`).
4. **`free_dev`:** Kebebasan penuh untuk eksperimen/kerja cepat selama jendela sesi, tetap dibatasi *Hard Denylist*, *Output Scrubber*, *Audit Log*, dan **1-Click Kill Switch** (`POST /api/ui/ssh-sessions/{id}/revoke`).

---

## 2. Pola 2 — OpenSSH CA Ephemeral Certificate (Khusus VPS Ubuntu)

Untuk VPS Ubuntu dengan akses `sudo`/`root`, `locomo.keylocker` bertindak sebagai **OpenSSH Certificate Authority** (`backend/app/core/ssh_ca.py`):

1. Buka tab **Token & SSH** di Web UI → klik **Inisialisasi OpenSSH CA** (menghasilkan keypair CA Ed25519; kunci privat dienkripsi oleh VRK di tabel `ssh_ca_keys`).
2. Pasang 1 baris di VPS Ubuntu (cukup sekali):
   ```bash
   # Simpan CA Public Key dari Web UI ke /etc/ssh/locomo_ca.pub
   echo 'ssh-ed25519 AAAA... locomo-keylocker:locomo-vps-ca' | sudo tee /etc/ssh/locomo_ca.pub
   echo 'TrustedUserCAKeys /etc/ssh/locomo_ca.pub' | sudo tee /etc/ssh/sshd_config.d/99-locomo-ca.conf
   sudo sshd -t && sudo systemctl reload ssh
   ```
3. Buat user non-root terbatas & `sudoers` granular di VPS Ubuntu:
   ```bash
   sudo adduser --disabled-password --gecos "" locomo-agent
   sudo chown -R locomo-agent:locomo-agent /var/www/proyek-anda
   # Izin sudo terbatas hanya reload service (tanpa sudo su / sudo rm)
   echo 'locomo-agent ALL=(root) NOPASSWD: /usr/bin/systemctl reload nginx, /usr/bin/systemctl restart php8.3-fpm' \
     | sudo tee /etc/sudoers.d/locomo-agent
   sudo chmod 0440 /etc/sudoers.d/locomo-agent
   ```
4. Saat agen meminta sertifikat (`POST /v1/ssh/certificates/issue` atau `lkl cert`), KeyLocker menerbitkan keypair Ed25519 sementara + sertifikat bertanda tangan `ssh-keygen -s` (`-V -1m:+<ttl>s`, `-O clear -O permit-pty` — mematikan *port-forwarding* & *agent-forwarding*). Begitu TTL habis, **server VPS Ubuntu sendiri yang otomatis menolak koneksi**.
