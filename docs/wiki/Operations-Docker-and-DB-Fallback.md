# 06 — Operations, Docker Hardening & Conditional DB Auto-Fallback

## 1. Conditional Database Auto-Fallback (`scripts/start.sh`)

`locomo.keylocker` dirancang agar hemat sumber daya saat berjalan berdampingan dengan `locomo.agent`, namun tetap 100% portabel bila dijalankan mandiri di mesin baru:

1. **`scripts/start.sh`** memeriksa apakah container **`locomo-pgvector-db`** sedang berjalan.
2. **Mode Shared Container / Isolated DB (jika `locomo-pgvector-db` ditemukan):**
   - Menjalankan `scripts/init-shared-db.sh` untuk membuat role non-superuser **`keylocker_user`** dengan password acak kriptografis (tersimpan di `.env` lokal `chmod 600`, di-ignore Git) dan database khusus **`locomo_keylocker`**.
   - **Isolasi Keras PostgreSQL:** Mencabut hak `CONNECT` dari `PUBLIC` dan dari `keylocker_user` pada seluruh database lain (`locomo_memory`, `locomo_memory_dev`, `postgres`). Hasil uji verifikasi: `keylocker_user` mendapat `FATAL: permission denied for database "locomo_memory"`.
   - Menjalankan `docker compose -f docker-compose.yml up -d --build`.
3. **Mode Standalone Fallback (jika `locomo-pgvector-db` TIDAK ditemukan):**
   - Otomatis menjalankan `docker compose -f docker-compose.yml -f docker-compose.standalone.yml up -d --build` yang membuat container PostgreSQL baru **`locomo-keylocker-db`** (`postgres:15-alpine`) beserta volume persistennya sendiri.

---

## 2. Hardening Container (`docker-compose.yml` & `backend/Dockerfile`)

- **Localhost Exclusive Bind:** `127.0.0.1:8250:8250` (tidak pernah diekspos ke `0.0.0.0`).
- **Unprivileged Non-Root Runtime:** Berjalan sebagai `uid=10001(keylocker) gid=10001(keylocker)`.
- **Minimal Kernel Surface:** `cap_drop: [ALL]` dan `security_opt: [no-new-privileges:true]`.
- **RAM-Only `tmpfs`:** `/run/keylocker` berukuran 128 MB (`rw,noexec,nosuid,nodev,uid=10001,gid=10001,mode=0700`).
- **Zero Host Project Mounts:** Hanya memiliki 1 Docker named volume (`keylocker_blobs`) untuk blob file terenkripsi chunked.

---

## 3. Reverse Proxy Nginx Lokal (`http://locomo-keylocker.localhost`)

Contoh konfigurasi vhost Nginx (`locomo-keylocker.conf`) menggunakan Docker embedded DNS `resolver 127.0.0.11` agar Nginx tetap sehat meski `locomo-keylocker` dihentikan:

```nginx
server {
    listen 80;
    server_name locomo-keylocker.localhost;

    client_max_body_size 30M;
    resolver 127.0.0.11 valid=30s ipv6=off;

    location / {
        set $keylocker_upstream http://locomo-keylocker:8250;
        proxy_pass $keylocker_upstream;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 120s;
        proxy_buffering off;
    }
}
```

---

## 4. Backup & Pemulihan (Zero-Knowledge Safe)

Karena seluruh isi rahasia di database dan blob terenkripsi `AES-256-GCM`:
- **Database dump:** `docker exec locomo-pgvector-db pg_dump -U locomo -Fc locomo_keylocker > keylocker_db.dump`
- **Blob terenkripsi:** backup Docker volume `locomo-keylocker_keylocker_blobs`.
- Tanpa **Master Passphrase** Anda, file backup database + blob tetap 100% berupa ciphertext yang tidak dapat dibaca. **Simpan Master Passphrase Anda di tempat aman (offline/password manager cadangan) — tidak ada fitur "Forgot Password" pada sistem Zero-Knowledge.**
