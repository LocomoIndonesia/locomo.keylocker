# 04 — Zero-Mount Sealed Artifact Deployer & TTL Reaper

## 1. Mengapa Zero-Mount Sealed Artifact Push?

Alih-alih me-mount direktori proyek WSL/Windows ke dalam Docker container:
- **Zero Konfigurasi Proyek Baru:** Tidak perlu edit `docker-compose.yml` atau restart container saat menambah proyek di WSL atau Windows.
- **Multi-Agent Paralel Tanpa Konflik:** Agen A (`locomo.id`) dan Agen B (`mande`) dapat mengirim paket `.tar.gz`/`.zip` secara bersamaan; masing-masing mendapat `artifact_id` dan `job_id` terisolasi dengan kepemilikan token ketat (Agent B diblokir `HTTP 403` jika mencoba men-deploy `artifact_id` milik Agent A).
- **Isolasi 2 Arah:** Agen tidak melihat kredensial di KeyLocker, dan KeyLocker tidak bisa melihat 1 file pun di filesystem host kecuali paket yang diserahkan.

---

## 2. Artifact Inspection Gate ("Bea Cukai Paket")

Sebelum arsip disimpan ke staging `tmpfs` (`POST /v1/deployments/artifacts`), `domains/deploy/inspector.py` memverifikasi setiap entri di memori:

- **Anti Zip-Slip:** Menolak path absolut (`/etc/...`), traversal (`..`), backslash Windows (`\`), dan huruf drive (`C:`).
- **Anti Symlink / Device Escape:** Menolak symlink (termasuk symlink mode `0120000` di dalam ZIP), hardlink, FIFO, dan device node.
- **Anti Zip/Tar Bomb:** Batas maksimal 5.000 entri dan 150 MiB ukuran tak terkompresi (ukuran upload maks 25 MB).
- **Auto-Reject Local Secrets:** Menolak otomatis `.git/`, `.env`, `.env.production`, `.env.local`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `*.p12`, dan `api-model-ai.key.txt`. File template seperti `.env.example` tetap diizinkan.

---

## 3. Empat Strategi Deploy + Injeksi `.env` Prod RAM-Only

Diimplementasikan di `domains/deploy/strategies.py`:

| Strategi | Target Ideal | Cara Kerja |
| :--- | :--- | :--- |
| **`remote_ssh_extract`** *(Default)* | **cPanel SSH & VPS Ubuntu** | Upload 1 file `.tar.gz`/`.zip` via SFTP → ekstrak di server via SSH → langsung hapus arsip → stream `.env` prod dari Vault lewat SFTP (`chmod 600`) → jalankan `post_deploy_commands` (tervalidasi `guarded_prod`). |
| **`atomic_ssh`** | **VPS Ubuntu Zero-Downtime** | Ekstrak ke `<dir>/releases/<YYYYMMDD_HHMMSS>_<id>` → injeksi `.env` prod → jalankan post-deploy → switch symlink `ln -sfn` ke `<dir>/current`. Rollback cukup 1 detik. |
| **`remote_panel_extract`** | **Shared Hosting cPanel UAPI tanpa SSH** | Upload 1 `.zip` via FTP/FTPS → panggil cPanel UAPI `Fileman/extract_files` → hapus `.zip` → stream `.env` prod via FTP. |
| **`stream_direct_ftp`** | **Fallback Pure FTP** | Membaca setiap anggota langsung dari `.zip`/`.tar.gz` di RAM dan men-stream ke `ftp.storbinary()` (**nol ekstraksi ke folder temp disk!**) + stream `.env` prod dari `BytesIO`. |

Seluruh deployment ke target `environment == prod` otomatis masuk antrean **HITL Approval** (menampilkan ringkasan `project_code`, `sha256`, `file_count`, `size_bytes`, `strategy`, dan daftar `inject_secret_refs`). Begitu pemilik klik **Setujui**, job langsung dieksekusi dan arsip staging di `tmpfs` langsung dimusnahkan.

---

## 4. Ephemeral `tmpfs` File Leases & Independent TTL Reaper

Untuk skrip lokal khusus yang tetap membutuhkan path file fisik sementara (`POST /v1/leases/file`, hanya non-prod secara default):
1. File ditulis **eksklusif ke RAM-only `tmpfs`** (`/run/keylocker/leases/<lease_id>/<filename>`, direktori `0700`, file `0400`, mount `noexec,nosuid,nodev`).
2. **Dual-Defense Cleanup:**
   - Agen memanggil `POST /v1/leases/{id}/revoke` segera setelah selesai, **DAN**
   - **Independent TTL Reaper Daemon** (`domains/leases/reaper.py`, berjalan tiap 10 detik) secara otomatis melakukan *zero-fill* (menimpa seluruh byte dengan `0x00`) lalu `unlink` & `rmtree` untuk setiap lease atau staging artifact yang sudah melewati `expires_at` — **100% crash-safe** walau agen AI mati mendadak.
