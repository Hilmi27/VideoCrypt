# Panduan Lengkap Implementasi VideoCrypt (Tahap 1 s.d. Tahap 15)

**Judul Tugas Akhir:**  
*Analisis Perbandingan AES-256 dan Triple DES untuk Keamanan File Video Berbasis GUI*

> **Peringatan Keamanan (NIST):**  
> Triple DES (3DES/TDEA) sudah tidak diperbolehkan oleh NIST untuk mengenkripsi informasi baru sejak **1 Januari 2024**. Implementasi Triple DES di proyek ini **hanya** digunakan sebagai algoritma pembanding historis dalam eksperimen akademik, bukan rekomendasi keamanan produksi.

---

## Ringkasan 15 Tahap Pembangunan

| Tahap | Fokus Pekerjaan | File Utama | Status |
|---|---|---|---|
| **Tahap 1** | Analisis kebutuhan & struktur project | `config.py`, `requirements.txt`, package `__init__.py` | Selesai |
| **Tahap 2** | Persiapan environment Python 3.12 | `.venv/` (Python 3.12.16 + 26 paket) | Selesai |
| **Tahap 3** | Implementasi AES-256-CBC + PKCS7 | `core/aes_encryption.py` | Selesai |
| **Tahap 4** | Implementasi 3-Key Triple DES (3TDEA) + NIST 2²⁰ limit | `core/triple_des_encryption.py` | Selesai |
| **Tahap 5** | Key Management (PBKDF2 + Domain Separation) & HMAC-SHA256 | `core/key_manager.py`, `core/integrity.py` | Selesai |
| **Tahap 6** | Format container biner `.enc` & atomic file handler | `core/container_format.py`, `core/file_handler.py` | Selesai |
| **Tahap 7** | Engine enkripsi & dekripsi file streaming (chunk 4 MiB) | `core/encryption_engine.py`, `core/decryption_engine.py` | Selesai |
| **Tahap 8** | GUI Desktop PySide6 Dark Mode + QThread worker | `main.py`, `gui/main_window.py`, `gui/dashboard.py`, `gui/encryption_page.py`, `gui/decryption_page.py` | Selesai |
| **Tahap 9** | Database SQLite, validator, logger, & ekspor CSV | `database/models.py`, `database/database.py`, `utils/file_validator.py`, `utils/logger.py`, `utils/export.py`, `gui/history_page.py` | Selesai |
| **Tahap 10** | Engine & halaman Benchmark nyata (`perf_counter` + `psutil`) | `core/benchmark.py`, `gui/benchmark_page.py` | Selesai |
| **Tahap 11** | Grafik perbandingan Matplotlib & tabel statistik | `gui/comparison_page.py` | Selesai |
| **Tahap 12** | Unit testing & integration testing (`pytest`) | `tests/test_*.py` (7 file, 31 test) | Selesai (`31 passed`) |
| **Tahap 13** | Verifikasi & perbaikan bug lintas modul | Verifikasi rootdir `pytest`, path traversal, atomic cleanup | Selesai |
| **Tahap 14** | Dokumentasi instalasi & dokumentasi akademik 6 bab | `README.md`, `reports/dokumentasi_akademik_6_bab.md` | Selesai |
| **Tahap 15** | Packaging aplikasi menjadi `.exe` dengan PyInstaller | `VideoCrypt.spec`, `dist/VideoCrypt/VideoCrypt.exe` | Selesai |

---

## Penjelasan Detail Setiap Tahap

### Tahap 1: Analisis Kebutuhan dan Struktur Project
- **Tujuan:** Memisahkan arsitektur ke 4 layer (`core/`, `gui/`, `database/`, `utils/`) serta memusatkan seluruh konstanta di `config.py`.
- **File:** `config.py`, `requirements.txt`, `core/__init__.py`, `gui/__init__.py`, `database/__init__.py`, `utils/__init__.py`, `tests/__init__.py`.
- **Alasan file tambahan `__init__.py`:** Memastikan Python, `pytest`, dan `PyInstaller` mengenali tiap folder sebagai package resmi.
- **Detail lengkap:** Lihat `reports/tahap_01_analisis_dan_struktur.md`.

---

### Tahap 2: Persiapan Environment Python 3.12
- **Tujuan:** Menyiapkan virtual environment `.venv` terisolasi agar dependensi tidak bentrok dengan sistem global.
- **Perintah PowerShell (Windows + VS Code):**
  ```powershell
  cd d:\hlmi\tugas\VideoCrypt
  python -m venv .venv
  .\.venv\Scripts\Activate.ps1
  pip install -r requirements.txt
  ```
- **Pengujian:**
  ```powershell
  python --version
  python -c "import PySide6, Crypto, matplotlib, pandas, psutil, pytest; print('SEMUA LIBRARY SIAP')"
  ```
- **Error umum & solusi:**
  - *ExecutionPolicy error di PowerShell:* jalankan `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`.
  - *VS Code tidak memakai `.venv`:* tekan `Ctrl+Shift+P` → `Python: Select Interpreter` → pilih `.\.venv\Scripts\python.exe`.

---

### Tahap 3: Implementasi AES-256 (`core/aes_encryption.py`)
- **Tujuan:** Enkripsi dan dekripsi blok/chunk biner menggunakan AES-256 mode CBC dengan PKCS7 padding dan IV acak 16 byte.
- **Fungsi utama:** `generate_aes_iv()`, `validate_aes_key()`, `validate_aes_iv()`, `encrypt_aes_cbc()`, `decrypt_aes_cbc()`.
- **Pengujian:**
  ```powershell
  pytest tests/test_aes.py -v
  ```
- **Hasil yang diharapkan:** 4 test `PASSED` (round-trip berbagai ukuran termasuk 0 byte dan 4 MiB, IV acak unik, penolakan kunci != 32 byte & IV != 16 byte).

---

### Tahap 4: Implementasi 3-Key Triple DES (`core/triple_des_encryption.py`)
- **Tujuan:** Mengimplementasikan 3-Key 3TDEA mode CBC (24 byte, IV 8 byte, PKCS7) khusus sebagai pembanding historis akademik.
- **Proteksi yang ditegakkan:**
  - Parity adjustment otomatis via `DES3.adjust_key_parity()`.
  - Menolak 2-Key 3DES (`K1 == K3` atau kunci 16 byte), kunci degenerat (`K1 == K2` atau `K2 == K3`), dan DES *weak keys*.
  - Fungsi `verify_tdes_block_limit()` menolak ciphertext yang melebihi batas historis NIST **2²⁰ (1.048.576) blok 64-bit** per key bundle.
- **Pengujian:**
  ```powershell
  pytest tests/test_triple_des.py -v
  ```
- **Hasil yang diharapkan:** 4 test `PASSED`.

---

### Tahap 5: Key Management & Integritas (`core/key_manager.py`, `core/integrity.py`)
- **Tujuan:** Derivasi master key yang aman dari password serta mekanisme autentikasi Encrypt-then-MAC (HMAC-SHA256).
- **Mekanisme:**
  - `derive_master_key()` memakai **PBKDF2-HMAC-SHA256** (salt acak 32 byte, default 310.000 iterasi).
  - `derive_header_mac_key()` dan `derive_chunk_keys()` menerapkan **domain separation** berbasis HMAC-SHA256 sehingga setiap chunk mendapat *encryption key* dan *MAC key* independen.
  - `verify_header_mac()` dan `verify_chunk_mac()` memakai `hmac.compare_digest()` (*constant-time*) dan mengikat `header_mac`, `algorithm`, `chunk_index`, `total_chunks`, `iv`, dan `ciphertext`.
- **Pengujian:**
  ```powershell
  pytest tests/test_integrity.py -v
  ```
- **Hasil yang diharapkan:** 3 test `PASSED`.

---

### Tahap 6: Format Container `.enc` & Atomic File Handler (`core/container_format.py`, `core/file_handler.py`)
- **Tujuan:** Menyimpan metadata terstruktur secara aman (tanpa `pickle`) dan menjamin penulisan file atomik.
- **Fitur utama:**
  - Header biner `struct` dengan magic `VCRY`, version `1`, algoritma, salt, iterasi PBKDF2, ukuran asli, chunk size, jumlah chunk, nama file asli (tersanitasi anti path-traversal), ekstensi asli, dan `header_mac` 32 byte.
  - Tiap chunk menyimpan `chunk_index`, panjang IV, panjang ciphertext, IV, `hmac_tag` 32 byte, dan ciphertext.
  - `AtomicFileWriter` menulis ke file temporer di folder tujuan lalu melakukan `os.replace()` hanya jika seluruh proses sukses; jika gagal/batal, temp file otomatis dihapus.
- **Pengujian:**
  ```powershell
  pytest tests/test_container.py -v
  ```
- **Hasil yang diharapkan:** 3 test `PASSED`.

---

### Tahap 7: Engine Enkripsi & Dekripsi File Streaming (`core/encryption_engine.py`, `core/decryption_engine.py`)
- **Tujuan:** Memproses file video berukuran besar secara streaming per chunk 4 MiB tanpa memuat seluruh file ke RAM.
- **Alur keamanan:**
  - Enkripsi memvalidasi ekstensi video (`.mp4`, `.avi`, `.mkv`, `.mov`, `.wmv`), menolak menimpa file tanpa persetujuan, dan mencatat waktu KDF, enkripsi, HMAC, dan total secara terpisah via `time.perf_counter()`.
  - Dekripsi memverifikasi HMAC header terlebih dahulu, lalu memverifikasi HMAC setiap chunk **sebelum** mendekripsi (Encrypt-then-MAC), memastikan tidak ada *trailing bytes*, dan menghapus temp file bila ada 1 bit saja yang dimodifikasi atau password salah.
- **Pengujian:**
  ```powershell
  pytest tests/test_encryption.py tests/test_decryption.py -v
  ```
- **Hasil yang diharapkan:** 14 test `PASSED` (termasuk file multi-chunk > 9 MiB, file kosong, modifikasi chunk ke-2 tanpa plaintext parsial, overwrite protection, dan cancellation).

---

### Tahap 8: GUI Desktop PySide6 Dark Mode (`main.py`, `gui/*`)
- **Tujuan:** Menyediakan antarmuka desktop modern dark mode dengan sidebar kiri dan 6 halaman aktif yang tidak freeze saat proses berat berjalan.
- **Halaman:**
  1. `gui/dashboard.py` — Statistik enkripsi/dekripsi, info algoritma, ringkasan benchmark terakhir, dan peringatan NIST.
  2. `gui/encryption_page.py` — Pilih video, info file, pilih AES-256/3DES, password + konfirmasi, `EncryptionWorker(QThread)`, progress bar aktual, tombol batalkan.
  3. `gui/decryption_page.py` — Pilih `.enc`, tampilkan metadata header otomatis, input password, `DecryptionWorker(QThread)`, status autentikasi HMAC.
  4. `gui/benchmark_page.py` — Pilih ukuran 10/50/100/250/500 MB atau file video sendiri, jumlah pengulangan, `BenchmarkWorker(QThread)`, tabel hasil live.
  5. `gui/comparison_page.py` — Grafik Matplotlib perbandingan AES vs 3DES + tabel statistik + simpan PNG + ekspor CSV.
  6. `gui/history_page.py` — Riwayat aktivitas dari SQLite, pencarian/filter, ekspor CSV.
- **Menjalankan GUI:**
  ```powershell
  python main.py
  ```

---

### Tahap 9: Database SQLite, Validasi, Logging, & Ekspor CSV (`database/*`, `utils/*`)
- **Tujuan:** Menyimpan riwayat proses (`encryption_history`) dan hasil eksperimen (`benchmark_results`) secara persisten tanpa menyimpan password/key, serta ekspor CSV via Pandas.
- **Lokasi database:** `VideoCrypt/database_files/videocrypt.db`.
- **Lokasi log:** `VideoCrypt/reports/videocrypt.log`.

---

### Tahap 10 & Tahap 11: Benchmark Nyata & Grafik Perbandingan (`core/benchmark.py`, `gui/benchmark_page.py`, `gui/comparison_page.py`)
- **Tujuan:** Menjalankan eksperimen komparatif nyata menggunakan file input yang sama untuk AES-256 dan 3-Key Triple DES, lalu memvisualisasikan hasilnya.
- **Metrik yang diukur nyata:** Waktu enkripsi, waktu dekripsi, throughput (`MB/s`), CPU (`%`), peak RAM (`MB`), ukuran `.enc`, status HMAC, dan kesamaan SHA-256 file asli vs dekripsi.
- **Grafik Matplotlib yang tersedia:** Waktu Enkripsi, Waktu Dekripsi, Throughput, Penggunaan CPU, Penggunaan RAM, dan Ringkasan 5 Grafik sekaligus (bisa disimpan sebagai PNG beresolusi 200 DPI untuk BAB V laporan).

---

### Tahap 12 & Tahap 13: Unit Testing, Integration Testing, & Perbaikan Bug (`tests/*`)
- **Perintah verifikasi menyeluruh:**
  ```powershell
  cd d:\hlmi\tugas\VideoCrypt
  .\.venv\Scripts\pytest.exe -v
  ```
- **Hasil aktual:** `31 passed` mencakup AES-256, 3-Key 3DES, PBKDF2 & domain separation, HMAC-SHA256, format container `.enc`, enkripsi/dekripsi multi-chunk, pembatalan, pencegahan overwrite, benchmark nyata, SQLite, ekspor CSV Pandas, dan inisialisasi offscreen 6 halaman GUI PySide6.

---

### Tahap 14: Dokumentasi Proyek & Akademik 6 Bab
- Panduan instalasi Windows + VS Code + troubleshooting: `README.md`.
- Dokumentasi laporan tugas akhir BAB I s.d. BAB VI lengkap dengan diagram Mermaid, rumus matematika, skema database, dan template tabel hasil BAB V: `reports/dokumentasi_akademik_6_bab.md`.

---

### Tahap 15: Packaging Aplikasi Menjadi Executable (`.exe`) dengan PyInstaller
- **Tujuan:** Membungkus aplikasi agar dapat dijalankan di Windows tanpa membuka terminal atau menginstal Python secara terpisah.
- **Perintah Build:**
  ```powershell
  cd d:\hlmi\tugas\VideoCrypt
  .\.venv\Scripts\pyinstaller.exe --noconfirm --clean --windowed --name VideoCrypt --hidden-import=PySide6.QtSvg --collect-submodules=matplotlib.backends --exclude-module=PySide6.QtWebEngineCore --exclude-module=PySide6.QtWebEngineWidgets --exclude-module=PySide6.QtWebEngineQuick --exclude-module=PySide6.QtPdf --exclude-module=PySide6.QtMultimedia main.py
  ```
- **Lokasi Executable Hasil Build:** `VideoCrypt\dist\VideoCrypt\VideoCrypt.exe`.
- **Cara Menjalankan Hasil Build:** Klik dua kali `dist\VideoCrypt\VideoCrypt.exe` atau jalankan di PowerShell:
  ```powershell
  .\dist\VideoCrypt\VideoCrypt.exe
  ```
- **Error umum saat packaging:**
  - *Windows Defender / antivirus memindai `.exe` baru:* hal wajar pada executable hasil build lokal; izinkan folder `dist\VideoCrypt`.
  - *Modul tidak ditemukan di `.exe`:* tambahkan `--hidden-import=<nama_modul>` lalu build ulang dengan `--clean`.
