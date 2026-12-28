# VideoCrypt — Analisis Perbandingan AES-256 dan Triple DES untuk Keamanan File Video Berbasis GUI

**VideoCrypt** adalah aplikasi desktop berbasis Python 3.12 dan PySide6 untuk melakukan enkripsi, dekripsi, verifikasi integritas, serta pengujian performa komparatif algoritma **AES-256 (CBC)** dan **3-Key Triple DES (3TDEA CBC)** pada file video secara streaming berbasis chunk.

> **PERINGATAN KEAMANAN (NIST):**
> Triple DES (3DES/TDEA) sudah **tidak diperbolehkan oleh NIST untuk mengenkripsi informasi baru sejak 1 Januari 2024**. Implementasi Triple DES pada proyek ini **hanya digunakan sebagai algoritma pembanding historis dalam lingkungan eksperimen akademik**, bukan sebagai rekomendasi keamanan produksi. Untuk kebutuhan pengamanan data nyata, gunakan **AES-256**.

---

## Fitur Utama

- **Enkripsi & Dekripsi Video Streaming (Chunk 4 MiB):** Mendukung format `.mp4`, `.avi`, `.mkv`, `.mov`, dan `.wmv` berukuran besar tanpa memuat seluruh file ke RAM.
- **Kriptografi Kuat:**
  - **AES-256-CBC** (kunci 32 byte, IV acak 16 byte, PKCS7).
  - **3-Key Triple DES / 3TDEA-CBC** (kunci 24 byte dengan parity check, menolak 2-key & kunci degenerat, IV acak 8 byte, PKCS7, dan verifikasi batas historis NIST ≤ 2²⁰ blok 64-bit per key bundle).
  - **PBKDF2-HMAC-SHA256** dengan salt acak 32 byte dan default 310.000 iterasi.
  - **Domain Separation** per chunk (setiap chunk memiliki *encryption key* dan *MAC key* independen).
  - **Encrypt-then-MAC (HMAC-SHA256)** untuk melindungi metadata header dan setiap chunk.
- **Format Container Biner `.enc` Aman:** Encoding biner terstruktur menggunakan `struct` (tanpa `pickle`) dengan penulisan **temporary file + atomic rename**.
- **GUI Modern Dark Mode (PySide6):** 6 halaman (Dashboard, Encryption, Decryption, Benchmark, Comparison, History) dengan `QThread` worker agar antarmuka tidak freeze.
- **Benchmark Nyata & Grafik Matplotlib:** Mengukur waktu enkripsi, dekripsi, throughput (`MB/s`), CPU (`%`), RAM puncak (`MB`), dan verifikasi kesamaan biner SHA-256.
- **Database SQLite & Ekspor CSV:** Menyimpan riwayat aktivitas dan hasil pengujian (tanpa pernah menyimpan password maupun kunci) serta ekspor ke CSV via Pandas.

---

## Struktur Project

```text
VideoCrypt/
├── main.py                       # Entry point aplikasi GUI
├── config.py                     # Konfigurasi pusat & konstanta kriptografi
├── requirements.txt              # Dependensi Python
├── README.md                     # Panduan instalasi & penggunaan
├── core/
│   ├── __init__.py
│   ├── aes_encryption.py         # AES-256-CBC + PKCS7
│   ├── triple_des_encryption.py  # 3-Key 3TDEA-CBC + parity & batas NIST 2^20 blok
│   ├── key_manager.py            # PBKDF2-HMAC-SHA256 & domain separation per chunk
│   ├── integrity.py              # Encrypt-then-MAC (HMAC-SHA256) & SHA-256 file
│   ├── container_format.py       # Format container biner .enc (tanpa pickle)
│   ├── file_handler.py           # Streaming reader & AtomicFileWriter
│   ├── encryption_engine.py      # Engine enkripsi file streaming
│   ├── decryption_engine.py      # Engine dekripsi + verifikasi HMAC ketat
│   └── benchmark.py              # Engine benchmark nyata (perf_counter + psutil)
├── gui/
│   ├── __init__.py
│   ├── main_window.py            # Main window dark mode & sidebar navigasi
│   ├── dashboard.py              # Ringkasan sistem & peringatan NIST
│   ├── encryption_page.py        # Halaman enkripsi + QThread worker
│   ├── decryption_page.py        # Halaman dekripsi + verifikasi autentikasi
│   ├── benchmark_page.py         # Halaman benchmark komparatif
│   ├── comparison_page.py        # Grafik Matplotlib & tabel statistik
│   └── history_page.py           # Riwayat aktivitas & ekspor CSV
├── database/
│   ├── __init__.py
│   ├── models.py                 # Dataclass model tabel SQLite
│   └── database.py               # CRUD SQLite (encryption_history & benchmark_results)
├── utils/
│   ├── __init__.py
│   ├── file_validator.py         # Validasi ekstensi video & container .enc
│   ├── logger.py                 # Logging aplikasi aman (tanpa password/key)
│   └── export.py                 # Ekspor CSV via Pandas
├── tests/
│   ├── __init__.py
│   ├── test_aes.py
│   ├── test_triple_des.py
│   ├── test_integrity.py
│   ├── test_container.py
│   ├── test_encryption.py
│   ├── test_decryption.py
│   └── test_benchmark.py
├── assets/
├── input/
├── output/
├── database_files/
└── reports/
```

---

## Panduan Instalasi Lengkap (Windows + Visual Studio Code)

### 1. Instalasi Python 3.12
1. Unduh installer **Python 3.12 (Windows installer 64-bit)** dari situs resmi [https://www.python.org/downloads/](https://www.python.org/downloads/).
2. Saat menjalankan installer, **WAJIB centang** opsi **"Add python.exe to PATH"** di bagian bawah jendela installer, lalu klik **Install Now**.
3. Verifikasi instalasi di PowerShell:
   ```powershell
   python --version
   ```
   Hasil yang diharapkan: `Python 3.12.x`.

> **Catatan:** Jika di komputer kamu sudah tersedia `.venv` (Python 3.12.16) di dalam folder `VideoCrypt\.venv`, kamu bisa langsung melompat ke langkah 5 (aktivasi virtual environment).

### 2. Instalasi Visual Studio Code
1. Unduh dan instal **Visual Studio Code** dari [https://code.visualstudio.com/](https://code.visualstudio.com/).
2. Buka VS Code, buka tab **Extensions** (`Ctrl + Shift + X`), lalu instal ekstensi resmi **Python** (oleh Microsoft).

### 3. Membuka Folder Project di VS Code
1. Buka VS Code → klik **File → Open Folder...**
2. Pilih folder `d:\hlmi\tugas\VideoCrypt`.
3. Buka terminal bawaan VS Code dengan shortcut ``Ctrl + ` `` (pastikan shell adalah **PowerShell**).

### 4. Membuat Virtual Environment (Jika Belum Ada `.venv`)
```powershell
cd d:\hlmi\tugas\VideoCrypt
python -m venv .venv
```

### 5. Mengaktifkan Virtual Environment di PowerShell
```powershell
.\.venv\Scripts\Activate.ps1
```
Jika berhasil, awal baris terminal akan berubah menjadi `(.venv) PS D:\hlmi\tugas\VideoCrypt>`.

### 6. Menginstal Requirements
```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 7. Menjalankan Aplikasi Desktop VideoCrypt
```powershell
python main.py
```

### 8. Menjalankan Pengujian (Unit Test & Integration Test)
```powershell
pytest -v
```
Semua test (AES-256, 3-Key Triple DES, PBKDF2 & HMAC, Container `.enc`, Enkripsi, Dekripsi, Benchmark, SQLite, CSV, dan GUI offscreen) harus berstatus **PASSED**.

---

## Packaging Aplikasi Menjadi Executable (`.exe`) dengan PyInstaller

Untuk membungkus VideoCrypt menjadi aplikasi `.exe` mandiri di Windows:

### 1. Instal PyInstaller di dalam `.venv`
```powershell
pip install pyinstaller
```

### 2. Build Aplikasi `.exe`
Jalankan perintah berikut dari root folder `VideoCrypt`:

```powershell
pyinstaller --noconfirm --clean --windowed --name VideoCrypt --hidden-import=PySide6.QtSvg --collect-submodules=matplotlib.backends --exclude-module=PySide6.QtWebEngineCore --exclude-module=PySide6.QtWebEngineWidgets --exclude-module=PySide6.QtWebEngineQuick --exclude-module=PySide6.QtPdf --exclude-module=PySide6.QtMultimedia main.py
```

- Gunakan mode folder (`--onedir`, default perintah di atas) karena jauh lebih cepat saat start-up dibanding `--onefile` untuk aplikasi PySide6 + Matplotlib + Pandas.
- Hasil build berada di folder: `dist\VideoCrypt\VideoCrypt.exe`.
- Jika tetap ingin satu file tunggal (start-up sedikit lebih lambat), tambahkan flag `--onefile`:
  ```powershell
  pyinstaller --noconfirm --clean --windowed --onefile --name VideoCrypt --collect-submodules=matplotlib.backends main.py
  ```

### 3. Pengujian Hasil `.exe`
Jalankan `dist\VideoCrypt\VideoCrypt.exe` (klik dua kali atau lewat PowerShell). Direktori `output/`, `database_files/`, dan `reports/` akan otomatis dibuat di samping file `.exe` tersebut.

---

## Mengatasi Error Umum

1. **`.\.venv\Scripts\Activate.ps1 cannot be loaded because running scripts is disabled`**
   - Jalankan perintah berikut satu kali di PowerShell untuk mengizinkan script lokal pada akun kamu:
     ```powershell
     Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
     ```
   - Lalu ulangi `.\.venv\Scripts\Activate.ps1`.

2. **`python : The term 'python' is not recognized`** atau membuka Microsoft Store
   - Pastikan kamu sudah mengaktifkan `.venv` (`.\.venv\Scripts\Activate.ps1`), atau panggil langsung `.\.venv\Scripts\python.exe main.py`.
   - Jika menginstal Python global, pastikan *Add python.exe to PATH* dicentang dan matikan *App execution aliases* untuk `python.exe` di Settings Windows.

3. **`ModuleNotFoundError: No module named 'PySide6'` atau `'Crypto'`**
   - Artinya VS Code memakai interpreter global, bukan `.venv`.
   - Tekan `Ctrl + Shift + P` di VS Code → ketik **Python: Select Interpreter** → pilih `.\.venv\Scripts\python.exe`.

4. **Autentikasi HMAC Gagal saat Dekripsi**
   - Penyebab: password yang dimasukkan salah, atau file `.enc` mengalami kerusakan/modifikasi walau hanya 1 bit.
   - Sesuai desain keamanan Encrypt-then-MAC, aplikasi sengaja menghentikan dekripsi dan tidak membuat file video hasil.
