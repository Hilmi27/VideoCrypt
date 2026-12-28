# Tahap 1: Analisis Kebutuhan dan Struktur Project — VideoCrypt

> **Judul Penelitian:** Analisis Perbandingan AES-256 dan Triple DES untuk Keamanan File Video Berbasis GUI  
> **Nama Aplikasi:** VideoCrypt

---

## 1. Tujuan Tahap

Tahap ini bertujuan untuk:
1. Memastikan seluruh kebutuhan fungsional, kriptografi, keamanan, dan pengujian terpetakan ke dalam arsitektur yang bersih (*separation of concerns*).
2. Membangun kerangka direktori project `VideoCrypt/`.
3. Membuat file konfigurasi pusat (`config.py`) dan daftar dependensi (`requirements.txt`) agar tahap-tahap berikutnya (AES-256, 3DES, PBKDF2, HMAC, container `.enc`, GUI, SQLite, benchmark) memakai konstanta yang seragam.

---

## 2. Analisis Kebutuhan & Arsitektur Sistem

Agar kode mudah dipahami, diuji, dan dijelaskan di BAB IV laporan tugas akhir, aplikasi dibagi menjadi **4 lapisan (*layers*)** utama:

### 1. Core Layer (`core/`)
Logika kriptografi murni, tidak bergantung pada GUI:
- **AES-256-CBC** (`aes_encryption.py`): kunci 32 byte (256-bit), IV acak 16 byte, blok 16 byte, padding PKCS7.
- **Triple DES / 3-Key 3TDEA-CBC** (`triple_des_encryption.py`): kunci 24 byte dengan *parity check* & pencegahan kunci degenerat (bukan 2-key 3DES), IV acak 8 byte, blok 8 byte, padding PKCS7.
  > **Peringatan Keamanan (NIST):** Triple DES (3DES/TDEA) sudah tidak diperbolehkan oleh NIST untuk mengenkripsi informasi baru sejak **1 Januari 2024**. Implementasi 3DES di aplikasi ini **hanya** digunakan sebagai algoritma pembanding historis untuk eksperimen akademik, **bukan** rekomendasi keamanan produksi.
- **Key Management & Integritas** (`key_manager.py`, `integrity.py`):
  - *Master key* 32 byte diturunkan dari password + salt acak 32 byte via **PBKDF2-HMAC-SHA256** (default 310.000 iterasi, dapat dikonfigurasi).
  - Setiap chunk mendapatkan *encryption key* dan *MAC key* sendiri yang diturunkan dari *master key* dengan **domain separation** (melibatkan identitas algoritma, indeks chunk, dan tujuan kunci: enkripsi vs MAC).
  - Skema **Encrypt-then-MAC (HMAC-SHA256)**: autentikasi header metadata dan setiap chunk dilakukan **sebelum** dekripsi. Jika gagal, proses langsung dihentikan.
- **Chunk Processing & Container `.enc`** (`container_format.py`, `file_handler.py`, `encryption_engine.py`, `decryption_engine.py`):
  - File video diproses secara *streaming* per **4 MiB (4.194.304 byte)** sehingga video 500 MB tidak memuat seluruh isi ke RAM.
  - **Verifikasi batas historis NIST 3DES:** 1 chunk 4 MiB + maksimal 8 byte padding PKCS7 = 4.194.312 byte = **524.289 blok 64-bit**. Karena tiap chunk menggunakan *key bundle* turunan sendiri dan `524.289 <= 1.048.576` (`2^20` blok), batas NIST terpenuhi dengan margin keamanan 2× lipat.
  - Format biner `.enc` memakai encoding biner terstruktur (`struct`), **bukan `pickle`** (karena `pickle` rentan eksekusi kode berbahaya pada file tidak tepercaya).
  - Penulisan file hasil menggunakan **temporary file + atomic rename** agar pembatalan/kegagalan tidak meninggalkan file plaintext parsial atau menimpa file lama tanpa persetujuan.

### 2. Database Layer (`database/`)
Penyimpanan riwayat (`encryption_history`) dan hasil eksperimen (`benchmark_results`) di SQLite tanpa pernah menyimpan password maupun encryption key.

### 3. GUI Layer (`gui/`)
Antarmuka PySide6 bertema dark mode dengan sidebar navigasi dan background worker (`QThread`) agar UI tidak *freeze* saat enkripsi/benchmark berlangsung.

### 4. Utility & Test Layer (`utils/`, `tests/`)
Validasi format video (`.mp4`, `.avi`, `.mkv`, `.mov`, `.wmv`), logging, ekspor CSV via Pandas, serta unit test dan integration test via Pytest.

### Penjelasan File Tambahan
Selain file yang diminta pada spesifikasi struktur project, ditambahkan file **`__init__.py`** di dalam folder `core/`, `gui/`, `database/`, `utils/`, dan `tests/`.
- **Alasan:** Di Python, `__init__.py` menandai folder sebagai *package* resmi agar import antar modul (misalnya `from core.aes_encryption import ...`), penemuan test oleh `pytest`, dan proses bundling oleh `PyInstaller` di Tahap 15 berjalan stabil tanpa error `ModuleNotFoundError`.
- File modul inti (`aes_encryption.py`, `main_window.py`, dll.) sengaja belum dibuat sebagai file kosong/dummy agar sesuai prinsip *clean code*; masing-masing akan dibuat lengkap pada tahapnya.

---

## 3. Struktur Folder & Daftar File Tahap 1

```text
VideoCrypt/
├── config.py
├── requirements.txt
├── core/
│   └── __init__.py
├── gui/
│   └── __init__.py
├── database/
│   └── __init__.py
├── utils/
│   └── __init__.py
├── tests/
│   └── __init__.py
├── assets/
├── input/
├── output/
├── database_files/
└── reports/
    └── tahap_01_analisis_dan_struktur.md
```

| No | File | Lokasi Penyimpanan | Fungsi |
|---|---|---|---|
| 1 | `config.py` | `VideoCrypt/config.py` | Konstanta aplikasi, path, format video, parameter kriptografi, peringatan NIST, & benchmark |
| 2 | `requirements.txt` | `VideoCrypt/requirements.txt` | Daftar library Python yang dibutuhkan (tanpa library berlebih) |
| 3 | `core/__init__.py` | `VideoCrypt/core/__init__.py` | Penanda package `core` |
| 4 | `gui/__init__.py` | `VideoCrypt/gui/__init__.py` | Penanda package `gui` |
| 5 | `database/__init__.py` | `VideoCrypt/database/__init__.py` | Penanda package `database` |
| 6 | `utils/__init__.py` | `VideoCrypt/utils/__init__.py` | Penanda package `utils` |
| 7 | `tests/__init__.py` | `VideoCrypt/tests/__init__.py` | Penanda package `tests` |

---

## 4. Kode Lengkap Setiap File

### A. `VideoCrypt/config.py`

```python
"""Konfigurasi pusat untuk aplikasi VideoCrypt.

Menyimpan seluruh konstanta aplikasi, parameter kriptografi,
format file yang didukung, serta lokasi direktori kerja agar
seluruh modul memiliki satu sumber kebenaran (single source of truth).
"""

from __future__ import annotations

import sys
from enum import IntEnum
from pathlib import Path
from typing import Final


def _resolve_base_dir() -> Path:
    """Menentukan direktori root aplikasi (mendukung mode normal dan PyInstaller)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


# =============================================================================
# Informasi Aplikasi & Peringatan Akademik
# =============================================================================
APP_NAME: Final[str] = "VideoCrypt"
APP_VERSION: Final[str] = "1.0.0"
APP_TITLE: Final[str] = f"{APP_NAME} — Analisis Perbandingan AES-256 dan Triple DES"
APP_DESCRIPTION: Final[str] = (
    "Aplikasi desktop untuk enkripsi, dekripsi, verifikasi integritas, dan "
    "pengujian performa perbandingan algoritma AES-256 (CBC) dan Triple DES "
    "(3-Key 3TDEA CBC) pada file video secara streaming berbasis chunk."
)
NIST_3DES_WARNING: Final[str] = (
    "PERINGATAN KEAMANAN (NIST): Triple DES (3DES/TDEA) sudah tidak "
    "diperbolehkan oleh NIST untuk mengenkripsi informasi baru sejak "
    "1 Januari 2024. Implementasi 3DES di aplikasi ini hanya digunakan "
    "sebagai algoritma pembanding historis untuk eksperimen akademik, "
    "BUKAN rekomendasi keamanan produksi. Gunakan AES-256 untuk perlindungan data nyata."
)


# =============================================================================
# Direktori dan Path
# =============================================================================
BASE_DIR: Final[Path] = _resolve_base_dir()
ASSETS_DIR: Final[Path] = BASE_DIR / "assets"
INPUT_DIR: Final[Path] = BASE_DIR / "input"
OUTPUT_DIR: Final[Path] = BASE_DIR / "output"
DATABASE_DIR: Final[Path] = BASE_DIR / "database_files"
REPORTS_DIR: Final[Path] = BASE_DIR / "reports"

DATABASE_PATH: Final[Path] = DATABASE_DIR / "videocrypt.db"
LOG_FILE_PATH: Final[Path] = REPORTS_DIR / "videocrypt.log"


# =============================================================================
# Format Video & File Container
# =============================================================================
SUPPORTED_VIDEO_EXTENSIONS: Final[tuple[str, ...]] = (
    ".mp4",
    ".avi",
    ".mkv",
    ".mov",
    ".wmv",
)
ENCRYPTED_FILE_EXTENSION: Final[str] = ".enc"

CONTAINER_MAGIC: Final[bytes] = b"VCRY"
CONTAINER_VERSION: Final[int] = 1


class AlgorithmCode(IntEnum):
    """Identitas numerik algoritma yang disimpan di header biner container .enc."""

    AES_256_CBC = 1
    TRIPLE_DES_CBC = 2


ALGORITHM_NAMES: Final[dict[AlgorithmCode, str]] = {
    AlgorithmCode.AES_256_CBC: "AES-256-CBC",
    AlgorithmCode.TRIPLE_DES_CBC: "3DES-CBC",
}

ALGORITHM_CODE_BY_NAME: Final[dict[str, AlgorithmCode]] = {
    name: code for code, name in ALGORITHM_NAMES.items()
}


# =============================================================================
# Parameter Kriptografi
# =============================================================================
# Ukuran chunk 4 MiB untuk streaming file video besar tanpa memuat penuh ke RAM
CHUNK_SIZE: Final[int] = 4 * 1024 * 1024  # 4,194,304 bytes (4 MiB)

# Parameter AES-256 (CBC + PKCS7)
AES_KEY_SIZE: Final[int] = 32  # 256-bit
AES_IV_SIZE: Final[int] = 16  # 128-bit
AES_BLOCK_SIZE: Final[int] = 16  # 128-bit

# Parameter Triple DES (3-Key 3TDEA, CBC + PKCS7)
TDES_KEY_SIZE: Final[int] = 24  # 192-bit (3 x 8 byte, efektif 168-bit dengan parity)
TDES_IV_SIZE: Final[int] = 8  # 64-bit
TDES_BLOCK_SIZE: Final[int] = 8  # 64-bit
# Batas historis NIST: maksimal 2^20 blok 64-bit (~8 MiB) per key bundle
TDES_MAX_BLOCKS_PER_KEY: Final[int] = 1 << 20  # 1,048,576 blok

# Parameter PBKDF2-HMAC-SHA256 & Key Derivation
SALT_SIZE: Final[int] = 32  # 256-bit salt acak
MASTER_KEY_SIZE: Final[int] = 32  # 256-bit master key
PBKDF2_DEFAULT_ITERATIONS: Final[int] = 310_000
PBKDF2_MIN_ITERATIONS: Final[int] = 10_000
PBKDF2_RECOMMENDED_MIN_ITERATIONS: Final[int] = 100_000

# Parameter Integritas (Encrypt-then-MAC dengan HMAC-SHA256)
HMAC_KEY_SIZE: Final[int] = 32  # 256-bit
HMAC_TAG_SIZE: Final[int] = 32  # 256-bit (output SHA-256)


# =============================================================================
# Parameter Benchmark
# =============================================================================
BENCHMARK_SIZES_MB: Final[tuple[int, ...]] = (10, 50, 100, 250, 500)
BENCHMARK_DEFAULT_ITERATIONS: Final[int] = 10
BENCHMARK_MIN_ITERATIONS: Final[int] = 1


def ensure_directories() -> None:
    """Memastikan seluruh direktori kerja aplikasi tersedia."""
    for directory in (
        ASSETS_DIR,
        INPUT_DIR,
        OUTPUT_DIR,
        DATABASE_DIR,
        REPORTS_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True)
```

### B. `VideoCrypt/requirements.txt`

```text
PySide6>=6.7.0,<7.0.0
pycryptodome>=3.20.0,<4.0.0
matplotlib>=3.8.0,<4.0.0
pandas>=2.2.0,<3.0.0
psutil>=5.9.0,<7.0.0
pytest>=8.0.0,<9.0.0
```

### C. File `__init__.py` di Setiap Package

- `VideoCrypt/core/__init__.py`:
```python
"""Paket modul inti kriptografi, container, streaming file, dan benchmark."""
```

- `VideoCrypt/gui/__init__.py`:
```python
"""Paket komponen antarmuka pengguna (GUI) berbasis PySide6."""
```

- `VideoCrypt/database/__init__.py`:
```python
"""Paket manajemen database SQLite dan model data VideoCrypt."""
```

- `VideoCrypt/utils/__init__.py`:
```python
"""Paket utilitas validasi file, logging, dan ekspor laporan CSV."""
```

- `VideoCrypt/tests/__init__.py`:
```python
"""Paket unit test dan integration test menggunakan pytest."""
```

---

## 5. Perintah Terminal (PowerShell)

Jalankan di terminal PowerShell VS Code untuk memverifikasi struktur folder dan file:

```powershell
cd d:\hlmi\tugas\VideoCrypt
Get-ChildItem -Recurse | Select-Object FullName
```

---

## 6. Cara Menguji & Hasil yang Seharusnya Muncul

### Cara Menguji
1. Jalankan perintah PowerShell di atas untuk memastikan semua 10 folder dan seluruh file Tahap 1 sudah ada di lokasi yang benar.
2. Buka folder `d:\hlmi\tugas\VideoCrypt` di VS Code (`File -> Open Folder`), lalu buka `config.py` dan `requirements.txt` untuk memastikan tidak ada kesalahan sintaks.

### Hasil yang Seharusnya Muncul

```text
FullName
--------
D:\hlmi\tugas\VideoCrypt\assets
D:\hlmi\tugas\VideoCrypt\core
D:\hlmi\tugas\VideoCrypt\database
D:\hlmi\tugas\VideoCrypt\database_files
D:\hlmi\tugas\VideoCrypt\gui
D:\hlmi\tugas\VideoCrypt\input
D:\hlmi\tugas\VideoCrypt\output
D:\hlmi\tugas\VideoCrypt\reports
D:\hlmi\tugas\VideoCrypt\tests
D:\hlmi\tugas\VideoCrypt\utils
D:\hlmi\tugas\VideoCrypt\config.py
D:\hlmi\tugas\VideoCrypt\requirements.txt
D:\hlmi\tugas\VideoCrypt\core\__init__.py
D:\hlmi\tugas\VideoCrypt\database\__init__.py
D:\hlmi\tugas\VideoCrypt\gui\__init__.py
D:\hlmi\tugas\VideoCrypt\reports\tahap_01_analisis_dan_struktur.md
D:\hlmi\tugas\VideoCrypt\tests\__init__.py
D:\hlmi\tugas\VideoCrypt\utils\__init__.py
```

---

## 7. Cara Memperbaiki Error Umum

1. **`Set-Location : Cannot find path 'D:\hlmi\tugas\VideoCrypt'`**
   - Cek posisi folder saat ini dengan `Get-Location`. Jika sudah di `D:\hlmi\tugas`, cukup jalankan `cd VideoCrypt`.
2. **File tidak muncul di Explorer VS Code**
   - Klik tombol **Refresh Explorer** di panel kiri VS Code atau buka ulang folder `d:\hlmi\tugas\VideoCrypt` via `File -> Open Folder`.
