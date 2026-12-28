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
