"""Utilitas validasi file video, file container .enc, dan pemformatan ukuran file."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from config import ENCRYPTED_FILE_EXTENSION, SUPPORTED_VIDEO_EXTENSIONS
from core.container_format import ContainerHeader, inspect_container_header


@dataclass(frozen=True, slots=True)
class VideoFileInfo:
    """Metadata dasar file video yang siap dienkripsi."""

    path: Path
    filename: str
    extension: str
    size_bytes: int


def is_supported_video_file(file_path: Path | str) -> bool:
    """Memeriksa apakah path mengarah ke file dengan ekstensi video yang didukung."""
    path = Path(file_path)
    return path.suffix.lower() in SUPPORTED_VIDEO_EXTENSIONS


def validate_video_file(file_path: Path | str) -> VideoFileInfo:
    """Memvalidasi file video sumber sebelum proses enkripsi atau benchmark."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File video tidak ditemukan: {path}")
    if not path.is_file():
        raise ValueError(f"Path yang dipilih bukan file: {path}")

    ext = path.suffix.lower()
    if ext not in SUPPORTED_VIDEO_EXTENSIONS:
        supported = ", ".join(SUPPORTED_VIDEO_EXTENSIONS)
        raise ValueError(
            f"Format file '{ext or '(tanpa ekstensi)'}' tidak didukung. "
            f"Pilih file video dengan format: {supported}."
        )

    return VideoFileInfo(
        path=path,
        filename=path.name,
        extension=ext,
        size_bytes=path.stat().st_size,
    )


def validate_encrypted_file(file_path: Path | str) -> ContainerHeader:
    """Memvalidasi file container .enc dan membaca header metadatanya."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File terenkripsi tidak ditemukan: {path}")
    if not path.is_file():
        raise ValueError(f"Path yang dipilih bukan file: {path}")
    if path.suffix.lower() != ENCRYPTED_FILE_EXTENSION:
        raise ValueError(
            f"File harus berekstensi '{ENCRYPTED_FILE_EXTENSION}', diterima '{path.suffix}'."
        )
    return inspect_container_header(path)


def format_file_size(num_bytes: int) -> str:
    """Memformat ukuran byte menjadi string yang mudah dibaca (B, KB, MB, GB)."""
    if num_bytes < 0:
        raise ValueError("Ukuran file tidak boleh negatif.")
    units = ("B", "KB", "MB", "GB", "TB")
    value = float(num_bytes)
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            return f"{value:.2f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num_bytes} B"
