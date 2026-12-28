"""Penanganan file streaming, penamaan output, dan penulisan atomik (temp file + rename).

Menjamin bahwa:
    - File output yang sudah ada tidak tertimpa tanpa persetujuan eksplisit (overwrite=True).
    - Proses yang gagal atau dibatalkan selalu menghapus temporary file sehingga
      tidak pernah meninggalkan file plaintext parsial atau file .enc rusak.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from config import CHUNK_SIZE, ENCRYPTED_FILE_EXTENSION
from core.container_format import ContainerHeader


class AtomicFileWriter:
    """Context manager untuk menulis file ke temporary file lalu atomic rename saat sukses."""

    def __init__(self, target_path: Path | str, *, overwrite: bool = False) -> None:
        self.target_path = Path(target_path)
        self.overwrite = overwrite
        self._temp_path: Path | None = None
        self._file: BinaryIO | None = None
        self._committed = False

    def __enter__(self) -> AtomicFileWriter:
        if self.target_path.exists() and not self.overwrite:
            raise FileExistsError(
                f"File tujuan sudah ada dan tidak boleh ditimpa tanpa persetujuan: "
                f"{self.target_path}"
            )

        self.target_path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{self.target_path.name}.",
            suffix=".tmp",
            dir=str(self.target_path.parent),
        )
        self._temp_path = Path(temp_name)
        self._file = os.fdopen(fd, "wb")
        return self

    @property
    def stream(self) -> BinaryIO:
        """Mengembalikan file stream biner temporary yang sedang terbuka."""
        if self._file is None:
            raise RuntimeError("AtomicFileWriter belum dibuka melalui context manager.")
        return self._file

    def commit(self) -> Path:
        """Menyimpan (flush + fsync) dan memindahkan temporary file secara atomik ke target."""
        if self._file is None or self._temp_path is None:
            raise RuntimeError("AtomicFileWriter tidak dalam keadaan aktif.")

        self._file.flush()
        os.fsync(self._file.fileno())
        self._file.close()
        self._file = None

        if self.target_path.exists() and not self.overwrite:
            self._cleanup_temp()
            raise FileExistsError(
                f"File tujuan muncul sebelum commit dan overwrite tidak diizinkan: "
                f"{self.target_path}"
            )

        os.replace(self._temp_path, self.target_path)
        self._committed = True
        self._temp_path = None
        return self.target_path

    def _cleanup_temp(self) -> None:
        if self._file is not None:
            try:
                self._file.close()
            except OSError:
                pass
            self._file = None

        if self._temp_path is not None and self._temp_path.exists():
            try:
                self._temp_path.unlink()
            except OSError:
                pass
            self._temp_path = None

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if not self._committed:
            self._cleanup_temp()


def iter_file_chunks(file_path: Path | str, chunk_size: int = CHUNK_SIZE) -> Iterator[bytes]:
    """Membaca file secara streaming per chunk agar penggunaan RAM tetap rendah."""
    if chunk_size <= 0:
        raise ValueError("chunk_size harus lebih besar dari 0.")
    path = Path(file_path)
    with path.open("rb") as fh:
        while True:
            data = fh.read(chunk_size)
            if not data:
                break
            yield data


def build_encrypted_output_path(
    input_video_path: Path | str,
    output_dir: Path | str | None = None,
) -> Path:
    """Membentuk path output enkripsi standar: nama_video.mp4.enc."""
    src = Path(input_video_path)
    target_dir = Path(output_dir) if output_dir is not None else src.parent
    return target_dir / f"{src.name}{ENCRYPTED_FILE_EXTENSION}"


def build_decrypted_output_path(
    encrypted_path: Path | str,
    header: ContainerHeader,
    output_dir: Path | str | None = None,
) -> Path:
    """Membentuk path output dekripsi standar dari metadata header: nama_video.mp4."""
    enc = Path(encrypted_path)
    target_dir = Path(output_dir) if output_dir is not None else enc.parent
    safe_filename = Path(header.original_filename).name
    return target_dir / safe_filename
