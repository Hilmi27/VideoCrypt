"""Engine enkripsi file video berbasis chunk dengan Encrypt-then-MAC.

Mendukung AES-256-CBC dan 3-Key Triple DES (3TDEA) CBC dengan:
    - Chunk streaming 4 MiB.
    - Derivasi master key PBKDF2-HMAC-SHA256 + salt acak 32 byte.
    - Derivasi encryption key dan MAC key unik per chunk (domain separation).
    - IV acak unik per chunk.
    - HMAC-SHA256 untuk metadata header dan setiap chunk.
    - Temporary file + atomic rename agar kegagalan/pembatalan tidak meninggalkan file rusak.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from config import (
    ALGORITHM_NAMES,
    AlgorithmCode,
    CHUNK_SIZE,
    PBKDF2_DEFAULT_ITERATIONS,
    SUPPORTED_VIDEO_EXTENSIONS,
)
from core.aes_encryption import encrypt_aes_cbc
from core.container_format import (
    serialize_header_body,
    write_chunk_record,
    write_container_header,
)
from core.file_handler import AtomicFileWriter, build_encrypted_output_path
from core.integrity import compute_chunk_mac, compute_header_mac
from core.key_manager import (
    derive_chunk_keys,
    derive_header_mac_key,
    derive_master_key,
    generate_salt,
)
from core.triple_des_encryption import encrypt_tdes_cbc

ProgressCallback = Callable[[int, int, str], None]


class OperationCancelledError(Exception):
    """Error yang dilempar ketika pengguna membatalkan proses enkripsi/dekripsi."""


@dataclass(frozen=True, slots=True)
class EncryptionResult:
    """Ringkasan lengkap hasil dan metrik waktu proses enkripsi."""

    input_path: Path
    output_path: Path
    algorithm: AlgorithmCode
    algorithm_name: str
    original_size: int
    encrypted_size: int
    chunk_size: int
    total_chunks: int
    pbkdf2_iterations: int
    key_derivation_time: float
    encryption_time: float
    integrity_time: float
    total_time: float
    status: str = "SUCCESS"


def _check_cancelled(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise OperationCancelledError("Proses enkripsi dibatalkan oleh pengguna.")


def encrypt_file(
    input_path: Path | str,
    password: str,
    algorithm: AlgorithmCode,
    *,
    output_path: Path | str | None = None,
    output_dir: Path | str | None = None,
    chunk_size: int = CHUNK_SIZE,
    pbkdf2_iterations: int = PBKDF2_DEFAULT_ITERATIONS,
    overwrite: bool = False,
    validate_extension: bool = True,
    progress_callback: ProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> EncryptionResult:
    """Mengenkripsi file video secara streaming ke dalam format container .enc.

    Args:
        input_path: Path file video sumber.
        password: Password pengguna (tidak pernah disimpan).
        algorithm: AlgorithmCode.AES_256_CBC atau AlgorithmCode.TRIPLE_DES_CBC.
        output_path: Path file output .enc kustom (opsional).
        output_dir: Folder output alternatif jika output_path tidak diisi (opsional).
        chunk_size: Ukuran chunk dalam byte (default 4 MiB).
        pbkdf2_iterations: Jumlah iterasi PBKDF2-HMAC-SHA256.
        overwrite: Jika False, menolak menimpa file tujuan yang sudah ada.
        validate_extension: Memvalidasi bahwa ekstensi file masuk daftar format video.
        progress_callback: Callback (bytes_processed, total_bytes, status_message).
        cancel_event: threading.Event untuk membatalkan proses secara aman.

    Returns:
        EncryptionResult berisi path output serta rincian metrik waktu.
    """
    src_path = Path(input_path)
    if not src_path.is_file():
        raise FileNotFoundError(f"File input tidak ditemukan: {src_path}")

    extension = src_path.suffix.lower()
    if validate_extension and extension not in SUPPORTED_VIDEO_EXTENSIONS:
        supported = ", ".join(SUPPORTED_VIDEO_EXTENSIONS)
        raise ValueError(
            f"Format video '{extension or '(tanpa ekstensi)'}' tidak didukung. "
            f"Format yang didukung: {supported}."
        )

    if chunk_size <= 0:
        raise ValueError("chunk_size harus > 0.")

    target_path = (
        Path(output_path)
        if output_path is not None
        else build_encrypted_output_path(src_path, output_dir=output_dir)
    )

    if target_path.resolve() == src_path.resolve():
        raise ValueError("File output tidak boleh sama dengan file input.")

    original_size = src_path.stat().st_size
    total_chunks = (
        0 if original_size == 0 else (original_size + chunk_size - 1) // chunk_size
    )

    total_start = time.perf_counter()
    _check_cancelled(cancel_event)

    if progress_callback is not None:
        progress_callback(0, original_size, "Menurunkan master key (PBKDF2-HMAC-SHA256)...")

    kdf_start = time.perf_counter()
    salt = generate_salt()
    master_key = derive_master_key(password, salt, iterations=pbkdf2_iterations)
    header_mac_key = derive_header_mac_key(master_key, algorithm)
    key_derivation_time = time.perf_counter() - kdf_start

    _check_cancelled(cancel_event)

    raw_header_body = serialize_header_body(
        algorithm=algorithm,
        salt=salt,
        pbkdf2_iterations=pbkdf2_iterations,
        original_file_size=original_size,
        chunk_size=chunk_size,
        total_chunks=total_chunks,
        original_filename=src_path.name,
        original_extension=extension,
    )

    mac_start = time.perf_counter()
    header_mac = compute_header_mac(header_mac_key, raw_header_body)
    integrity_time = time.perf_counter() - mac_start

    encryption_time = 0.0
    processed_bytes = 0

    with AtomicFileWriter(target_path, overwrite=overwrite) as writer:
        write_container_header(writer.stream, raw_header_body, header_mac)

        with src_path.open("rb") as src_stream:
            for chunk_index in range(total_chunks):
                _check_cancelled(cancel_event)

                plaintext_chunk = src_stream.read(chunk_size)
                if not plaintext_chunk:
                    raise IOError(
                        f"Ukuran file berubah saat proses baca pada chunk #{chunk_index}."
                    )

                subkey_start = time.perf_counter()
                chunk_keys = derive_chunk_keys(master_key, algorithm, chunk_index)
                key_derivation_time += time.perf_counter() - subkey_start

                enc_start = time.perf_counter()
                if algorithm == AlgorithmCode.AES_256_CBC:
                    iv, ciphertext = encrypt_aes_cbc(
                        plaintext_chunk, chunk_keys.encryption_key
                    )
                elif algorithm == AlgorithmCode.TRIPLE_DES_CBC:
                    iv, ciphertext = encrypt_tdes_cbc(
                        plaintext_chunk, chunk_keys.encryption_key
                    )
                else:
                    raise ValueError(f"Algoritma tidak didukung: {algorithm!r}")
                encryption_time += time.perf_counter() - enc_start

                mac_start = time.perf_counter()
                chunk_mac = compute_chunk_mac(
                    chunk_mac_key=chunk_keys.mac_key,
                    header_mac=header_mac,
                    algorithm=algorithm,
                    chunk_index=chunk_index,
                    total_chunks=total_chunks,
                    iv=iv,
                    ciphertext=ciphertext,
                )
                integrity_time += time.perf_counter() - mac_start

                write_chunk_record(
                    writer.stream,
                    chunk_index=chunk_index,
                    iv=iv,
                    hmac_tag=chunk_mac,
                    ciphertext=ciphertext,
                )

                processed_bytes += len(plaintext_chunk)
                if progress_callback is not None:
                    progress_callback(
                        processed_bytes,
                        original_size,
                        f"Mengenkripsi chunk {chunk_index + 1}/{total_chunks} "
                        f"({ALGORITHM_NAMES[algorithm]})...",
                    )

        _check_cancelled(cancel_event)
        final_output = writer.commit()

    total_time = time.perf_counter() - total_start
    encrypted_size = final_output.stat().st_size

    if progress_callback is not None:
        progress_callback(original_size, original_size, "Enkripsi selesai.")

    return EncryptionResult(
        input_path=src_path,
        output_path=final_output,
        algorithm=algorithm,
        algorithm_name=ALGORITHM_NAMES[algorithm],
        original_size=original_size,
        encrypted_size=encrypted_size,
        chunk_size=chunk_size,
        total_chunks=total_chunks,
        pbkdf2_iterations=pbkdf2_iterations,
        key_derivation_time=key_derivation_time,
        encryption_time=encryption_time,
        integrity_time=integrity_time,
        total_time=total_time,
    )
