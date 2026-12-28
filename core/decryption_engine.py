"""Engine dekripsi file container .enc dengan verifikasi Encrypt-then-MAC ketat.

Alur keamanan dekripsi:
    1. Membaca dan memvalidasi struktur biner header (tanpa pickle).
    2. Menurunkan master key dari password dan salt+iterasi pada header.
    3. Memverifikasi HMAC-SHA256 header SEBELUM membaca/mendekripsi chunk mana pun.
    4. Untuk setiap chunk:
       a. Membaca metadata chunk, IV, HMAC tag, dan ciphertext.
       b. Memverifikasi HMAC-SHA256 chunk SEBELUM dekripsi.
       c. Mendekripsi chunk (AES-256-CBC atau 3-Key 3TDEA CBC) dan menulis ke temp file.
    5. Memastikan tidak ada trailing bytes dan total ukuran plaintext cocok dengan header.
    6. Melakukan atomic rename temp file -> file tujuan hanya jika seluruh verifikasi lolos.
       Jika autentikasi gagal atau dibatalkan, temp file langsung dihapus (tidak ada
       file video plaintext parsial yang dihasilkan).
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from config import ALGORITHM_NAMES, AlgorithmCode
from core.aes_encryption import decrypt_aes_cbc
from core.container_format import (
    ContainerFormatError,
    read_chunk_record,
    read_container_header,
)
from core.encryption_engine import OperationCancelledError
from core.file_handler import AtomicFileWriter, build_decrypted_output_path
from core.integrity import IntegrityError, verify_chunk_mac, verify_header_mac
from core.key_manager import (
    derive_chunk_keys,
    derive_header_mac_key,
    derive_master_key,
)
from core.triple_des_encryption import decrypt_tdes_cbc

ProgressCallback = Callable[[int, int, str], None]


@dataclass(frozen=True, slots=True)
class DecryptionResult:
    """Ringkasan lengkap hasil dan metrik waktu proses dekripsi."""

    input_path: Path
    output_path: Path
    algorithm: AlgorithmCode
    algorithm_name: str
    encrypted_size: int
    decrypted_size: int
    total_chunks: int
    key_derivation_time: float
    decryption_time: float
    integrity_time: float
    total_time: float
    integrity_verified: bool = True
    status: str = "SUCCESS"


def _check_cancelled(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise OperationCancelledError("Proses dekripsi dibatalkan oleh pengguna.")


def decrypt_file(
    input_path: Path | str,
    password: str,
    *,
    output_path: Path | str | None = None,
    output_dir: Path | str | None = None,
    overwrite: bool = False,
    progress_callback: ProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> DecryptionResult:
    """Memverifikasi integritas dan mendekripsi container .enc menjadi file video asli.

    Args:
        input_path: Path file container .enc.
        password: Password untuk menurunkan master key.
        output_path: Path file video hasil kustom (opsional).
        output_dir: Folder output alternatif jika output_path tidak diisi (opsional).
        overwrite: Jika False, menolak menimpa file tujuan yang sudah ada.
        progress_callback: Callback (bytes_processed, total_bytes, status_message).
        cancel_event: threading.Event untuk membatalkan proses secara aman.

    Returns:
        DecryptionResult berisi path output serta metrik waktu terpisah.

    Raises:
        ContainerFormatError: Jika struktur file .enc rusak atau bukan format VideoCrypt.
        IntegrityError: Jika password salah, header diubah, atau HMAC chunk tidak valid.
        FileExistsError: Jika file tujuan sudah ada dan overwrite=False.
        OperationCancelledError: Jika dibatalkan oleh pengguna.
    """
    enc_path = Path(input_path)
    if not enc_path.is_file():
        raise FileNotFoundError(f"File terenkripsi tidak ditemukan: {enc_path}")

    encrypted_size = enc_path.stat().st_size
    total_start = time.perf_counter()
    _check_cancelled(cancel_event)

    with enc_path.open("rb") as enc_stream:
        header = read_container_header(enc_stream)

        target_path = (
            Path(output_path)
            if output_path is not None
            else build_decrypted_output_path(enc_path, header, output_dir=output_dir)
        )

        if target_path.resolve() == enc_path.resolve():
            raise ValueError("File output dekripsi tidak boleh sama dengan file .enc.")

        if progress_callback is not None:
            progress_callback(
                0,
                header.original_file_size,
                "Menurunkan master key dan memverifikasi integritas header...",
            )

        kdf_start = time.perf_counter()
        master_key = derive_master_key(
            password, header.salt, iterations=header.pbkdf2_iterations
        )
        header_mac_key = derive_header_mac_key(master_key, header.algorithm)
        key_derivation_time = time.perf_counter() - kdf_start

        _check_cancelled(cancel_event)

        # Wajib verifikasi HMAC header SEBELUM membuka file output atau mendekripsi apa pun
        mac_start = time.perf_counter()
        verify_header_mac(header_mac_key, header.raw_header_body, header.header_mac)
        integrity_time = time.perf_counter() - mac_start

        decryption_time = 0.0
        total_written = 0

        with AtomicFileWriter(target_path, overwrite=overwrite) as writer:
            for chunk_index in range(header.total_chunks):
                _check_cancelled(cancel_event)

                record = read_chunk_record(
                    enc_stream,
                    expected_index=chunk_index,
                    algorithm=header.algorithm,
                    chunk_size=header.chunk_size,
                )

                subkey_start = time.perf_counter()
                chunk_keys = derive_chunk_keys(master_key, header.algorithm, chunk_index)
                key_derivation_time += time.perf_counter() - subkey_start

                # ENCRYPT-THEN-MAC: verifikasi HMAC chunk SEBELUM dekripsi
                mac_start = time.perf_counter()
                verify_chunk_mac(
                    chunk_mac_key=chunk_keys.mac_key,
                    header_mac=header.header_mac,
                    algorithm=header.algorithm,
                    chunk_index=record.chunk_index,
                    total_chunks=header.total_chunks,
                    iv=record.iv,
                    ciphertext=record.ciphertext,
                    expected_tag=record.hmac_tag,
                )
                integrity_time += time.perf_counter() - mac_start

                dec_start = time.perf_counter()
                if header.algorithm == AlgorithmCode.AES_256_CBC:
                    plaintext_chunk = decrypt_aes_cbc(
                        record.ciphertext, chunk_keys.encryption_key, record.iv
                    )
                elif header.algorithm == AlgorithmCode.TRIPLE_DES_CBC:
                    plaintext_chunk = decrypt_tdes_cbc(
                        record.ciphertext, chunk_keys.encryption_key, record.iv
                    )
                else:
                    raise ContainerFormatError(
                        f"Algoritma tidak didukung: {header.algorithm!r}"
                    )
                decryption_time += time.perf_counter() - dec_start

                writer.stream.write(plaintext_chunk)
                total_written += len(plaintext_chunk)

                if progress_callback is not None:
                    progress_callback(
                        total_written,
                        header.original_file_size,
                        f"Mendekripsi & memverifikasi chunk "
                        f"{chunk_index + 1}/{header.total_chunks} "
                        f"({ALGORITHM_NAMES[header.algorithm]})...",
                    )

            # Pastikan tidak ada data tambahan di akhir container
            trailing = enc_stream.read(1)
            if trailing:
                raise IntegrityError(
                    "File container mengandung data tambahan (trailing bytes) yang tidak sah."
                )

            if total_written != header.original_file_size:
                raise IntegrityError(
                    f"Ukuran hasil dekripsi ({total_written} byte) tidak cocok dengan "
                    f"metadata asli ({header.original_file_size} byte)."
                )

            _check_cancelled(cancel_event)
            final_output = writer.commit()

    total_time = time.perf_counter() - total_start
    if progress_callback is not None:
        progress_callback(
            header.original_file_size,
            header.original_file_size,
            "Autentikasi valid. Dekripsi selesai.",
        )

    return DecryptionResult(
        input_path=enc_path,
        output_path=final_output,
        algorithm=header.algorithm,
        algorithm_name=ALGORITHM_NAMES[header.algorithm],
        encrypted_size=encrypted_size,
        decrypted_size=total_written,
        total_chunks=header.total_chunks,
        key_derivation_time=key_derivation_time,
        decryption_time=decryption_time,
        integrity_time=integrity_time,
        total_time=total_time,
        integrity_verified=True,
    )
