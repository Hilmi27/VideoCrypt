"""Format biner terstruktur untuk container terenkripsi VideoCrypt (.enc).

Format ini dirancang tanpa pickle (menggunakan struct big-endian dengan panjang
field eksplisit) untuk mencegah eksekusi kode berbahaya dan memudahkan verifikasi
integritas metadata header maupun setiap chunk.

Struktur biner file .enc (Big-Endian):
    [Header Body]
        - magic              : 4 byte (b"VCRY")
        - version            : uint8  (1)
        - algorithm          : uint8  (1 = AES-256-CBC, 2 = 3DES-CBC)
        - salt_len           : uint16
        - salt               : <salt_len> byte
        - pbkdf2_iterations  : uint32
        - original_file_size : uint64
        - chunk_size         : uint32
        - total_chunks       : uint64
        - filename_len       : uint16
        - original_filename  : <filename_len> byte (UTF-8, basename saja)
        - extension_len      : uint16
        - original_extension : <extension_len> byte (UTF-8)
    [Header MAC]
        - header_mac         : 32 byte (HMAC-SHA256 atas Header Body)
    [Chunk Record x total_chunks]
        - chunk_index        : uint64
        - iv_len             : uint16
        - ciphertext_len     : uint32
        - iv                 : <iv_len> byte
        - hmac_tag           : 32 byte (HMAC-SHA256 Encrypt-then-MAC)
        - ciphertext         : <ciphertext_len> byte
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from config import (
    AES_BLOCK_SIZE,
    AES_IV_SIZE,
    ALGORITHM_NAMES,
    AlgorithmCode,
    CONTAINER_MAGIC,
    CONTAINER_VERSION,
    HMAC_TAG_SIZE,
    PBKDF2_MIN_ITERATIONS,
    SALT_SIZE,
    TDES_BLOCK_SIZE,
    TDES_IV_SIZE,
    TDES_MAX_BLOCKS_PER_KEY,
)

_MAX_FILENAME_BYTES = 1024
_MAX_EXTENSION_BYTES = 64
_MAX_CHUNK_SIZE = 64 * 1024 * 1024  # 64 MiB batas keamanan parser

_HEADER_PREFIX_STRUCT = struct.Struct(">4sBBH")
_HEADER_NUMERIC_STRUCT = struct.Struct(">IQIQ")
_UINT16_STRUCT = struct.Struct(">H")
_CHUNK_HEADER_STRUCT = struct.Struct(">QHI")


class ContainerFormatError(Exception):
    """Error yang dilempar jika struktur biner file .enc tidak valid atau rusak."""


@dataclass(frozen=True, slots=True)
class ContainerHeader:
    """Metadata header container .enc yang sudah diparsing."""

    version: int
    algorithm: AlgorithmCode
    salt: bytes
    pbkdf2_iterations: int
    original_file_size: int
    chunk_size: int
    total_chunks: int
    original_filename: str
    original_extension: str
    header_mac: bytes
    raw_header_body: bytes

    @property
    def algorithm_name(self) -> str:
        """Nama algoritma yang mudah dibaca (misal: AES-256-CBC atau 3DES-CBC)."""
        return ALGORITHM_NAMES[self.algorithm]


@dataclass(frozen=True, slots=True)
class ChunkRecord:
    """Satu record chunk dari container .enc (metadata + IV + HMAC + ciphertext)."""

    chunk_index: int
    iv: bytes
    hmac_tag: bytes
    ciphertext: bytes


def _read_exact(stream: BinaryIO, size: int, field_name: str) -> bytes:
    """Membaca tepat `size` byte dari stream; gagal jika EOF lebih awal."""
    data = stream.read(size)
    if len(data) != size:
        raise ContainerFormatError(
            f"File container terpotong/rusak saat membaca {field_name} "
            f"(diharapkan {size} byte, terbaca {len(data)} byte)."
        )
    return data


def _sanitize_filename(filename: str) -> str:
    """Mengambil nama file saja (tanpa path) untuk mencegah path traversal."""
    cleaned = Path(filename).name.strip()
    if not cleaned or cleaned in (".", ".."):
        raise ContainerFormatError("Nama file asli dalam metadata tidak valid.")
    return cleaned


def _expected_iv_and_block_size(algorithm: AlgorithmCode) -> tuple[int, int]:
    if algorithm == AlgorithmCode.AES_256_CBC:
        return AES_IV_SIZE, AES_BLOCK_SIZE
    if algorithm == AlgorithmCode.TRIPLE_DES_CBC:
        return TDES_IV_SIZE, TDES_BLOCK_SIZE
    raise ContainerFormatError(f"Kode algoritma tidak dikenal: {algorithm!r}")


def serialize_header_body(
    *,
    algorithm: AlgorithmCode,
    salt: bytes,
    pbkdf2_iterations: int,
    original_file_size: int,
    chunk_size: int,
    total_chunks: int,
    original_filename: str,
    original_extension: str,
    version: int = CONTAINER_VERSION,
) -> bytes:
    """Menserialisasi metadata header (tanpa header_mac) menjadi bytes biner."""
    if len(salt) != SALT_SIZE:
        raise ValueError(f"Panjang salt harus {SALT_SIZE} byte.")
    if pbkdf2_iterations < PBKDF2_MIN_ITERATIONS:
        raise ValueError(f"Iterasi PBKDF2 minimal {PBKDF2_MIN_ITERATIONS}.")
    if original_file_size < 0:
        raise ValueError("original_file_size tidak boleh negatif.")
    if chunk_size <= 0 or chunk_size > _MAX_CHUNK_SIZE:
        raise ValueError(f"chunk_size tidak valid: {chunk_size}.")
    if total_chunks < 0:
        raise ValueError("total_chunks tidak boleh negatif.")

    safe_name = _sanitize_filename(original_filename)
    name_bytes = safe_name.encode("utf-8")
    ext_bytes = original_extension.lower().encode("utf-8")

    if len(name_bytes) > _MAX_FILENAME_BYTES:
        raise ValueError("Nama file asli terlalu panjang untuk metadata container.")
    if len(ext_bytes) > _MAX_EXTENSION_BYTES:
        raise ValueError("Ekstensi file asli terlalu panjang untuk metadata container.")

    parts = [
        _HEADER_PREFIX_STRUCT.pack(
            CONTAINER_MAGIC,
            version,
            int(algorithm),
            len(salt),
        ),
        salt,
        _HEADER_NUMERIC_STRUCT.pack(
            pbkdf2_iterations,
            original_file_size,
            chunk_size,
            total_chunks,
        ),
        _UINT16_STRUCT.pack(len(name_bytes)),
        name_bytes,
        _UINT16_STRUCT.pack(len(ext_bytes)),
        ext_bytes,
    ]
    return b"".join(parts)


def write_container_header(
    stream: BinaryIO,
    raw_header_body: bytes,
    header_mac: bytes,
) -> None:
    """Menulis header body beserta HMAC-SHA256 32 byte ke stream output."""
    if len(header_mac) != HMAC_TAG_SIZE:
        raise ValueError(f"header_mac harus sepanjang {HMAC_TAG_SIZE} byte.")
    stream.write(raw_header_body)
    stream.write(header_mac)


def read_container_header(stream: BinaryIO) -> ContainerHeader:
    """Membaca dan memvalidasi struktur header container .enc dari stream."""
    prefix = _read_exact(stream, _HEADER_PREFIX_STRUCT.size, "header prefix")
    magic, version, algo_raw, salt_len = _HEADER_PREFIX_STRUCT.unpack(prefix)

    if magic != CONTAINER_MAGIC:
        raise ContainerFormatError(
            "Magic header tidak cocok: file ini bukan container VideoCrypt (.enc) yang valid."
        )
    if version != CONTAINER_VERSION:
        raise ContainerFormatError(
            f"Versi container tidak didukung: v{version} (didukung: v{CONTAINER_VERSION})."
        )
    try:
        algorithm = AlgorithmCode(algo_raw)
    except ValueError as exc:
        raise ContainerFormatError(
            f"Identitas algoritma tidak dikenal pada header: {algo_raw}."
        ) from exc

    if salt_len != SALT_SIZE:
        raise ContainerFormatError(
            f"Panjang salt pada header tidak valid ({salt_len} byte, seharusnya {SALT_SIZE})."
        )

    salt = _read_exact(stream, salt_len, "salt")
    numeric_raw = _read_exact(stream, _HEADER_NUMERIC_STRUCT.size, "header numeric fields")
    pbkdf2_iterations, original_file_size, chunk_size, total_chunks = (
        _HEADER_NUMERIC_STRUCT.unpack(numeric_raw)
    )

    if pbkdf2_iterations < PBKDF2_MIN_ITERATIONS:
        raise ContainerFormatError(
            f"Jumlah iterasi PBKDF2 pada header tidak valid ({pbkdf2_iterations})."
        )
    if chunk_size <= 0 or chunk_size > _MAX_CHUNK_SIZE:
        raise ContainerFormatError(f"Ukuran chunk pada header tidak valid ({chunk_size}).")

    expected_chunks = (
        0 if original_file_size == 0 else (original_file_size + chunk_size - 1) // chunk_size
    )
    if total_chunks != expected_chunks:
        raise ContainerFormatError(
            f"Metadata jumlah chunk tidak konsisten (tertulis {total_chunks}, "
            f"seharusnya {expected_chunks} untuk ukuran {original_file_size} byte)."
        )

    fn_len_raw = _read_exact(stream, _UINT16_STRUCT.size, "filename length")
    (fn_len,) = _UINT16_STRUCT.unpack(fn_len_raw)
    if fn_len == 0 or fn_len > _MAX_FILENAME_BYTES:
        raise ContainerFormatError(f"Panjang nama file pada metadata tidak valid ({fn_len}).")
    fn_bytes = _read_exact(stream, fn_len, "original filename")

    ext_len_raw = _read_exact(stream, _UINT16_STRUCT.size, "extension length")
    (ext_len,) = _UINT16_STRUCT.unpack(ext_len_raw)
    if ext_len > _MAX_EXTENSION_BYTES:
        raise ContainerFormatError(f"Panjang ekstensi pada metadata tidak valid ({ext_len}).")
    ext_bytes = _read_exact(stream, ext_len, "original extension")

    try:
        original_filename = _sanitize_filename(fn_bytes.decode("utf-8"))
        original_extension = ext_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ContainerFormatError("Encoding UTF-8 pada metadata nama file rusak.") from exc

    raw_header_body = b"".join(
        [
            prefix,
            salt,
            numeric_raw,
            fn_len_raw,
            fn_bytes,
            ext_len_raw,
            ext_bytes,
        ]
    )
    header_mac = _read_exact(stream, HMAC_TAG_SIZE, "header HMAC tag")

    return ContainerHeader(
        version=version,
        algorithm=algorithm,
        salt=salt,
        pbkdf2_iterations=pbkdf2_iterations,
        original_file_size=original_file_size,
        chunk_size=chunk_size,
        total_chunks=total_chunks,
        original_filename=original_filename,
        original_extension=original_extension,
        header_mac=header_mac,
        raw_header_body=raw_header_body,
    )


def inspect_container_header(file_path: Path | str) -> ContainerHeader:
    """Membaca metadata header container .enc dari path file tanpa mendekripsi payload."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File container tidak ditemukan: {path}")
    with path.open("rb") as fh:
        return read_container_header(fh)


def write_chunk_record(
    stream: BinaryIO,
    *,
    chunk_index: int,
    iv: bytes,
    hmac_tag: bytes,
    ciphertext: bytes,
) -> None:
    """Menulis satu record chunk (metadata chunk + IV + HMAC + ciphertext) ke stream."""
    if len(hmac_tag) != HMAC_TAG_SIZE:
        raise ValueError(f"HMAC tag chunk harus {HMAC_TAG_SIZE} byte.")
    header_bytes = _CHUNK_HEADER_STRUCT.pack(chunk_index, len(iv), len(ciphertext))
    stream.write(header_bytes)
    stream.write(iv)
    stream.write(hmac_tag)
    stream.write(ciphertext)


def read_chunk_record(
    stream: BinaryIO,
    *,
    expected_index: int,
    algorithm: AlgorithmCode,
    chunk_size: int,
) -> ChunkRecord:
    """Membaca dan memvalidasi struktur satu record chunk dari stream."""
    expected_iv_len, block_size = _expected_iv_and_block_size(algorithm)
    raw_meta = _read_exact(
        stream, _CHUNK_HEADER_STRUCT.size, f"chunk #{expected_index} metadata"
    )
    chunk_index, iv_len, ciphertext_len = _CHUNK_HEADER_STRUCT.unpack(raw_meta)

    if chunk_index != expected_index:
        raise ContainerFormatError(
            f"Urutan chunk tidak sesuai: diharapkan #{expected_index}, terbaca #{chunk_index}."
        )
    if iv_len != expected_iv_len:
        raise ContainerFormatError(
            f"Panjang IV chunk #{chunk_index} tidak valid ({iv_len} byte, "
            f"seharusnya {expected_iv_len} byte)."
        )

    max_ciphertext_len = chunk_size + block_size
    if (
        ciphertext_len == 0
        or ciphertext_len % block_size != 0
        or ciphertext_len > max_ciphertext_len
    ):
        raise ContainerFormatError(
            f"Panjang ciphertext chunk #{chunk_index} tidak valid ({ciphertext_len} byte)."
        )

    if algorithm == AlgorithmCode.TRIPLE_DES_CBC:
        if (ciphertext_len // TDES_BLOCK_SIZE) > TDES_MAX_BLOCKS_PER_KEY:
            raise ContainerFormatError(
                f"Chunk #{chunk_index} melebihi batas NIST 2^20 blok 64-bit untuk 3DES."
            )

    iv = _read_exact(stream, iv_len, f"chunk #{chunk_index} IV")
    hmac_tag = _read_exact(stream, HMAC_TAG_SIZE, f"chunk #{chunk_index} HMAC tag")
    ciphertext = _read_exact(stream, ciphertext_len, f"chunk #{chunk_index} ciphertext")

    return ChunkRecord(
        chunk_index=chunk_index,
        iv=iv,
        hmac_tag=hmac_tag,
        ciphertext=ciphertext,
    )
