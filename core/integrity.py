"""Verifikasi integritas dan autentikasi data menggunakan HMAC-SHA256.

Menerapkan skema Encrypt-then-MAC:
    - Header metadata diautentikasi dengan header MAC key khusus.
    - Setiap chunk diautentikasi dengan chunk MAC key khusus yang mengikat
      header_mac, algoritma, chunk_index, total_chunks, IV, dan ciphertext.
    - Perbandingan tag menggunakan hmac.compare_digest() (constant-time)
      untuk mencegah timing side-channel attack.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from pathlib import Path

from config import AlgorithmCode, HMAC_KEY_SIZE, HMAC_TAG_SIZE


class IntegrityError(Exception):
    """Error yang dilempar ketika verifikasi integritas/autentikasi HMAC gagal."""


def _validate_mac_key(mac_key: bytes) -> None:
    if not isinstance(mac_key, (bytes, bytearray)) or len(mac_key) != HMAC_KEY_SIZE:
        raise ValueError(
            f"Kunci HMAC harus bertipe bytes sepanjang {HMAC_KEY_SIZE} byte."
        )


def compute_hmac_sha256(mac_key: bytes, *parts: bytes) -> bytes:
    """Menghitung tag HMAC-SHA256 secara streaming atas satu atau lebih blok bytes."""
    _validate_mac_key(mac_key)
    mac = hmac.new(bytes(mac_key), digestmod=hashlib.sha256)
    for part in parts:
        mac.update(part)
    return mac.digest()


def verify_hmac_sha256(mac_key: bytes, expected_tag: bytes, *parts: bytes) -> bool:
    """Memverifikasi tag HMAC-SHA256 secara constant-time."""
    if not isinstance(expected_tag, (bytes, bytearray)) or len(expected_tag) != HMAC_TAG_SIZE:
        return False
    computed = compute_hmac_sha256(mac_key, *parts)
    return hmac.compare_digest(computed, bytes(expected_tag))


def compute_header_mac(header_mac_key: bytes, raw_header_body: bytes) -> bytes:
    """Menghitung HMAC-SHA256 untuk melindungi metadata header container .enc."""
    return compute_hmac_sha256(
        header_mac_key,
        b"HEADER|",
        struct.pack(">I", len(raw_header_body)),
        raw_header_body,
    )


def verify_header_mac(
    header_mac_key: bytes,
    raw_header_body: bytes,
    expected_tag: bytes,
) -> None:
    """Memverifikasi HMAC header container; melempar IntegrityError jika tidak cocok."""
    if not verify_hmac_sha256(
        header_mac_key,
        expected_tag,
        b"HEADER|",
        struct.pack(">I", len(raw_header_body)),
        raw_header_body,
    ):
        raise IntegrityError(
            "Autentikasi metadata header gagal: password salah atau header file rusak/dimodifikasi."
        )


def compute_chunk_mac(
    chunk_mac_key: bytes,
    header_mac: bytes,
    algorithm: AlgorithmCode,
    chunk_index: int,
    total_chunks: int,
    iv: bytes,
    ciphertext: bytes,
) -> bytes:
    """Menghitung HMAC-SHA256 untuk satu chunk terenkripsi.

    Mengikat header_mac, algoritma, urutan chunk, total chunk, IV, dan ciphertext
    sehingga modifikasi 1 bit, penukaran urutan chunk, pemotongan chunk, atau
    pencampuran chunk dari file lain langsung terdeteksi.
    """
    metadata_prefix = struct.pack(
        ">BQQII",
        int(algorithm),
        chunk_index,
        total_chunks,
        len(iv),
        len(ciphertext),
    )
    return compute_hmac_sha256(
        chunk_mac_key,
        b"CHUNK|",
        header_mac,
        metadata_prefix,
        iv,
        ciphertext,
    )


def verify_chunk_mac(
    chunk_mac_key: bytes,
    header_mac: bytes,
    algorithm: AlgorithmCode,
    chunk_index: int,
    total_chunks: int,
    iv: bytes,
    ciphertext: bytes,
    expected_tag: bytes,
) -> None:
    """Memverifikasi HMAC satu chunk sebelum dekripsi; melempar IntegrityError jika gagal."""
    computed = compute_chunk_mac(
        chunk_mac_key=chunk_mac_key,
        header_mac=header_mac,
        algorithm=algorithm,
        chunk_index=chunk_index,
        total_chunks=total_chunks,
        iv=iv,
        ciphertext=ciphertext,
    )
    if (
        not isinstance(expected_tag, (bytes, bytearray))
        or len(expected_tag) != HMAC_TAG_SIZE
        or not hmac.compare_digest(computed, bytes(expected_tag))
    ):
        raise IntegrityError(
            f"Autentikasi HMAC gagal pada chunk #{chunk_index}: "
            "file telah dimodifikasi, rusak, atau password tidak cocok."
        )


def compute_file_sha256(file_path: Path | str, buffer_size: int = 1024 * 1024) -> str:
    """Menghitung hash SHA-256 (hex) file secara streaming untuk verifikasi kesamaan file."""
    path = Path(file_path)
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            block = fh.read(buffer_size)
            if not block:
                break
            hasher.update(block)
    return hasher.hexdigest()
