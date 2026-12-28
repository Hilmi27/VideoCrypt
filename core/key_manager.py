"""Manajemen derivasi kunci (PBKDF2-HMAC-SHA256) dan domain separation per chunk.

Prinsip keamanan yang diterapkan:
    1. Password tidak pernah disimpan ke disk atau database.
    2. Master key diturunkan dari password + salt acak menggunakan PBKDF2-HMAC-SHA256.
    3. Kunci enkripsi dan kunci MAC selalu terpisah melalui domain separation.
    4. Setiap chunk memiliki encryption key dan MAC key unik berdasarkan
       (master_key, algorithm, chunk_index), sehingga tidak pernah ada satu key bundle
       3DES yang dipakai berulang untuk seluruh video.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes

from config import (
    AES_KEY_SIZE,
    AlgorithmCode,
    HMAC_KEY_SIZE,
    MASTER_KEY_SIZE,
    PBKDF2_DEFAULT_ITERATIONS,
    PBKDF2_MIN_ITERATIONS,
    SALT_SIZE,
    TDES_KEY_SIZE,
)
from core.triple_des_encryption import adjust_and_validate_tdes_key

_DOMAIN_HEADER_MAC = b"VideoCrypt|v1|header-mac|"
_DOMAIN_CHUNK_ENC = b"VideoCrypt|v1|chunk-enc|"
_DOMAIN_CHUNK_MAC = b"VideoCrypt|v1|chunk-mac|"
_MAX_TDES_DERIVATION_ATTEMPTS = 128


@dataclass(frozen=True, slots=True)
class ChunkKeys:
    """Pasangan kunci enkripsi dan kunci HMAC khusus untuk satu chunk."""

    encryption_key: bytes
    mac_key: bytes


def generate_salt(length: int = SALT_SIZE) -> bytes:
    """Menghasilkan salt acak kriptografis (default 32 byte / 256-bit)."""
    if length < 16:
        raise ValueError("Panjang salt minimal 16 byte untuk keamanan memadai.")
    return get_random_bytes(length)


def derive_master_key(
    password: str,
    salt: bytes,
    iterations: int = PBKDF2_DEFAULT_ITERATIONS,
) -> bytes:
    """Menurunkan master key 32 byte dari password menggunakan PBKDF2-HMAC-SHA256.

    Args:
        password: Password pengguna (tidak boleh kosong).
        salt: Salt acak minimal 16 byte.
        iterations: Jumlah iterasi PBKDF2 (minimal PBKDF2_MIN_ITERATIONS).

    Returns:
        Master key sepanjang 32 byte.
    """
    if not isinstance(password, str) or len(password) == 0:
        raise ValueError("Password tidak boleh kosong.")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 16:
        raise ValueError("Salt harus bertipe bytes dengan panjang minimal 16 byte.")
    if not isinstance(iterations, int) or iterations < PBKDF2_MIN_ITERATIONS:
        raise ValueError(
            f"Jumlah iterasi PBKDF2 minimal {PBKDF2_MIN_ITERATIONS:,}, "
            f"diterima {iterations}."
        )

    return PBKDF2(
        password=password.encode("utf-8"),
        salt=bytes(salt),
        dkLen=MASTER_KEY_SIZE,
        count=iterations,
        hmac_hash_module=SHA256,
    )


def _validate_master_key(master_key: bytes) -> None:
    """Memvalidasi panjang master key."""
    if not isinstance(master_key, (bytes, bytearray)) or len(master_key) != MASTER_KEY_SIZE:
        raise ValueError(
            f"Master key harus bertipe bytes sepanjang {MASTER_KEY_SIZE} byte."
        )


def _hmac_expand(master_key: bytes, context: bytes) -> bytes:
    """Menurunkan subkey 32 byte secara deterministik menggunakan HMAC-SHA256."""
    return hmac.new(bytes(master_key), context, hashlib.sha256).digest()


def derive_header_mac_key(master_key: bytes, algorithm: AlgorithmCode) -> bytes:
    """Menurunkan kunci HMAC khusus untuk autentikasi metadata header container."""
    _validate_master_key(master_key)
    context = _DOMAIN_HEADER_MAC + struct.pack(">B", int(algorithm))
    key = _hmac_expand(master_key, context)
    assert len(key) == HMAC_KEY_SIZE
    return key


def derive_chunk_keys(
    master_key: bytes,
    algorithm: AlgorithmCode,
    chunk_index: int,
) -> ChunkKeys:
    """Menurunkan encryption key dan MAC key terpisah untuk chunk tertentu.

    Menggunakan domain separation yang mengikat:
        - label tujuan ("chunk-enc" vs "chunk-mac"),
        - identitas algoritma (AES-256-CBC atau 3DES-CBC),
        - nomor urut chunk (chunk_index).

    Untuk Triple DES, kunci 24 byte otomatis disesuaikan parity-nya dan dipastikan
    bukan 2-key, bukan degenerat, serta bebas dari DES weak keys.
    """
    _validate_master_key(master_key)
    if not isinstance(chunk_index, int) or chunk_index < 0:
        raise ValueError(f"chunk_index harus integer >= 0, diterima {chunk_index}.")

    mac_context = _DOMAIN_CHUNK_MAC + struct.pack(">BQ", int(algorithm), chunk_index)
    mac_key = _hmac_expand(master_key, mac_context)

    if algorithm == AlgorithmCode.AES_256_CBC:
        enc_context = _DOMAIN_CHUNK_ENC + struct.pack(">BQ", int(algorithm), chunk_index)
        enc_key = _hmac_expand(master_key, enc_context)[:AES_KEY_SIZE]
        return ChunkKeys(encryption_key=enc_key, mac_key=mac_key)

    if algorithm == AlgorithmCode.TRIPLE_DES_CBC:
        for attempt in range(_MAX_TDES_DERIVATION_ATTEMPTS):
            enc_context = _DOMAIN_CHUNK_ENC + struct.pack(
                ">BQI", int(algorithm), chunk_index, attempt
            )
            candidate = _hmac_expand(master_key, enc_context)[:TDES_KEY_SIZE]
            try:
                validated_tdes_key = adjust_and_validate_tdes_key(candidate)
                return ChunkKeys(encryption_key=validated_tdes_key, mac_key=mac_key)
            except ValueError:
                continue
        raise RuntimeError(
            "Gagal menurunkan kunci 3-Key Triple DES yang valid setelah batas percobaan."
        )

    raise ValueError(f"Algoritma tidak didukung: {algorithm!r}")
