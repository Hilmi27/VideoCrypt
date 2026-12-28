"""Implementasi algoritma enkripsi dan dekripsi 3-Key Triple DES (3TDEA) mode CBC.

PERINGATAN KEAMANAN (NIST):
    Triple DES (TDEA) sudah tidak diperbolehkan oleh NIST untuk mengenkripsi
    informasi baru sejak 1 Januari 2024. Modul ini disediakan HANYA sebagai
    algoritma pembanding historis untuk penelitian akademik, bukan rekomendasi
    keamanan produksi.

Ketentuan kriptografi yang ditegakkan:
    - Wajib 3-Key Triple DES (24 byte = K1 || K2 || K3) dengan K1 != K2 != K3 != K1.
    - Menolak 2-Key Triple DES (K1 == K3) dan kunci degenerat (K1 == K2 atau K2 == K3).
    - Pemeriksaan odd parity melalui DES3.adjust_key_parity serta penolakan DES weak keys.
    - Memverifikasi batas historis NIST maksimal 2^20 blok 64-bit per key bundle.
"""

from __future__ import annotations

from Crypto.Cipher import DES3
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

from config import (
    TDES_BLOCK_SIZE,
    TDES_IV_SIZE,
    TDES_KEY_SIZE,
    TDES_MAX_BLOCKS_PER_KEY,
)

# 4 DES weak keys standar (sudah dalam odd parity) yang wajib dihindari pada K1, K2, K3
_DES_WEAK_KEYS: frozenset[bytes] = frozenset(
    {
        bytes.fromhex("0101010101010101"),
        bytes.fromhex("FEFEFEFEFEFEFEFE"),
        bytes.fromhex("E0E0E0E0F1F1F1F1"),
        bytes.fromhex("1F1F1F1F0E0E0E0E"),
    }
)


def generate_tdes_iv() -> bytes:
    """Menghasilkan Initialization Vector (IV) acak kriptografis sepanjang 8 byte."""
    return get_random_bytes(TDES_IV_SIZE)


def validate_tdes_iv(iv: bytes) -> None:
    """Memvalidasi panjang IV Triple DES CBC (harus tepat 8 byte / 64-bit)."""
    if not isinstance(iv, (bytes, bytearray)):
        raise TypeError("IV Triple DES harus bertipe bytes.")
    if len(iv) != TDES_IV_SIZE:
        raise ValueError(
            f"Panjang IV Triple DES harus {TDES_IV_SIZE} byte, diterima {len(iv)} byte."
        )


def adjust_and_validate_tdes_key(raw_key: bytes) -> bytes:
    """Menyesuaikan parity bit dan memvalidasi bahwa kunci adalah 3-Key 3TDEA valid.

    Args:
        raw_key: Kandidat kunci sepanjang 24 byte.

    Returns:
        Kunci 24 byte yang sudah disesuaikan odd parity-nya dan lolos semua validasi.

    Raises:
        TypeError: Jika kunci bukan bytes/bytearray.
        ValueError: Jika panjang != 24 byte, degenerat, 2-key 3DES, atau mengandung DES weak key.
    """
    if not isinstance(raw_key, (bytes, bytearray)):
        raise TypeError("Kunci Triple DES harus bertipe bytes.")
    if len(raw_key) != TDES_KEY_SIZE:
        raise ValueError(
            f"Panjang kunci 3-Key Triple DES harus {TDES_KEY_SIZE} byte, "
            f"diterima {len(raw_key)} byte."
        )

    try:
        adjusted_key = DES3.adjust_key_parity(bytes(raw_key))
    except ValueError as exc:
        raise ValueError(
            "Kunci Triple DES degenerat (K1 == K2 atau K2 == K3) ditolak."
        ) from exc

    k1 = adjusted_key[0:8]
    k2 = adjusted_key[8:16]
    k3 = adjusted_key[16:24]

    if k1 == k2 or k2 == k3:
        raise ValueError("Kunci Triple DES degenerat (subkey berdekatan sama) ditolak.")
    if k1 == k3:
        raise ValueError(
            "Kunci 2-Key Triple DES (K1 == K3) tidak diizinkan; gunakan 3-Key Triple DES."
        )

    if k1 in _DES_WEAK_KEYS or k2 in _DES_WEAK_KEYS or k3 in _DES_WEAK_KEYS:
        raise ValueError("Kunci Triple DES mengandung subkey DES lemah (weak key).")

    return adjusted_key


def is_valid_tdes_3key(key: bytes) -> bool:
    """Mengembalikan True jika kunci valid sebagai 3-Key Triple DES (3TDEA)."""
    try:
        adjust_and_validate_tdes_key(key)
        return True
    except (TypeError, ValueError):
        return False


def verify_tdes_block_limit(ciphertext_length: int) -> None:
    """Memverifikasi batas historis NIST: maksimal 2^20 blok 64-bit per key bundle.

    Args:
        ciphertext_length: Panjang ciphertext dalam byte setelah padding PKCS7.

    Raises:
        ValueError: Jika panjang ciphertext tidak kelipatan 8 atau melebihi 2^20 blok.
    """
    if ciphertext_length <= 0 or ciphertext_length % TDES_BLOCK_SIZE != 0:
        raise ValueError(
            f"Panjang ciphertext Triple DES tidak valid ({ciphertext_length} byte); "
            f"harus kelipatan {TDES_BLOCK_SIZE} byte dan > 0."
        )

    block_count = ciphertext_length // TDES_BLOCK_SIZE
    if block_count > TDES_MAX_BLOCKS_PER_KEY:
        raise ValueError(
            f"Ukuran ciphertext Triple DES ({block_count:,} blok 64-bit) melebihi "
            f"batas historis NIST {TDES_MAX_BLOCKS_PER_KEY:,} blok (2^20) per key bundle."
        )


def encrypt_tdes_cbc(
    plaintext: bytes,
    key: bytes,
    iv: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Mengenkripsi data biner menggunakan 3-Key Triple DES mode CBC dan PKCS7.

    Args:
        plaintext: Data biner yang akan dienkripsi (maksimal 1 chunk <= 4 MiB).
        key: Kunci 3-Key Triple DES sepanjang 24 byte.
        iv: IV acak 8 byte. Jika None, IV baru akan dibangkitkan otomatis.

    Returns:
        Tuple (iv, ciphertext) dalam bentuk bytes.
    """
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("Plaintext harus bertipe bytes.")

    validated_key = adjust_and_validate_tdes_key(key)
    actual_iv = generate_tdes_iv() if iv is None else bytes(iv)
    validate_tdes_iv(actual_iv)

    padded_data = pad(bytes(plaintext), TDES_BLOCK_SIZE, style="pkcs7")
    verify_tdes_block_limit(len(padded_data))

    cipher = DES3.new(validated_key, DES3.MODE_CBC, iv=actual_iv)
    ciphertext = cipher.encrypt(padded_data)
    verify_tdes_block_limit(len(ciphertext))
    return actual_iv, ciphertext


def decrypt_tdes_cbc(
    ciphertext: bytes,
    key: bytes,
    iv: bytes,
) -> bytes:
    """Mendekripsi ciphertext menggunakan 3-Key Triple DES mode CBC dan unpadding PKCS7.

    Catatan keamanan:
        Fungsi ini HARUS dipanggil setelah verifikasi HMAC-SHA256 berhasil
        (Encrypt-then-MAC).

    Args:
        ciphertext: Data terenkripsi (kelipatan 8 byte dan <= 2^20 blok).
        key: Kunci 3-Key Triple DES sepanjang 24 byte.
        iv: IV 8 byte yang digunakan saat enkripsi.

    Returns:
        Data plaintext asli dalam bentuk bytes.
    """
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise TypeError("Ciphertext harus bertipe bytes.")

    validated_key = adjust_and_validate_tdes_key(key)
    validate_tdes_iv(iv)
    verify_tdes_block_limit(len(ciphertext))

    cipher = DES3.new(validated_key, DES3.MODE_CBC, iv=bytes(iv))
    padded_plaintext = cipher.decrypt(bytes(ciphertext))
    try:
        return unpad(padded_plaintext, TDES_BLOCK_SIZE, style="pkcs7")
    except ValueError as exc:
        raise ValueError(
            "Padding PKCS7 Triple DES tidak valid (kunci/IV salah atau data rusak)."
        ) from exc
