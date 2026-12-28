"""Implementasi algoritma enkripsi dan dekripsi AES-256 mode CBC dengan PKCS7.

Modul ini hanya menangani operasi kriptografi blok/chunk AES-256 secara murni
(tanpa ketergantungan GUI atau database). Autentikasi integritas (HMAC-SHA256)
dilakukan secara terpisah pada layer Encrypt-then-MAC.
"""

from __future__ import annotations

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

from config import AES_BLOCK_SIZE, AES_IV_SIZE, AES_KEY_SIZE


def generate_aes_iv() -> bytes:
    """Menghasilkan Initialization Vector (IV) acak kriptografis sepanjang 16 byte."""
    return get_random_bytes(AES_IV_SIZE)


def validate_aes_key(key: bytes) -> None:
    """Memvalidasi panjang kunci AES-256 (harus tepat 32 byte / 256-bit)."""
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("Kunci AES harus bertipe bytes.")
    if len(key) != AES_KEY_SIZE:
        raise ValueError(
            f"Panjang kunci AES-256 harus {AES_KEY_SIZE} byte, diterima {len(key)} byte."
        )


def validate_aes_iv(iv: bytes) -> None:
    """Memvalidasi panjang IV AES-CBC (harus tepat 16 byte / 128-bit)."""
    if not isinstance(iv, (bytes, bytearray)):
        raise TypeError("IV AES harus bertipe bytes.")
    if len(iv) != AES_IV_SIZE:
        raise ValueError(
            f"Panjang IV AES-CBC harus {AES_IV_SIZE} byte, diterima {len(iv)} byte."
        )


def encrypt_aes_cbc(
    plaintext: bytes,
    key: bytes,
    iv: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Mengenkripsi data biner menggunakan AES-256 mode CBC dan padding PKCS7.

    Args:
        plaintext: Data biner yang akan dienkripsi (boleh kosong b"").
        key: Kunci enkripsi AES-256 sepanjang 32 byte.
        iv: IV acak sepanjang 16 byte. Jika None, IV baru akan dibangkitkan otomatis.

    Returns:
        Tuple (iv, ciphertext) dalam bentuk bytes.
    """
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("Plaintext harus bertipe bytes.")

    validate_aes_key(key)
    actual_iv = generate_aes_iv() if iv is None else bytes(iv)
    validate_aes_iv(actual_iv)

    cipher = AES.new(bytes(key), AES.MODE_CBC, iv=actual_iv)
    padded_data = pad(bytes(plaintext), AES_BLOCK_SIZE, style="pkcs7")
    ciphertext = cipher.encrypt(padded_data)
    return actual_iv, ciphertext


def decrypt_aes_cbc(
    ciphertext: bytes,
    key: bytes,
    iv: bytes,
) -> bytes:
    """Mendekripsi ciphertext menggunakan AES-256 mode CBC dan unpadding PKCS7.

    Catatan keamanan:
        Fungsi ini HARUS dipanggil setelah verifikasi HMAC-SHA256 berhasil
        (Encrypt-then-MAC) untuk mencegah serangan padding oracle.

    Args:
        ciphertext: Data terenkripsi (panjang > 0 dan kelipatan 16 byte).
        key: Kunci enkripsi AES-256 sepanjang 32 byte.
        iv: IV 16 byte yang digunakan saat enkripsi.

    Returns:
        Data plaintext asli dalam bentuk bytes.
    """
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise TypeError("Ciphertext harus bertipe bytes.")

    validate_aes_key(key)
    validate_aes_iv(iv)

    if len(ciphertext) == 0 or len(ciphertext) % AES_BLOCK_SIZE != 0:
        raise ValueError(
            f"Panjang ciphertext AES-CBC tidak valid ({len(ciphertext)} byte); "
            f"harus kelipatan {AES_BLOCK_SIZE} byte dan tidak kosong."
        )

    cipher = AES.new(bytes(key), AES.MODE_CBC, iv=bytes(iv))
    padded_plaintext = cipher.decrypt(bytes(ciphertext))
    try:
        return unpad(padded_plaintext, AES_BLOCK_SIZE, style="pkcs7")
    except ValueError as exc:
        raise ValueError(
            "Padding PKCS7 AES-256 tidak valid (kunci/IV salah atau data rusak)."
        ) from exc
