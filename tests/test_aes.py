"""Unit test untuk modul AES-256-CBC (core/aes_encryption.py)."""

from __future__ import annotations

import os
import pytest

from config import AES_BLOCK_SIZE, AES_IV_SIZE, AES_KEY_SIZE, CHUNK_SIZE
from core.aes_encryption import (
    decrypt_aes_cbc,
    encrypt_aes_cbc,
    generate_aes_iv,
    validate_aes_iv,
    validate_aes_key,
)


def test_aes_encrypt_decrypt_roundtrip_various_sizes() -> None:
    key = os.urandom(AES_KEY_SIZE)
    for size in (0, 1, 15, 16, 17, 1024, CHUNK_SIZE):
        plaintext = os.urandom(size)
        iv, ciphertext = encrypt_aes_cbc(plaintext, key)
        assert len(iv) == AES_IV_SIZE
        assert len(ciphertext) > 0
        assert len(ciphertext) % AES_BLOCK_SIZE == 0
        recovered = decrypt_aes_cbc(ciphertext, key, iv)
        assert recovered == plaintext


def test_aes_random_iv_produces_different_ciphertexts() -> None:
    key = os.urandom(AES_KEY_SIZE)
    plaintext = b"VideoCrypt AES-256-CBC test payload" * 10
    iv1, ct1 = encrypt_aes_cbc(plaintext, key)
    iv2, ct2 = encrypt_aes_cbc(plaintext, key)
    assert iv1 != iv2
    assert ct1 != ct2


def test_aes_rejects_invalid_key_and_iv_lengths() -> None:
    with pytest.raises(ValueError):
        validate_aes_key(b"short-key")
    with pytest.raises(ValueError):
        validate_aes_key(os.urandom(16))  # AES-128 tidak diizinkan, wajib AES-256
    with pytest.raises(ValueError):
        validate_aes_iv(os.urandom(8))
    with pytest.raises(ValueError):
        encrypt_aes_cbc(b"hello", os.urandom(24))


def test_aes_decrypt_rejects_corrupted_ciphertext_length() -> None:
    key = os.urandom(AES_KEY_SIZE)
    iv = generate_aes_iv()
    with pytest.raises(ValueError):
        decrypt_aes_cbc(b"", key, iv)
    with pytest.raises(ValueError):
        decrypt_aes_cbc(b"not-multiple-16", key, iv)
