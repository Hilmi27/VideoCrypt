"""Unit test untuk modul 3-Key Triple DES (core/triple_des_encryption.py)."""

from __future__ import annotations

import os
import pytest

from config import CHUNK_SIZE, TDES_BLOCK_SIZE, TDES_IV_SIZE, TDES_MAX_BLOCKS_PER_KEY
from core.triple_des_encryption import (
    adjust_and_validate_tdes_key,
    decrypt_tdes_cbc,
    encrypt_tdes_cbc,
    is_valid_tdes_3key,
    verify_tdes_block_limit,
)


def _make_valid_3key() -> bytes:
    k1 = bytes.fromhex("133457799BBCDFF1")
    k2 = bytes.fromhex("23456789ABCDEF01")
    k3 = bytes.fromhex("456789ABCDEF0123")
    return adjust_and_validate_tdes_key(k1 + k2 + k3)


def test_tdes_encrypt_decrypt_roundtrip_including_4mib_chunk() -> None:
    key = _make_valid_3key()
    for size in (0, 1, 7, 8, 9, 4096, CHUNK_SIZE):
        plaintext = os.urandom(size)
        iv, ciphertext = encrypt_tdes_cbc(plaintext, key)
        assert len(iv) == TDES_IV_SIZE
        assert len(ciphertext) % TDES_BLOCK_SIZE == 0
        assert (len(ciphertext) // TDES_BLOCK_SIZE) <= TDES_MAX_BLOCKS_PER_KEY
        assert decrypt_tdes_cbc(ciphertext, key, iv) == plaintext


def test_tdes_rejects_two_key_and_degenerate_keys() -> None:
    k1 = bytes.fromhex("133457799BBCDFF1")
    k2 = bytes.fromhex("23456789ABCDEF01")

    # 2-Key Triple DES (K1 == K3) wajib ditolak
    two_key_24 = k1 + k2 + k1
    assert not is_valid_tdes_3key(two_key_24)
    with pytest.raises(ValueError, match="2-Key"):
        adjust_and_validate_tdes_key(two_key_24)

    # 16-byte key (2-key) wajib ditolak
    with pytest.raises(ValueError):
        adjust_and_validate_tdes_key(k1 + k2)

    # Degenerat: K1 == K2 atau K2 == K3
    with pytest.raises(ValueError):
        adjust_and_validate_tdes_key(k1 + k1 + k2)
    with pytest.raises(ValueError):
        adjust_and_validate_tdes_key(k1 + k2 + k2)


def test_tdes_rejects_weak_des_subkeys() -> None:
    weak_k1 = bytes.fromhex("0101010101010101")
    k2 = bytes.fromhex("23456789ABCDEF01")
    k3 = bytes.fromhex("456789ABCDEF0123")
    with pytest.raises(ValueError, match="weak"):
        adjust_and_validate_tdes_key(weak_k1 + k2 + k3)


def test_tdes_enforces_nist_2_pow_20_block_limit() -> None:
    max_bytes = TDES_MAX_BLOCKS_PER_KEY * TDES_BLOCK_SIZE  # 8 MiB tepat
    verify_tdes_block_limit(max_bytes)

    with pytest.raises(ValueError, match="2\\^20"):
        verify_tdes_block_limit(max_bytes + TDES_BLOCK_SIZE)

    # Enkripsi data 8 MiB penuh akan ditambah 8 byte padding -> 2^20 + 1 blok -> wajib ditolak!
    key = _make_valid_3key()
    with pytest.raises(ValueError, match="2\\^20"):
        encrypt_tdes_cbc(b"\x00" * max_bytes, key)
