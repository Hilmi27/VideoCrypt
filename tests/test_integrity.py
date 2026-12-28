"""Unit test untuk manajemen kunci (PBKDF2, domain separation) dan HMAC-SHA256."""

from __future__ import annotations

import os
import pytest

from config import AlgorithmCode, PBKDF2_MIN_ITERATIONS
from core.integrity import (
    IntegrityError,
    compute_chunk_mac,
    compute_header_mac,
    verify_chunk_mac,
    verify_header_mac,
)
from core.key_manager import (
    derive_chunk_keys,
    derive_header_mac_key,
    derive_master_key,
    generate_salt,
)
from core.triple_des_encryption import is_valid_tdes_3key


def test_pbkdf2_master_key_derivation_and_salt_uniqueness() -> None:
    salt1 = generate_salt()
    salt2 = generate_salt()
    assert salt1 != salt2

    mk1 = derive_master_key("SuperSecret#123", salt1, iterations=PBKDF2_MIN_ITERATIONS)
    mk1_again = derive_master_key("SuperSecret#123", salt1, iterations=PBKDF2_MIN_ITERATIONS)
    mk2 = derive_master_key("SuperSecret#123", salt2, iterations=PBKDF2_MIN_ITERATIONS)
    mk_wrong = derive_master_key("WrongPass#123", salt1, iterations=PBKDF2_MIN_ITERATIONS)

    assert mk1 == mk1_again
    assert mk1 != mk2
    assert mk1 != mk_wrong


def test_domain_separation_produces_distinct_keys() -> None:
    salt = generate_salt()
    master = derive_master_key("DomainSepTest#2024", salt, iterations=PBKDF2_MIN_ITERATIONS)

    hdr_aes = derive_header_mac_key(master, AlgorithmCode.AES_256_CBC)
    hdr_tdes = derive_header_mac_key(master, AlgorithmCode.TRIPLE_DES_CBC)
    assert hdr_aes != hdr_tdes

    aes_c0 = derive_chunk_keys(master, AlgorithmCode.AES_256_CBC, 0)
    aes_c1 = derive_chunk_keys(master, AlgorithmCode.AES_256_CBC, 1)
    tdes_c0 = derive_chunk_keys(master, AlgorithmCode.TRIPLE_DES_CBC, 0)
    tdes_c1 = derive_chunk_keys(master, AlgorithmCode.TRIPLE_DES_CBC, 1)

    # Kunci enkripsi dan kunci MAC harus selalu berbeda
    assert aes_c0.encryption_key != aes_c0.mac_key
    assert aes_c0.mac_key != hdr_aes
    # Tiap chunk punya key bundle sendiri
    assert aes_c0.encryption_key != aes_c1.encryption_key
    assert aes_c0.mac_key != aes_c1.mac_key
    assert tdes_c0.encryption_key != tdes_c1.encryption_key
    assert tdes_c0.mac_key != tdes_c1.mac_key
    # Kunci 3DES turunan wajib lolos validasi 3-key 3TDEA
    assert is_valid_tdes_3key(tdes_c0.encryption_key)
    assert is_valid_tdes_3key(tdes_c1.encryption_key)


def test_header_and_chunk_hmac_detects_tampering() -> None:
    salt = generate_salt()
    master = derive_master_key("IntegrityTest#2024", salt, iterations=PBKDF2_MIN_ITERATIONS)
    hdr_key = derive_header_mac_key(master, AlgorithmCode.AES_256_CBC)
    chunk_keys = derive_chunk_keys(master, AlgorithmCode.AES_256_CBC, 0)

    raw_header = b"VCRY-sample-header-bytes"
    header_mac = compute_header_mac(hdr_key, raw_header)
    verify_header_mac(hdr_key, raw_header, header_mac)

    # Ubah 1 byte header -> harus gagal
    tampered_header = bytearray(raw_header)
    tampered_header[0] ^= 0x01
    with pytest.raises(IntegrityError):
        verify_header_mac(hdr_key, bytes(tampered_header), header_mac)

    iv = os.urandom(16)
    ct = os.urandom(64)
    chunk_mac = compute_chunk_mac(
        chunk_keys.mac_key,
        header_mac,
        AlgorithmCode.AES_256_CBC,
        0,
        2,
        iv,
        ct,
    )
    verify_chunk_mac(
        chunk_keys.mac_key,
        header_mac,
        AlgorithmCode.AES_256_CBC,
        0,
        2,
        iv,
        ct,
        chunk_mac,
    )

    # Ubah 1 bit ciphertext -> ditolak
    bad_ct = bytearray(ct)
    bad_ct[-1] ^= 0x80
    with pytest.raises(IntegrityError):
        verify_chunk_mac(
            chunk_keys.mac_key,
            header_mac,
            AlgorithmCode.AES_256_CBC,
            0,
            2,
            iv,
            bytes(bad_ct),
            chunk_mac,
        )

    # Ubah urutan chunk -> ditolak
    with pytest.raises(IntegrityError):
        verify_chunk_mac(
            chunk_keys.mac_key,
            header_mac,
            AlgorithmCode.AES_256_CBC,
            1,
            2,
            iv,
            ct,
            chunk_mac,
        )
