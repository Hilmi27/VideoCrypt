"""Unit test untuk format container biner .enc (core/container_format.py)."""

from __future__ import annotations

import io
import os
import pytest

from config import AlgorithmCode, CHUNK_SIZE, HMAC_TAG_SIZE, PBKDF2_MIN_ITERATIONS, SALT_SIZE
from core.container_format import (
    ContainerFormatError,
    read_chunk_record,
    read_container_header,
    serialize_header_body,
    write_chunk_record,
    write_container_header,
)


def test_container_header_and_chunk_binary_roundtrip() -> None:
    salt = os.urandom(SALT_SIZE)
    header_mac = os.urandom(HMAC_TAG_SIZE)
    raw_body = serialize_header_body(
        algorithm=AlgorithmCode.AES_256_CBC,
        salt=salt,
        pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
        original_file_size=12345,
        chunk_size=CHUNK_SIZE,
        total_chunks=1,
        original_filename="C:/evil/../../demo_video.mp4",
        original_extension=".mp4",
    )

    buf = io.BytesIO()
    write_container_header(buf, raw_body, header_mac)

    iv = os.urandom(16)
    tag = os.urandom(HMAC_TAG_SIZE)
    ct = os.urandom(32)
    write_chunk_record(buf, chunk_index=0, iv=iv, hmac_tag=tag, ciphertext=ct)

    buf.seek(0)
    parsed = read_container_header(buf)
    assert parsed.algorithm == AlgorithmCode.AES_256_CBC
    assert parsed.salt == salt
    assert parsed.original_filename == "demo_video.mp4"  # Path traversal tersanitasi
    assert parsed.original_extension == ".mp4"
    assert parsed.original_file_size == 12345
    assert parsed.total_chunks == 1
    assert parsed.header_mac == header_mac
    assert parsed.raw_header_body == raw_body

    rec = read_chunk_record(
        buf,
        expected_index=0,
        algorithm=AlgorithmCode.AES_256_CBC,
        chunk_size=CHUNK_SIZE,
    )
    assert rec.chunk_index == 0
    assert rec.iv == iv
    assert rec.hmac_tag == tag
    assert rec.ciphertext == ct


def test_container_rejects_bad_magic_and_corrupted_metadata() -> None:
    with pytest.raises(ContainerFormatError, match="Magic"):
        read_container_header(io.BytesIO(b"NOPE" + b"\x00" * 80))

    # Inconsistent total_chunks vs original_file_size
    bad_body = serialize_header_body(
        algorithm=AlgorithmCode.TRIPLE_DES_CBC,
        salt=os.urandom(SALT_SIZE),
        pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
        original_file_size=1024,
        chunk_size=CHUNK_SIZE,
        total_chunks=5,  # Seharusnya 1
        original_filename="test.mkv",
        original_extension=".mkv",
    )
    buf = io.BytesIO()
    write_container_header(buf, bad_body, os.urandom(HMAC_TAG_SIZE))
    buf.seek(0)
    with pytest.raises(ContainerFormatError, match="tidak konsisten"):
        read_container_header(buf)


def test_container_rejects_out_of_order_chunk() -> None:
    buf = io.BytesIO()
    write_chunk_record(
        buf,
        chunk_index=2,
        iv=os.urandom(16),
        hmac_tag=os.urandom(HMAC_TAG_SIZE),
        ciphertext=os.urandom(32),
    )
    buf.seek(0)
    with pytest.raises(ContainerFormatError, match="Urutan chunk"):
        read_chunk_record(
            buf,
            expected_index=0,
            algorithm=AlgorithmCode.AES_256_CBC,
            chunk_size=CHUNK_SIZE,
        )
