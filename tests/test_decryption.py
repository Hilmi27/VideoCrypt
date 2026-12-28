"""Integration test untuk dekripsi, integritas, dan keamanan kegagalan (core/decryption_engine.py)."""

from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest

from config import AlgorithmCode, CHUNK_SIZE, PBKDF2_MIN_ITERATIONS
from core.container_format import ContainerFormatError
from core.decryption_engine import decrypt_file
from core.encryption_engine import OperationCancelledError, encrypt_file
from core.integrity import IntegrityError, compute_file_sha256


@pytest.mark.parametrize(
    "algorithm", [AlgorithmCode.AES_256_CBC, AlgorithmCode.TRIPLE_DES_CBC]
)
def test_encrypt_decrypt_large_multichunk_file_identical(
    tmp_path: Path, algorithm: AlgorithmCode
) -> None:
    # 9 MiB -> 3 chunk (4 MiB + 4 MiB + 1 MiB) menguji streaming & padding chunk terakhir
    src = tmp_path / "large_video.mp4"
    src.write_bytes(os.urandom(9 * 1024 * 1024 + 137))
    orig_hash = compute_file_sha256(src)

    enc_res = encrypt_file(
        src,
        "VideoSecret#2024!",
        algorithm,
        output_dir=tmp_path / "enc",
        pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
    )
    assert enc_res.total_chunks == 3

    dec_res = decrypt_file(
        enc_res.output_path,
        "VideoSecret#2024!",
        output_dir=tmp_path / "dec",
    )
    assert dec_res.integrity_verified is True
    assert dec_res.output_path.name == "large_video.mp4"
    assert dec_res.decrypted_size == src.stat().st_size
    assert compute_file_sha256(dec_res.output_path) == orig_hash


@pytest.mark.parametrize(
    "algorithm", [AlgorithmCode.AES_256_CBC, AlgorithmCode.TRIPLE_DES_CBC]
)
def test_decrypt_empty_file_roundtrip(tmp_path: Path, algorithm: AlgorithmCode) -> None:
    src = tmp_path / "empty.mov"
    src.write_bytes(b"")

    enc_res = encrypt_file(
        src,
        "EmptyPass#2024",
        algorithm,
        output_dir=tmp_path / "enc",
        pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
    )
    dec_res = decrypt_file(
        enc_res.output_path,
        "EmptyPass#2024",
        output_dir=tmp_path / "dec",
    )
    assert dec_res.output_path.read_bytes() == b""


def test_wrong_password_rejected_and_produces_no_output(tmp_path: Path) -> None:
    src = tmp_path / "secret.mkv"
    src.write_bytes(os.urandom(64 * 1024))
    enc_res = encrypt_file(
        src,
        "CorrectPassword#1",
        AlgorithmCode.AES_256_CBC,
        output_dir=tmp_path / "enc",
        pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
    )
    dec_dir = tmp_path / "dec"

    with pytest.raises(IntegrityError):
        decrypt_file(enc_res.output_path, "WrongPassword#2", output_dir=dec_dir)

    assert not (dec_dir / "secret.mkv").exists()
    assert not dec_dir.exists() or list(dec_dir.glob("*")) == []


def test_modified_second_chunk_rejected_without_partial_plaintext(tmp_path: Path) -> None:
    # 2 chunk: chunk #0 valid, chunk #1 dimodifikasi 1 bit -> tidak boleh ada file plaintext parsial!
    src = tmp_path / "two_chunks.avi"
    src.write_bytes(os.urandom(CHUNK_SIZE + 50_000))
    enc_res = encrypt_file(
        src,
        "TamperTest#2024",
        AlgorithmCode.AES_256_CBC,
        output_dir=tmp_path / "enc",
        pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
    )

    tampered = bytearray(enc_res.output_path.read_bytes())
    tampered[-10] ^= 0xFF  # Modifikasi 1 byte pada chunk terakhir
    tampered_path = tmp_path / "enc" / "tampered.avi.enc"
    tampered_path.write_bytes(bytes(tampered))

    dec_dir = tmp_path / "dec"
    with pytest.raises(IntegrityError):
        decrypt_file(tampered_path, "TamperTest#2024", output_dir=dec_dir)

    assert not (dec_dir / "two_chunks.avi").exists()
    leftovers = list(dec_dir.glob("*")) if dec_dir.exists() else []
    assert leftovers == []


def test_corrupted_metadata_and_trailing_bytes_rejected(tmp_path: Path) -> None:
    src = tmp_path / "meta.wmv"
    src.write_bytes(os.urandom(32 * 1024))
    enc_res = encrypt_file(
        src,
        "MetaPass#2024",
        AlgorithmCode.TRIPLE_DES_CBC,
        output_dir=tmp_path / "enc",
        pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
    )

    # 1. Header magic dirusak -> ContainerFormatError
    bad_magic = tmp_path / "bad_magic.enc"
    raw = bytearray(enc_res.output_path.read_bytes())
    raw[0:4] = b"XXXX"
    bad_magic.write_bytes(bytes(raw))
    with pytest.raises(ContainerFormatError):
        decrypt_file(bad_magic, "MetaPass#2024", output_dir=tmp_path / "dec1")

    # 2. Trailing byte ditambahkan di akhir file -> IntegrityError
    trailing_file = tmp_path / "trailing.enc"
    trailing_file.write_bytes(enc_res.output_path.read_bytes() + b"\x00")
    dec_dir2 = tmp_path / "dec2"
    with pytest.raises(IntegrityError):
        decrypt_file(trailing_file, "MetaPass#2024", output_dir=dec_dir2)
    assert list(dec_dir2.glob("*")) == []


def test_decrypt_prevents_overwrite_and_handles_cancellation(tmp_path: Path) -> None:
    src = tmp_path / "overwrite_cancel.mp4"
    src.write_bytes(os.urandom(CHUNK_SIZE + 10_000))
    enc_res = encrypt_file(
        src,
        "Pass#2024",
        AlgorithmCode.AES_256_CBC,
        output_dir=tmp_path / "enc",
        pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
    )

    dec_dir = tmp_path / "dec"
    first = decrypt_file(enc_res.output_path, "Pass#2024", output_dir=dec_dir)
    assert first.output_path.exists()

    with pytest.raises(FileExistsError):
        decrypt_file(enc_res.output_path, "Pass#2024", output_dir=dec_dir, overwrite=False)

    # Uji pembatalan dekripsi
    cancel_dir = tmp_path / "cancel_dec"
    cancel_event = threading.Event()

    def _cancel(processed: int, _total: int, _msg: str) -> None:
        if processed > 0:
            cancel_event.set()

    with pytest.raises(OperationCancelledError):
        decrypt_file(
            enc_res.output_path,
            "Pass#2024",
            output_dir=cancel_dir,
            progress_callback=_cancel,
            cancel_event=cancel_event,
        )
    assert list(cancel_dir.glob("*")) == []
