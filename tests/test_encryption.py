"""Integration test untuk proses enkripsi file video (core/encryption_engine.py)."""

from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest

from config import (
    AlgorithmCode,
    CHUNK_SIZE,
    PBKDF2_MIN_ITERATIONS,
    SUPPORTED_VIDEO_EXTENSIONS,
)
from core.container_format import inspect_container_header
from core.encryption_engine import OperationCancelledError, encrypt_file


@pytest.mark.parametrize(
    "algorithm", [AlgorithmCode.AES_256_CBC, AlgorithmCode.TRIPLE_DES_CBC]
)
def test_encrypt_supported_video_formats(tmp_path: Path, algorithm: AlgorithmCode) -> None:
    for ext in SUPPORTED_VIDEO_EXTENSIONS:
        video = tmp_path / f"clip{ext}"
        video.write_bytes(os.urandom(128 * 1024))
        out_dir = tmp_path / f"out_{int(algorithm)}_{ext.lstrip('.')}"

        res = encrypt_file(
            video,
            "StrongPass#2024",
            algorithm,
            output_dir=out_dir,
            pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
        )
        assert res.output_path.name == f"clip{ext}.enc"
        assert res.output_path.is_file()
        assert res.encrypted_size > res.original_size

        header = inspect_container_header(res.output_path)
        assert header.algorithm == algorithm
        assert header.original_filename == f"clip{ext}"
        assert header.original_extension == ext


def test_encrypt_rejects_unsupported_extension(tmp_path: Path) -> None:
    bad_file = tmp_path / "notes.txt"
    bad_file.write_text("bukan video", encoding="utf-8")
    with pytest.raises(ValueError, match="tidak didukung"):
        encrypt_file(
            bad_file,
            "StrongPass#2024",
            AlgorithmCode.AES_256_CBC,
            pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
        )


def test_encrypt_handles_empty_file(tmp_path: Path) -> None:
    empty_video = tmp_path / "empty.mp4"
    empty_video.write_bytes(b"")
    res = encrypt_file(
        empty_video,
        "StrongPass#2024",
        AlgorithmCode.AES_256_CBC,
        pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
    )
    assert res.original_size == 0
    assert res.total_chunks == 0
    assert res.output_path.is_file()


def test_encrypt_prevents_overwrite_without_consent(tmp_path: Path) -> None:
    video = tmp_path / "sample.mp4"
    video.write_bytes(os.urandom(4096))

    first = encrypt_file(
        video,
        "StrongPass#2024",
        AlgorithmCode.AES_256_CBC,
        pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
    )
    assert first.output_path.exists()

    with pytest.raises(FileExistsError):
        encrypt_file(
            video,
            "StrongPass#2024",
            AlgorithmCode.AES_256_CBC,
            overwrite=False,
            pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
        )


def test_encrypt_cancellation_leaves_no_partial_or_temp_files(tmp_path: Path) -> None:
    video = tmp_path / "cancel_test.mp4"
    video.write_bytes(os.urandom(CHUNK_SIZE * 2 + 1024))
    out_dir = tmp_path / "out"
    cancel_event = threading.Event()

    def _cancel_after_first_chunk(processed: int, _total: int, _msg: str) -> None:
        if processed > 0:
            cancel_event.set()

    with pytest.raises(OperationCancelledError):
        encrypt_file(
            video,
            "StrongPass#2024",
            AlgorithmCode.AES_256_CBC,
            output_dir=out_dir,
            pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
            progress_callback=_cancel_after_first_chunk,
            cancel_event=cancel_event,
        )

    assert not (out_dir / "cancel_test.mp4.enc").exists()
    leftovers = list(out_dir.glob("*")) if out_dir.exists() else []
    assert leftovers == []
