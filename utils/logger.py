"""Konfigurasi logging aplikasi VideoCrypt.

Catatan keamanan:
    Jangan pernah mencatat password, master key, atau chunk key ke log.
"""

from __future__ import annotations

import logging
from pathlib import Path

from config import LOG_FILE_PATH


def get_logger(name: str = "videocrypt", log_file: Path | str = LOG_FILE_PATH) -> logging.Logger:
    """Mengembalikan logger terkonfigurasi dengan output file dan konsol."""
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    log_path = Path(log_file)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(formatter)

    stream_handler = logging.StreamHandler()
    stream_handler.setLevel(logging.WARNING)
    stream_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)
    logger.propagate = False
    return logger
