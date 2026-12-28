"""Utilitas ekspor riwayat aktivitas dan hasil benchmark ke format CSV via Pandas."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from database.models import BenchmarkResultRecord, EncryptionHistoryRecord


def export_history_to_csv(
    records: list[EncryptionHistoryRecord],
    output_path: Path | str,
) -> Path:
    """Mengekspor daftar `EncryptionHistoryRecord` ke file CSV (UTF-8 BOM untuk Excel)."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    columns = [
        "id",
        "filename",
        "original_size",
        "algorithm",
        "encryption_time",
        "decryption_time",
        "output_path",
        "status",
        "created_at",
    ]
    rows = [record.to_dict() for record in records]
    df = pd.DataFrame(rows, columns=columns)
    df.to_csv(target, index=False, encoding="utf-8-sig")
    return target


def export_benchmarks_to_csv(
    records: list[BenchmarkResultRecord],
    output_path: Path | str,
) -> Path:
    """Mengekspor daftar `BenchmarkResultRecord` ke file CSV (UTF-8 BOM untuk Excel)."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    columns = [
        "id",
        "filename",
        "file_size",
        "algorithm",
        "iteration",
        "encryption_time",
        "decryption_time",
        "throughput",
        "cpu_usage",
        "memory_usage",
        "integrity_status",
        "created_at",
    ]
    rows = [record.to_dict() for record in records]
    df = pd.DataFrame(rows, columns=columns)
    df.to_csv(target, index=False, encoding="utf-8-sig")
    return target
