"""Integration test untuk benchmark nyata, database SQLite, ekspor CSV, dan GUI."""

from __future__ import annotations

import os
from pathlib import Path

import pandas as pd

from config import PBKDF2_MIN_ITERATIONS
from core.benchmark import (
    calculate_throughput_mbps,
    generate_benchmark_video_sample,
    run_benchmark,
)
from database.database import DatabaseManager
from database.models import EncryptionHistoryRecord
from utils.export import export_benchmarks_to_csv, export_history_to_csv


def test_throughput_formula() -> None:
    # 10 MB / 2 detik = 5.0 MB/s
    ten_mb = 10 * 1024 * 1024
    assert calculate_throughput_mbps(ten_mb, 2.0) == 5.0
    assert calculate_throughput_mbps(ten_mb, 0.0) == 0.0


def test_real_benchmark_database_and_csv_export(tmp_path: Path) -> None:
    sample_video = generate_benchmark_video_sample(tmp_path / "bench_1MB.mp4", size_mb=1)
    assert sample_video.stat().st_size == 1024 * 1024

    db_path = tmp_path / "test_videocrypt.db"
    db = DatabaseManager(db_path=db_path)

    results = run_benchmark(
        input_files=[sample_video],
        iterations=2,
        pbkdf2_iterations=PBKDF2_MIN_ITERATIONS,
        db_manager=db,
    )

    # 1 file x 2 algoritma (AES & 3DES) x 2 iterasi = 4 hasil nyata
    assert len(results) == 4
    for item in results:
        assert item.encryption_time > 0
        assert item.decryption_time > 0
        assert item.throughput > 0
        assert item.memory_usage > 0
        assert item.integrity_verified is True
        assert item.files_identical is True
        assert item.integrity_status == "VALID & IDENTIK"

    # Verifikasi tersimpan di SQLite
    stored = db.get_all_benchmark_results()
    assert len(stored) == 4

    # Pastikan ekspor CSV benchmark valid
    bench_csv = export_benchmarks_to_csv(stored, tmp_path / "benchmarks.csv")
    df_bench = pd.read_csv(bench_csv)
    assert len(df_bench) == 4
    assert set(df_bench["algorithm"].unique()) == {"AES-256-CBC", "3DES-CBC"}

    # Verifikasi history & ekspor CSV history
    db.add_history(
        EncryptionHistoryRecord(
            filename="bench_1MB.mp4",
            original_size=1024 * 1024,
            algorithm="AES-256-CBC",
            encryption_time=0.12,
            decryption_time=None,
            output_path=str(tmp_path / "bench_1MB.mp4.enc"),
            status="SUCCESS",
        )
    )
    history_rows = db.get_all_history()
    assert len(history_rows) == 1
    hist_csv = export_history_to_csv(history_rows, tmp_path / "history.csv")
    df_hist = pd.read_csv(hist_csv)
    assert len(df_hist) == 1
    assert df_hist.iloc[0]["filename"] == "bench_1MB.mp4"


def test_gui_main_window_initializes_offscreen(tmp_path: Path) -> None:
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtWidgets import QApplication

    from gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    db = DatabaseManager(db_path=tmp_path / "gui_test.db")
    window = MainWindow(db_manager=db)
    assert window.stack.count() == 6
    for idx in range(6):
        window._switch_page(idx)
        assert window.stack.currentIndex() == idx
    window.close()
    app.processEvents()
