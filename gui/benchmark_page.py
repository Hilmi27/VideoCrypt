"""Halaman Benchmark untuk pengujian performa nyata AES-256 vs 3-Key Triple DES."""

from __future__ import annotations

import threading
from pathlib import Path

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from config import (
    BENCHMARK_DEFAULT_ITERATIONS,
    BENCHMARK_SIZES_MB,
    INPUT_DIR,
    NIST_3DES_WARNING,
    SUPPORTED_VIDEO_EXTENSIONS,
)
from core.benchmark import (
    BenchmarkIterationResult,
    generate_benchmark_video_sample,
    run_benchmark,
)
from core.encryption_engine import OperationCancelledError
from database.database import DatabaseManager
from utils.file_validator import format_file_size, validate_video_file
from utils.logger import get_logger

logger = get_logger("videocrypt.gui.benchmark")


class BenchmarkWorker(QThread):
    """Worker background untuk menjalankan benchmark nyata tanpa membekukan GUI."""

    progress = Signal(int, str)
    iteration_done = Signal(object)
    finished_success = Signal(list)
    finished_error = Signal(str)
    finished_cancelled = Signal(str)

    def __init__(
        self,
        custom_files: list[Path],
        selected_sizes_mb: list[int],
        iterations: int,
        db_manager: DatabaseManager,
    ) -> None:
        super().__init__()
        self.custom_files = custom_files
        self.selected_sizes_mb = selected_sizes_mb
        self.iterations = iterations
        self.db_manager = db_manager
        self.cancel_event = threading.Event()

    def request_cancel(self) -> None:
        """Meminta pembatalan benchmark secara aman."""
        self.cancel_event.set()

    def run(self) -> None:
        try:
            test_files: list[Path] = list(self.custom_files)
            sample_dir = INPUT_DIR / "benchmark_samples"

            for idx, size_mb in enumerate(self.selected_sizes_mb, start=1):
                if self.cancel_event.is_set():
                    raise OperationCancelledError("Benchmark dibatalkan oleh pengguna.")
                sample_path = sample_dir / f"sample_{size_mb}MB.mp4"
                expected_bytes = size_mb * 1024 * 1024
                if not sample_path.is_file() or sample_path.stat().st_size != expected_bytes:
                    self.progress.emit(
                        0,
                        f"Menyiapkan file uji standar {size_mb} MB "
                        f"({idx}/{len(self.selected_sizes_mb)})...",
                    )
                    generate_benchmark_video_sample(
                        sample_path, size_mb, cancel_event=self.cancel_event
                    )
                test_files.append(sample_path)

            def _on_progress(done: int, total: int, message: str) -> None:
                pct = 0 if total <= 0 else min(100, int((done / total) * 100))
                self.progress.emit(pct, message)

            def _on_iteration(result: BenchmarkIterationResult) -> None:
                self.iteration_done.emit(result)

            results = run_benchmark(
                input_files=test_files,
                iterations=self.iterations,
                db_manager=self.db_manager,
                progress_callback=_on_progress,
                iteration_callback=_on_iteration,
                cancel_event=self.cancel_event,
            )
            self.finished_success.emit(results)
        except OperationCancelledError as exc:
            self.finished_cancelled.emit(str(exc))
        except Exception as exc:
            logger.exception("Error saat menjalankan benchmark")
            self.finished_error.emit(str(exc))


class BenchmarkPage(QWidget):
    """Halaman GUI untuk menjalankan pengujian performa AES-256 vs 3-Key Triple DES."""

    data_changed = Signal()

    def __init__(self, db_manager: DatabaseManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.db_manager = db_manager
        self._custom_files: list[Path] = []
        self._size_checkboxes: dict[int, QCheckBox] = {}
        self._worker: BenchmarkWorker | None = None
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(14)

        title = QLabel("Benchmark Performa AES-256 vs Triple DES")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Menguji file input yang sama persis untuk AES-256 dan 3-Key Triple DES "
            "dengan pengukuran nyata time.perf_counter(), psutil, dan verifikasi SHA-256."
        )
        subtitle.setStyleSheet("color: #94A3B8; font-size: 13px;")
        subtitle.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(subtitle)

        warning_label = QLabel(NIST_3DES_WARNING)
        warning_label.setWordWrap(True)
        warning_label.setStyleSheet(
            "background-color: #451A03; color: #FDE68A; border: 1px solid #D97706; "
            "border-radius: 6px; padding: 8px; font-size: 12px;"
        )
        layout.addWidget(warning_label)

        # Panel konfigurasi sumber file pengujian
        config_card = QFrame()
        config_card.setObjectName("Card")
        config_layout = QVBoxLayout(config_card)
        config_layout.setContentsMargins(16, 14, 16, 14)
        config_layout.setSpacing(10)

        # Pilihan ukuran standar 10, 50, 100, 250, 500 MB
        size_row = QHBoxLayout()
        size_title = QLabel("Ukuran File Uji Standar:")
        size_title.setStyleSheet("font-weight: 600; color: #E2E8F0;")
        size_row.addWidget(size_title)
        for size_mb in BENCHMARK_SIZES_MB:
            cb = QCheckBox(f"{size_mb} MB")
            if size_mb == 10:
                cb.setChecked(True)
            self._size_checkboxes[size_mb] = cb
            size_row.addWidget(cb)
        size_row.addStretch(1)
        config_layout.addLayout(size_row)

        # Pilihan file video nyata kustom
        custom_row = QHBoxLayout()
        self.add_file_btn = QPushButton("Tambah File Video Uji...")
        self.add_file_btn.setObjectName("PrimaryButton")
        self.add_file_btn.clicked.connect(self._add_custom_files)

        self.clear_files_btn = QPushButton("Hapus Daftar File")
        self.clear_files_btn.setObjectName("SecondaryButton")
        self.clear_files_btn.clicked.connect(self._clear_custom_files)

        iter_label = QLabel("Jumlah Pengulangan:")
        iter_label.setStyleSheet("font-weight: 600; color: #E2E8F0;")
        self.iter_spin = QSpinBox()
        self.iter_spin.setRange(1, 100)
        self.iter_spin.setValue(BENCHMARK_DEFAULT_ITERATIONS)
        self.iter_spin.setFixedWidth(80)

        custom_row.addWidget(self.add_file_btn)
        custom_row.addWidget(self.clear_files_btn)
        custom_row.addStretch(1)
        custom_row.addWidget(iter_label)
        custom_row.addWidget(self.iter_spin)
        config_layout.addLayout(custom_row)

        self.file_list = QListWidget()
        self.file_list.setMaximumHeight(75)
        config_layout.addWidget(self.file_list)

        layout.addWidget(config_card)

        # Tombol mulai & batalkan
        btn_row = QHBoxLayout()
        self.start_btn = QPushButton("Mulai Pengujian Benchmark")
        self.start_btn.setObjectName("SuccessButton")
        self.start_btn.setMinimumHeight(40)
        self.start_btn.clicked.connect(self._start_benchmark)

        self.cancel_btn = QPushButton("Batalkan")
        self.cancel_btn.setObjectName("DangerButton")
        self.cancel_btn.setMinimumHeight(40)
        self.cancel_btn.setFixedWidth(130)
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._cancel_benchmark)

        btn_row.addWidget(self.start_btn, stretch=1)
        btn_row.addWidget(self.cancel_btn)
        layout.addLayout(btn_row)

        # Progress bar & status
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.status_label = QLabel(
            "Status: Pilih ukuran standar atau tambahkan file video lalu klik Mulai Pengujian."
        )
        self.status_label.setStyleSheet("color: #CBD5E1; font-size: 13px;")
        layout.addWidget(self.progress_bar)
        layout.addWidget(self.status_label)

        # Tabel hasil pengujian live
        self.results_table = QTableWidget(0, 10)
        self.results_table.setHorizontalHeaderLabels(
            [
                "File",
                "Ukuran",
                "Algoritma",
                "Iterasi",
                "Enkripsi (dtk)",
                "Dekripsi (dtk)",
                "Throughput (MB/s)",
                "CPU (%)",
                "RAM (MB)",
                "Integritas",
            ]
        )
        self.results_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.results_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.results_table.setAlternatingRowColors(True)
        layout.addWidget(self.results_table, stretch=1)

    def _add_custom_files(self) -> None:
        patterns = " ".join(f"*{ext}" for ext in SUPPORTED_VIDEO_EXTENSIONS)
        files, _ = QFileDialog.getOpenFileNames(
            self,
            "Pilih File Video Pengujian",
            "",
            f"Video Files ({patterns});;All Files (*.*)",
        )
        for path_str in files:
            try:
                info = validate_video_file(path_str)
            except Exception as exc:
                QMessageBox.warning(self, "File Tidak Valid", str(exc))
                continue
            if info.path not in self._custom_files:
                self._custom_files.append(info.path)
                self.file_list.addItem(
                    f"{info.filename} ({format_file_size(info.size_bytes)}) — {info.path}"
                )

    def _clear_custom_files(self) -> None:
        self._custom_files.clear()
        self.file_list.clear()

    def _set_running_state(self, running: bool) -> None:
        self.add_file_btn.setEnabled(not running)
        self.clear_files_btn.setEnabled(not running)
        self.iter_spin.setEnabled(not running)
        for cb in self._size_checkboxes.values():
            cb.setEnabled(not running)
        self.start_btn.setEnabled(not running)
        self.cancel_btn.setEnabled(running)

    def _start_benchmark(self) -> None:
        selected_sizes = [
            size for size, cb in self._size_checkboxes.items() if cb.isChecked()
        ]
        if not self._custom_files and not selected_sizes:
            QMessageBox.warning(
                self,
                "Belum Ada Target Pengujian",
                "Centang minimal satu ukuran file standar atau tambahkan file video uji.",
            )
            return

        iterations = self.iter_spin.value()
        self.results_table.setRowCount(0)
        self.progress_bar.setValue(0)
        self._set_running_state(True)
        self.status_label.setStyleSheet("color: #93C5FD; font-size: 13px;")
        self.status_label.setText("Status: Memulai pengujian benchmark nyata...")

        self._worker = BenchmarkWorker(
            custom_files=list(self._custom_files),
            selected_sizes_mb=selected_sizes,
            iterations=iterations,
            db_manager=self.db_manager,
        )
        self._worker.progress.connect(self._on_progress)
        self._worker.iteration_done.connect(self._on_iteration_done)
        self._worker.finished_success.connect(self._on_success)
        self._worker.finished_error.connect(self._on_error)
        self._worker.finished_cancelled.connect(self._on_cancelled)
        self._worker.start()

    def _cancel_benchmark(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            self.status_label.setText("Status: Membatalkan benchmark...")
            self.cancel_btn.setEnabled(False)
            self._worker.request_cancel()

    def _on_progress(self, pct: int, message: str) -> None:
        self.progress_bar.setValue(pct)
        self.status_label.setText(f"Status: {message}")

    def _on_iteration_done(self, result: BenchmarkIterationResult) -> None:
        row = self.results_table.rowCount()
        self.results_table.insertRow(row)
        values = [
            result.filename,
            format_file_size(result.file_size),
            result.algorithm_name,
            str(result.iteration),
            f"{result.encryption_time:.4f}",
            f"{result.decryption_time:.4f}",
            f"{result.throughput:.2f}",
            f"{result.cpu_usage:.2f}",
            f"{result.memory_usage:.2f}",
            result.integrity_status,
        ]
        for col, text in enumerate(values):
            self.results_table.setItem(row, col, QTableWidgetItem(text))
        self.results_table.scrollToBottom()
        self.data_changed.emit()

    def _on_success(self, results: list[BenchmarkIterationResult]) -> None:
        self._set_running_state(False)
        self.progress_bar.setValue(100)
        self.status_label.setStyleSheet("color: #34D399; font-size: 13px; font-weight: 600;")
        self.status_label.setText(
            f"Status: Pengujian selesai! {len(results)} baris hasil tersimpan di SQLite. "
            "Buka menu Comparison untuk melihat grafik."
        )
        self.data_changed.emit()
        QMessageBox.information(
            self,
            "Benchmark Selesai",
            f"Seluruh {len(results)} pengujian berhasil diselesaikan dan disimpan ke database.\n"
            "Buka halaman Comparison untuk analisis grafik atau ekspor CSV.",
        )

    def _on_error(self, message: str) -> None:
        self._set_running_state(False)
        self.status_label.setStyleSheet("color: #F87171; font-size: 13px; font-weight: 600;")
        self.status_label.setText(f"Status: Error benchmark — {message}")
        QMessageBox.critical(self, "Benchmark Gagal", message)

    def _on_cancelled(self, message: str) -> None:
        self._set_running_state(False)
        self.status_label.setStyleSheet("color: #FBBF24; font-size: 13px; font-weight: 600;")
        self.status_label.setText(f"Status: {message}")
        self.data_changed.emit()
