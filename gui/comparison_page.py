"""Halaman Perbandingan (Comparison) AES-256 vs Triple DES dengan grafik Matplotlib."""

from __future__ import annotations

from collections import defaultdict
from statistics import mean, stdev

from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
from matplotlib.figure import Figure
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from config import ALGORITHM_NAMES, AlgorithmCode, REPORTS_DIR
from database.database import DatabaseManager
from database.models import BenchmarkResultRecord
from utils.export import export_benchmarks_to_csv
from utils.file_validator import format_file_size

_AES_NAME = ALGORITHM_NAMES[AlgorithmCode.AES_256_CBC]
_TDES_NAME = ALGORITHM_NAMES[AlgorithmCode.TRIPLE_DES_CBC]

_CHART_OPTIONS: tuple[tuple[str, str, str], ...] = (
    ("encryption_time", "Perbandingan Waktu Enkripsi (detik)", "Waktu Enkripsi (dtk)"),
    ("decryption_time", "Perbandingan Waktu Dekripsi (detik)", "Waktu Dekripsi (dtk)"),
    ("throughput", "Perbandingan Throughput (MB/s)", "Throughput (MB/s)"),
    ("cpu_usage", "Perbandingan Penggunaan CPU (%)", "Penggunaan CPU (%)"),
    ("memory_usage", "Perbandingan Penggunaan RAM Puncak (MB)", "RAM Puncak (MB)"),
    ("overview", "Ringkasan Semua Metrik (5 Grafik)", ""),
)


class ComparisonPage(QWidget):
    """Halaman grafik perbandingan performa dan tabel ringkasan statistik benchmark."""

    def __init__(self, db_manager: DatabaseManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.db_manager = db_manager
        self._records: list[BenchmarkResultRecord] = []
        self._build_ui()
        self.refresh_data()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(14)

        header_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title = QLabel("Perbandingan Performa AES-256 vs Triple DES")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Visualisasi grafik dan ringkasan statistik dari data pengujian benchmark nyata."
        )
        subtitle.setStyleSheet("color: #94A3B8; font-size: 13px;")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header_row.addLayout(title_box, stretch=1)
        layout.addLayout(header_row)

        # Baris kontrol grafik & ekspor
        controls_row = QHBoxLayout()
        controls_row.setSpacing(10)

        chart_label = QLabel("Pilih Grafik:")
        chart_label.setStyleSheet("font-weight: 600; color: #E2E8F0;")
        self.chart_combo = QComboBox()
        for key, label, _ in _CHART_OPTIONS:
            self.chart_combo.addItem(label, key)
        self.chart_combo.currentIndexChanged.connect(self._render_chart)

        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.setObjectName("PrimaryButton")
        self.refresh_btn.clicked.connect(self.refresh_data)

        self.save_chart_btn = QPushButton("Simpan Grafik PNG")
        self.save_chart_btn.setObjectName("SecondaryButton")
        self.save_chart_btn.clicked.connect(self._save_chart_png)

        self.export_csv_btn = QPushButton("Ekspor CSV")
        self.export_csv_btn.setObjectName("SuccessButton")
        self.export_csv_btn.clicked.connect(self._export_csv)

        self.clear_btn = QPushButton("Hapus Data")
        self.clear_btn.setObjectName("DangerButton")
        self.clear_btn.clicked.connect(self._clear_data)

        controls_row.addWidget(chart_label)
        controls_row.addWidget(self.chart_combo, stretch=1)
        controls_row.addWidget(self.refresh_btn)
        controls_row.addWidget(self.save_chart_btn)
        controls_row.addWidget(self.export_csv_btn)
        controls_row.addWidget(self.clear_btn)
        layout.addLayout(controls_row)

        # Canvas Matplotlib
        chart_card = QFrame()
        chart_card.setObjectName("Card")
        chart_layout = QVBoxLayout(chart_card)
        chart_layout.setContentsMargins(12, 12, 12, 12)

        self.figure = Figure(figsize=(9, 4.4), dpi=100, facecolor="#1E293B")
        self.canvas = FigureCanvasQTAgg(self.figure)
        self.canvas.setMinimumHeight(320)
        chart_layout.addWidget(self.canvas)
        layout.addWidget(chart_card, stretch=3)

        # Tabel ringkasan statistik per file & algoritma
        table_title = QLabel("Tabel Ringkasan Hasil Pengujian (Rata-rata per File & Algoritma)")
        table_title.setObjectName("SectionTitle")
        layout.addWidget(table_title)

        self.summary_table = QTableWidget(0, 9)
        self.summary_table.setHorizontalHeaderLabels(
            [
                "File Uji",
                "Ukuran",
                "Algoritma",
                "N Iterasi",
                "Avg Enkripsi (dtk)",
                "Avg Dekripsi (dtk)",
                "Avg Throughput (MB/s)",
                "Avg CPU (%)",
                "Avg RAM (MB)",
            ]
        )
        self.summary_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.summary_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.summary_table.setAlternatingRowColors(True)
        layout.addWidget(self.summary_table, stretch=2)

    def refresh_data(self) -> None:
        """Memuat ulang seluruh hasil benchmark dari SQLite lalu merender tabel & grafik."""
        self._records = self.db_manager.get_all_benchmark_results()
        self._populate_summary_table()
        self._render_chart()

    def _group_records(
        self,
    ) -> tuple[list[tuple[str, int]], dict[tuple[str, int, str], list[BenchmarkResultRecord]]]:
        """Mengelompokkan hasil benchmark berdasarkan (filename, file_size) dan algoritma."""
        grouped: dict[tuple[str, int, str], list[BenchmarkResultRecord]] = defaultdict(list)
        file_keys: set[tuple[str, int]] = set()
        for rec in self._records:
            file_keys.add((rec.filename, rec.file_size))
            grouped[(rec.filename, rec.file_size, rec.algorithm)].append(rec)
        sorted_files = sorted(file_keys, key=lambda item: (item[1], item[0]))
        return sorted_files, grouped

    def _populate_summary_table(self) -> None:
        sorted_files, grouped = self._group_records()
        self.summary_table.setRowCount(0)

        for filename, file_size in sorted_files:
            for algo in (_AES_NAME, _TDES_NAME):
                recs = grouped.get((filename, file_size, algo), [])
                if not recs:
                    continue
                enc_avg = mean(r.encryption_time for r in recs)
                dec_avg = mean(r.decryption_time for r in recs)
                thr_avg = mean(r.throughput for r in recs)
                cpu_avg = mean(r.cpu_usage for r in recs)
                ram_avg = mean(r.memory_usage for r in recs)

                enc_sd = stdev(r.encryption_time for r in recs) if len(recs) > 1 else 0.0
                dec_sd = stdev(r.decryption_time for r in recs) if len(recs) > 1 else 0.0

                row = self.summary_table.rowCount()
                self.summary_table.insertRow(row)
                cells = [
                    filename,
                    format_file_size(file_size),
                    algo,
                    str(len(recs)),
                    f"{enc_avg:.4f} ± {enc_sd:.4f}",
                    f"{dec_avg:.4f} ± {dec_sd:.4f}",
                    f"{thr_avg:.2f}",
                    f"{cpu_avg:.2f}",
                    f"{ram_avg:.2f}",
                ]
                for col, text in enumerate(cells):
                    self.summary_table.setItem(row, col, QTableWidgetItem(text))

    def _style_axis(self, ax, title: str, ylabel: str) -> None:
        ax.set_facecolor("#0F172A")
        ax.set_title(title, color="#F8FAFC", fontsize=11, fontweight="bold", pad=10)
        ax.set_ylabel(ylabel, color="#CBD5E1", fontsize=9)
        ax.tick_params(colors="#CBD5E1", labelsize=8)
        ax.grid(axis="y", linestyle="--", alpha=0.25, color="#94A3B8")
        for spine in ax.spines.values():
            spine.set_color("#334155")

    def _plot_metric_on_axis(
        self,
        ax,
        metric_attr: str,
        title: str,
        ylabel: str,
        sorted_files: list[tuple[str, int]],
        grouped: dict[tuple[str, int, str], list[BenchmarkResultRecord]],
        show_values: bool = True,
    ) -> None:
        labels = [
            f"{name}\n({format_file_size(size)})" for name, size in sorted_files
        ]
        aes_vals = [
            mean(getattr(r, metric_attr) for r in grouped[(name, size, _AES_NAME)])
            if grouped.get((name, size, _AES_NAME))
            else 0.0
            for name, size in sorted_files
        ]
        tdes_vals = [
            mean(getattr(r, metric_attr) for r in grouped[(name, size, _TDES_NAME)])
            if grouped.get((name, size, _TDES_NAME))
            else 0.0
            for name, size in sorted_files
        ]

        x_positions = list(range(len(labels)))
        width = 0.36
        bars_aes = ax.bar(
            [x - width / 2 for x in x_positions],
            aes_vals,
            width=width,
            label=_AES_NAME,
            color="#3B82F6",
        )
        bars_tdes = ax.bar(
            [x + width / 2 for x in x_positions],
            tdes_vals,
            width=width,
            label=_TDES_NAME,
            color="#F59E0B",
        )

        self._style_axis(ax, title, ylabel)
        ax.set_xticks(x_positions)
        ax.set_xticklabels(labels)
        ax.legend(
            facecolor="#1E293B",
            edgecolor="#334155",
            labelcolor="#F8FAFC",
            fontsize=8,
        )

        if show_values:
            fmt = "{:.3f}" if "time" in metric_attr else "{:.2f}"
            for bar_group in (bars_aes, bars_tdes):
                for bar in bar_group:
                    height = bar.get_height()
                    if height > 0:
                        ax.annotate(
                            fmt.format(height),
                            xy=(bar.get_x() + bar.get_width() / 2, height),
                            xytext=(0, 3),
                            textcoords="offset points",
                            ha="center",
                            va="bottom",
                            color="#E2E8F0",
                            fontsize=8,
                        )

    def _render_chart(self) -> None:
        self.figure.clear()
        sorted_files, grouped = self._group_records()

        if not sorted_files:
            ax = self.figure.add_subplot(111)
            ax.set_facecolor("#0F172A")
            ax.text(
                0.5,
                0.5,
                "Belum ada data benchmark.\nJalankan pengujian pada menu Benchmark untuk menampilkan grafik.",
                color="#94A3B8",
                ha="center",
                va="center",
                fontsize=11,
            )
            ax.set_xticks([])
            ax.set_yticks([])
            for spine in ax.spines.values():
                spine.set_color("#334155")
            self.canvas.draw()
            return

        selected_key = self.chart_combo.currentData()
        if selected_key == "overview":
            metrics = _CHART_OPTIONS[:5]
            for idx, (attr, title, ylabel) in enumerate(metrics, start=1):
                ax = self.figure.add_subplot(2, 3, idx)
                self._plot_metric_on_axis(
                    ax,
                    attr,
                    title,
                    ylabel,
                    sorted_files,
                    grouped,
                    show_values=False,
                )
            self.figure.tight_layout(pad=1.6)
        else:
            title = ""
            ylabel = ""
            for key, label, unit in _CHART_OPTIONS:
                if key == selected_key:
                    title, ylabel = label, unit
                    break
            ax = self.figure.add_subplot(111)
            self._plot_metric_on_axis(
                ax,
                selected_key,
                title,
                ylabel,
                sorted_files,
                grouped,
                show_values=True,
            )
            self.figure.tight_layout(pad=1.8)

        self.canvas.draw()

    def _save_chart_png(self) -> None:
        if not self._records:
            QMessageBox.information(
                self, "Tidak Ada Data", "Belum ada grafik yang dapat disimpan."
            )
            return
        selected_key = self.chart_combo.currentData()
        default_name = REPORTS_DIR / f"grafik_{selected_key}.png"
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Simpan Grafik Perbandingan",
            str(default_name),
            "PNG Image (*.png)",
        )
        if path:
            self.figure.savefig(path, dpi=200, facecolor=self.figure.get_facecolor())
            QMessageBox.information(
                self, "Grafik Tersimpan", f"Grafik berhasil disimpan ke:\n{path}"
            )

    def _export_csv(self) -> None:
        if not self._records:
            QMessageBox.information(
                self, "Tidak Ada Data", "Belum ada data benchmark untuk diekspor."
            )
            return
        default_path = REPORTS_DIR / "benchmark_results.csv"
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Ekspor Hasil Benchmark ke CSV",
            str(default_path),
            "CSV Files (*.csv)",
        )
        if path:
            export_benchmarks_to_csv(self._records, path)
            QMessageBox.information(
                self, "Ekspor CSV Berhasil", f"Hasil benchmark diekspor ke:\n{path}"
            )

    def _clear_data(self) -> None:
        if not self._records:
            return
        reply = QMessageBox.question(
            self,
            "Hapus Data Benchmark",
            "Hapus seluruh data hasil benchmark dari database SQLite?\n"
            "Tindakan ini tidak dapat dibatalkan.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.db_manager.clear_benchmark_results()
            self.refresh_data()
