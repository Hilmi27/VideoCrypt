"""Halaman Dashboard untuk aplikasi VideoCrypt."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from config import APP_DESCRIPTION, APP_NAME, APP_VERSION, NIST_3DES_WARNING
from database.database import DatabaseManager
from database.models import BenchmarkResultRecord
from utils.file_validator import format_file_size


def _create_stat_card(title: str, value: str, accent_color: str) -> tuple[QFrame, QLabel]:
    """Membuat kartu statistik ringkas bergaya dark mode."""
    card = QFrame()
    card.setObjectName("Card")
    layout = QVBoxLayout(card)
    layout.setContentsMargins(18, 16, 18, 16)
    layout.setSpacing(6)

    title_label = QLabel(title)
    title_label.setStyleSheet("color: #94A3B8; font-size: 12px; font-weight: 600;")

    value_label = QLabel(value)
    value_label.setStyleSheet(
        f"color: {accent_color}; font-size: 26px; font-weight: 700;"
    )

    layout.addWidget(title_label)
    layout.addWidget(value_label)
    return card, value_label


class DashboardPage(QWidget):
    """Halaman utama yang menampilkan ringkasan sistem, statistik, dan peringatan NIST."""

    def __init__(self, db_manager: DatabaseManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.db_manager = db_manager
        self._build_ui()
        self.refresh_data()

    def _build_ui(self) -> None:
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(24, 24, 24, 24)
        root_layout.setSpacing(18)

        # Header judul & tombol refresh
        header_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(4)

        app_title = QLabel(f"{APP_NAME}  v{APP_VERSION}")
        app_title.setObjectName("PageTitle")
        desc_label = QLabel(APP_DESCRIPTION)
        desc_label.setWordWrap(True)
        desc_label.setStyleSheet("color: #CBD5E1; font-size: 13px;")

        title_box.addWidget(app_title)
        title_box.addWidget(desc_label)

        refresh_btn = QPushButton("Segarkan Data")
        refresh_btn.setObjectName("PrimaryButton")
        refresh_btn.setFixedWidth(140)
        refresh_btn.clicked.connect(self.refresh_data)

        header_row.addLayout(title_box, stretch=1)
        header_row.addWidget(refresh_btn, alignment=Qt.AlignmentFlag.AlignTop)
        root_layout.addLayout(header_row)

        # Banner peringatan NIST
        warning_frame = QFrame()
        warning_frame.setObjectName("WarningBanner")
        warning_layout = QVBoxLayout(warning_frame)
        warning_layout.setContentsMargins(16, 12, 16, 12)
        warning_label = QLabel(NIST_3DES_WARNING)
        warning_label.setWordWrap(True)
        warning_label.setStyleSheet("color: #FEF3C7; font-size: 12px; font-weight: 500;")
        warning_layout.addWidget(warning_label)
        root_layout.addWidget(warning_frame)

        # Kartu statistik
        stats_grid = QGridLayout()
        stats_grid.setSpacing(14)

        enc_card, self.enc_count_label = _create_stat_card(
            "Total Enkripsi Berhasil", "0", "#3B82F6"
        )
        dec_card, self.dec_count_label = _create_stat_card(
            "Total Dekripsi Berhasil", "0", "#10B981"
        )
        bench_card, self.bench_count_label = _create_stat_card(
            "Total Data Pengujian Benchmark", "0", "#60A5FA"
        )

        stats_grid.addWidget(enc_card, 0, 0)
        stats_grid.addWidget(dec_card, 0, 1)
        stats_grid.addWidget(bench_card, 0, 2)
        root_layout.addLayout(stats_grid)

        # Kartu algoritma tersedia
        algo_card = QFrame()
        algo_card.setObjectName("Card")
        algo_layout = QVBoxLayout(algo_card)
        algo_layout.setContentsMargins(18, 16, 18, 16)
        algo_layout.setSpacing(8)

        algo_heading = QLabel("Algoritma Kriptografi yang Tersedia")
        algo_heading.setObjectName("SectionTitle")
        algo_layout.addWidget(algo_heading)

        aes_info = QLabel(
            "• AES-256-CBC (Rekomendasi Keamanan): Kunci 256-bit, blok 128-bit, "
            "IV acak 16 byte per chunk (4 MiB), padding PKCS7, PBKDF2-HMAC-SHA256, "
            "dan Encrypt-then-MAC (HMAC-SHA256)."
        )
        aes_info.setWordWrap(True)
        aes_info.setStyleSheet("color: #E2E8F0; font-size: 13px;")

        tdes_info = QLabel(
            "• 3-Key Triple DES / 3TDEA-CBC (Pembanding Historis Akademik): Kunci 192-bit "
            "(24 byte, K1 ≠ K2 ≠ K3 ≠ K1, parity checked), blok 64-bit, IV acak 8 byte "
            "per chunk (4 MiB, ≤ 2²⁰ blok/key bundle), padding PKCS7, dan Encrypt-then-MAC."
        )
        tdes_info.setWordWrap(True)
        tdes_info.setStyleSheet("color: #FCD34D; font-size: 13px;")

        algo_layout.addWidget(aes_info)
        algo_layout.addWidget(tdes_info)
        root_layout.addWidget(algo_card)

        # Kartu ringkasan pengujian terakhir
        latest_card = QFrame()
        latest_card.setObjectName("Card")
        latest_layout = QVBoxLayout(latest_card)
        latest_layout.setContentsMargins(18, 16, 18, 16)
        latest_layout.setSpacing(8)

        latest_heading = QLabel("Ringkasan Pengujian Benchmark Terakhir")
        latest_heading.setObjectName("SectionTitle")
        latest_layout.addWidget(latest_heading)

        self.latest_benchmark_label = QLabel(
            "Belum ada data pengujian benchmark. Jalankan pengujian pada menu Benchmark."
        )
        self.latest_benchmark_label.setWordWrap(True)
        self.latest_benchmark_label.setStyleSheet("color: #CBD5E1; font-size: 13px;")
        latest_layout.addWidget(self.latest_benchmark_label)

        root_layout.addWidget(latest_card)
        root_layout.addStretch(1)

    def refresh_data(self) -> None:
        """Memuat ulang statistik terbaru dari database SQLite."""
        stats = self.db_manager.get_dashboard_stats()
        self.enc_count_label.setText(str(stats["encryption_count"]))
        self.dec_count_label.setText(str(stats["decryption_count"]))
        self.bench_count_label.setText(str(stats["benchmark_count"]))

        latest = stats["latest_benchmark"]
        if isinstance(latest, BenchmarkResultRecord):
            self.latest_benchmark_label.setText(
                f"File: {latest.filename} ({format_file_size(latest.file_size)})  |  "
                f"Algoritma: {latest.algorithm} (Iterasi #{latest.iteration})\n"
                f"Waktu Enkripsi: {latest.encryption_time:.4f} dtk  |  "
                f"Waktu Dekripsi: {latest.decryption_time:.4f} dtk  |  "
                f"Throughput: {latest.throughput:.2f} MB/s\n"
                f"CPU: {latest.cpu_usage:.2f}%  |  RAM Puncak: {latest.memory_usage:.2f} MB  |  "
                f"Integritas: {latest.integrity_status}  |  Waktu: {latest.created_at}"
            )
        else:
            self.latest_benchmark_label.setText(
                "Belum ada data pengujian benchmark. Jalankan pengujian pada menu Benchmark."
            )
