"""Halaman Riwayat Aktivitas (History) enkripsi & dekripsi beserta ekspor CSV."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from config import REPORTS_DIR
from database.database import DatabaseManager
from database.models import EncryptionHistoryRecord
from utils.export import export_history_to_csv
from utils.file_validator import format_file_size


class HistoryPage(QWidget):
    """Halaman GUI untuk melihat riwayat proses enkripsi/dekripsi dan ekspor CSV."""

    def __init__(self, db_manager: DatabaseManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.db_manager = db_manager
        self._all_records: list[EncryptionHistoryRecord] = []
        self._filtered_records: list[EncryptionHistoryRecord] = []
        self._build_ui()
        self.refresh_data()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(14)

        title = QLabel("Riwayat Aktivitas")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Catatan seluruh proses enkripsi dan dekripsi (password dan kunci tidak pernah disimpan)."
        )
        subtitle.setStyleSheet("color: #94A3B8; font-size: 13px;")
        layout.addWidget(title)
        layout.addWidget(subtitle)

        # Toolbar filter & ekspor CSV
        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Cari nama file atau status...")
        self.search_input.textChanged.connect(self._apply_filters)

        self.algo_filter = QComboBox()
        self.algo_filter.addItems(["Semua Algoritma", "AES-256-CBC", "3DES-CBC"])
        self.algo_filter.currentIndexChanged.connect(self._apply_filters)

        self.refresh_btn = QPushButton("Segarkan")
        self.refresh_btn.setObjectName("PrimaryButton")
        self.refresh_btn.clicked.connect(self.refresh_data)

        self.export_btn = QPushButton("Ekspor CSV")
        self.export_btn.setObjectName("SuccessButton")
        self.export_btn.clicked.connect(self._export_csv)

        toolbar.addWidget(self.search_input, stretch=1)
        toolbar.addWidget(self.algo_filter)
        toolbar.addWidget(self.refresh_btn)
        toolbar.addWidget(self.export_btn)
        layout.addLayout(toolbar)

        # Tabel riwayat
        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels(
            [
                "Nama File",
                "Algoritma",
                "Ukuran File",
                "Waktu Enkripsi (dtk)",
                "Waktu Dekripsi (dtk)",
                "Status",
                "Tanggal",
                "Lokasi Output",
            ]
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.table, stretch=1)

    def refresh_data(self) -> None:
        """Memuat ulang seluruh riwayat dari SQLite."""
        self._all_records = self.db_manager.get_all_history()
        self._apply_filters()

    def _apply_filters(self) -> None:
        keyword = self.search_input.text().strip().lower()
        selected_algo = self.algo_filter.currentText()

        self._filtered_records = []
        for rec in self._all_records:
            if selected_algo != "Semua Algoritma" and rec.algorithm != selected_algo:
                continue
            if keyword and (
                keyword not in rec.filename.lower() and keyword not in rec.status.lower()
            ):
                continue
            self._filtered_records.append(rec)

        self.table.setRowCount(0)
        for rec in self._filtered_records:
            row = self.table.rowCount()
            self.table.insertRow(row)
            enc_str = (
                f"{rec.encryption_time:.4f}" if rec.encryption_time is not None else "-"
            )
            dec_str = (
                f"{rec.decryption_time:.4f}" if rec.decryption_time is not None else "-"
            )
            cells = [
                rec.filename,
                rec.algorithm,
                format_file_size(rec.original_size),
                enc_str,
                dec_str,
                rec.status,
                rec.created_at,
                rec.output_path,
            ]
            for col, text in enumerate(cells):
                self.table.setItem(row, col, QTableWidgetItem(text))

    def _export_csv(self) -> None:
        if not self._filtered_records:
            QMessageBox.information(
                self, "Tidak Ada Data", "Belum ada data riwayat untuk diekspor ke CSV."
            )
            return

        default_path = REPORTS_DIR / "encryption_history.csv"
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Ekspor Riwayat Aktivitas ke CSV",
            str(default_path),
            "CSV Files (*.csv)",
        )
        if path:
            export_history_to_csv(self._filtered_records, path)
            QMessageBox.information(
                self,
                "Ekspor CSV Berhasil",
                f"Riwayat aktivitas berhasil diekspor ke:\n{path}",
            )
