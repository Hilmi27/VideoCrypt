"""Jendela utama (MainWindow) aplikasi desktop VideoCrypt berbasis PySide6.

Menyediakan tema dark mode terpadu, sidebar navigasi kiri untuk 6 halaman
(Dashboard, Encryption, Decryption, Benchmark, Comparison, History), dan
sinkronisasi otomatis data antar halaman.
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from config import APP_NAME, APP_TITLE, APP_VERSION
from database.database import DatabaseManager
from gui.benchmark_page import BenchmarkPage
from gui.comparison_page import ComparisonPage
from gui.dashboard import DashboardPage
from gui.decryption_page import DecryptionPage
from gui.encryption_page import EncryptionPage
from gui.history_page import HistoryPage

DARK_THEME_QSS = """
QMainWindow, QWidget {
    background-color: #0F172A;
    color: #F8FAFC;
    font-family: "Segoe UI", Arial, sans-serif;
    font-size: 13px;
}

#Sidebar {
    background-color: #111827;
    border-right: 1px solid #1E293B;
}

#BrandTitle {
    color: #3B82F6;
    font-size: 22px;
    font-weight: 800;
}

#BrandSub {
    color: #94A3B8;
    font-size: 11px;
}

#PageTitle {
    color: #F8FAFC;
    font-size: 22px;
    font-weight: 700;
}

#SectionTitle {
    color: #E2E8F0;
    font-size: 14px;
    font-weight: 700;
}

#Card {
    background-color: #1E293B;
    border: 1px solid #334155;
    border-radius: 10px;
}

#WarningBanner {
    background-color: #451A03;
    border: 1px solid #D97706;
    border-radius: 8px;
}

QPushButton[nav="true"] {
    background-color: transparent;
    color: #CBD5E1;
    border: none;
    border-radius: 8px;
    padding: 11px 14px;
    text-align: left;
    font-size: 13px;
    font-weight: 600;
}

QPushButton[nav="true"]:hover {
    background-color: #1E293B;
    color: #FFFFFF;
}

QPushButton[nav="true"][active="true"] {
    background-color: #2563EB;
    color: #FFFFFF;
}

#PrimaryButton {
    background-color: #2563EB;
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 8px 16px;
    font-weight: 600;
}

#PrimaryButton:hover {
    background-color: #3B82F6;
}

#PrimaryButton:disabled {
    background-color: #334155;
    color: #94A3B8;
}

#SuccessButton {
    background-color: #059669;
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 8px 16px;
    font-weight: 700;
}

#SuccessButton:hover {
    background-color: #10B981;
}

#SuccessButton:disabled {
    background-color: #334155;
    color: #94A3B8;
}

#DangerButton {
    background-color: #DC2626;
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 8px 16px;
    font-weight: 700;
}

#DangerButton:hover {
    background-color: #EF4444;
}

#DangerButton:disabled {
    background-color: #334155;
    color: #94A3B8;
}

#SecondaryButton {
    background-color: #334155;
    color: #F8FAFC;
    border: 1px solid #475569;
    border-radius: 6px;
    padding: 8px 14px;
    font-weight: 600;
}

#SecondaryButton:hover {
    background-color: #475569;
}

QLineEdit, QComboBox, QSpinBox, QListWidget {
    background-color: #0F172A;
    color: #F8FAFC;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 7px 10px;
}

QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
    border: 1px solid #3B82F6;
}

QProgressBar {
    background-color: #0F172A;
    border: 1px solid #334155;
    border-radius: 6px;
    text-align: center;
    color: #F8FAFC;
    height: 22px;
    font-weight: 600;
}

QProgressBar::chunk {
    background-color: #2563EB;
    border-radius: 5px;
}

QTableWidget {
    background-color: #0F172A;
    alternate-background-color: #162033;
    gridline-color: #334155;
    border: 1px solid #334155;
    border-radius: 8px;
    color: #E2E8F0;
}

QHeaderView::section {
    background-color: #1E293B;
    color: #F8FAFC;
    padding: 8px;
    border: none;
    border-bottom: 1px solid #334155;
    font-weight: 700;
}

QCheckBox {
    color: #E2E8F0;
    spacing: 8px;
}
"""


class MainWindow(QMainWindow):
    """Jendela utama VideoCrypt dengan sidebar navigasi kiri dan 6 halaman fungsional."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        super().__init__()
        self.db_manager = db_manager
        self.setWindowTitle(APP_TITLE)
        self.resize(1220, 760)
        self.setMinimumSize(1024, 680)
        self.setStyleSheet(DARK_THEME_QSS)

        self._nav_buttons: list[QPushButton] = []
        self._build_ui()
        self._switch_page(0)

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)

        main_layout = QHBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # Sidebar navigasi kiri
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(220)
        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(16, 22, 16, 20)
        side_layout.setSpacing(8)

        brand_title = QLabel(APP_NAME)
        brand_title.setObjectName("BrandTitle")
        brand_sub = QLabel(f"AES-256 vs 3DES • v{APP_VERSION}")
        brand_sub.setObjectName("BrandSub")
        side_layout.addWidget(brand_title)
        side_layout.addWidget(brand_sub)
        side_layout.addSpacing(18)

        nav_items = [
            "Dashboard",
            "Encryption",
            "Decryption",
            "Benchmark",
            "Comparison",
            "History",
        ]
        for idx, label in enumerate(nav_items):
            btn = QPushButton(label)
            btn.setProperty("nav", True)
            btn.setProperty("active", False)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _checked=False, i=idx: self._switch_page(i))
            self._nav_buttons.append(btn)
            side_layout.addWidget(btn)

        side_layout.addStretch(1)

        footer = QLabel("Kriptografi Akademik\nChunk 4 MiB • EtM HMAC")
        footer.setStyleSheet("color: #64748B; font-size: 11px;")
        side_layout.addWidget(footer)

        # Stack 6 halaman aplikasi
        self.stack = QStackedWidget()
        self.dashboard_page = DashboardPage(self.db_manager)
        self.encryption_page = EncryptionPage(self.db_manager)
        self.decryption_page = DecryptionPage(self.db_manager)
        self.benchmark_page = BenchmarkPage(self.db_manager)
        self.comparison_page = ComparisonPage(self.db_manager)
        self.history_page = HistoryPage(self.db_manager)

        for page in (
            self.dashboard_page,
            self.encryption_page,
            self.decryption_page,
            self.benchmark_page,
            self.comparison_page,
            self.history_page,
        ):
            self.stack.addWidget(page)

        # Sinkronisasi data antar halaman saat proses baru selesai
        self.encryption_page.data_changed.connect(self._refresh_all_views)
        self.decryption_page.data_changed.connect(self._refresh_all_views)
        self.benchmark_page.data_changed.connect(self._refresh_all_views)

        main_layout.addWidget(sidebar)
        main_layout.addWidget(self.stack, stretch=1)

    def _switch_page(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        for i, btn in enumerate(self._nav_buttons):
            btn.setProperty("active", i == index)
            btn.style().unpolish(btn)
            btn.style().polish(btn)

        if index == 0:
            self.dashboard_page.refresh_data()
        elif index == 4:
            self.comparison_page.refresh_data()
        elif index == 5:
            self.history_page.refresh_data()

    def _refresh_all_views(self) -> None:
        self.dashboard_page.refresh_data()
        self.comparison_page.refresh_data()
        self.history_page.refresh_data()
