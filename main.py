"""Entry point utama aplikasi desktop VideoCrypt."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from config import APP_NAME, ensure_directories
from database.database import DatabaseManager
from gui.main_window import MainWindow
from utils.logger import get_logger


def main() -> int:
    """Menginisialisasi direktori, database, dan menjalankan GUI PySide6 VideoCrypt."""
    ensure_directories()
    logger = get_logger("videocrypt")
    logger.info("Memulai aplikasi %s", APP_NAME)

    db_manager = DatabaseManager()

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)

    window = MainWindow(db_manager=db_manager)
    window.show()

    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
