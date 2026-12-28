"""Halaman Enkripsi Video berbasis PySide6 dengan QThread worker."""

from __future__ import annotations

import threading
from pathlib import Path

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from config import (
    ALGORITHM_NAMES,
    AlgorithmCode,
    NIST_3DES_WARNING,
    OUTPUT_DIR,
    SUPPORTED_VIDEO_EXTENSIONS,
)
from core.encryption_engine import (
    EncryptionResult,
    OperationCancelledError,
    encrypt_file,
)
from core.file_handler import build_encrypted_output_path
from database.database import DatabaseManager
from database.models import EncryptionHistoryRecord
from utils.file_validator import format_file_size, validate_video_file
from utils.logger import get_logger

logger = get_logger("videocrypt.gui.encryption")


class EncryptionWorker(QThread):
    """Worker background untuk menjalankan enkripsi file tanpa membekukan GUI."""

    progress = Signal(int, str)
    finished_success = Signal(object)
    finished_error = Signal(str)
    finished_cancelled = Signal(str)

    def __init__(
        self,
        input_path: Path,
        output_path: Path,
        password: str,
        algorithm: AlgorithmCode,
        overwrite: bool,
    ) -> None:
        super().__init__()
        self.input_path = input_path
        self.output_path = output_path
        self.password = password
        self.algorithm = algorithm
        self.overwrite = overwrite
        self.cancel_event = threading.Event()

    def request_cancel(self) -> None:
        """Meminta pembatalan enkripsi secara aman."""
        self.cancel_event.set()

    def run(self) -> None:
        def _on_progress(processed: int, total: int, message: str) -> None:
            pct = 100 if total <= 0 else min(100, int((processed / total) * 100))
            self.progress.emit(pct, message)

        try:
            result = encrypt_file(
                input_path=self.input_path,
                password=self.password,
                algorithm=self.algorithm,
                output_path=self.output_path,
                overwrite=self.overwrite,
                progress_callback=_on_progress,
                cancel_event=self.cancel_event,
            )
            self.finished_success.emit(result)
        except OperationCancelledError as exc:
            self.finished_cancelled.emit(str(exc))
        except Exception as exc:
            logger.exception("Gagal melakukan enkripsi file %s", self.input_path.name)
            self.finished_error.emit(str(exc))


class EncryptionPage(QWidget):
    """Halaman GUI untuk enkripsi file video menggunakan AES-256 atau 3-Key Triple DES."""

    data_changed = Signal()

    def __init__(self, db_manager: DatabaseManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.db_manager = db_manager
        self._selected_file: Path | None = None
        self._selected_size: int = 0
        self._output_dir: Path = OUTPUT_DIR
        self._worker: EncryptionWorker | None = None
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)

        title = QLabel("Enkripsi File Video")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Enkripsi biner streaming berbasis chunk 4 MiB dengan Encrypt-then-MAC (HMAC-SHA256)."
        )
        subtitle.setStyleSheet("color: #94A3B8; font-size: 13px;")
        layout.addWidget(title)
        layout.addWidget(subtitle)

        # Kartu pemilihan file video
        file_card = QFrame()
        file_card.setObjectName("Card")
        file_layout = QVBoxLayout(file_card)
        file_layout.setContentsMargins(18, 16, 18, 16)
        file_layout.setSpacing(10)

        picker_row = QHBoxLayout()
        self.select_file_btn = QPushButton("Pilih File Video...")
        self.select_file_btn.setObjectName("PrimaryButton")
        self.select_file_btn.setFixedWidth(180)
        self.select_file_btn.clicked.connect(self._choose_video_file)

        self.file_path_label = QLabel("Belum ada file video yang dipilih.")
        self.file_path_label.setStyleSheet("color: #CBD5E1;")
        self.file_path_label.setWordWrap(True)

        picker_row.addWidget(self.select_file_btn)
        picker_row.addWidget(self.file_path_label, stretch=1)
        file_layout.addLayout(picker_row)

        info_form = QFormLayout()
        info_form.setSpacing(6)
        self.filename_value = QLabel("-")
        self.size_value = QLabel("-")
        self.format_value = QLabel("-")
        info_form.addRow("Nama File:", self.filename_value)
        info_form.addRow("Ukuran File:", self.size_value)
        info_form.addRow("Format Video:", self.format_value)
        file_layout.addLayout(info_form)
        layout.addWidget(file_card)

        # Kartu konfigurasi algoritma, password, & lokasi output
        config_card = QFrame()
        config_card.setObjectName("Card")
        config_layout = QVBoxLayout(config_card)
        config_layout.setContentsMargins(18, 16, 18, 16)
        config_layout.setSpacing(10)

        form = QFormLayout()
        form.setSpacing(10)

        self.algo_combo = QComboBox()
        self.algo_combo.addItem("AES-256-CBC (Rekomendasi)", AlgorithmCode.AES_256_CBC)
        self.algo_combo.addItem(
            "3-Key Triple DES / 3TDEA-CBC (Eksperimen Akademik)",
            AlgorithmCode.TRIPLE_DES_CBC,
        )
        self.algo_combo.currentIndexChanged.connect(self._on_algorithm_changed)
        form.addRow("Algoritma:", self.algo_combo)

        self.tdes_warning_label = QLabel(NIST_3DES_WARNING)
        self.tdes_warning_label.setWordWrap(True)
        self.tdes_warning_label.setStyleSheet(
            "background-color: #451A03; color: #FDE68A; border: 1px solid #D97706; "
            "border-radius: 6px; padding: 8px; font-size: 12px;"
        )
        self.tdes_warning_label.setVisible(False)
        form.addRow("", self.tdes_warning_label)

        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_input.setPlaceholderText("Masukkan password kuat (minimal 8 karakter)")
        form.addRow("Password:", self.password_input)

        self.confirm_password_input = QLineEdit()
        self.confirm_password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_password_input.setPlaceholderText("Ulangi password")
        form.addRow("Konfirmasi Password:", self.confirm_password_input)

        self.show_password_cb = QCheckBox("Tampilkan password")
        self.show_password_cb.toggled.connect(self._toggle_password_visibility)
        form.addRow("", self.show_password_cb)

        out_row = QHBoxLayout()
        self.output_dir_input = QLineEdit(str(self._output_dir))
        self.output_dir_input.setReadOnly(True)
        self.choose_out_btn = QPushButton("Ubah Folder")
        self.choose_out_btn.setObjectName("SecondaryButton")
        self.choose_out_btn.clicked.connect(self._choose_output_dir)
        out_row.addWidget(self.output_dir_input, stretch=1)
        out_row.addWidget(self.choose_out_btn)
        form.addRow("Folder Output:", out_row)

        config_layout.addLayout(form)
        layout.addWidget(config_card)

        # Tombol aksi & progress bar
        action_row = QHBoxLayout()
        self.encrypt_btn = QPushButton("Encrypt Video")
        self.encrypt_btn.setObjectName("SuccessButton")
        self.encrypt_btn.setMinimumHeight(40)
        self.encrypt_btn.clicked.connect(self._start_encryption)

        self.cancel_btn = QPushButton("Batalkan")
        self.cancel_btn.setObjectName("DangerButton")
        self.cancel_btn.setMinimumHeight(40)
        self.cancel_btn.setFixedWidth(130)
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._cancel_encryption)

        action_row.addWidget(self.encrypt_btn, stretch=1)
        action_row.addWidget(self.cancel_btn)
        layout.addLayout(action_row)

        status_card = QFrame()
        status_card.setObjectName("Card")
        status_layout = QVBoxLayout(status_card)
        status_layout.setContentsMargins(18, 14, 18, 14)
        status_layout.setSpacing(8)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)

        self.status_label = QLabel("Status: Siap melakukan enkripsi.")
        self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet("color: #CBD5E1; font-size: 13px;")

        self.output_path_label = QLabel("Lokasi Output: -")
        self.output_path_label.setWordWrap(True)
        self.output_path_label.setStyleSheet("color: #93C5FD; font-size: 12px;")

        status_layout.addWidget(self.progress_bar)
        status_layout.addWidget(self.status_label)
        status_layout.addWidget(self.output_path_label)
        layout.addWidget(status_card)
        layout.addStretch(1)

    def _on_algorithm_changed(self) -> None:
        algo = self.algo_combo.currentData()
        self.tdes_warning_label.setVisible(algo == AlgorithmCode.TRIPLE_DES_CBC)

    def _toggle_password_visibility(self, checked: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        self.password_input.setEchoMode(mode)
        self.confirm_password_input.setEchoMode(mode)

    def _choose_video_file(self) -> None:
        patterns = " ".join(f"*{ext}" for ext in SUPPORTED_VIDEO_EXTENSIONS)
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Pilih File Video",
            "",
            f"Video Files ({patterns});;All Files (*.*)",
        )
        if not file_path:
            return

        try:
            info = validate_video_file(file_path)
        except Exception as exc:
            QMessageBox.warning(self, "File Tidak Valid", str(exc))
            return

        self._selected_file = info.path
        self._selected_size = info.size_bytes
        self.file_path_label.setText(str(info.path))
        self.filename_value.setText(info.filename)
        self.size_value.setText(f"{format_file_size(info.size_bytes)} ({info.size_bytes:,} byte)")
        self.format_value.setText(info.extension.upper().lstrip("."))

        expected_out = build_encrypted_output_path(info.path, output_dir=self._output_dir)
        self.output_path_label.setText(f"Lokasi Output: {expected_out}")
        self.status_label.setText("Status: File video valid dan siap dienkripsi.")
        self.progress_bar.setValue(0)

    def _choose_output_dir(self) -> None:
        folder = QFileDialog.getExistingDirectory(
            self, "Pilih Folder Output", str(self._output_dir)
        )
        if folder:
            self._output_dir = Path(folder)
            self.output_dir_input.setText(str(self._output_dir))
            if self._selected_file is not None:
                expected_out = build_encrypted_output_path(
                    self._selected_file, output_dir=self._output_dir
                )
                self.output_path_label.setText(f"Lokasi Output: {expected_out}")

    def _set_running_state(self, running: bool) -> None:
        self.select_file_btn.setEnabled(not running)
        self.algo_combo.setEnabled(not running)
        self.password_input.setEnabled(not running)
        self.confirm_password_input.setEnabled(not running)
        self.choose_out_btn.setEnabled(not running)
        self.encrypt_btn.setEnabled(not running)
        self.cancel_btn.setEnabled(running)

    def _start_encryption(self) -> None:
        if self._selected_file is None:
            QMessageBox.warning(self, "Belum Ada File", "Pilih file video terlebih dahulu.")
            return

        password = self.password_input.text()
        confirm = self.confirm_password_input.text()
        if not password:
            QMessageBox.warning(self, "Password Kosong", "Password tidak boleh kosong.")
            return
        if len(password) < 8:
            QMessageBox.warning(
                self,
                "Password Terlalu Pendek",
                "Gunakan password minimal 8 karakter demi keamanan derivasi kunci.",
            )
            return
        if password != confirm:
            QMessageBox.warning(
                self,
                "Password Tidak Cocok",
                "Konfirmasi password tidak sama dengan password yang dimasukkan.",
            )
            return

        algorithm: AlgorithmCode = self.algo_combo.currentData()
        target_path = build_encrypted_output_path(
            self._selected_file, output_dir=self._output_dir
        )

        overwrite = False
        if target_path.exists():
            reply = QMessageBox.question(
                self,
                "Konfirmasi Timpa File",
                f"File output sudah ada:\n{target_path}\n\nApakah Anda ingin menimpanya?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
            overwrite = True

        self._set_running_state(True)
        self.progress_bar.setValue(0)
        self.status_label.setText("Status: Memulai proses enkripsi...")

        self._worker = EncryptionWorker(
            input_path=self._selected_file,
            output_path=target_path,
            password=password,
            algorithm=algorithm,
            overwrite=overwrite,
        )
        self._worker.progress.connect(self._on_progress)
        self._worker.finished_success.connect(self._on_success)
        self._worker.finished_error.connect(self._on_error)
        self._worker.finished_cancelled.connect(self._on_cancelled)
        self._worker.start()

    def _cancel_encryption(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            self.status_label.setText("Status: Membatalkan proses enkripsi...")
            self.cancel_btn.setEnabled(False)
            self._worker.request_cancel()

    def _on_progress(self, pct: int, message: str) -> None:
        self.progress_bar.setValue(pct)
        self.status_label.setText(f"Status: {message}")

    def _on_success(self, result: EncryptionResult) -> None:
        self._set_running_state(False)
        self.progress_bar.setValue(100)
        self.password_input.clear()
        self.confirm_password_input.clear()

        self.status_label.setStyleSheet("color: #34D399; font-size: 13px; font-weight: 600;")
        self.status_label.setText(
            f"Status: Enkripsi BERHASIL ({result.algorithm_name}) — "
            f"Total: {result.total_time:.4f} dtk "
            f"(KDF: {result.key_derivation_time:.4f}s, "
            f"Cipher: {result.encryption_time:.4f}s, "
            f"HMAC: {result.integrity_time:.4f}s)"
        )
        self.output_path_label.setText(f"Lokasi Output: {result.output_path}")

        self.db_manager.add_history(
            EncryptionHistoryRecord(
                filename=result.input_path.name,
                original_size=result.original_size,
                algorithm=result.algorithm_name,
                encryption_time=result.total_time,
                decryption_time=None,
                output_path=str(result.output_path),
                status="SUCCESS",
            )
        )
        self.data_changed.emit()

        QMessageBox.information(
            self,
            "Enkripsi Berhasil",
            f"File berhasil dienkripsi dengan {result.algorithm_name}.\n\n"
            f"Output: {result.output_path}\n"
            f"Ukuran Terenkripsi: {format_file_size(result.encrypted_size)}\n"
            f"Total Waktu: {result.total_time:.4f} detik",
        )

    def _on_error(self, error_message: str) -> None:
        self._set_running_state(False)
        self.status_label.setStyleSheet("color: #F87171; font-size: 13px; font-weight: 600;")
        self.status_label.setText(f"Status: GAGAL — {error_message}")

        if self._selected_file is not None:
            algo: AlgorithmCode = self.algo_combo.currentData()
            self.db_manager.add_history(
                EncryptionHistoryRecord(
                    filename=self._selected_file.name,
                    original_size=self._selected_size,
                    algorithm=ALGORITHM_NAMES[algo],
                    encryption_time=None,
                    decryption_time=None,
                    output_path="-",
                    status="FAILED",
                )
            )
            self.data_changed.emit()

        QMessageBox.critical(self, "Enkripsi Gagal", error_message)

    def _on_cancelled(self, message: str) -> None:
        self._set_running_state(False)
        self.progress_bar.setValue(0)
        self.status_label.setStyleSheet("color: #FBBF24; font-size: 13px; font-weight: 600;")
        self.status_label.setText(f"Status: {message} (tidak ada file parsial tersisa).")

        if self._selected_file is not None:
            algo: AlgorithmCode = self.algo_combo.currentData()
            self.db_manager.add_history(
                EncryptionHistoryRecord(
                    filename=self._selected_file.name,
                    original_size=self._selected_size,
                    algorithm=ALGORITHM_NAMES[algo],
                    encryption_time=None,
                    decryption_time=None,
                    output_path="-",
                    status="CANCELLED",
                )
            )
            self.data_changed.emit()
