"""Halaman Dekripsi File Container (.enc) berbasis PySide6 dengan QThread worker."""

from __future__ import annotations

import threading
from pathlib import Path

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QCheckBox,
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

from config import OUTPUT_DIR
from core.container_format import ContainerHeader
from core.decryption_engine import DecryptionResult, decrypt_file
from core.encryption_engine import OperationCancelledError
from core.file_handler import build_decrypted_output_path
from core.integrity import IntegrityError
from database.database import DatabaseManager
from database.models import EncryptionHistoryRecord
from utils.file_validator import format_file_size, validate_encrypted_file
from utils.logger import get_logger

logger = get_logger("videocrypt.gui.decryption")


class DecryptionWorker(QThread):
    """Worker background untuk memverifikasi HMAC dan mendekripsi container .enc."""

    progress = Signal(int, str)
    finished_success = Signal(object)
    finished_integrity_error = Signal(str)
    finished_error = Signal(str)
    finished_cancelled = Signal(str)

    def __init__(
        self,
        input_path: Path,
        output_path: Path,
        password: str,
        overwrite: bool,
    ) -> None:
        super().__init__()
        self.input_path = input_path
        self.output_path = output_path
        self.password = password
        self.overwrite = overwrite
        self.cancel_event = threading.Event()

    def request_cancel(self) -> None:
        """Meminta pembatalan dekripsi secara aman."""
        self.cancel_event.set()

    def run(self) -> None:
        def _on_progress(processed: int, total: int, message: str) -> None:
            pct = 100 if total <= 0 else min(100, int((processed / total) * 100))
            self.progress.emit(pct, message)

        try:
            result = decrypt_file(
                input_path=self.input_path,
                password=self.password,
                output_path=self.output_path,
                overwrite=self.overwrite,
                progress_callback=_on_progress,
                cancel_event=self.cancel_event,
            )
            self.finished_success.emit(result)
        except OperationCancelledError as exc:
            self.finished_cancelled.emit(str(exc))
        except IntegrityError as exc:
            logger.warning("Verifikasi HMAC gagal pada %s: %s", self.input_path.name, exc)
            self.finished_integrity_error.emit(str(exc))
        except Exception as exc:
            logger.exception("Gagal mendekripsi file %s", self.input_path.name)
            self.finished_error.emit(str(exc))


class DecryptionPage(QWidget):
    """Halaman GUI untuk verifikasi autentikasi HMAC-SHA256 dan dekripsi file .enc."""

    data_changed = Signal()

    def __init__(self, db_manager: DatabaseManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.db_manager = db_manager
        self._selected_enc: Path | None = None
        self._header: ContainerHeader | None = None
        self._output_dir: Path = OUTPUT_DIR
        self._worker: DecryptionWorker | None = None
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)

        title = QLabel("Dekripsi & Verifikasi Integritas")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Memverifikasi HMAC-SHA256 metadata dan setiap chunk sebelum dekripsi "
            "(Encrypt-then-MAC). File output tidak dibuat jika autentikasi gagal."
        )
        subtitle.setStyleSheet("color: #94A3B8; font-size: 13px;")
        subtitle.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(subtitle)

        # Kartu pilih file .enc dan metadata header
        file_card = QFrame()
        file_card.setObjectName("Card")
        file_layout = QVBoxLayout(file_card)
        file_layout.setContentsMargins(18, 16, 18, 16)
        file_layout.setSpacing(10)

        picker_row = QHBoxLayout()
        self.select_enc_btn = QPushButton("Pilih File .enc...")
        self.select_enc_btn.setObjectName("PrimaryButton")
        self.select_enc_btn.setFixedWidth(180)
        self.select_enc_btn.clicked.connect(self._choose_encrypted_file)

        self.enc_path_label = QLabel("Belum ada file .enc yang dipilih.")
        self.enc_path_label.setStyleSheet("color: #CBD5E1;")
        self.enc_path_label.setWordWrap(True)

        picker_row.addWidget(self.select_enc_btn)
        picker_row.addWidget(self.enc_path_label, stretch=1)
        file_layout.addLayout(picker_row)

        meta_form = QFormLayout()
        meta_form.setSpacing(6)
        self.algo_value = QLabel("-")
        self.orig_name_value = QLabel("-")
        self.orig_size_value = QLabel("-")
        self.chunks_value = QLabel("-")
        self.iter_value = QLabel("-")
        meta_form.addRow("Algoritma (Metadata):", self.algo_value)
        meta_form.addRow("Nama File Asli:", self.orig_name_value)
        meta_form.addRow("Ukuran Asli:", self.orig_size_value)
        meta_form.addRow("Jumlah Chunk:", self.chunks_value)
        meta_form.addRow("Iterasi PBKDF2:", self.iter_value)
        file_layout.addLayout(meta_form)
        layout.addWidget(file_card)

        # Kartu password & folder output
        input_card = QFrame()
        input_card.setObjectName("Card")
        input_layout = QFormLayout(input_card)
        input_layout.setContentsMargins(18, 16, 18, 16)
        input_layout.setSpacing(10)

        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_input.setPlaceholderText("Masukkan password yang digunakan saat enkripsi")
        input_layout.addRow("Password:", self.password_input)

        self.show_password_cb = QCheckBox("Tampilkan password")
        self.show_password_cb.toggled.connect(self._toggle_password_visibility)
        input_layout.addRow("", self.show_password_cb)

        out_row = QHBoxLayout()
        self.output_dir_input = QLineEdit(str(self._output_dir))
        self.output_dir_input.setReadOnly(True)
        self.choose_out_btn = QPushButton("Ubah Folder")
        self.choose_out_btn.setObjectName("SecondaryButton")
        self.choose_out_btn.clicked.connect(self._choose_output_dir)
        out_row.addWidget(self.output_dir_input, stretch=1)
        out_row.addWidget(self.choose_out_btn)
        input_layout.addRow("Folder Output:", out_row)
        layout.addWidget(input_card)

        # Tombol aksi
        action_row = QHBoxLayout()
        self.decrypt_btn = QPushButton("Verifikasi & Decrypt Video")
        self.decrypt_btn.setObjectName("SuccessButton")
        self.decrypt_btn.setMinimumHeight(40)
        self.decrypt_btn.clicked.connect(self._start_decryption)

        self.cancel_btn = QPushButton("Batalkan")
        self.cancel_btn.setObjectName("DangerButton")
        self.cancel_btn.setMinimumHeight(40)
        self.cancel_btn.setFixedWidth(130)
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._cancel_decryption)

        action_row.addWidget(self.decrypt_btn, stretch=1)
        action_row.addWidget(self.cancel_btn)
        layout.addLayout(action_row)

        # Status & progress bar
        status_card = QFrame()
        status_card.setObjectName("Card")
        status_layout = QVBoxLayout(status_card)
        status_layout.setContentsMargins(18, 14, 18, 14)
        status_layout.setSpacing(8)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)

        self.auth_status_label = QLabel("Status Autentikasi: Menunggu proses dekripsi.")
        self.auth_status_label.setWordWrap(True)
        self.auth_status_label.setStyleSheet("color: #CBD5E1; font-size: 13px;")

        self.output_path_label = QLabel("Lokasi Hasil Video: -")
        self.output_path_label.setWordWrap(True)
        self.output_path_label.setStyleSheet("color: #93C5FD; font-size: 12px;")

        status_layout.addWidget(self.progress_bar)
        status_layout.addWidget(self.auth_status_label)
        status_layout.addWidget(self.output_path_label)
        layout.addWidget(status_card)
        layout.addStretch(1)

    def _toggle_password_visibility(self, checked: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        self.password_input.setEchoMode(mode)

    def _choose_encrypted_file(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Pilih File Terenkripsi (.enc)",
            str(OUTPUT_DIR),
            "VideoCrypt Container (*.enc);;All Files (*.*)",
        )
        if not file_path:
            return

        try:
            header = validate_encrypted_file(file_path)
        except Exception as exc:
            QMessageBox.critical(self, "Metadata File Rusak / Tidak Valid", str(exc))
            return

        self._selected_enc = Path(file_path)
        self._header = header
        self.enc_path_label.setText(str(self._selected_enc))
        self.algo_value.setText(header.algorithm_name)
        self.orig_name_value.setText(header.original_filename)
        self.orig_size_value.setText(
            f"{format_file_size(header.original_file_size)} ({header.original_file_size:,} byte)"
        )
        self.chunks_value.setText(
            f"{header.total_chunks} chunk ({format_file_size(header.chunk_size)}/chunk)"
        )
        self.iter_value.setText(f"{header.pbkdf2_iterations:,} iterasi")

        expected_out = build_decrypted_output_path(
            self._selected_enc, header, output_dir=self._output_dir
        )
        self.output_path_label.setText(f"Lokasi Hasil Video: {expected_out}")
        self.auth_status_label.setStyleSheet("color: #CBD5E1; font-size: 13px;")
        self.auth_status_label.setText(
            "Status Autentikasi: Metadata terbaca. Masukkan password untuk memverifikasi HMAC."
        )
        self.progress_bar.setValue(0)

    def _choose_output_dir(self) -> None:
        folder = QFileDialog.getExistingDirectory(
            self, "Pilih Folder Output Video", str(self._output_dir)
        )
        if folder:
            self._output_dir = Path(folder)
            self.output_dir_input.setText(str(self._output_dir))
            if self._selected_enc is not None and self._header is not None:
                expected_out = build_decrypted_output_path(
                    self._selected_enc, self._header, output_dir=self._output_dir
                )
                self.output_path_label.setText(f"Lokasi Hasil Video: {expected_out}")

    def _set_running_state(self, running: bool) -> None:
        self.select_enc_btn.setEnabled(not running)
        self.password_input.setEnabled(not running)
        self.choose_out_btn.setEnabled(not running)
        self.decrypt_btn.setEnabled(not running)
        self.cancel_btn.setEnabled(running)

    def _start_decryption(self) -> None:
        if self._selected_enc is None or self._header is None:
            QMessageBox.warning(self, "Belum Ada File", "Pilih file .enc terlebih dahulu.")
            return

        password = self.password_input.text()
        if not password:
            QMessageBox.warning(self, "Password Kosong", "Masukkan password dekripsi.")
            return

        target_path = build_decrypted_output_path(
            self._selected_enc, self._header, output_dir=self._output_dir
        )

        overwrite = False
        if target_path.exists():
            reply = QMessageBox.question(
                self,
                "Konfirmasi Timpa File",
                f"File hasil dekripsi sudah ada:\n{target_path}\n\nApakah Anda ingin menimpanya?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
            overwrite = True

        self._set_running_state(True)
        self.progress_bar.setValue(0)
        self.auth_status_label.setStyleSheet("color: #93C5FD; font-size: 13px;")
        self.auth_status_label.setText("Status Autentikasi: Memverifikasi HMAC-SHA256...")

        self._worker = DecryptionWorker(
            input_path=self._selected_enc,
            output_path=target_path,
            password=password,
            overwrite=overwrite,
        )
        self._worker.progress.connect(self._on_progress)
        self._worker.finished_success.connect(self._on_success)
        self._worker.finished_integrity_error.connect(self._on_integrity_error)
        self._worker.finished_error.connect(self._on_error)
        self._worker.finished_cancelled.connect(self._on_cancelled)
        self._worker.start()

    def _cancel_decryption(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            self.auth_status_label.setText("Status Autentikasi: Membatalkan proses...")
            self.cancel_btn.setEnabled(False)
            self._worker.request_cancel()

    def _on_progress(self, pct: int, message: str) -> None:
        self.progress_bar.setValue(pct)
        self.auth_status_label.setText(f"Status Autentikasi: {message}")

    def _on_success(self, result: DecryptionResult) -> None:
        self._set_running_state(False)
        self.progress_bar.setValue(100)
        self.password_input.clear()

        self.auth_status_label.setStyleSheet(
            "color: #34D399; font-size: 13px; font-weight: 600;"
        )
        self.auth_status_label.setText(
            f"Status Autentikasi: HMAC-SHA256 VALID — Dekripsi selesai dalam "
            f"{result.total_time:.4f} dtk "
            f"(KDF: {result.key_derivation_time:.4f}s, "
            f"Cipher: {result.decryption_time:.4f}s, "
            f"HMAC: {result.integrity_time:.4f}s)"
        )
        self.output_path_label.setText(f"Lokasi Hasil Video: {result.output_path}")

        self.db_manager.add_history(
            EncryptionHistoryRecord(
                filename=result.output_path.name,
                original_size=result.decrypted_size,
                algorithm=result.algorithm_name,
                encryption_time=None,
                decryption_time=result.total_time,
                output_path=str(result.output_path),
                status="SUCCESS",
            )
        )
        self.data_changed.emit()

        QMessageBox.information(
            self,
            "Dekripsi & Autentikasi Berhasil",
            f"Integritas HMAC-SHA256 valid dan video berhasil didekripsi.\n\n"
            f"Algoritma: {result.algorithm_name}\n"
            f"Output: {result.output_path}\n"
            f"Total Waktu: {result.total_time:.4f} detik",
        )

    def _on_integrity_error(self, message: str) -> None:
        self._set_running_state(False)
        self.progress_bar.setValue(0)
        self.auth_status_label.setStyleSheet(
            "color: #F87171; font-size: 13px; font-weight: 600;"
        )
        self.auth_status_label.setText(
            f"Status Autentikasi: DITOLAK (HMAC TIDAK VALID) — {message}"
        )

        if self._header is not None:
            self.db_manager.add_history(
                EncryptionHistoryRecord(
                    filename=self._header.original_filename,
                    original_size=self._header.original_file_size,
                    algorithm=self._header.algorithm_name,
                    encryption_time=None,
                    decryption_time=None,
                    output_path="-",
                    status="AUTH_FAILED",
                )
            )
            self.data_changed.emit()

        QMessageBox.critical(
            self,
            "Autentikasi HMAC Gagal",
            f"{message}\n\nProses dihentikan dan tidak ada file video hasil dekripsi yang dibuat.",
        )

    def _on_error(self, message: str) -> None:
        self._set_running_state(False)
        self.progress_bar.setValue(0)
        self.auth_status_label.setStyleSheet(
            "color: #F87171; font-size: 13px; font-weight: 600;"
        )
        self.auth_status_label.setText(f"Status Autentikasi: ERROR — {message}")
        QMessageBox.critical(self, "Dekripsi Gagal", message)

    def _on_cancelled(self, message: str) -> None:
        self._set_running_state(False)
        self.progress_bar.setValue(0)
        self.auth_status_label.setStyleSheet(
            "color: #FBBF24; font-size: 13px; font-weight: 600;"
        )
        self.auth_status_label.setText(
            f"Status Autentikasi: {message} (tidak ada file plaintext parsial dihasilkan)."
        )
