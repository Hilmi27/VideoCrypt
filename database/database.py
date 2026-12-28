"""Manajemen database SQLite untuk riwayat aktivitas dan hasil benchmark VideoCrypt.

Menyediakan operasi CRUD yang aman menggunakan parameterized queries (anti SQL-injection)
serta context manager koneksi otomatis. Password dan kunci enkripsi TIDAK PERNAH disimpan.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from config import DATABASE_PATH
from database.models import BenchmarkResultRecord, EncryptionHistoryRecord


class DatabaseManager:
    """Pengelola database SQLite untuk VideoCrypt."""

    def __init__(self, db_path: Path | str = DATABASE_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize_schema(self) -> None:
        """Membuat tabel `encryption_history` dan `benchmark_results` jika belum ada."""
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS encryption_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    filename TEXT NOT NULL,
                    original_size INTEGER NOT NULL,
                    algorithm TEXT NOT NULL,
                    encryption_time REAL,
                    decryption_time REAL,
                    output_path TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS benchmark_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    filename TEXT NOT NULL,
                    file_size INTEGER NOT NULL,
                    algorithm TEXT NOT NULL,
                    iteration INTEGER NOT NULL,
                    encryption_time REAL NOT NULL,
                    decryption_time REAL NOT NULL,
                    throughput REAL NOT NULL,
                    cpu_usage REAL NOT NULL,
                    memory_usage REAL NOT NULL,
                    integrity_status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    # -------------------------------------------------------------------------
    # Operasi encryption_history
    # -------------------------------------------------------------------------
    def add_history(self, record: EncryptionHistoryRecord) -> int:
        """Menyimpan satu riwayat proses enkripsi atau dekripsi."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO encryption_history (
                    filename,
                    original_size,
                    algorithm,
                    encryption_time,
                    decryption_time,
                    output_path,
                    status,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.filename,
                    record.original_size,
                    record.algorithm,
                    record.encryption_time,
                    record.decryption_time,
                    record.output_path,
                    record.status,
                    record.created_at,
                ),
            )
            return int(cursor.lastrowid)

    def get_all_history(self, limit: int | None = None) -> list[EncryptionHistoryRecord]:
        """Mengambil daftar riwayat aktivitas terbaru lebih dulu."""
        query = "SELECT * FROM encryption_history ORDER BY id DESC"
        params: tuple[object, ...] = ()
        if limit is not None:
            query += " LIMIT ?"
            params = (limit,)

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()

        return [
            EncryptionHistoryRecord(
                id=row["id"],
                filename=row["filename"],
                original_size=row["original_size"],
                algorithm=row["algorithm"],
                encryption_time=row["encryption_time"],
                decryption_time=row["decryption_time"],
                output_path=row["output_path"],
                status=row["status"],
                created_at=row["created_at"],
            )
            for row in rows
        ]

    def get_dashboard_stats(self) -> dict[str, object]:
        """Menghitung statistik ringkas untuk halaman Dashboard."""
        with self._connect() as conn:
            enc_count = conn.execute(
                """
                SELECT COUNT(*) FROM encryption_history
                WHERE encryption_time IS NOT NULL AND status = 'SUCCESS'
                """
            ).fetchone()[0]
            dec_count = conn.execute(
                """
                SELECT COUNT(*) FROM encryption_history
                WHERE decryption_time IS NOT NULL AND status = 'SUCCESS'
                """
            ).fetchone()[0]
            total_benchmarks = conn.execute(
                "SELECT COUNT(*) FROM benchmark_results"
            ).fetchone()[0]
            latest_row = conn.execute(
                "SELECT * FROM benchmark_results ORDER BY id DESC LIMIT 1"
            ).fetchone()

        latest_benchmark: BenchmarkResultRecord | None = None
        if latest_row is not None:
            latest_benchmark = BenchmarkResultRecord(
                id=latest_row["id"],
                filename=latest_row["filename"],
                file_size=latest_row["file_size"],
                algorithm=latest_row["algorithm"],
                iteration=latest_row["iteration"],
                encryption_time=latest_row["encryption_time"],
                decryption_time=latest_row["decryption_time"],
                throughput=latest_row["throughput"],
                cpu_usage=latest_row["cpu_usage"],
                memory_usage=latest_row["memory_usage"],
                integrity_status=latest_row["integrity_status"],
                created_at=latest_row["created_at"],
            )

        return {
            "encryption_count": int(enc_count),
            "decryption_count": int(dec_count),
            "benchmark_count": int(total_benchmarks),
            "latest_benchmark": latest_benchmark,
        }

    # -------------------------------------------------------------------------
    # Operasi benchmark_results
    # -------------------------------------------------------------------------
    def add_benchmark_result(self, record: BenchmarkResultRecord) -> int:
        """Menyimpan satu hasil iterasi benchmark ke database."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO benchmark_results (
                    filename,
                    file_size,
                    algorithm,
                    iteration,
                    encryption_time,
                    decryption_time,
                    throughput,
                    cpu_usage,
                    memory_usage,
                    integrity_status,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.filename,
                    record.file_size,
                    record.algorithm,
                    record.iteration,
                    record.encryption_time,
                    record.decryption_time,
                    record.throughput,
                    record.cpu_usage,
                    record.memory_usage,
                    record.integrity_status,
                    record.created_at,
                ),
            )
            return int(cursor.lastrowid)

    def get_all_benchmark_results(self) -> list[BenchmarkResultRecord]:
        """Mengambil seluruh hasil benchmark secara terurut dari yang paling awal."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM benchmark_results ORDER BY id ASC"
            ).fetchall()

        return [
            BenchmarkResultRecord(
                id=row["id"],
                filename=row["filename"],
                file_size=row["file_size"],
                algorithm=row["algorithm"],
                iteration=row["iteration"],
                encryption_time=row["encryption_time"],
                decryption_time=row["decryption_time"],
                throughput=row["throughput"],
                cpu_usage=row["cpu_usage"],
                memory_usage=row["memory_usage"],
                integrity_status=row["integrity_status"],
                created_at=row["created_at"],
            )
            for row in rows
        ]

    def clear_benchmark_results(self) -> int:
        """Menghapus seluruh baris hasil benchmark (mengembalikan jumlah baris terhapus)."""
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM benchmark_results")
            return cursor.rowcount
