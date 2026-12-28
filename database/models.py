"""Model data (dataclass) untuk tabel database SQLite VideoCrypt.

Catatan keamanan:
    Model tidak memiliki field password, salt rahasia, ataupun encryption key.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime


def current_timestamp_iso() -> str:
    """Mengembalikan timestamp lokal dalam format ISO-8601 (YYYY-MM-DD HH:MM:SS)."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@dataclass(slots=True)
class EncryptionHistoryRecord:
    """Representasi satu baris pada tabel `encryption_history`."""

    filename: str
    original_size: int
    algorithm: str
    encryption_time: float | None
    decryption_time: float | None
    output_path: str
    status: str
    created_at: str = ""
    id: int | None = None

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = current_timestamp_iso()

    def to_dict(self) -> dict[str, object]:
        """Mengonversi record menjadi dictionary (untuk ekspor CSV/Pandas)."""
        return asdict(self)


@dataclass(slots=True)
class BenchmarkResultRecord:
    """Representasi satu baris pada tabel `benchmark_results`."""

    filename: str
    file_size: int
    algorithm: str
    iteration: int
    encryption_time: float
    decryption_time: float
    throughput: float
    cpu_usage: float
    memory_usage: float
    integrity_status: str
    created_at: str = ""
    id: int | None = None

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = current_timestamp_iso()

    def to_dict(self) -> dict[str, object]:
        """Mengonversi record menjadi dictionary (untuk ekspor CSV/Pandas)."""
        return asdict(self)
