"""Engine benchmark real untuk membandingkan performa AES-256 dan 3-Key Triple DES.

Seluruh hasil benchmark diperoleh dari eksekusi enkripsi, dekripsi, verifikasi
HMAC-SHA256, dan verifikasi kesamaan biner (SHA-256) secara nyata menggunakan
time.perf_counter() dan psutil. Tidak ada data simulasi/palsu.

Rumus throughput:
    Throughput (MB/s) = File Size (MB) / Processing Time (seconds)
    dengan 1 MB = 1.048.576 byte (1 MiB, konsisten dengan chunk 4 MiB).
"""

from __future__ import annotations

import os
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import psutil

from config import (
    ALGORITHM_NAMES,
    AlgorithmCode,
    BENCHMARK_DEFAULT_ITERATIONS,
    CHUNK_SIZE,
    PBKDF2_DEFAULT_ITERATIONS,
)
from core.decryption_engine import decrypt_file
from core.encryption_engine import OperationCancelledError, encrypt_file
from core.integrity import compute_file_sha256
from database.database import DatabaseManager
from database.models import BenchmarkResultRecord

BenchmarkProgressCallback = Callable[[int, int, str], None]
IterationCallback = Callable[["BenchmarkIterationResult"], None]

_BYTES_PER_MB = 1024.0 * 1024.0


@dataclass(frozen=True, slots=True)
class BenchmarkIterationResult:
    """Hasil lengkap satu iterasi benchmark nyata untuk satu file dan satu algoritma."""

    filename: str
    file_size: int
    encrypted_file_size: int
    algorithm: AlgorithmCode
    algorithm_name: str
    iteration: int
    encryption_time: float
    decryption_time: float
    enc_crypto_time: float
    dec_crypto_time: float
    enc_kdf_time: float
    dec_kdf_time: float
    enc_integrity_time: float
    dec_integrity_time: float
    encryption_throughput: float
    decryption_throughput: float
    throughput: float
    cpu_usage: float
    memory_usage: float
    integrity_verified: bool
    files_identical: bool
    integrity_status: str

    def to_db_record(self) -> BenchmarkResultRecord:
        """Mengonversi hasil iterasi menjadi record tabel `benchmark_results`."""
        return BenchmarkResultRecord(
            filename=self.filename,
            file_size=self.file_size,
            algorithm=self.algorithm_name,
            iteration=self.iteration,
            encryption_time=self.encryption_time,
            decryption_time=self.decryption_time,
            throughput=self.throughput,
            cpu_usage=self.cpu_usage,
            memory_usage=self.memory_usage,
            integrity_status=self.integrity_status,
        )


class _ResourceMonitor:
    """Mengukur penggunaan CPU proses (%) dan puncak memori RSS (MB) secara nyata."""

    def __init__(self, sample_interval: float = 0.05) -> None:
        self._process = psutil.Process(os.getpid())
        self._sample_interval = sample_interval
        self._cpu_count = max(psutil.cpu_count(logical=True) or 1, 1)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._peak_rss_bytes: int = 0
        self._cpu_start: float = 0.0
        self._wall_start: float = 0.0
        self.cpu_percent: float = 0.0
        self.peak_memory_mb: float = 0.0

    def _sample_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                rss = self._process.memory_info().rss
                if rss > self._peak_rss_bytes:
                    self._peak_rss_bytes = rss
            except psutil.Error:
                pass
            self._stop_event.wait(self._sample_interval)

    def __enter__(self) -> _ResourceMonitor:
        rss_now = self._process.memory_info().rss
        self._peak_rss_bytes = rss_now
        cpu_times = self._process.cpu_times()
        self._cpu_start = cpu_times.user + cpu_times.system
        self._wall_start = time.perf_counter()
        self._thread = threading.Thread(target=self._sample_loop, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        wall_elapsed = max(time.perf_counter() - self._wall_start, 1e-9)
        cpu_times = self._process.cpu_times()
        cpu_elapsed = max((cpu_times.user + cpu_times.system) - self._cpu_start, 0.0)
        rss_end = self._process.memory_info().rss
        if rss_end > self._peak_rss_bytes:
            self._peak_rss_bytes = rss_end

        # Persentase CPU ternormalisasi (0% - 100% dari kapasitas total CPU sistem)
        self.cpu_percent = min(100.0, (cpu_elapsed / wall_elapsed) * 100.0 / self._cpu_count)
        self.peak_memory_mb = self._peak_rss_bytes / _BYTES_PER_MB


def calculate_throughput_mbps(file_size_bytes: int, processing_seconds: float) -> float:
    """Menghitung throughput dalam MB/s: File Size (MB) / Processing Time (seconds)."""
    if file_size_bytes < 0:
        raise ValueError("file_size_bytes tidak boleh negatif.")
    if processing_seconds <= 0.0:
        return 0.0
    file_size_mb = file_size_bytes / _BYTES_PER_MB
    return file_size_mb / processing_seconds


def generate_benchmark_video_sample(
    target_path: Path | str,
    size_mb: int,
    *,
    cancel_event: threading.Event | None = None,
) -> Path:
    """Membuat file uji biner .mp4 berukuran tepat `size_mb` MB untuk eksperimen.

    Digunakan ketika pengguna memilih ukuran standar (10/50/100/250/500 MB) pada
    halaman Benchmark agar file input yang sama persis dapat diuji pada AES-256
    dan Triple DES. Data ditulis secara streaming per 4 MiB agar RAM tetap rendah.
    """
    if size_mb <= 0:
        raise ValueError("size_mb harus > 0.")

    path = Path(target_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    remaining = int(size_mb * _BYTES_PER_MB)
    write_chunk = CHUNK_SIZE

    with path.open("wb") as fh:
        # Tulis ftyp header MP4 standar di awal agar realistis sebagai payload video
        mp4_header = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
        if remaining >= len(mp4_header):
            fh.write(mp4_header)
            remaining -= len(mp4_header)

        while remaining > 0:
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCancelledError("Pembuatan file uji benchmark dibatalkan.")
            to_write = min(write_chunk, remaining)
            fh.write(os.urandom(to_write))
            remaining -= to_write

    return path


def run_benchmark(
    input_files: list[Path | str],
    *,
    password: str = "VideoCryptBenchmark#2024!",
    algorithms: tuple[AlgorithmCode, ...] = (
        AlgorithmCode.AES_256_CBC,
        AlgorithmCode.TRIPLE_DES_CBC,
    ),
    iterations: int = BENCHMARK_DEFAULT_ITERATIONS,
    pbkdf2_iterations: int = PBKDF2_DEFAULT_ITERATIONS,
    chunk_size: int = CHUNK_SIZE,
    db_manager: DatabaseManager | None = None,
    progress_callback: BenchmarkProgressCallback | None = None,
    iteration_callback: IterationCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> list[BenchmarkIterationResult]:
    """Menjalankan pengujian benchmark komparatif AES-256 vs Triple DES secara nyata.

    File input yang sama digunakan untuk setiap algoritma dan setiap pengulangan.
    Untuk tiap iterasi dilakukan:
        1. Enkripsi nyata ke direktori temporer.
        2. Dekripsi nyata + verifikasi HMAC-SHA256.
        3. Verifikasi SHA-256 file asli vs hasil dekripsi (kesamaan biner 100%).
        4. Pengukuran waktu (time.perf_counter), throughput, CPU, dan RAM (psutil).
        5. Penyimpanan hasil ke SQLite jika db_manager diberikan.
    """
    if not input_files:
        raise ValueError("Daftar file input benchmark tidak boleh kosong.")
    if iterations < 1:
        raise ValueError("Jumlah pengulangan (iterations) minimal 1.")

    resolved_files = [Path(p) for p in input_files]
    for path in resolved_files:
        if not path.is_file():
            raise FileNotFoundError(f"File uji benchmark tidak ditemukan: {path}")

    total_runs = len(resolved_files) * len(algorithms) * iterations
    completed_runs = 0
    results: list[BenchmarkIterationResult] = []

    with tempfile.TemporaryDirectory(prefix="videocrypt_bench_") as tmp_dir:
        tmp_root = Path(tmp_dir)

        for file_path in resolved_files:
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCancelledError("Benchmark dibatalkan oleh pengguna.")

            original_size = file_path.stat().st_size
            original_sha256 = compute_file_sha256(file_path)

            for algorithm in algorithms:
                algo_name = ALGORITHM_NAMES[algorithm]
                for iteration in range(1, iterations + 1):
                    if cancel_event is not None and cancel_event.is_set():
                        raise OperationCancelledError("Benchmark dibatalkan oleh pengguna.")

                    if progress_callback is not None:
                        progress_callback(
                            completed_runs,
                            total_runs,
                            f"[{completed_runs + 1}/{total_runs}] {file_path.name} — "
                            f"{algo_name} (Iterasi {iteration}/{iterations})...",
                        )

                    enc_out = tmp_root / f"bench_{int(algorithm)}_{iteration}.enc"
                    dec_out = tmp_root / f"bench_{int(algorithm)}_{iteration}{file_path.suffix}"

                    with _ResourceMonitor() as monitor:
                        enc_res = encrypt_file(
                            file_path,
                            password,
                            algorithm,
                            output_path=enc_out,
                            chunk_size=chunk_size,
                            pbkdf2_iterations=pbkdf2_iterations,
                            overwrite=True,
                            validate_extension=True,
                            cancel_event=cancel_event,
                        )
                        dec_res = decrypt_file(
                            enc_out,
                            password,
                            output_path=dec_out,
                            overwrite=True,
                            cancel_event=cancel_event,
                        )

                    decrypted_sha256 = compute_file_sha256(dec_out)
                    files_identical = decrypted_sha256 == original_sha256
                    integrity_ok = dec_res.integrity_verified and files_identical
                    integrity_status = "VALID & IDENTIK" if integrity_ok else "FAILED"

                    # Bersihkan file temporer iterasi ini agar disk tidak penuh
                    for artifact in (enc_out, dec_out):
                        if artifact.exists():
                            artifact.unlink()

                    enc_throughput = calculate_throughput_mbps(
                        original_size, enc_res.total_time
                    )
                    dec_throughput = calculate_throughput_mbps(
                        original_size, dec_res.total_time
                    )
                    # Throughput rata-rata enkripsi+dekripsi = (2 * size_mb) / (enc + dec)
                    combined_throughput = calculate_throughput_mbps(
                        original_size * 2,
                        enc_res.total_time + dec_res.total_time,
                    )

                    iter_result = BenchmarkIterationResult(
                        filename=file_path.name,
                        file_size=original_size,
                        encrypted_file_size=enc_res.encrypted_size,
                        algorithm=algorithm,
                        algorithm_name=algo_name,
                        iteration=iteration,
                        encryption_time=enc_res.total_time,
                        decryption_time=dec_res.total_time,
                        enc_crypto_time=enc_res.encryption_time,
                        dec_crypto_time=dec_res.decryption_time,
                        enc_kdf_time=enc_res.key_derivation_time,
                        dec_kdf_time=dec_res.key_derivation_time,
                        enc_integrity_time=enc_res.integrity_time,
                        dec_integrity_time=dec_res.integrity_time,
                        encryption_throughput=enc_throughput,
                        decryption_throughput=dec_throughput,
                        throughput=combined_throughput,
                        cpu_usage=monitor.cpu_percent,
                        memory_usage=monitor.peak_memory_mb,
                        integrity_verified=dec_res.integrity_verified,
                        files_identical=files_identical,
                        integrity_status=integrity_status,
                    )

                    if db_manager is not None:
                        db_manager.add_benchmark_result(iter_result.to_db_record())

                    results.append(iter_result)
                    completed_runs += 1

                    if iteration_callback is not None:
                        iteration_callback(iter_result)
                    if progress_callback is not None:
                        progress_callback(
                            completed_runs,
                            total_runs,
                            f"Selesai {completed_runs}/{total_runs}: {file_path.name} "
                            f"({algo_name} #{iteration})",
                        )

    return results
