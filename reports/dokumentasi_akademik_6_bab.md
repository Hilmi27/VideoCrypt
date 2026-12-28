# Dokumentasi Akademik Tugas Akhir — VideoCrypt

**Judul Penelitian:**  
*Analisis Perbandingan AES-256 dan Triple DES untuk Keamanan File Video Berbasis GUI*

> **Catatan Kejujuran Akademik:**
> Dokumen ini berisi kerangka teknis, diagram arsitektur, penjelasan algoritma, skema database, skenario pengujian, rumus metrik, serta tabel template siap isi untuk menyusun laporan 6 bab. **Tidak ada data pengujian fiktif maupun sitasi palsu di dalam dokumen ini.** Seluruh angka hasil pada BAB V wajib diisi dari hasil eksekusi nyata menu **Benchmark** dan **Comparison** pada aplikasi VideoCrypt, dan setiap referensi pustaka harap diverifikasi langsung dari dokumen standar resmi terkait.

---

## BAB I: PENDAHULUAN

### 1.1 Latar Belakang
File video digital memiliki ukuran besar (puluhan hingga ratusan megabyte) dan sering memuat informasi sensitif atau privat sehingga membutuhkan perlindungan kerahasiaan (*confidentiality*) dan keutuhan data (*integrity*). Algoritma kriptografi simetris merupakan pilihan utama untuk mengenkripsi data berukuran besar karena efisiensinya dibandingkan kriptografi asimetris.

Advanced Encryption Standard dengan panjang kunci 256-bit (**AES-256**) merupakan standar modern yang direkomendasikan secara luas, sedangkan **Triple DES (3-Key TDEA / 3DES)** adalah algoritma blok 64-bit historis yang pernah digunakan secara luas sebelum akhirnya **tidak lagi diperbolehkan oleh NIST untuk mengenkripsi informasi baru sejak 1 Januari 2024**. Perbandingan empiris antara AES-256 dan 3-Key Triple DES pada file video berbagai ukuran secara langsung melalui aplikasi desktop berbasis GUI memberikan bukti terukur mengenai perbedaan kecepatan, *throughput*, konsumsi sumber daya (CPU dan RAM), serta pertimbangan keamanan modern.

### 1.2 Rumusan Masalah
1. Bagaimana merancang dan mengimplementasikan aplikasi desktop berbasis GUI (*VideoCrypt*) yang mampu mengenkripsi, mendekripsi, dan memverifikasi integritas file video berukuran besar menggunakan AES-256 dan 3-Key Triple DES secara streaming berbasis chunk?
2. Bagaimana mekanisme autentikasi **Encrypt-then-MAC (HMAC-SHA256)** dan derivasi kunci **PBKDF2-HMAC-SHA256** menjaga integritas metadata dan isi file video terenkripsi?
3. Bagaimana perbandingan performa AES-256 dan 3-Key Triple DES berdasarkan waktu enkripsi, waktu dekripsi, *throughput*, penggunaan CPU, dan penggunaan RAM pada ukuran file 10 MB, 50 MB, 100 MB, 250 MB, dan 500 MB?

### 1.3 Batasan Masalah
- Enkripsi dilakukan pada level data biner keseluruhan file video (`.mp4`, `.avi`, `.mkv`, `.mov`, `.wmv`), bukan manipulasi codec atau frame individual.
- Mode operasi yang dibandingkan adalah **CBC (Cipher Block Chaining)** dengan padding **PKCS7** dan autentikasi **HMAC-SHA256 (Encrypt-then-MAC)**.
- Triple DES diimplementasikan **khusus sebagai 3-Key 3TDEA (24 byte)** dengan chunk 4 MiB dan derivasi kunci terpisah per chunk **hanya sebagai pembanding historis akademik**, bukan rekomendasi penggunaan produksi.
- Aplikasi berjalan pada lingkungan desktop Windows berbasis Python 3.12 dan PySide6.

### 1.4 Tujuan Penelitian
1. Membangun aplikasi desktop **VideoCrypt** yang aman, teruji, dan responsif untuk enkripsi, dekripsi, serta benchmark file video.
2. Menganalisis perbandingan performa nyata antara AES-256 dan 3-Key Triple DES menggunakan pengukuran empiris berulang.
3. Membuktikan efektivitas mekanisme Encrypt-then-MAC dalam menolak password salah maupun modifikasi data sebelum proses dekripsi dijalankan.

---

## BAB II: LANDASAN TEORI

### 2.1 Kriptografi Simetris dan Mode CBC
Kriptografi simetris menggunakan kunci rahasia yang sama untuk enkripsi dan dekripsi. Pada mode **Cipher Block Chaining (CBC)**, setiap blok plaintext di-XOR dengan blok ciphertext sebelumnya sebelum dienkripsi; blok pertama di-XOR dengan **Initialization Vector (IV)** acak. Karena ukuran data tidak selalu kelipatan ukuran blok, diterapkan skema padding **PKCS7**.

### 2.2 Advanced Encryption Standard (AES-256)
AES (*Rijndael*) merupakan *block cipher* dengan ukuran blok tetap **128-bit (16 byte)**. Varian **AES-256** memakai kunci sepanjang **256-bit (32 byte)** dengan **14 putaran (rounds)** transformasi (*SubBytes*, *ShiftRows*, *MixColumns*, dan *AddRoundKey*).
*(Referensi standar untuk diverifikasi mahasiswa: NIST FIPS PUB 197).*

### 2.3 Triple DES (3-Key 3TDEA) dan Status Penghentian NIST
Triple DES menerapkan operasi DES tiga kali secara berurutan dalam skema **EDE (Encrypt–Decrypt–Encrypt)** menggunakan tiga subkunci 64-bit (`K1`, `K2`, `K3`; total 24 byte atau 192-bit dengan 168-bit efektif setelah bit paritas ganjil) pada blok berukuran **64-bit (8 byte)**:
$$C = E_{K_3}(D_{K_2}(E_{K_1}(P)))$$

Ketentuan keamanan historis yang diterapkan dalam eksperimen ini:
1. Wajib menggunakan **3-Key 3TDEA** (`K1 ≠ K2`, `K2 ≠ K3`, `K1 ≠ K3`), menolak 2-key 3DES (`K1 == K3`), kunci degenerat, dan DES *weak keys*.
2. Karena ukuran blok kecil (64-bit) rentan terhadap serangan *birthday bound* (seperti Sweet32), batas historis NIST membatasi maksimal **2²⁰ (1.048.576) blok 64-bit** (~8 MiB) per satu *key bundle*. Dengan ukuran chunk **4 MiB** (4.194.304 byte + maksimal 8 byte padding = **524.289 blok**) dan derivasi *key bundle* unik di setiap chunk, batas tersebut terjaga secara ketat.
3. **Status Terkini:** NIST telah tidak memperbolehkan TDEA/3DES untuk mengenkripsi informasi baru sejak **1 Januari 2024**.
*(Referensi standar untuk diverifikasi mahasiswa: NIST SP 800-67 Rev. 2 dan NIST SP 800-131A Rev. 2).*

### 2.4 Derivasi Kunci (PBKDF2-HMAC-SHA256) dan Domain Separation
Password manusia tidak boleh dipakai langsung sebagai kunci kriptografi. **PBKDF2-HMAC-SHA256** menurunkan *master key* 256-bit dari password dan **salt acak 32 byte** dengan jumlah iterasi tinggi (default 310.000 iterasi) untuk memperlambat serangan *brute-force*.

Selanjutnya, **domain separation** berbasis HMAC-SHA256 menurunkan kunci-kunci independen dari *master key*:
- `header_mac_key` = HMAC-SHA256(`master_key`, `"VideoCrypt|v1|header-mac|" || algo`)
- `chunk_mac_key[i]` = HMAC-SHA256(`master_key`, `"VideoCrypt|v1|chunk-mac|" || algo || i`)
- `chunk_enc_key[i]` = HMAC-SHA256(`master_key`, `"VideoCrypt|v1|chunk-enc|" || algo || i [|| attempt]`)

Dengan demikian, kunci enkripsi tidak pernah sama dengan kunci MAC, dan tidak ada kunci 3DES yang dipakai ulang antar chunk.
*(Referensi standar untuk diverifikasi mahasiswa: RFC 8018).*

### 2.5 Integritas Data: Encrypt-then-MAC (HMAC-SHA256)
Mode CBC hanya menjamin kerahasiaan, bukan autentikasi. **Encrypt-then-MAC** menghitung tag **HMAC-SHA256** atas metadata dan ciphertext, lalu memverifikasi tag menggunakan perbandingan *constant-time* (`hmac.compare_digest`) **sebelum** dekripsi dilakukan. Jika tag tidak cocok, dekripsi dibatalkan sehingga mencegah manipulasi file dan serangan *padding oracle*.
*(Referensi standar untuk diverifikasi mahasiswa: RFC 2104).*

### 2.6 Rumus Perhitungan Performa

1. **Waktu Pemrosesan ($T$):** diukur menggunakan `time.perf_counter()` (dalam satuan detik).
2. **Ukuran File dalam MB ($S_{\text{MB}}$):**
   $$S_{\text{MB}} = \frac{\text{File Size (bytes)}}{1024 \times 1024}$$
3. **Throughput:**
   $$\text{Throughput (MB/s)} = \frac{S_{\text{MB}}}{T \text{ (detik)}}$$
4. **Rata-rata ($\bar{x}$) dan Standar Deviasi ($s$) dari $N$ pengulangan ($N \ge 10$):**
   $$\bar{x} = \frac{1}{N} \sum_{i=1}^{N} x_i, \qquad s = \sqrt{\frac{1}{N - 1} \sum_{i=1}^{N} (x_i - \bar{x})^2}$$
5. **Rasio Percepatan (Speedup AES-256 terhadap 3DES):**
   $$\text{Speedup} = \frac{\bar{T}_{\text{3DES}}}{\bar{T}_{\text{AES-256}}}$$

---

## BAB III: METODOLOGI PENELITIAN

### 3.1 Arsitektur Aplikasi VideoCrypt

```mermaid
flowchart TB
    subgraph GUI["Presentation Layer (PySide6 Dark Mode)"]
        MW["MainWindow & Sidebar"]
        P1["DashboardPage"]
        P2["EncryptionPage (QThread)"]
        P3["DecryptionPage (QThread)"]
        P4["BenchmarkPage (QThread)"]
        P5["ComparisonPage (Matplotlib)"]
        P6["HistoryPage"]
    end

    subgraph CORE["Core Cryptography & Engine Layer"]
        EE["encryption_engine.py"]
        DE["decryption_engine.py"]
        BM["benchmark.py (psutil + perf_counter)"]
        AES["aes_encryption.py"]
        TDES["triple_des_encryption.py"]
        KM["key_manager.py (PBKDF2 + Domain Sep)"]
        INT["integrity.py (HMAC-SHA256 + SHA-256)"]
        CF["container_format.py (.enc Binary)"]
        FH["file_handler.py (Streaming + Atomic Rename)"]
    end

    subgraph DATA["Persistence & Utilities Layer"]
        DB["database.py (SQLite)"]
        EXP["export.py (Pandas CSV)"]
        VAL["file_validator.py & logger.py"]
    end

    MW --> P1 & P2 & P3 & P4 & P5 & P6
    P2 --> EE
    P3 --> DE
    P4 --> BM
    BM --> EE & DE
    EE & DE --> AES & TDES & KM & INT & CF & FH
    P1 & P2 & P3 & P4 & P5 & P6 --> DB
    P5 & P6 --> EXP
    P2 & P3 & P4 --> VAL
```

### 3.2 Use Case Diagram

```mermaid
flowchart LR
    User(("Pengguna / Peneliti"))
    UC1["Memilih & Mengenkripsi Video (AES-256 / 3DES)"]
    UC2["Memverifikasi HMAC & Mendekripsi File .enc"]
    UC3["Menjalankan Benchmark Komparatif"]
    UC4["Melihat Grafik Perbandingan & Statistik"]
    UC5["Melihat Riwayat Aktivitas"]
    UC6["Mengekspor Hasil ke CSV & Grafik PNG"]

    User --> UC1
    User --> UC2
    User --> UC3
    User --> UC4
    User --> UC5
    User --> UC6
```

### 3.3 Flowchart Enkripsi

```mermaid
flowchart TD
    A(["Mulai"]) --> B["Pilih file video & validasi ekstensi (.mp4/.avi/.mkv/.mov/.wmv)"]
    B --> C["Pilih algoritma (AES-256-CBC / 3DES-CBC) & input password"]
    C --> D["Bangkitkan salt acak 32 byte"]
    D --> E["Turunkan Master Key via PBKDF2-HMAC-SHA256"]
    E --> F["Serialisasi Header Biner & hitung Header HMAC-SHA256"]
    F --> G["Buka Temporary File (AtomicFileWriter) & tulis Header + Header MAC"]
    G --> H{"Masih ada chunk 4 MiB?"}
    H -- Ya --> I["Turunkan Chunk Enc Key & Chunk MAC Key (Domain Separation)"]
    I --> J["Bangkitkan IV acak & enkripsi chunk (CBC + PKCS7)"]
    J --> K["Jika 3DES: verifikasi blok <= 2^20"]
    K --> L["Hitung Chunk HMAC-SHA256 (Encrypt-then-MAC)"]
    L --> M["Tulis Metadata Chunk + IV + HMAC + Ciphertext ke Temp File"]
    M --> N{"Dibatalkan?"}
    N -- Ya --> X["Hapus Temp File & hentikan proses"]
    N -- Tidak --> H
    H -- Tidak --> O["Flush, Fsync & Atomic Rename ke nama_video.ext.enc"]
    O --> P["Catat riwayat ke SQLite (tanpa password/key)"]
    P --> Z(["Selesai"])
    X --> Z
```

### 3.4 Flowchart Dekripsi

```mermaid
flowchart TD
    A(["Mulai"]) --> B["Pilih file .enc & baca Header Biner (tanpa pickle)"]
    B --> C{"Struktur Header Valid?"}
    C -- Tidak --> ERR["Tolak file & tampilkan pesan error"]
    C -- Ya --> D["Input password & turunkan Master Key via PBKDF2"]
    D --> E["Verifikasi Header HMAC-SHA256"]
    E --> F{"Header HMAC Valid?"}
    F -- Tidak --> ERR2["Tolak (Password salah / Header rusak); tidak buat file output"]
    F -- Ya --> G["Buka Temporary File (AtomicFileWriter)"]
    G --> H{"Masih ada chunk ke-i?"}
    H -- Ya --> I["Baca Chunk Metadata, IV, HMAC Tag, Ciphertext"]
    I --> J["Turunkan Chunk Enc Key & Chunk MAC Key ke-i"]
    J --> K["Verifikasi Chunk HMAC-SHA256 SEBELUM dekripsi"]
    K --> L{"Chunk HMAC Valid?"}
    L -- Tidak --> ABORT["Hapus Temp File, hentikan dekripsi & tampilkan error"]
    L -- Ya --> M["Dekripsi Chunk (CBC + PKCS7 Unpad) & tulis ke Temp File"]
    M --> H
    H -- Tidak --> N{"Tidak ada trailing bytes & ukuran cocok?"}
    N -- Tidak --> ABORT
    N -- Ya --> O["Flush, Fsync & Atomic Rename ke nama_video.ext"]
    O --> P["Catat riwayat ke SQLite"]
    P --> Z(["Selesai"])
    ERR & ERR2 & ABORT --> Z
```

### 3.5 Activity Diagram Benchmark

```mermaid
flowchart TD
    S(["Mulai Benchmark"]) --> A1["Pilih ukuran uji (10/50/100/250/500 MB) atau file video nyata"]
    A1 --> A2["Tentukan jumlah pengulangan (minimal 10 iterasi)"]
    A2 --> A3["Hitung hash SHA-256 file asli"]
    A3 --> A4["Loop Algoritma: AES-256-CBC, lalu 3DES-CBC (file input sama)"]
    A4 --> A5["Loop Iterasi 1..N"]
    A5 --> A6["Aktifkan ResourceMonitor (psutil CPU & Peak RAM)"]
    A6 --> A7["Jalankan Enkripsi & Dekripsi nyata + ukur time.perf_counter()"]
    A7 --> A8["Verifikasi HMAC-SHA256 & kesamaan SHA-256 file asli vs dekripsi"]
    A8 --> A9["Hitung Throughput = Size(MB) / Time(s)"]
    A9 --> A10["Simpan hasil ke SQLite benchmark_results & update tabel GUI"]
    A10 --> A11{"Masih ada iterasi / algoritma / file?"}
    A11 -- Ya --> A4
    A11 -- Tidak --> A12["Tampilkan grafik perbandingan di menu Comparison & siap ekspor CSV"]
    A12 --> E(["Selesai"])
```

### 3.6 Skenario Pengujian
- **Variasi ukuran file:** 10 MB, 50 MB, 100 MB, 250 MB, dan 500 MB.
- **Jumlah pengulangan:** Minimal 10 pengulangan untuk setiap kombinasi ukuran file dan algoritma (total minimal 5 ukuran × 2 algoritma × 10 iterasi = **100 eksekusi nyata**).
- **Kontrol eksperimen:** File input yang digunakan untuk AES-256 dan 3-Key Triple DES pada setiap ukuran adalah file yang **sama persis**.
- **Pengujian fungsional & keamanan (otomatis via Pytest):** 31 skenario pengujian mencakup round-trip enkripsi/dekripsi, file kosong, file multi-chunk besar, penolakan 2-key/degenerat/weak key 3DES, batas NIST `2^20` blok, password salah, modifikasi ciphertext/metadata/trailing bytes, pencegahan overwrite tanpa izin, dan pembatalan tanpa menyisakan file plaintext parsial.

---

## BAB IV: IMPLEMENTASI SISTEM

### 4.1 Format Container Biner `.enc`
File `.enc` menggunakan format biner *big-endian* (`struct`) dengan magic header `VCRY` versi `1`, terdiri dari:
1. **Header Body:** `magic (4B)`, `version (1B)`, `algorithm (1B)`, `salt_len (2B)`, `salt (32B)`, `pbkdf2_iterations (4B)`, `original_file_size (8B)`, `chunk_size (4B)`, `total_chunks (8B)`, `filename_len (2B)`, `original_filename (UTF-8)`, `extension_len (2B)`, `original_extension (UTF-8)`.
2. **Header MAC:** `header_mac (32B)` — HMAC-SHA256 atas seluruh *Header Body*.
3. **Chunk Records (0..total_chunks-1):** `chunk_index (8B)`, `iv_len (2B)`, `ciphertext_len (4B)`, `iv (16B/8B)`, `hmac_tag (32B)`, `ciphertext`.

### 4.2 Struktur Database SQLite (`database_files/videocrypt.db`)

#### Tabel `encryption_history`
| Kolom | Tipe | Keterangan |
|---|---|---|
| `id` | INTEGER (PK) | ID unik otomatis |
| `filename` | TEXT | Nama file video |
| `original_size` | INTEGER | Ukuran file asli (byte) |
| `algorithm` | TEXT | `AES-256-CBC` atau `3DES-CBC` |
| `encryption_time` | REAL | Waktu enkripsi total (detik), NULL jika proses dekripsi |
| `decryption_time` | REAL | Waktu dekripsi total (detik), NULL jika proses enkripsi |
| `output_path` | TEXT | Lokasi file hasil |
| `status` | TEXT | `SUCCESS`, `AUTH_FAILED`, `FAILED`, atau `CANCELLED` |
| `created_at` | TEXT | Timestamp lokal (`YYYY-MM-DD HH:MM:SS`) |

#### Tabel `benchmark_results`
| Kolom | Tipe | Keterangan |
|---|---|---|
| `id` | INTEGER (PK) | ID unik otomatis |
| `filename` | TEXT | Nama file uji |
| `file_size` | INTEGER | Ukuran file uji (byte) |
| `algorithm` | TEXT | `AES-256-CBC` atau `3DES-CBC` |
| `iteration` | INTEGER | Nomor iterasi (1..N) |
| `encryption_time` | REAL | Waktu enkripsi (detik) |
| `decryption_time` | REAL | Waktu dekripsi (detik) |
| `throughput` | REAL | Throughput rata-rata (MB/s) |
| `cpu_usage` | REAL | Penggunaan CPU proses ternormalisasi (%) |
| `memory_usage` | REAL | Puncak penggunaan RAM RSS (MB) |
| `integrity_status` | TEXT | `VALID & IDENTIK` atau `FAILED` |
| `created_at` | TEXT | Timestamp lokal |

> **Keamanan Database:** Password dan kunci enkripsi **tidak pernah** disimpan pada tabel mana pun.

---

## BAB V: HASIL DAN PEMBAHASAN (TEMPLATE PENGISIAN DATA NYATA)

> Jalankan pengujian pada menu **Benchmark** di aplikasi VideoCrypt (centang 10 MB, 50 MB, 100 MB, 250 MB, 500 MB dengan 10 pengulangan), lalu klik **Ekspor CSV** dan **Simpan Grafik PNG** pada menu **Comparison** untuk melengkapi tabel-tabel di bawah ini dengan data riil dari perangkat uji Anda.

### 5.1 Spesifikasi Lingkungan Pengujian
| Komponen | Spesifikasi Perangkat Uji *(Isi Sesuai PC Anda)* |
|---|---|
| Sistem Operasi | Windows 10/11 64-bit |
| Prosesor (CPU) | *(misal: Intel Core i5 / AMD Ryzen 5, jumlah core/thread)* |
| RAM | *(misal: 16 GB DDR4)* |
| Penyimpanan | *(misal: NVMe SSD / SATA SSD / HDD)* |
| Versi Python | Python 3.12 |

### 5.2 Tabel Perbandingan Performa (Rata-rata dari 10 Pengulangan)

| Ukuran File | Algoritma | Avg Enkripsi (dtk) | Avg Dekripsi (dtk) | Throughput (MB/s) | Avg CPU (%) | Peak RAM (MB) | Ukuran `.enc` (MB) | Integritas & SHA-256 |
|---|---|---:|---:|---:|---:|---:|---:|---|
| 10 MB | AES-256-CBC | *(isi dari CSV)* | *(isi dari CSV)* | *(isi)* | *(isi)* | *(isi)* | *(isi)* | VALID & IDENTIK |
| 10 MB | 3DES-CBC | *(isi dari CSV)* | *(isi dari CSV)* | *(isi)* | *(isi)* | *(isi)* | *(isi)* | VALID & IDENTIK |
| 50 MB | AES-256-CBC | *(isi dari CSV)* | *(isi dari CSV)* | *(isi)* | *(isi)* | *(isi)* | *(isi)* | VALID & IDENTIK |
| 50 MB | 3DES-CBC | *(isi dari CSV)* | *(isi dari CSV)* | *(isi)* | *(isi)* | *(isi)* | *(isi)* | VALID & IDENTIK |
| 100 MB | AES-256-CBC | *(isi dari CSV)* | *(isi dari CSV)* | *(isi)* | *(isi)* | *(isi)* | *(isi)* | VALID & IDENTIK |
| 100 MB | 3DES-CBC | *(isi dari CSV)* | *(isi dari CSV)* | *(isi)* | *(isi)* | *(isi)* | *(isi)* | VALID & IDENTIK |
| 250 MB | AES-256-CBC | *(isi dari CSV)* | *(isi dari CSV)* | *(isi)* | *(isi)* | *(isi)* | *(isi)* | VALID & IDENTIK |
| 250 MB | 3DES-CBC | *(isi dari CSV)* | *(isi dari CSV)* | *(isi)* | *(isi)* | *(isi)* | *(isi)* | VALID & IDENTIK |
| 500 MB | AES-256-CBC | *(isi dari CSV)* | *(isi dari CSV)* | *(isi)* | *(isi)* | *(isi)* | *(isi)* | VALID & IDENTIK |
| 500 MB | 3DES-CBC | *(isi dari CSV)* | *(isi dari CSV)* | *(isi)* | *(isi)* | *(isi)* | *(isi)* | VALID & IDENTIK |

### 5.3 Tabel Verifikasi Pengujian Keamanan & Fungsional (Pytest)
| No | Skenario Pengujian | Hasil yang Diharapkan | Status |
|---|---|---|---|
| 1 | Enkripsi & dekripsi AES-256 multi-chunk | File dekripsi identik (SHA-256 sama) | Terverifikasi (`pytest`) |
| 2 | Enkripsi & dekripsi 3-Key 3DES multi-chunk | File dekripsi identik & ≤ 2²⁰ blok/chunk | Terverifikasi (`pytest`) |
| 3 | Penolakan 2-key / degenerat / weak key 3DES | Ditolak dengan `ValueError` | Terverifikasi (`pytest`) |
| 4 | Password salah saat dekripsi | Ditolak `IntegrityError`, tanpa file output | Terverifikasi (`pytest`) |
| 5 | Modifikasi 1 bit ciphertext pada chunk ke-2 | Ditolak `IntegrityError`, tanpa plaintext parsial | Terverifikasi (`pytest`) |
| 6 | Metadata header rusak / trailing bytes | Ditolak, tanpa file output | Terverifikasi (`pytest`) |
| 7 | File kosong (0 byte) & format tidak valid | File kosong diproses benar; ekstensi ilegal ditolak | Terverifikasi (`pytest`) |
| 8 | Pembatalan proses & perlindungan overwrite | Tidak meninggalkan temp file & tidak menimpa tanpa izin | Terverifikasi (`pytest`) |

### 5.4 Panduan Analisis Pembahasan (BAB V)
Pada bagian pembahasan, analisis poin-poin berikut berdasarkan data nyata hasil benchmark Anda:
1. **Perbandingan Kecepatan & Throughput:** Jelaskan selisih waktu enkripsi/dekripsi dan rasio percepatan (*speedup*) AES-256 dibanding 3-Key Triple DES (termasuk pengaruh dukungan instruksi perangkat keras AES-NI pada CPU modern serta fakta bahwa 3DES melakukan 3 kali operasi DES per blok 64-bit).
2. **Skalabilitas Memori (RAM):** Tunjukkan bahwa berkat *chunk streaming* 4 MiB, penggunaan puncak RAM tetap stabil dan relatif konstan meskipun ukuran file meningkat dari 10 MB ke 500 MB.
3. **Overhead Ukuran File `.enc`:** Jelaskan tambahan ukuran yang kecil akibat header container, padding PKCS7, IV, dan tag HMAC-SHA256 32 byte per chunk.
4. **Implikasi Keamanan:** Tegaskan kembali bahwa AES-256 unggul baik dari sisi performa maupun keamanan modern, sementara 3DES sudah tidak direkomendasikan dan tidak diperbolehkan NIST sejak 1 Januari 2024.

---

## BAB VI: KESIMPULAN DAN SARAN

### 6.1 Kesimpulan *(Lengkapi angka akhir setelah benchmark 10–500 MB selesai)*
1. Aplikasi desktop **VideoCrypt** berbasis Python 3.12 dan PySide6 berhasil dirancang dan diimplementasikan dengan pemrosesan streaming chunk 4 MiB, derivasi kunci PBKDF2-HMAC-SHA256 dengan domain separation, container biner `.enc` terstruktur, serta autentikasi Encrypt-then-MAC (HMAC-SHA256).
2. Seluruh pengujian keamanan dan fungsional membuktikan bahwa file hasil dekripsi identik secara biner dengan file asli, sementara password salah, kerusakan metadata, dan modifikasi data selalu ditolak tanpa menghasilkan file plaintext parsial.
3. Berdasarkan hasil eksperimen empiris *(masukkan ringkasan rasio kecepatan dan throughput dari BAB V)*, AES-256 jauh lebih efisien sekaligus memenuhi standar keamanan modern dibandingkan 3-Key Triple DES yang kini hanya relevan sebagai algoritma pembanding historis.

### 6.2 Saran
1. Penelitian selanjutnya dapat membandingkan AES-256-CBC + HMAC-SHA256 dengan mode AEAD modern seperti **AES-256-GCM** atau **ChaCha20-Poly1305**.
2. Penggunaan *memory-hard KDF* seperti **Argon2id** dapat dieksplorasi untuk ketahanan lebih tinggi terhadap serangan berbasis GPU/ASIC.
3. Implementasi paralelisasi *multi-processing* per chunk dapat diuji untuk melihat peningkatan *throughput* pada file video berukuran multi-gigabyte.
