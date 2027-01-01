# ZipCat — Architecture & Build Plan

**ZipCat** is a fast, lightweight, standalone Windows archive manager written entirely in Rust. Its sole focus is **archiving, extraction, and encryption** — combining 7-Zip's format breadth and speed with a clean, modern **Obsidian & Orange** interface.

---

## 1. Core Principles

1. **Single-Purpose & Distraction-Free** — No bloat, no dashboard widgets, no unnecessary panels. Open an archive and immediately see your files, compression details, and primary actions (**Extract**, **Add**, **Encrypt**, **Test**).
2. **Instant Launch & Tiny Footprint** — Cold start under ~80 ms and ~25–45 MB idle RAM. Built natively in Rust with **`eframe` + `egui` (`glow` OpenGL backend)** — avoiding WebView/Electron and `wgpu`'s ~200 MB driver overhead.
3. **Obsidian & Orange Design System** — Clean layered surfaces (`#161618` / `#1f1f23` / `#111114`), warm orange accent (`#f97316`), `4 px` controls, `8 px` cards, native Windows `Segoe UI` + `Segoe Fluent Icons`, and **Dark**, **True-Black OLED**, and **Light** themes.
4. **Full Multi-Threaded Performance** — Saturates multi-core CPUs via `rayon` and parallel codecs (LZMA2, Zstd, parallel Deflate/ZIP, XZ, Gzip) with lock-free progress and instant pause/cancel.
5. **First-Class Encryption** — Encrypt both **file contents and filenames (headers)** using audited AES-256 cryptography, with zeroized secret buffers and built-in ZipSlip path-traversal protection.

---

## 2. Rust Workspace Architecture

Clean multi-crate Rust workspace (`edition = "2024"`, `resolver = "3"`, `unsafe_op_in_unsafe_fn = "deny"`, release profile with `lto = "fat"`, `codegen-units = 1`, `strip = true`):

| Crate | Type | Responsibility |
|---|---|---|
| `zipcat-core` | Library | Unified archive VFS (`ArchiveReader` / `ArchiveWriter`), format codecs, `rayon` multi-threaded job engine, AES-256 content & header encryption, split volumes, CRC32/SHA-256/BLAKE3 verification, and ZipSlip path sanitizer. Zero `unsafe`. |
| `zipcat-sys` | Library | Thin, audited Win32 layer: `Zone.Identifier` (Mark-of-the-Web) propagation, file associations, Windows shell icons, and drag-and-drop helpers. |
| `zipcat-gui` | Binary (`zipcat.exe`) | Native `eframe` + `egui` (`glow`) desktop app: multi-archive tabs, single/dual-pane browser, inline file preview Inspector, Compress/Extract/Encrypt dialogs, and live multi-threaded transfer queue. |
| `zipcat-cli` | Binary (`zc.exe`) | Fast CLI (`zc a`, `zc x`, `zc l`, `zc t`, `zc encrypt`) sharing `zipcat-core` directly. |
| `zipcat-shell` | `cdylib` (`zipcat_shell.dll`) | Lightweight native Windows 11 (`IExplorerCommand`) & Windows 10 right-click Explorer context menu. |

---

## 3. Archive Format Support Matrix

| Format | Extensions | Read | Create / Edit | Multi-Threaded | Encrypt Data | Encrypt Filenames | Primary Rust Crate(s) |
|---|---|---|---|---|---|---|---|
| **7-Zip** | `.7z` | Yes | Yes | Yes (LZMA2 blocks) | AES-256-CBC (SHA-256 KDF) | **Yes (Header Encryption)** | `sevenz-rust2` |
| **ZIP** | `.zip`, `.jar`, `.epub`, `.docx`, `.apk` | Yes | Yes | Yes (parallel entries) | WinZip AES-256 (PBKDF2) | No (ZIP spec limitation)* | `zip` + `flate2` (`zlib-rs`) + `zstd` |
| **TAR + Zstandard** | `.tar.zst`, `.tzst` | Yes | Yes | Yes (`zstd` MT) | Via encrypted envelope | **Yes (when wrapped)** | `tar` + `zstd` |
| **TAR + XZ** | `.tar.xz`, `.txz` | Yes | Yes | Yes (`liblzma` MT) | Via encrypted envelope | **Yes (when wrapped)** | `tar` + `liblzma` / `lzma-rust2` |
| **TAR + Gzip** | `.tar.gz`, `.tgz` | Yes | Yes | Yes (parallel blocks) | Via encrypted envelope | **Yes (when wrapped)** | `tar` + `flate2` / `gzp` |
| **TAR + Bzip2** | `.tar.bz2`, `.tbz2` | Yes | Yes | Yes (block-parallel) | Via encrypted envelope | **Yes (when wrapped)** | `tar` + `bzip2` |
| **TAR + LZ4** | `.tar.lz4` | Yes | Yes | Yes (frame-parallel) | Via encrypted envelope | **Yes (when wrapped)** | `tar` + `lz4_flex` |
| **RAR / RAR5** | `.rar` | Yes | No (proprietary) | Yes (decode) | Yes (decrypt) | Yes (decrypt headers) | `unrar` (read-only) |
| **Disk / System Images** | `.iso`, `.cab`, `.wim`, `.deb`, `.rpm` | Yes | Planned (`.iso`) | Streamed | — | — | `iso9660`, `cab`, `ar` |
| **Single-File Streams** | `.gz`, `.bz2`, `.xz`, `.zst`, `.lz4`, `.br` | Yes | Yes | Yes | — | — | `flate2`, `bzip2`, `zstd`, `lz4_flex`, `brotli` |

> \* When **"Encrypt file names"** is checked, ZipCat defaults to **`.7z`** (100% compatible with 7-Zip's encrypted headers) and warns if a user switches to `.zip` (which can only encrypt file data, not entry names).

---

## 4. Multi-Threaded Engine & Encryption Design

### Multi-Threaded Pipeline
- **Non-blocking UI**: All compression, extraction, verification, and hashing run on a configurable `rayon::ThreadPool` (default: all logical cores).
- **Lock-free progress**: Workers report bytes/files via `AtomicU64` counters and support instant pause/cancel via `AtomicBool`.
- **Per-format parallelism**: Parallel entry encoding for `.zip`, multi-threaded LZMA2 blocks for `.7z` (with an explicit RAM budget estimate in the Compress dialog), and native multi-threaded frame encoders for Zstd/XZ/Gzip.
- **Instant archive open**: Memory-mapped (`memmap2`) / seeked central-directory parsing opens multi-gigabyte archives in milliseconds.

### Encryption & Extraction Security
- **7-Zip AES-256 + Header Encryption**: Encrypts both file contents and the full metadata header (filenames, folder tree, sizes, timestamps). Without the password, the archive structure is completely hidden.
- **WinZip AES-256**: Modern authenticated encryption for `.zip` archives (legacy ZipCrypto supported for reading old archives only).
- **Zeroized Secrets**: Passwords and derived keys live in `zeroize::Zeroizing` buffers and are wiped from memory immediately after use.
- **Defense-in-Depth Extraction**: Automatic **ZipSlip** path-traversal blocking (rejecting `..`, drive letters, UNC paths, and escaping symlinks) and optional Windows `Zone.Identifier` (Mark-of-the-Web) propagation.

---

## 5. UI / UX Layout

- **Compact 38 px Custom Titlebar**: ZipCat logo, open archive tabs (`+` to open/create), theme switch, and window controls.
- **Action Ribbon**: **Extract**, **Add**, **Encrypt / Lock**, **Test**, **Delete**, **Single / Dual-Pane** toggle, live file filter, and **Inspector** toggle.
- **Slim Left Rail** (collapsible): Open Archives, Quick Actions (`New Archive`, `Open Archive`), Recent Archives, and Settings.
- **Archive Info Strip**: Compact single-row summary of Format/Method, Packed vs. Unpacked size & Ratio, Encryption status (Content + Filenames), and Thread count.
- **File Browser Table** (with optional **Dual-Pane** local-folder ↔ archive view): Breadcrumbs, sortable columns, multi-select, right-click context menu, and drag-and-drop.
- **Toggleable Inspector**: Selected entry metadata, zero-extract text/metadata preview, encryption state, and copyable CRC32 / SHA-256 / BLAKE3 hashes.

---

## 6. Phased Build Roadmap

1. **Phase 0 — Design & Prototype** *(Current)*
   - Finalize standalone UI/UX via interactive HTML prototype (`mockup/zipcat-mockup.html`).
2. **Phase 1 — Core Engine & CLI (`zipcat-core` + `zipcat-cli`)**
   - Initialize Cargo workspace, implement unified archive VFS, integrate `.7z`, `.zip`, `.tar.*` codecs, Rayon multi-threaded jobs, AES-256 + header encryption, and `zc` CLI with tests.
3. **Phase 2 — Native Desktop UI (`zipcat-gui`)**
   - Build `eframe`/`egui` (`glow`) UI with Dark / OLED / Light themes, multi-archive tabs, file table, Inspector preview, Compress / Extract / Encrypt modals, and live progress bar.
4. **Phase 3 — Power Features & Format Breadth**
   - Dual-Pane mode (local disk ↔ archive), `.rar` / `.iso` / `.cab` / `.wim` read support, split multi-volume archives, and in-place archive editing.
5. **Phase 4 — Windows Shell Integration & Packaging**
   - `zipcat-sys` (`Zone.Identifier`, file associations) + `zipcat-shell` Windows 11 `IExplorerCommand` context menu + MSI installer & portable ZIP release.
