<p align="center">
  <img src="assets/logo.svg" width="112" height="112" alt="ZipCat logo">
</p>

<h1 align="center">ZipCat</h1>

<p align="center">
  <strong>Fast, lightweight, multi-threaded Windows archive manager written entirely in Rust.</strong><br>
  <em>Archiving, extraction, and AES-256 content + filename encryption — with a modern Obsidian &amp; Orange UI.</em>
</p>

<p align="center">
  <a href="https://github.com/housecatkai/zipcat/releases/latest"><strong>Download Latest Release (v1.0.0)</strong></a>
</p>

---

## Highlights

- **Instant Launch & Low Memory**: Native Rust GUI (`eframe` / `egui` on OpenGL `glow`) — no Electron, no WebView2, no heavy runtime.
- **Broad Format Support**: Read, extract, and create `.7z`, `.zip`, `.tar`, `.tar.gz`, `.tar.zst` (with `.tar.xz`, `.tar.bz2`, `.rar`, `.iso`, `.cab`, and `.wim` on the roadmap).
- **Multi-Threaded Engine**: Powered by `rayon` and parallel codecs so compression, extraction, and verification saturate modern CPUs without freezing the UI.
- **Content & Filename Encryption**: AES-256 encryption with **7z encrypted headers** (hiding filenames and folder structure without the passphrase), WinZip AES-256 for `.zip`, zeroized secret buffers, and automatic **ZipSlip** path-traversal protection.
- **Obsidian & Orange UI**: Dark (default), True-Black OLED, and Light themes with native Windows `Segoe UI` typography, resizable dynamically adapting columns, collapsed-by-default rail, and zero accessed-file history logging.
- **Windows Explorer Context Menu & Custom Filetype Icons**: Native Rust COM shell extension (`zipcat_shell.dll`) adding **Extract**, **Add / Compress**, **Encrypt (AES-256)**, and **Test Integrity** right inside Windows Explorer, plus one-click Default App association with a bespoke **Zipped Folder** archive filetype icon.
- **Silent Auto-Updater**: Automatically checks GitHub Releases on launch, verifies SHA-256 checksums, and upgrades seamlessly (supporting both MSI and Portable ZIP installations).

---

## Releases (Portable ZIP & MSI Installer)

Pre-built Windows x64 releases are published on [GitHub Releases](https://github.com/housecatkai/zipcat/releases):

- **MSI Installer**: `ZipCat-<version>-x64.msi` — installs `zipcat.exe` and `zc.exe` to `Program Files\ZipCat`, adds `zc` to `PATH`, and creates a Start Menu shortcut.
- **Portable ZIP**: `zipcat-x86_64-pc-windows-msvc.zip` — extract anywhere and run `zipcat.exe` or `zc.exe` with zero installation.

---

## CLI Quick Start (`zc`)

```powershell
# List entries in an archive
zc list archive.7z

# Extract an archive (with automatic ZipSlip protection)
zc extract archive.7z -o .\extracted

# Compress files/folders into a 7z, ZIP, or TAR.ZST archive
zc add backup.7z .\my-folder --password "secret" --encrypt-names

# Test archive integrity
zc test backup.7z

# Compute CRC32, SHA-256, and BLAKE3 hashes
zc hash backup.7z

# Check for and install updates
zc update
```

---

## Workspace Layout

| Crate | Binary / Library | Purpose |
|---|---|---|
| `zipcat-core` | Library | Unified archive VFS, format codecs, multi-threaded engine, AES-256 encryption, ZipSlip guard, and hashing |
| `zipcat-sys` | Library | Audited Windows integration (Mark-of-the-Web `Zone.Identifier`, shell helpers) |
| `zipcat-gui` | `zipcat.exe` | Native Rust desktop GUI (`eframe` / `egui` on `glow`) |
| `zipcat-shell` | `zipcat_shell.dll` | Native Windows Explorer COM context-menu shell extension (`IContextMenu`) |
| `zipcat-cli` | `zc.exe` | Fast scriptable command-line interface |

---

## Building from Source

```powershell
# Run tests across the workspace
cargo test --workspace

# Run the native GUI
cargo run -p zipcat-gui

# Build release binaries, portable ZIP, and WiX 5 MSI installer
.\scripts\build-release.ps1
```
