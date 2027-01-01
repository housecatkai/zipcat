# Changelog

All notable changes to **ZipCat** will be documented in this file.

## [0.1.2] - BETA

### Added
- Full **7-Zip-style File & Archive Explorer** interface matching the Obsidian & Orange design system (`Dark`, `OLED`, and `Light` themes).
- Custom borderless 38 px titlebar with multi-tab Explorer/Archive tabs, procedural anti-aliased ZipCat vector icon (`assets/zipcat.ico` embedded in `zipcat.exe` and MSI), and 8-edge window resize grips.
- Seamless folder-by-folder virtual archive navigation (`ArchiveTree`) with rolled-up directory sizes, heat-tinted compression ratio pills, method tags, and `AES-256` encryption badges.
- **Single-Pane & Dual-Pane** explorer modes with one-click `Add →` packing directly between local disk and open archives.
- Right **Inspector** panel featuring entry metadata, zero-extract streaming **Quick Preview** (UTF-8 text/code and hex binary dump), and asynchronous click-to-copy `CRC32`, `SHA-256`, and `BLAKE3` checksums.
- Interactive **Compress**, **Extract**, **Archive Encryption Settings** (re-encrypt/lock with AES-256 + encrypted filenames), **Unlock Encrypted Archive**, and **Settings** modals.
- Live multi-threaded job progress banner with `MiB/s` throughput, multi-volume `.001` archive splitting, selective extraction, and in-archive entry deletion.

## [0.1.1] - BETA

### Added
- Silent background auto-updater on app launch (`zipcat-core::updater`) that checks GitHub Releases, downloads the matching MSI installer or Portable ZIP, verifies its SHA-256 checksum, and launches the upgrade automatically.
- `zc update` CLI command (with `--check-only` flag) to check for and install updates from the terminal.

## [0.1.0] - BETA

### Added
- Initial Rust Cargo workspace (`zipcat-core`, `zipcat-sys`, `zipcat-cli`, `zipcat-gui`).
- Unified archive reader/writer foundation supporting `.7z`, `.zip`, `.tar`, `.tar.gz`, and `.tar.zst`.
- AES-256 encryption support including 7-Zip encrypted headers (filename encryption) and zeroized passphrase buffers.
- Automatic **ZipSlip** path-traversal protection on extraction.
- `zc` CLI (`list`, `extract`, `add`, `test`, `hash`).
- Native `zipcat` GUI (`eframe`/`egui` with `glow` OpenGL backend) featuring Dark, True-Black OLED, and Light themes.
- GitHub Actions CI, Portable ZIP packaging, and WiX Toolset 5 MSI installer (`ZipCat-0.1.0-x64.msi`).
