# Changelog

All notable changes to **ZipCat** will be documented in this file.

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
