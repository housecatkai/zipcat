# Changelog

All notable changes to **ZipCat** will be documented in this file.

## [1.0.0]

### Added
- **Custom Zipped-Folder Archive Filetype Icon**: Procedural multi-resolution `.ico` (`assets/zipcat-archive.ico`, embedded into `zipcat.exe` at icon index `1`) displayed across Windows Explorer whenever ZipCat is the default archive handler.
- **One-Click Default Archive App Prompt & Settings Control**: Non-intrusive prompt bar (plus permanent **Settings → Default Archive Handler** action) that registers `ZipCat.Archive`, `RegisteredApplications`, and `Capabilities\FileAssociations` for `.7z`, `.zip`, `.tar`, `.gz`, `.tgz`, `.zst`, `.tzst`, `.jar`, `.apk`, and `.epub` in one click.

### Fixed
- **Titlebar Multi-Tab Close Button**: Separated tab body and close (`×`) hit-test regions so `×` clicks and hover states register reliably every time instead of being intercepted by the tab body.

### Changed
- Promoted ZipCat to stable **`v1.0.0`** (removed `BETA` pre-release markers across GUI, CLI, and MSI package).
- Removed the **Row Separators** option from Settings for a cleaner, consistent borderless table presentation.

## [0.1.3] - BETA

### Added
- **Native Windows Explorer Shell Extension (`zipcat_shell.dll`)**: In-process Rust COM `IContextMenu` + `IShellExtInit` handler supporting single and multi-file selections directly in Windows Explorer (`Open in ZipCat`, `Extract Here`, `Extract to "<Folder>\"`, `Extract Archive…`, `Encrypt Archive (AES-256)…`, `Test Archive Integrity`, `Add to "<Name>.7z"`, `Add to "<Name>.zip"`, `Add to Archive…`, and `Compress & Encrypt (AES-256)…`). Registered automatically by the MSI installer and toggleable anytime in **Settings** or via `zc shell register` / `unregister`.

### Changed
- **UI Cleanliness & Dynamic Resizable Columns**: Overhauled the File & Archive Explorer table with spacious `12 px` pixel-aligned cell insets, user-resizable columns, subtle hover resize handles, and dynamic column scaling/visibility that adapts smoothly to window width.
- **Clean Defaults**: Left sidebar now starts collapsed (`52 px` icon rail) and the right Inspector starts hidden by default so the File Explorer owns the window on launch.
- **Zero File or Archive History**: Removed the Recent Archives feature and purged any stored recent paths from `preferences.json` so ZipCat never keeps a log or record of accessed files or archives.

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
