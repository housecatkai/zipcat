<p align="center">
  <img src="assets/logo.svg" width="112" height="112" alt="ZipCat logo">
</p>

<h1 align="center">ZipCat</h1>

<p align="center">
  <strong>Fast, lightweight, multi-threaded Windows archive, encrypted container, chunked web &amp; BitTorrent downloader, and SFTP/FTPS manager written entirely in Rust.</strong><br>
  <em>Archiving, extraction, the ZipCat Encryption System, multi-chunk &amp; torrent downloads with VPN Guard, and AES-256 content + filename encryption — with a modern Obsidian &amp; Orange UI.</em>
</p>

<p align="center">
  <a href="https://github.com/housecatkai/zipcat/releases/latest"><strong>Download Latest Release (v2.2.2)</strong></a>
</p>

---

## Highlights

- **Instant Launch & Low Memory**: Native Rust GUI (`eframe` / `egui` on OpenGL `glow`) — no Electron, no WebView2, no heavy runtime.
- **Broad Format Support**: Read, extract, and create `.7z`, `.zip`, `.tar`, `.tar.gz`, `.tar.zst` (with `.tar.xz`, `.tar.bz2`, `.rar`, `.iso`, `.cab`, and `.wim` on the roadmap).
- **Multi-Threaded Engine**: Powered by `rayon` and parallel codecs so compression, extraction, and verification saturate modern CPUs without freezing the UI.
- **Content & Filename Encryption**: AES-256 encryption with **7z encrypted headers** (hiding filenames and folder structure without the passphrase), WinZip AES-256 for `.zip`, zeroized secret buffers, and automatic **ZipSlip** path-traversal protection.
- **ZipCat Encryption System (Encrypted Containers & Drives)**: Create, mount, re-key, and browse `.hc` / `.tc` encrypted containers and raw partitions across **all 15 XTS single & cascaded cipher suites** (`AES`, `Serpent`, `Twofish`, `Camellia`, `Kuznyechik` + 2/3-way cascades) and **all 6 KDFs** (`Argon2id` + 5 `PBKDF2-HMAC` PRFs), with keyfiles, custom PIM, plausible-deniability **Hidden Volumes** + write guards, pure-Rust `exFAT` / `FAT32` / `NTFS`, **Zero-Driver In-App Vault Mode**, and real **Windows Drive Letters (`D:`–`Z:`)** via dynamically loaded WinFsp (`Ctrl+Shift+D` Emergency Dismount All).
- **Multi-Threaded Chunked Web Downloader, Pure-Rust BitTorrent Client & VPN Guard (`Ctrl+J`)**:
  - **8-Thread Default (`1..=32`) Work-Stealing HTTP/HTTPS Downloader & Smart Link Parser**: Parse direct links, clipboard batches, or scraped HTML webpages; dynamically split slow tail chunks (`>= 2 MiB`) across idle range workers; visualize live chunk cursors; pause/resume `.zcpart` downloads; verify SHA-256; and auto-open or extract archives on completion.
  - **Pure-Rust qBittorrent-Class BitTorrent Engine & Remote qBittorrent Server Control**: Switch seamlessly in the Downloads header between **Local Built-In Client** mode (`.torrent` & `magnet:?` BEP-9 resolution, Global & Per-Task Download/Upload `KiB/s` throttling, BEP-5 Mainline DHT, PEX, LSD, Port Control + UPnP IGD, per-file priority/skip, sequential mode, and 5-tab bottom inspector) and **Remote qBittorrent Server** mode (triggering, uploading `.torrent`s/magnets, throttling, and inspecting torrents externally on a remote qBittorrent 4.x/5.x+ WebUI server with DPAPI-encrypted saved credentials).
  - **System Tray Background Persistence**: Native Win32 System Tray icon (enabled by default, configurable in Settings) keeps downloads, torrents, and transfers running silently in the background when the main window is closed, with live speed tooltips, right-click quick actions, and instant single-instance wakeup.
  - **Zero-Telemetry Win32 VPN Detector & Kill-Switch**: Instant `< 0.5 ms` Windows routing-table & adapter analysis (`GetAdaptersAddresses` + `GetBestInterfaceEx`) detecting full-tunnel VPNs vs. split-tunnel/IPv6 leaks or exposed direct ISP routes—advising users before starting torrents, queuing downloads to auto-start on VPN connect, and optionally binding BitTorrent sockets strictly to a VPN interface.
- **Obsidian & Orange UI**: Dark (default), True-Black OLED, and Light themes with native Windows `Segoe UI` typography, resizable dynamically adapting columns, collapsed-by-default rail, and zero accessed-file history logging.
- **FTP / FTPS / SFTP / SSH Network & Dual-Pane Same-Server Mode**: Browse remote servers directly inside Dual-Pane Explorer via a **Windows File Explorer-style working address bar** (`sftp://`, `ssh://`, `ftps://`, `ftp://`, `%APPDATA%`, `C:\...`), mount the same server in both panes for **instant server-side Copy & Move** (zero local download/upload), and stream `Archive ↔ Remote` directly in RAM with clear warning icons on unencrypted `ftp://` connections.
- **Encrypted Credentials Vault & Real-Time Multi-Threaded Transfer Manager**: Saved credentials encrypted via **Windows DPAPI (default)** or opt-in **Argon2id + AES-256-GCM Master Passphrase** (with strict zero-history privacy), plus a real-time **4-thread default (`1..=8`)** Download/Upload Manager showing per-worker lanes, throughput sparkline, segmented SFTP downloads, and `.zcpart` pause/resume.
- **Native Windows 11 Modern Context Menu, "Open with ZipCat" & Custom Filetype Icons**: Pure-Rust COM shell extension (`zipcat_shell.dll`) implementing BOTH modern Windows 11 `IExplorerCommand` / `IEnumExplorerCommand` (via a bundled Sparse MSIX identity package `ZipCatSparse.msix`) and classic `IContextMenu` — surfacing a direct top-level **"Open with ZipCat"** button and the **"ZipCat ▸"** cascading menu (**Extract**, **Add / Compress**, **Encrypt AES-256**, and **Test Integrity**) right on Windows 11's primary right-click menu without clicking *"Show more options"*, plus one-click Default App association with a bespoke **Zipped Folder** archive filetype icon.
- **Dedicated Branded Auto-Updater (`zipcat-updater.exe`)**: Automatically checks GitHub Releases on launch and every 4 hours in the background, verifies SHA-256 checksums under an anti-TOCTOU file lock, ensures ZipCat (including System Tray persistence) closes cleanly before executing `msiexec /qn /norestart` silently (or updating Portable ZIP binaries), and relaunches ZipCat de-elevated in a Housecat Obsidian & Orange borderless progress card.

---

## Releases (Portable ZIP & MSI Installer)

Pre-built Windows x64 releases are published on [GitHub Releases](https://github.com/housecatkai/zipcat/releases):

- **MSI Installer**: `ZipCat-<version>-x64.msi` — installs `zipcat.exe`, `zipcat-updater.exe`, `zc.exe`, and `zipcat_shell.dll` to `Program Files\ZipCat`, adds `zc` to `PATH`, and creates a Start Menu shortcut.
- **Portable ZIP**: `zipcat-<version>-x86_64-pc-windows-msvc.zip` — extract anywhere and run `zipcat.exe` or `zc.exe` with zero installation.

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

# Network SFTP / FTPS / FTP operations (4 concurrent workers default)
zc net ls sftp://deploy@10.0.0.5/var/backups
zc net get sftp://deploy@10.0.0.5/var/backups/daily.7z .\downloads -t 4
zc net put .\backup.7z -d ftps://nas.local/archives -t 4
zc net server-op move sftp://deploy@10.0.0.5/incoming/data.7z /var/backups

# ZipCat Encryption System (encrypted containers & drives)
zc vc bench
zc vc create vault.hc --size-mib 256 --cipher serpent-twofish-aes --kdf argon2id --fs exfat --password "secret"
zc vc put vault.hc .\sensitive-docs --password "secret"
zc vc ls vault.hc --password "secret"
zc vc mount vault.hc --drive Z --password "secret"

# Multi-threaded chunked web downloader, BitTorrent client & VPN status
zc dl vpn
zc dl get https://example.com/release.7z -c 8 --limit-kib 10240
zc dl parse https://example.com/downloads --scrape
zc dl torrent "magnet:?xt=urn:btih:..." --port 51413 --down-kib 20480 --up-kib 2048 --require-vpn
zc dl qbt --server http://192.168.1.50:8080 -u admin -p "secret" --add "magnet:?xt=urn:btih:..."
zc dl magnet register

# Check for and install updates
zc update
```

---

## Workspace Layout

| Crate | Binary / Library | Purpose |
|---|---|---|
| `zipcat-core` | Library | Unified archive VFS, format codecs, multi-threaded engine, AES-256 encryption, ZipSlip guard, and hashing |
| `zipcat-vc` | Library | Pure-Rust ZipCat Encryption System XTS-128 engine (15 cipher suites, Argon2id + 5 PBKDF2 PRFs, keyfiles, PIM, hidden volumes, `.hc`/`.tc` format, FAT32/exFAT/NTFS) |
| `zipcat-dl` | Library | Pure-Rust multi-threaded work-stealing chunked HTTP/HTTPS downloader, batch link parser, BitTorrent + Mainline DHT + UPnP engine, and VPN Guard |
| `zipcat-net` | Library | Pure-Rust SFTP/SSH2 & FTP/FTPS drivers, DPAPI + Argon2id/AES-256-GCM Vault, server-side copy/move, and multi-threaded transfer engine |
| `zipcat-sys` | Library | Audited Windows integration (DPAPI `CryptProtectData`, OpenSSH Agent pipe, Mark-of-the-Web `Zone.Identifier`, shell helpers) |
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
