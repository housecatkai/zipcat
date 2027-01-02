# Changelog

All notable changes to **ZipCat** will be documented in this file.

## [2.2.2]

### Fixed
- **Single-Instance & System Tray Deduplication (`crates/zipcat-sys/src/magnet_ipc.rs`, `crates/zipcat-gui/src/main.rs`, `state.rs`)**:
  - Added a session-local Win32 single-instance mutex (`Local\HousecatZipCatSingleInstance_v1`), zero-gap pre-allocated `PIPE_UNLIMITED_INSTANCES` Named Pipe IPC listener started prior to window initialization, `AllowSetForegroundWindow` focus transfer, direct Win32 `SW_SHOW` wakeup of `SW_HIDE` tray windows, and full IPC forwarding of Windows Explorer context-menu `--shell-action` commands so triggering context-menu actions or opening ZipCat from the Start Menu always reuses the single running instance and never spawns duplicate System Tray icons.
- **Modern Windows 11 Context Menu Icon (`crates/zipcat-shell/build.rs`, `crates/zipcat-shell/src/lib.rs`)**:
  - Embedded `assets/zipcat.ico` directly into `zipcat_shell.dll` (`-101`) and resolved `zipcat_shell.dll`'s module path via `GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS)` so Windows 11's modern floating context menu (`IExplorerCommand::GetIcon`) reliably displays ZipCat's icon even when hosted inside `dllhost.exe`.
- **Direct Windows Default Apps Settings Deep-Link Without Spawning File Explorer (`crates/zipcat-sys/src/lib.rs`, `crates/zipcat-gui/src/pane_ui.rs`, `modals_ui.rs`)**:
  - Replaced `explorer.exe ms-settings:...` (which caused `explorer.exe` to spawn a File Explorer window on query parameters) with direct Win32 `ShellExecuteW("open", "ms-settings:defaultapps?registeredAppUser=ZipCat")`, opening `SystemSettings.exe` directly to **Apps → Default apps → ZipCat**, while applying all non-`UserChoice`-locked archive, encrypted container (`.hc`/`.tc`), `.torrent`, and `magnet:` defaults in a single click.

### Changed
- **Automatic `magnet:` & `.torrent` Registration on Every Install & Update (`installer/ZipCat.wxs`, `crates/zipcat-sys/src/magnet_ipc.rs`, `crates/zipcat-updater/src/main.rs`, `crates/zipcat-gui/src/state.rs`)**:
  - Automatically registers and re-registers ZipCat's downloader as the handler for `magnet:` links and `.torrent` files in both the MSI installer (`HKLM`) and per-user registry (`HKCU`) on every fresh install and version update (unless explicitly unregistered in Settings).

## [2.2.1]

### Fixed
- **Dynamic File Explorer Pane & Table Viewport Sizing (`crates/zipcat-gui/src/pane_ui.rs`, `downloads_ui.rs`, `transfer_ui.rs`)**:
  - Fixed `egui_extras::TableBuilder` scroll-body height calculation across all File Explorer views (Local, Archive, Remote SFTP/SSH/FTPS/FTP, and ZipCat Encryption System vaults) — as well as the Downloads and Transfer Drawer tables — to subtract the table header height and bottom card inset from `max_scroll_height` and clamp outer pane bounds strictly to the remaining window/panel space.
  - Added a clean bottom scroll cushion and automated headless `egui` layout & hit-test unit verification confirming explorer panes never overflow the window across sizes and that the bottom-most item in the file list is always completely visible and selectable.

## [2.2.0]

### Added
- **Native Windows 11 Modern Context Menu & Top-Level `"Open with ZipCat"` (`crates/zipcat-shell`, `installer/sparse/AppxManifest.xml`)**:
  - Implemented pure-Rust Windows 11 **`IExplorerCommand`**, **`IEnumExplorerCommand`**, and **`IObjectWithSite`** handlers inside `zipcat_shell.dll` alongside classic `IContextMenu`:
    - **`{8E4C7A21-5F3B-4D92-A6C1-2B8E9D4F1A74}` (`Open with ZipCat`)**: Direct top-level button on Windows 11's modern right-click menu for files/archives, folders, and folder backgrounds so users never need to click *"Show more options"*.
    - **`{8E4C7A21-5F3B-4D92-A6C1-2B8E9D4F1A75}` (`ZipCat ▸`)**: Native Windows 11 cascading flyout exposing context-aware **Extract Here**, **Extract to Folder**, **Extract Archive…**, **Encrypt Archive (AES-256)…**, **Test Archive Integrity**, **Add to `.7z`/`.zip`**, **Add to Archive…**, and **Compress & Encrypt (AES-256)…**.
  - Added Sparse MSIX external-location packaging (`ZipCatSparse.msix`) automatically registered during MSI installation and synced with **Settings → Windows Explorer Context Menu**, plus classic top-level `OpenWithZipCat` shell verbs for Windows 10 and classic Explorer menus.

### Changed
- **Cleaned Up Remote qBittorrent Add-Torrent & Link Modals (`crates/zipcat-gui/src/downloads_ui.rs`)**:
  - Removed the local download folder picker (and local-only HTTP chunk / SHA-256 / post-download Explorer action rows) when operating in **Remote qBittorrent Server** mode so downloads cleanly target the remote server's configured download directory.
- **Dual-Pane Remote Server Disconnect (`crates/zipcat-gui/src/state.rs`)**:
  - Clicking **Disconnect** on either pane while browsing an FTP / FTPS / SFTP / SSH server in Dual-Pane mode now disconnects remote sessions across both panes and automatically returns ZipCat to Single-Pane mode on the local machine.
- **Widened, Dynamically Window-Scaled Settings Pop-Up (`crates/zipcat-gui/src/modals_ui.rs`)**:
  - Widened the Settings modal (`620–820 px`, scaling dynamically to `64%` of the main window width and viewport height) and rebuilt every row with right-control-first layout allocation so labels and descriptions never wrap or run underneath their buttons, dropdowns, or toggles.

### Fixed
- **Address Bar & Navigation Button Pixel Alignment (`crates/zipcat-gui/src/pane_ui.rs`)**:
  - Unified the left navigation buttons (`Back`, `Forward`, `Up`), Address Box, Dual-Pane transfer pills, and right `Refresh` button to an exact `30 px` height and shared vertical center, and centered the leading folder/security icon, breadcrumb chips, inline `TextEdit`, and trailing edit icon on the exact same vertical midline (verified by an automated headless `egui` layout unit test to `< 0.25 px`).

## [2.1.0]

### Added
- **Dedicated Branded Updater (`crates/zipcat-updater` -> `zipcat-updater.exe`)**:
  - Borderless, draggable `460 × 175` Obsidian & Housecat Orange updater window designed consistently with **TaskCat (`Housecat TaskMan`)** using ZipCat's zipped-folder cat logo, version pill badge, animated shimmer progress bar, Windows 11 DWM rounded corners, and `"Built by your favorite Housecat"` footer.
  - **Automatic Launch, Periodic Tray & Standalone Update Checks**: Checks GitHub Releases automatically on launch, every 4 hours while running in the System Tray, on-demand from **Settings → Check for Updates** or `zc update`, and when `zipcat-updater.exe` is run directly.
  - **Anti-TOCTOU SHA-256 Lock & Guaranteed Pre-MSI Application Closure**: Holds a write-denying `FILE_SHARE_READ` lock on the `.msi` across SHA-256 verification and installation, and signals + verifies via Named Pipe IPC (`__QUIT_FOR_UPDATE__`), `WM_CLOSE`, and Win32 Toolhelp32 process checks that `zipcat.exe` (including background System Tray persistence) has completely closed before `msiexec.exe` is triggered.
  - **Silent MSI Execution & Verified De-Elevated Relaunch**: Runs `<System32>\msiexec.exe /i <msi> /qn /norestart ZIPCAT_FROM_UPDATER=1` silently (`CREATE_NO_WINDOW`), resolves the updated `zipcat.exe` from `HKLM\Software\Housecat\ZipCat\InstallDir`, relaunches ZipCat de-elevated as the interactive desktop user (preserving `--background` System Tray state when applicable), actively confirms the respawned process stays alive, and also supports Portable ZIP updates + WiX `InstallFinalize` post-install relaunch handoff.

## [2.0.1]

### Fixed
- **qBittorrent 5.x+ HTTPS `__Host-SID` & Reverse-Proxy Cookie Jar (`crates/zipcat-dl/src/qbittorrent.rs`)**:
  - Fixed `HTTP 403: GET /api/v2/transfer/info failed` when connecting over HTTPS (or behind `nginx` / `Traefik` / `Caddy` / `Cloudflare` with `X-Forwarded-Proto: https`), where qBittorrent 5.x+ issues `Set-Cookie: __Host-SID=...` instead of `SID=...`.
  - Replaced the single `SID=` prefix filter with a full session cookie jar (`BTreeMap<String, String>`) that preserves `__Host-SID`, `__Secure-SID`, `SID`, and reverse-proxy session/routing cookies across login, redirects, and API calls.
  - Added strict session verification against `/api/v2/app/version` and `/api/v2/transfer/info` during initial connect (plus HTML/SSO page detection) so authentication or proxy errors are reported immediately rather than surfacing on a background poll tick.
- **End-to-End HTTPS Hardening & Windows Root CA Trust Store (`crates/zipcat-dl/src/http_client.rs`, `crates/zipcat-sys/src/lib.rs`)**:
  - Loaded certificates from the Windows System `"ROOT"` Trust Store (`CertOpenSystemStoreW`) alongside bundled Mozilla `webpki-roots` so enterprise, local-CA, and custom OS-trusted HTTPS certificates verify seamlessly.
  - Handled `HTTP → HTTPS` redirect upgrades on `/api/v2/auth/login` by automatically upgrading `Origin` and `Referer` headers to the canonical `https://` authority and re-authenticating so qBittorrent CSRF checks succeed, while defaulting bare domain names without an explicit scheme (e.g. `qbittorrent.example.com`) to `https://`.
  - Handled TLS `UnexpectedEof` cleanly on `Connection: close` responses from `nginx` and reverse proxies that close TCP without sending a TLS `close_notify` alert.
- **Remote qBittorrent Connection Modal UX (`crates/zipcat-gui/src/downloads_ui.rs`)**:
  - Kept the Remote Server modal open with a live connecting spinner (`Enter`-to-submit enabled) until authentication succeeds—auto-closing with a toast on connect or staying open with inline error details and self-signed TLS guidance on failure.

## [2.0.0]

### Added
- **System Tray Icon & Background Download Persistence (`crates/zipcat-sys/src/tray.rs`)**:
  - Native Win32 `Shell_NotifyIconW` System Tray integration (**enabled by default**, with a toggle switch under **Settings → Keep ZipCat Running in System Tray** to turn persistence off anytime).
  - Closing the ZipCat window hides it cleanly to the System Tray so multi-chunk web downloads, BitTorrent swarms, seeding, and remote transfers continue running uninterrupted in the background, displaying live download/upload speeds in the tray tooltip and offering a native right-click menu (**Open ZipCat**, **Open Downloads & Torrents**, **Resume All Downloads**, **Pause All Downloads**, **Dismount Encrypted Vaults**, and **Quit ZipCat**).
  - Single-instance Named Pipe wakeup restores the running tray instance immediately whenever ZipCat is launched again or invoked via an archive, `.torrent`, or `magnet:` link.
- **Remote qBittorrent Server Control Mode (`crates/zipcat-dl/src/qbittorrent.rs`)**:
  - Pure-Rust qBittorrent WebUI API v2 client compatible with both **qBittorrent 4.x and 5.x+** over HTTP and HTTPS (`rustls`, including optional self-signed LAN/NAS certificate support and Windows-DPAPI-encrypted saved server credentials in `qbt_remote.zc`).
  - Added a prominent **Engine Mode Header & Switcher** at the top of the **Downloads** section clearly distinguishing **`Local Built-In Client`** (`LOCAL ENGINE · Running on This PC`) from **`Remote qBittorrent Server`** (`REMOTE SERVER · qBittorrent vX.Y @ host:port`).
  - Remotely trigger magnet links, URLs, and binary `.torrent` file uploads; pause/resume/delete torrents; throttle global and per-torrent Download/Upload speeds; set per-file priorities, sequential mode, trackers, and server network preferences; and inspect remote torrents across all 5 bottom inspector tabs (`General & Pieces`, `Files`, `Trackers`, `Peers`, and `60s Speed Graph`), plus `zc dl qbt` CLI support.

### Changed
- **Cleaned Up Downloads Control Bar & Moved Magnet Link Handler to Settings**:
  - Moved the **Default Magnet Link & `.torrent` Handler** configuration into **Settings** (alongside Default Archive Handler and Windows Explorer Context Menu) and separated the Engine Mode header from the left-aligned action/speed toolbar so buttons and status pills never overlap at any window width or DPI scale.

## [1.5.0]

### Added
- **Complete "Downloads" Section (`Ctrl+J`, Command Ribbon & Left Sidebar)**:
  - **Multi-Threaded Segmented Web Downloader & Smart Link Parser (`crates/zipcat-dl`)**:
    - Parse single URLs, clipboard batches, Markdown, or scraped HTML webpages with parallel pre-flight `HEAD` / `Range: bytes=0-0` probes resolving `Content-Disposition` filenames, file sizes, and `Accept-Ranges` capability, with instant category filters (`Archives`, `ISO / Vaults`, `Installers`, `Media`, `Torrents`).
    - Downloads large files across **`8` concurrent HTTP/HTTPS byte-range chunks by default** (`1..=32`) with **Dynamic Tail Work-Stealing** (idle workers bisect slow active segments `>= 2 MiB`), live segmented Chunk Map visualization, `.zcpart` pause/resume (with zero permanent history), optional SHA-256 verification, Mark-of-the-Web tagging, and one-click `Open in ZipCat Explorer` or `Auto-Extract Archive`.
  - **Pure-Rust qBittorrent-Class BitTorrent Client**:
    - Full `.torrent` and `magnet:?` support including live **BEP-9 (`ut_metadata`)** magnet metadata resolution, per-file selective download & priority controls (`Skip`, `Normal`, `High`, `Maximum`), Rarest-First & Sequential piece order, Endgame mode, SHA-1 piece verification, BEP-19 WebSeeds, and configurable Share Ratio caps.
    - **One-Click `magnet:` & `.torrent` OS Registration + Single-Instance Named Pipe Handoff**: Register per-user `HKCU\Software\Classes\magnet` & `.torrent` handlers without UAC prompts; browser magnet clicks forward directly into an already-open ZipCat window.
    - **Speed Throttling, Mainline DHT & Port Control**: Hierarchical global & per-task Download and Upload token-bucket speed limiters (`KiB/s`), live **BEP-5 Mainline Kademlia UDP DHT** (with live node count & instant toggle), PEX (BEP-11), LSD (BEP-14), configurable TCP/UDP listen port (`51413` default + `Randomize`), and pure-Rust **UPnP IGD** automatic router port forwarding.
    - **5-Tab Bottom Inspector**: `General & Chunk/Piece Map`, `Files`, `Trackers`, `Peers` (with decoded client names), and `60s Dual-Line Speed Graph`.
  - **Zero-Telemetry Win32 VPN Connection Detector, Pre-Torrent Advisory & Kill-Switch (`crates/zipcat-sys/src/vpn.rs`)**:
    - Inspects Windows network adapters and default IPv4/IPv6 routes locally in `< 0.5 ms` (`GetAdaptersAddresses` + `GetBestInterfaceEx`) with zero external IP pings—distinguishing **Full-Tunnel VPN (`Protected`)**, **Split-Tunnel / Global IPv6 Leak**, and **Unprotected Direct ISP** connections while ignoring local `WSL`/`Hyper-V`/`VMware`/`VirtualBox` virtual switches.
    - Alerts and advises the user whenever adding or resuming a torrent without active full-tunnel VPN protection (defaulting to **`Queue & Wait for VPN`** auto-start), plus optional **VPN Kill-Switch** and **Strict VPN Adapter Socket Binding**.
  - **`zc dl` CLI Commands**: `zc dl get`, `zc dl parse [--scrape]`, `zc dl torrent [--require-vpn]`, `zc dl vpn`, and `zc dl magnet register|unregister|status`.

## [1.4.3]

### Added
- **Active-Pane Glow & Instant Pane Focus in Dual-Pane Mode**: Clicking anywhere inside a pane (an item, empty table space, header, or address bar) immediately activates that pane and highlights it with a subtle warm Housecat Orange outer glow (`1.25 px` border + soft shadow) so the active working pane is unmistakable at a glance.
- **Dynamic Active-Pane Targeting for Sidebar Places & Drives**: The sidebar's **PLACES & DRIVES** section dynamically follows whichever pane is actively selected (showing a live `LEFT` / `RIGHT` badge in Dual-Pane mode and explicit hover hints), navigating only that selected pane instead of defaulting to the opposite pane.

## [1.4.2]

### Added
- **Dual-Pane Drag-to-Copy**: Drag one or more files or folders directly between the Left and Right panes in Dual-Pane mode across any combination of Local folders, Archives, Remote (`SFTP`/`FTPS`/`FTP`) servers, and mounted Encrypted Volumes. Dual-pane drag-and-drop **always copies** (never moves) so original source files are never modified or deleted, displays a live cursor copy badge and target-pane highlight, and seamlessly hands off to native Windows Explorer OLE drag-and-drop if dragged outside the ZipCat window.
- **`Ctrl+Click`, `Shift+Click` & `Ctrl+A` Multi-Selection**: Select multiple items in the File Explorer using `Ctrl+Click` (toggle individual rows), `Shift+Click` (contiguous range selection), and `Ctrl+A` (select all) in addition to checkboxes, across Local, Archive, Remote, and Encrypted Volume tables.

## [1.4.1]

### Changed
- **Rebranded to ZipCat Encryption System**: Unified all UI titles, tooltips, sidebar entries, badges, CLI help text, and documentation under **ZipCat Encryption System** while maintaining 100% compatibility with standard `.hc` / `.tc` encrypted containers, `.vhb` header backups, all 15 XTS cipher suites, all 6 KDFs, keyfiles, PIM, and hidden volumes.
- **DPI-Responsive & Uniform Pop-Up Dialogs**: Rebuilt the **Compress**, **Extract**, **Encrypt**, **Remote Connections**, **ZipCat Encryption System**, and **Settings** modals around shared DPI- and viewport-responsive width/height layout primitives so every input, dropdown, slider, and tab dynamically scales without clipping or horizontal overflow across display scales (`100%`–`200%`).
- **Non-Highlightable Static UI Text**: Disabled fixed-label text selection (`style.interaction.selectable_labels = false`) outside of interactive text fields and the File Explorer so static UI labels never accidentally highlight while clicking or dragging.

### Fixed
- **Modal Close (`✕`) Button Alignment**: Replaced ad-hoc per-modal headers with a single full-width `theme::modal_header` pinned to each dialog's exact outer width so the Close (`✕`) button always sits flush in the top-right corner of every pop-up window rather than drifting with inner content.

## [1.4.0]

### Added
- **VeraCrypt `1.26+` Encrypted File Containers & Drives (`crates/zipcat-vc`)**:
  - **All 15 Official VeraCrypt XTS Cipher Suites**: Multi-threaded IEEE P1619 XTS-128 block engine (`rayon` parallel 512-byte data units) supporting all 5 single ciphers (`AES-256`, `Serpent-256`, `Twofish-256`, `Camellia-256`, `Kuznyechik-256`), all 5 two-way cascades (`AES(Twofish)`, `Serpent(AES)`, `Twofish(Serpent)`, `Camellia(Kuznyechik)`, `Camellia(Serpent)`), and all 5 three-way cascades (`AES(Twofish(Serpent))`, `Serpent(Twofish(AES))`, `Kuznyechik(Twofish(Camellia))`, `Kuznyechik(Serpent(Camellia))`, `Twofish(Camellia(AES))`), plus an in-app **1-Click Multi-Core 15-Cipher Benchmark** (`MiB/s`).
  - **All 6 Official VeraCrypt KDFs, Keyfiles, PIM & Legacy TrueCrypt Mode**: Memory-hard **Argon2id** (`VeraCrypt 1.26.20+` PIM memory/time formulas, `416 MiB` default) and **PBKDF2-HMAC** (`SHA-512`, `SHA-256`, `BLAKE2s-256`, `Whirlpool`, `Streebog-512`), 64-byte CRC-32 feedback **Keyfile Pool** mixer + CSPRNG/mouse-entropy keyfile generator, custom **PIM**, automatic KDF + cipher detection, and opt-in read-only **Legacy TrueCrypt (`TRUE`)** volume compatibility.
  - **Dual-Mode Mounting (Windows Drive Letters + Zero-Driver In-App Vault Mode)**:
    1. **Real Windows Drive Letter Mount (`D:`–`Z:`)**: Dynamically loads installed **WinFsp** (`winfsp-x64.dll`) at runtime with zero compile/link dependency (preserving 100% single-file portability) to expose decrypted containers and partitions directly in Windows Explorer and all Windows apps.
    2. **Zero-Driver In-App Vault Mount**: Mounts and browses containers directly inside ZipCat's Single/Dual-Pane Explorer (`vc://...`) with zero kernel drivers or admin privileges, full `Local ↔ VeraCrypt`, `VeraCrypt ↔ VeraCrypt`, and `Archive → VeraCrypt` transfers, in-RAM Quick Preview, and **Outbound Windows Explorer OLE Drag-and-Drop**.
  - **Pure-Rust Inner Filesystems**: Full Read/Write + Formatter for **exFAT** (files `> 4 GiB`, compressed 65,536-entry Unicode Up-case Table, `NoFatChain` & FAT chains) and **FAT16/FAT32**, plus pure-Rust Read/Browse/Extract support for existing **NTFS** VeraCrypt containers and raw Windows partitions (`\\?\Volume{GUID}`).
  - **Plausible-Deniability Hidden Volumes, Header Re-Keying & Memory Hardening**: Create dual Outer + Hidden `.hc` containers, mount outer volumes with **Hidden Volume Protection** write guards, instantly re-key volume passwords/KDFs/PIM without re-encrypting volume sectors, export/restore `128 KiB` `.vhb` header backups, lock active master keys in non-pageable RAM via Win32 `VirtualLock`, and press **`Ctrl+Shift+D`** anytime for **Emergency Dismount All**.
  - **`zc vc` CLI Suite**: `zc vc create`, `zc vc info`, `zc vc ls`, `zc vc get`, `zc vc put`, `zc vc mount`, `zc vc rekey`, `zc vc keyfile`, and `zc vc bench`.

## [1.3.2]

### Changed
- **Distinctive ZipCat App Icon (Housecat Face on a Zipped Folder)**: Redesigned ZipCat's main application icon (`assets/zipcat.ico`, `assets/logo.svg`, and in-app titlebar/window icon) so the signature Housecat face sits on a warm Housecat Orange & Obsidian zipped folder with interlocking metallic zipper teeth and a hanging orange pull-tab clasp—visually unmistakable from TaskCat in the Windows taskbar, Start Menu, Desktop, and GitHub README.

## [1.3.1]

### Fixed
- **Outbound Drag Release Inside ZipCat**: Posted a synthetic `WM_LBUTTONUP` to ZipCat's `HWND`, called `ctx.memory_mut(|m| m.stop_dragging())` after `DoDragDrop` completes, and gated drag initiation on live `GetAsyncKeyState(VK_LBUTTON)` so releasing a dragged item inside ZipCat immediately lets go instead of leaving `winit`/`egui` stuck in a held-button drag state.

## [1.3.0]

### Added
- **Outbound Windows OLE Drag-and-Drop (ZipCat → Windows Explorer & External Apps)**:
  - **Local Pane Drag-Out**: Drag one or more local files or folders directly from ZipCat into Windows Explorer, Desktop, or third-party applications via native Win32 `CF_HDROP` (`Copy` or `Shift` `Move`).
  - **Archive Pane Drag-to-Extract (`.7z`, `.zip`, `.tar.*`, including AES-256 encrypted archives)**: Drag files or folders straight out of an open archive into Windows Explorer or another app (VS Code, Discord, Chrome, Outlook, etc.) to automatically extract them to the exact drop location. Extraction is strictly deferred until actual drop (`CFSTR_FILEDESCRIPTORW` + `CFSTR_FILECONTENTS` `IStream` with `IDataObjectAsyncCapability` for Explorer/Shell, plus deferred `CF_HDROP` fallback for non-Shell apps), strips the active archive subpath prefix so dragged items land directly at the drop root, propagates Mark-of-the-Web (`Zone.Identifier`), and cleans up ephemeral random-UUID staging directories automatically.
  - **Remote Pane (`SFTP`/`FTPS`/`FTP`) Drag-Out**: Drag remote server files directly out to Windows Explorer or Desktop to automatically download via ZipCat's multi-threaded Transfer Manager into the dropped folder.

## [1.2.0]

### Changed
- **Obsidian Studio UI Overhaul (Option A)**:
  - Refined Dark, True-Black OLED, and Light palettes with a recessed obsidian workspace canvas (`#0f0f12` / `#000000` / `#eceef2`) framing crisp elevated Explorer cards (`9 px` radius) and soft `6 px` control radii.
  - Upgraded the `40 px` titlebar with detached rounded pill tabs, subtle glowing status indicators, and a cleaner hairline divider.
  - Replaced the heavy bordered toolbar with a slim `42 px` ghost-button command bar: warm-orange primary `Extract` pill, frameless icon-tinted actions (`Compress`, `Encrypt`, `Test`, `Delete`, `Remote`), recessed filter input, and compact right-aligned pill toggles for **Dual Pane**, **Transfers**, and **Inspector**.
  - Slimmed the collapsed left icon rail to `46 px` and added a crisp `2.5 px` Housecat Orange left selection bar on selected Explorer rows.

### Fixed
- **Real-Time Byte-Level Archive Progress Reporting (Compress, Extract & Test)**:
  - Wrapped `7z` (`sevenz-rust2`) and `tar` / `tar.gz` / `tar.zst` creation file readers in a streaming `ProgressReader` so `bytes_done` advances live every `64 KiB` while compressing (fixing the previous stall at `0%` on large files until completion) and honors mid-file cancellation immediately.
  - Added single-pass compressed byte progress tracking to `extract_tar` and `test_tar`, initialized total byte counters in `test_zip`, filtered `extract_zip` totals for selected-only extractions, and routed skipped solid-block drains in `extract_7z` through `copy_with_progress`.
  - Upgraded the live Job Progress Banner to show operation phase, percentage, `bytes_done / bytes_total`, live `MiB/s`, `ETA`, `done/total files`, current entry filename, and an animated indeterminate shimmer during initial file scans.

## [1.1.2]

### Fixed
- **Main Window Silent UIA / TLS Crash**:
  - Upgraded UI engine from `eframe 0.31` to `eframe 0.37` (`egui 0.37` + `egui_extras 0.37`, matching Housecat TaskCat) without `accesskit_windows 0.24`, eliminating `WndProc` `.unwrap()` panics on `WM_GETOBJECT` when Windows 11 `TextInputHost.exe` / UI Automation inspects modal text fields.
  - Explicitly installed the `ring` `rustls::crypto::CryptoProvider` in `NetManager::new()` so FTPS TLS handshakes never panic when `ureq` also enables `aws-lc-rs`, clamped tab bounds across all pane mutations, and added panic-containment guards around background remote tasks.
- **Borderless Window Click-to-Refocus**:
  - Enabled `egui-winit 0.37` Windows undecorated DWM shadow & non-client activation syncing (`with_undecorated_shadow`, `WM_NCACTIVATE`), migrated UI geometry persistence to `%LOCALAPPDATA%\ZipCat\ui-state.ron` with `restore_window_bounds` validation, and added a Win32 `HWND` subclass (`WM_MOUSEACTIVATE` + `SetForegroundWindow` + `SetFocus`) so clicking anywhere in the window refocuses immediately.
- **Windows Chime on Every Character in Remote Connections Modal**:
  - Handled Win32 `WM_MENUCHAR` (`MNC_CLOSE`) in ZipCat's `HWND` subclass and upgraded to `egui-winit 0.37` modifier/IME focus-change resets so `DefWindowProcW` never plays `MessageBeep` on typed characters after `Alt+Tab` or focus transitions.
  - Enforced strict single-modal-per-frame priority rendering (preventing stacked `egui::Modal` focus fights), assigned explicit unique IDs and auto-focus to all Remote Connection inputs, and removed per-frame Win32 `WaitNamedPipeW` OpenSSH agent polling while typing.

## [1.1.1]

### Fixed
- **Launch Hang on Frame 0**: Fixed a re-entrant `egui::Context` `RwLock` deadlock in `ZipCatApp::update` where `ctx.wants_keyboard_input()` was called inside `ctx.input_mut(...)` while evaluating address-bar keyboard shortcuts.
- **Instant Drive Discovery**: Replaced `A:\`–`Z:\` filesystem `exists()` probes at startup with Win32 `GetLogicalDrives()` kernel bitmask reads so launch never stalls on floppy controllers or sleeping/disconnected network drives.

## [1.1.0]

### Added
- **FTP / FTPS / SFTP / SSH Dual-Pane Network Support (`crates/zipcat-net`)**:
  - Pure-Rust SSH2 & SFTP v3 (`russh` + `russh-sftp`) and FTP / Explicit FTPS (`AUTH TLS`) / Implicit FTPS (`suppaftp` + `rustls`), integrated directly into ZipCat's Dual-Pane Explorer (`Local ↔ Remote`, `Archive ↔ Remote`, and `Remote ↔ Remote`).
  - Supports password, keyboard-interactive 2FA, SSH private key files/inline keys (with encrypted passphrases), **Windows OpenSSH Agent** (`\\.\pipe\openssh-ssh-agent`) & Pageant, TOFU/MITM host-key verification, and HMAC-SHA256 blinded `known_hosts.zc` (zero plaintext server hostnames on disk).
  - **Unencrypted Connection Warning Indicator**: Displays a prominent amber warning icon (`⚠`) in the tab strip, Windows-Explorer address bar, remote connection bar, Site Manager, and status bar whenever connected over plain unencrypted `ftp://`.
- **Same-Server Dual-Pane Mode & Instant Server-Side Copy / Move**:
  - Mount the same remote server simultaneously in both Dual-Pane views (`⇄ Open in Both Panes` or `Connect Both Panes`) to browse two remote folders side-by-side.
  - Copy and Move operations between two panes on the same server execute **instantaneously server-side** (`SSH cp -a`, SFTP `copy-data` extension, SFTP `posix-rename` / `rename`, FTP `RNFR`/`RNTO`, and `SITE CPFR`/`CPTO`) without downloading or uploading files locally.
- **Windows File Explorer-Style Working Address Bar**:
  - Framed hybrid path & URI bar in every pane showing interactive clickable breadcrumb segments; clicking the blank area of the bar (or pressing `Ctrl+L`, `Alt+D`, or `F4`) edits and selects the full path (`C:\...`, `%APPDATA%`, `D:\archive.7z\subdir`) or remote URI (`sftp://`, `ssh://`, `ftps://`, `ftp://`).
- **Encrypted Saved Credentials Vault (`vault.zc`)**:
  - **Windows DPAPI (Default)**: User-bound Win32 `CryptProtectData` key sealing wrapping **AES-256-GCM** site storage with zero password friction.
  - **Master Passphrase (Opt-In)**: Memory-hard **Argon2id** (`64 MiB`, `t = 3`, `p = 4`) + **AES-256-GCM** authenticated vault with idle auto-lock and `zeroize` RAM wiping. Ad-hoc Quick-Connect sessions and transfer queues never touch disk.
- **Real-Time Multi-Threaded Download / Upload Transfer Manager**:
  - **`4` concurrent transfer workers by default** (configurable `1..=8`), `32 × 64 KiB` pipelined SFTP windows, multi-range segmented downloads for single SFTP files `>= 32 MiB`, `.zcpart` byte-offset Pause/Resume, bandwidth throttling, conflict policies, and a live 60 FPS Transfer Drawer showing individual worker thread lanes (`T1..TN`) and a throughput sparkline.
  - **Zero-Temp-Disk `Archive ↔ Remote` Streaming & Remote `.zip` Range Browsing**: Extract encrypted archive entries directly into remote upload streams without writing plaintext temp files locally, and browse remote `.zip` Central Directories over SFTP via sparse `64 KiB` range reads.
  - **`zc net` CLI Commands**: `zc net ls`, `zc net get`, `zc net put`, and `zc net server-op copy|move`.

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
