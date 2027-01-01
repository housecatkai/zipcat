# ZipCat Network & Transfer Manager Architecture Plan (`v1.1` – `v1.3`)

This document outlines the architecture and implementation plan for adding **FTP, FTPS, SFTP, and SSH** network filesystem support to **ZipCat**, integrating seamlessly into **Dual-Pane Explorer** mode alongside an **Encrypted Credentials Vault** and a **Real-Time Multi-Threaded Download / Upload Manager**.

---

## 1. Design Goals & Non-Negotiable Principles

1. **Zero-History Privacy Guarantee**
   - Consistent with ZipCat `v1.0.0`, **no browsed remote paths, directory listings, transferred filenames, or ad-hoc Quick-Connect sessions are ever logged to disk**.
   - Only servers explicitly saved by the user in the **Site Manager** are persisted—inside an authenticated encrypted vault—and even `known_hosts` server identifiers are blinded with **HMAC-SHA256** (`HashKnownHosts`).
   - The Transfer Manager's *Completed / Failed* lists exist **exclusively in RAM** for the active session and are zeroed on application exit.
2. **Native Speed & Zero C-Toolchain Bloat**
   - Pure-Rust networking stack (`russh` + `russh-sftp` for SSH2/SFTP; `suppaftp` + `rustls` for FTP/FTPS) — zero OpenSSL or `libssh2` DLL dependencies, keeping cold launch under `~80 ms` and maintaining single-binary portability.
3. **First-Class Dual-Pane Citizen**
   - Either pane (or both panes simultaneously) in ZipCat's Dual-Pane Explorer can mount a local folder, a local archive, or a remote SFTP/FTPS server, enabling `Local ↔ Remote`, `Archive ↔ Remote`, and `Remote ↔ Remote` workflows.
4. **Saturated Multi-Threaded Throughput**
   - Overcomes both per-stream TCP latency and multi-file small-I/O overhead by combining **multiple concurrent connections/channels (`1..=8` workers)** with **asynchronous SFTP request pipelining** and **segmented range transfers** for large archives.

---

## 2. Workspace & Crate Architecture

We introduce one focused library crate, **`crates/zipcat-net`**, keeping protocol dependencies and the async I/O reactor cleanly isolated from `zipcat-core` (sync archive codecs) and `zipcat-gui` (`eframe` immediate-mode UI).

```mermaid
flowchart TD
    GUI["zipcat-gui (eframe/egui 60+ FPS UI)<br/>ExplorerPane • Site Manager • Transfer Drawer"]
    CLI["zipcat-cli (zc.exe)<br/>zc sync / get / put"]
    NET["zipcat-net<br/>Tokio I/O Reactor • Connection Pool • Transfer Scheduler • Vault"]
    CORE["zipcat-core<br/>Archive Codecs • ProgressTracker • Zeroizing Crypto"]
    SYS["zipcat-sys<br/>Win32 DPAPI • Zone.Identifier (MotW) • Named Pipes"]

    GUI --> NET
    GUI --> CORE
    GUI --> SYS
    CLI --> NET
    NET --> CORE
    NET --> SYS
```

| Crate | New / Updated Modules | Responsibility |
|---|---|---|
| `crates/zipcat-net` *(new)* | `protocol/{sftp,ftp,ssh}.rs`, `pool.rs`, `vault.rs`, `known_hosts.rs`, `transfer/{scheduler,worker,throttle}.rs` | Async `tokio` I/O reactor (2–4 background threads), SFTP/SSH2 & FTP/FTPS drivers, encrypted credential vault, host-key verification, and multi-worker transfer engine. |
| `crates/zipcat-sys` *(extend)* | `dpapi.rs`, `ssh_agent.rs` | Win32 `CryptProtectData` / `CryptUnprotectData` user-bound key sealing and Windows OpenSSH Agent named-pipe (`\\.\pipe\openssh-ssh-agent`) client. |
| `crates/zipcat-core` *(extend)* | `jobs.rs`, `stream_bridge.rs` | Shared `AtomicU64` sliding-window speed meters and sync↔async ring-buffer `Read`/`Write` adapters for streaming directly between archives and remote sockets. |
| `crates/zipcat-gui` *(extend)* | `state.rs`, `pane_ui.rs`, `site_modals_ui.rs`, `transfer_ui.rs` | `PaneLocation::Remote`, Quick-Connect & Site Manager modals, Host-Key TOFU dialog, Vault unlock modal, and collapsible bottom Transfer Manager drawer. |

### Selected Rust Dependencies (`zipcat-net`)

| Capability | Crate(s) | Rationale |
|---|---|---|
| **SSH2 & SFTP v3** | `russh`, `russh-sftp`, `russh-keys` | Pure-Rust async SSH2; supports multiplexing multiple SFTP channels over one TCP connection, Ed25519/ECDSA/RSA keys, keyboard-interactive 2FA, and OpenSSH agent forwarding. |
| **FTP & FTPS (TLS 1.2/1.3)** | `suppaftp` (`async-rustls`) + `rustls` | Pure-Rust async FTP supporting Explicit (`AUTH TLS`), Implicit (`port 990`), `EPSV`/`PASV` passive data channels, `MLSD` structured listings, and `REST` byte-offset resume. |
| **Async Reactor** | `tokio` (`rt-multi-thread`, `net`, `sync`, `time`, `fs`) | Scoped strictly inside `zipcat-net::NetRuntime`; never leaks `async` into `eframe` rendering code. |
| **Vault Cryptography** | `argon2`, `aes-gcm`, `hmac`, `sha2`, `rand`, `zeroize` | Audited RustCrypto AEAD + memory-hard KDF + automatic secret zeroization on drop. |

---

## 3. Protocol Capabilities & Unified `RemoteFs` Abstraction

All remote protocols implement a common async trait inside `zipcat-net` so the Dual-Pane UI and Transfer Manager treat SFTP and FTP/FTPS uniformly:

```rust
pub struct RemoteEntry {
    pub name: String,
    pub path: String,          // Normalized POSIX remote path
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub modified_unix: Option<i64>,
    pub permissions: Option<u32>, // POSIX mode bits (SFTP / UNIX FTP MLSD)
}
```

### Core Operations
- **Navigation & Metadata**: `list_dir(path)`, `stat(path)`, `realpath(path)`, `keepalive()` (every 30 s idle to prevent NAT/firewall drops).
- **Filesystem Mutations**: `mkdir_all(path)`, `rename(from, to)`, `remove_file(path)`, `remove_dir(path)`, `set_permissions(path, mode)` (SFTP), `set_mtime(path, ts)`.
- **Streaming Data Channels**:
  - **SFTP**: Asynchronous pipelined `Read` / `Write` handles supporting arbitrary byte-offset `seek` (`SSH_FXP_READ` / `SSH_FXP_WRITE` with up to **32 in-flight `64 KiB` chunks = `2 MiB` window per worker**) so high-latency WAN links saturate gigabit bandwidth.
  - **FTP / FTPS**: Dedicated passive (`EPSV` with IPv4 `PASV` fallback) TLS-resumed data streams with `TYPE I` binary enforcement and `REST <offset>` resume support.
- **Optional SSH Exec Acceleration (`SSH` mode)**:
  - When connected via SSH/SFTP and shell execution is available (probed non-destructively or enabled per-site), ZipCat can run remote `sha256sum` / `b3sum` verification in the Inspector and stream whole directory trees via on-the-fly remote `tar` pipes, falling back transparently to pure SFTP when the account is `internal-sftp` / chroot-restricted.

---

## 4. Dual-Pane Explorer Integration

### Extending `PaneLocation` (`crates/zipcat-gui/src/state.rs`)

`ExplorerPane` gains a third first-class location variant alongside `Local` and `Archive`:

```rust
pub enum PaneLocation {
    Local {
        dir: PathBuf,
        items: Vec<LocalItem>,
        error: Option<String>,
    },
    Archive {
        archive_path: PathBuf,
        summary: ArchiveSummary,
        tree: ArchiveTree,
        subpath: String,
        passphrase: Option<Passphrase>,
    },
    Remote {
        session_id: SessionId,
        site_label: String,        // e.g. "prod-backup (sftp://deploy@10.0.1.5)"
        protocol: ProtocolKind,    // Sftp | Ssh | Ftp | FtpsExplicit | FtpsImplicit
        remote_dir: String,        // e.g. "/var/backups/archives"
        items: Vec<RemoteEntry>,
        loading: bool,             // Non-blocking spinner while listing loads
        error: Option<String>,
    },
}
```

### Seamless Dual-Pane Workflows

1. **URI Address Bar & Quick-Connect**:
   - Typing `sftp://user@host:22/srv/data` or `ftps://files.example.com/` directly into either pane's address bar initiates connection (prompting for credentials or matching a saved Vault site).
   - A new **Remote (`Connect ▾`)** button in the Action Ribbon opens the **Site Manager / Quick-Connect** modal or disconnects an active remote pane.
2. **Cross-Pane Operations (`F5` Copy / Drag-and-Drop / Context Menu)**:
   - **`Local → Remote`**: Queues selected local files/folders or newly created archives for multi-threaded upload into the opposite pane's `remote_dir`.
   - **`Remote → Local`**: Queues selected remote files/folders for multi-threaded download into the local pane's `dir` (with optional `Zone.Identifier` Mark-of-the-Web preservation via `zipcat-sys`).
   - **`Archive ↔ Remote` (Zero-Temp-Disk Streaming)**:
     - *Archive → Remote*: Extracts selected entries from an encrypted `.7z` or `.zip` directly into upload worker ring buffers (`256 KiB` bounded memory chunks)—**decrypted plaintext never touches the local SSD**.
     - *Remote → Archive*: Streams remote files into local multi-threaded `.7z` / `.zip` / `.tar.zst` archive creation.
   - **`Remote A → Remote B`**: Relays chunks directly in RAM from Source Session A's download workers to Destination Session B's upload workers without staging temporary files on disk.
3. **Opening Remote Archives**:
   - Double-clicking an archive (`.7z`, `.zip`, `.tar.zst`) inside a `Remote` pane offers:
     - **Inspect / Stream Preview** (for `.zip`, uses HTTP/SFTP tail byte-range reads to parse the Central Directory in milliseconds without downloading the whole file; for solid `.7z`/`.tar.*`, streams on demand), or
     - **Download to Opposite Pane**.

---

## 5. Encrypted Credentials Vault & SSH Security

### Threat Model & Two-Tier Vault Encryption

Saved sites are stored in `%LOCALAPPDATA%\ZipCat\vault.zc` (or alongside `zipcat.exe` when running in Portable mode with an explicit portable marker). Plaintext credentials **never** touch `preferences.json` or the Windows Registry.

```mermaid
flowchart LR
    subgraph ModeA["Mode A: Windows-Bound (Default MSI)"]
        DPAPI["Win32 CryptProtectData<br/>(Current Windows User SID)"] --> VMK1["256-bit Vault Master Key<br/>(Zeroizing RAM)"]
    end

    subgraph ModeB["Mode B: Master Passphrase (Portable / High-Security)"]
        PW["User Master Passphrase"] --> ARG["Argon2id KDF<br/>(64 MiB, t=3, p=4 + 128-bit Salt)"]
        ARG --> VMK2["256-bit Vault Master Key<br/>(Zeroizing RAM)"]
    end

    VMK1 --> AEAD["AES-256-GCM AEAD<br/>(96-bit Nonce + Version AAD)"]
    VMK2 --> AEAD
    AEAD --> FILE["vault.zc<br/>(Encrypted Sites + Keys + Passwords)"]
```

1. **Mode A — Windows DPAPI Hardware/OS-Bound Vault (Default)**
   - Generates a cryptographically random 256-bit Vault Master Key (`OsRng`), seals that key with Win32 `CryptProtectData(..., CRYPTPROTECT_UI_FORBIDDEN)` in `zipcat-sys`, and encrypts the vault payload with **AES-256-GCM**.
   - Zero extra password prompts for desktop users while ensuring `vault.zc` cannot be decrypted if exfiltrated to another machine or user account.
2. **Mode B — Master Passphrase Vault (Recommended for Portable ZIP & Security-Conscious Users)**
   - Derives the 256-bit Vault Master Key from a user-chosen Master Passphrase via **Argon2id** (`m = 65536 KiB`, `t = 3`, `p = 4`, random 16-byte salt) and encrypts the vault payload with **AES-256-GCM**.
   - Users can switch between Mode A and Mode B at any time in **Settings → Security & Vault**, and configure an **Auto-Lock Idle Timeout** (e.g., `5 min`, `15 min`, `On Minimize`, `Never` during session).
3. **Memory Hygiene (`zeroize`)**
   - Every decrypted password, private key PEM/OpenSSH buffer, passphrase, and session token is wrapped in `zeroize::Zeroizing<Vec<u8>>` or `zipcat_core::crypto::Passphrase`.
   - Vault stays **encrypted in RAM** when locked; even when unlocked, individual site credentials are only decrypted at connection handshake time and dropped immediately once the SSH/TLS session is established.

### Authentication & Host Verification Matrix

| Feature | Details |
|---|---|
| **SSH Auth Methods** | 1. **SSH Agent** (`\\.\pipe\openssh-ssh-agent` — supports hardware FIDO2/YubiKey keys)<br/>2. **Private Key** (`Ed25519`, `ECDSA`, `RSA-SHA2-256/512`) imported into Vault *or* loaded from path with encrypted passphrase<br/>3. **Password** & **Keyboard-Interactive** (2FA / PAM / TOTP prompt dialog) |
| **FTPS TLS Security** | TLS 1.2 & TLS 1.3 via `rustls` using system root store (`rustls-platform-verifier`), with explicit per-site certificate pinning option for self-signed NAS/homelab servers and TLS session resumption across data channels. |
| **Blinded `known_hosts`** | Stored inside `%LOCALAPPDATA%\ZipCat\known_hosts.zc`. Host:port entries are keyed by `HMAC-SHA256(per_install_salt, "host:port")` so inspecting disk reveals **zero** server hostnames or IP addresses. |
| **MITM Protection** | First connection presents a clean **Verify SSH Host Fingerprint** modal (`SHA256:...` + key type). If a previously trusted host key ever changes, connection halts immediately with a high-visibility red/orange **Host Key Changed Warning** before any credentials are transmitted. |

---

## 6. Real-Time Multi-Threaded Download / Upload Manager

### Multi-Worker Engine Architecture (`zipcat-net::transfer`)

```mermaid
flowchart LR
    Q["Priority Transfer Queue<br/>(Batch Jobs + Individual Files)"] --> SCHED["Work-Stealing Scheduler<br/>(Small-File Packing + Large-File Chunking)"]
    SCHED --> W1["Worker #1 (Channel/Conn 1)<br/>Pipelined 64 KiB × 32 Window"]
    SCHED --> W2["Worker #2 (Channel/Conn 2)<br/>Pipelined 64 KiB × 32 Window"]
    SCHED --> W3["Worker #3 (Channel/Conn 3)<br/>Pipelined 64 KiB × 32 Window"]
    SCHED --> WN["Worker #N (1..=8 Configurable)<br/>Token-Bucket Bandwidth Limiter"]
    W1 --> TELEM["Lock-Free Atomic Telemetry<br/>(Per-Worker Offset, Speed, State + Aggregate ETA)"]
    W2 --> TELEM
    W3 --> TELEM
    WN --> TELEM
    TELEM --> UI["egui Transfer Drawer<br/>(60 FPS Live Progress & Worker Lanes)"]
```

1. **Dynamic Worker Pool (`1..=8` Concurrent Workers per Site, Default `4`)**
   - **Multi-File Parallelism**: Directory uploads/downloads walk the source tree asynchronously (streaming discoveries into the queue immediately so transfers start within milliseconds) and dispatch independent files across all `N` workers concurrently.
   - **Single Large-File Segmented Acceleration (SFTP)**: When transferring a large archive (e.g., `>= 32 MiB`) with spare idle workers, the scheduler splits the file into `N` disjoint byte ranges (`[0..S/N)`, `[S/N..2S/N)`, …). Each worker streams its range concurrently over its own SFTP channel and writes positionally to a pre-allocated `.zcpart` file on disk (`std::os::windows::fs::FileExt::seek_write`), multiplying single-file WAN throughput.
   - **Connection Multiplexing vs. Multi-Socket**:
     - *SFTP*: Opens `1–2` SSH TCP connections (configurable) and multiplexes up to `4` SFTP channels per connection, respecting server `MaxSessions` (gracefully scaling down if a server limits `MaxSessions` or `MaxStartups`).
     - *FTP/FTPS*: Maintains up to `N` pooled control+data connection pairs, capped automatically if the server returns `421 Too many connections`.

2. **Atomic `.zcpart` Staging, Crash-Safe Resume & Retry**
   - Downloads write to `<filename>.zcpart` alongside an in-memory (or tiny sidecar header during activesegmented download) bitmap of completed ranges, renaming atomically to `<filename>` only after all bytes flush cleanly.
   - **Pause & Resume**: Pausing halts workers cleanly at the current `64 KiB` chunk boundary; resuming re-Stats the remote file (`size` + `mtime` match check) and continues from the exact byte offset via SFTP offset read/write or FTP `REST`.
   - **Auto-Reconnect**: Transient network drops retry up to `3` times with exponential backoff (`500 ms` → `2 s` → `5 s`) without losing progress.

3. **Lock-Free Real-Time Telemetry**
   - Each worker updates cache-line-padded atomics (`bytes_done`, `bytes_total`, `chunk_bps`, `state_code`, and an `ArcSwap` / `Mutex`-free current item label updated only on file transitions).
   - A 1-second sliding ring buffer computes jitter-free per-worker and aggregate `MiB/s` speeds, remaining ETA, and a 60-sample throughput history for the UI sparkline—requiring **zero locks on the `egui` render thread**.

### Transfer Manager UI (`crates/zipcat-gui/src/transfer_ui.rs`)

Styled strictly in ZipCat's **Obsidian & Orange** design system (`#161618` panel background, `#1f1f23` cards, `#f97316` active progress fills, crisp `Segoe UI` + `Cascadia Mono` tabular numbers):

- **Compact Status Strip (When Collapsed — `28 px`)**:
  - Always visible whenever transfers are active: shows `↑↓ 3 active (4 threads) • 142.8 MiB/s • 68% • ETA 00:14`, `[Pause All]`, and `[Expand ▲]`.
- **Expanded Transfer Drawer (`180–280 px`, User-Resizable Split)**:
  - **Header Bar**: Filter pills (`Active (4)` • `Queued (128)` • `Completed (42)` • `Failed (0)`), global `[Pause / Resume]`, `[Clear Completed]`, **Threads (`1–8`)** stepper, and **Speed Limit** selector (`Unlimited`, `10 MiB/s`, `25 MiB/s`, `Custom`).
  - **Live Multi-Thread Worker Lanes**: Compact visual strip showing each active worker thread (`T1`..`TN`), the filename/segment it is streaming, its individual progress bar (or segmented range map for split downloads), and per-thread `MiB/s`.
  - **Virtualized Queue Table (`egui_extras::TableBuilder`)**: Handles 100,000+ queued files at 60 FPS with columns for **Direction (`↑`/`↓`)**, **Source → Destination**, **Size**, **Progress Bar + %**, **Speed**, **Status / ETA**, and per-row **Pause / Retry / Cancel / Move to Top** actions.
- **Conflict Resolution Modal**:
  - Side-by-side comparison of Source vs. Existing Destination (`Size` and `Modified` timestamp highlighted) with actions: **Overwrite**, **Resume (`.zcpart`)**, **Overwrite if Newer**, **Skip**, **Auto-Rename**, plus a *"Apply to all remaining conflicts in this batch"* checkbox.

---

## 7. Phased Implementation Roadmap

### Phase 1 — Core Networking, Encrypted Vault & SFTP Dual-Pane (`v1.1.0`)
1. Scaffold `crates/zipcat-net` and extend `crates/zipcat-sys` with Win32 **DPAPI** (`CryptProtectData` / `CryptUnprotectData`) and Windows OpenSSH Agent named-pipe transport.
2. Implement `vault.rs` supporting both **DPAPI Windows-Bound** and **Argon2id + AES-256-GCM Master Passphrase** modes with idle auto-lock and `Zeroizing` secret buffers, plus HMAC-blinded `known_hosts.zc`.
3. Implement `russh` + `russh-sftp` driver with password, keyboard-interactive 2FA, private key, and SSH Agent authentication + TOFU Host-Key Fingerprint verification modal.
4. Add `PaneLocation::Remote` to `ExplorerPane`, URI address-bar parsing (`sftp://...`), and the **Site Manager / Quick-Connect** modal.

### Phase 2 — Multi-Threaded Transfer Manager & FTP/FTPS (`v1.2.0`)
1. Build the work-stealing `TransferScheduler` with `1..=8` concurrent workers, `32 × 64 KiB` SFTP request pipelining, segmented single-file range downloads, `.zcpart` pause/resume, token-bucket bandwidth throttling, and exponential-backoff auto-retry.
2. Add `suppaftp` + `rustls` driver supporting plain **FTP** (with unencrypted warning badge), **Explicit FTPS (`AUTH TLS`)**, and **Implicit FTPS (`990`)** with TLS session resumption.
3. Build `transfer_ui.rs` (collapsed telemetry strip + resizable Transfer Drawer with live worker lanes, virtualized 100k-item queue table, and Conflict Resolution dialog).
4. Propagate optional NTFS `Zone.Identifier` (Mark-of-the-Web) on downloaded files via `zipcat-sys`.

### Phase 3 — Zero-Temp `Archive ↔ Remote` Streaming & CLI (`v1.3.0`)
1. Connect `zipcat-core` archive readers/writers directly to `zipcat-net` worker streams via bounded `256 KiB` ring buffers (`Archive → Remote` direct encrypted extract-and-upload; `Remote → Archive` direct download-and-compress; `Remote A → Remote B` RAM relay).
2. Add remote `.zip` Central-Directory range-read browsing (instant remote archive listing without full download).
3. Expose `zc net ls`, `zc net get`, and `zc net put` in `zipcat-cli` sharing `zipcat-net` and the encrypted vault.

---

## 8. Verification & Security Test Plan

- **Integration Test Harness**: Self-contained Rust integration tests spinning up an ephemeral in-process `russh::server` SFTP test server and loopback FTPS server with self-signed `rcgen` certificates—testing concurrent multi-worker uploads/downloads, mid-stream socket kill + `.zcpart` resume, SHA-256 end-to-end payload integrity, and changed-host-key rejection.
- **Vault Cryptography Tests**: Round-trip tests for DPAPI and Argon2id/AES-256-GCM modes, wrong-passphrase AEAD tag rejection, tampered-ciphertext detection, and zero-plaintext verification ensuring no hostnames, usernames, or filenames appear anywhere in `preferences.json` or unencrypted disk files.
- **UI Stress & Latency Validation**: Simulated `150 ms` RTT / packet-loss link testing to confirm zero frame drops on the `egui` thread and full bandwidth saturation via pipelined multi-channel SFTP workers.
