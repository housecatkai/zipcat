use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, anyhow};
use clap::{Parser, Subcommand, ValueEnum};
use zipcat_core::archive::{
    CreateOptions, create_archive, extract_archive, list_archive, num_threads, test_archive,
};
use zipcat_core::crypto::{EncryptOptions, Passphrase, hash_file};
use zipcat_core::updater::{
    check_for_update, detect_install_mode, download_and_verify_package, launch_dedicated_updater,
};
use zipcat_core::{ArchiveFormat, CompressionLevel};
use zipcat_core::fs_nav::format_bytes;
use zipcat_dl::{
    DEFAULT_BT_LISTEN_PORT, DEFAULT_HTTP_CHUNKS, DownloadEngineSettings, DownloadManager,
    DownloadStatus, DownloaderMode, HttpDownloadConfig, MagnetUri, PostDownloadAction,
    QbtAddTorrentPayload, QbtConnectionState, QbtServerConfig, TorrentLaunchOptions,
    TorrentMetainfo, TorrentSource,
};
use zipcat_net::{
    AuthConfig, CredentialVault, DEFAULT_CONCURRENT_TRANSFERS, NetError, NetManager, SecretText,
    SiteProfile, TransferConflictPolicy, TransferRequest, parent_remote_path, parse_remote_uri,
};
use zipcat_vc::{
    CreateContainerOptions, VcCipherSuite, VcCredentials, VcFilesystemKind, VcKdf, VcManager,
    VcMountOptions, benchmark_all_cipher_suites, create_veracrypt_container,
    generate_random_keyfile, rekey_volume_header,
};

#[derive(Parser)]
#[command(
    name = "zc",
    version,
    about = "ZipCat — Fast, multi-threaded Rust archive, ZipCat Encryption System, Chunked Downloader, BitTorrent & SFTP/FTPS manager"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List files inside an archive
    #[command(alias = "l")]
    List {
        archive: PathBuf,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Extract an archive to a destination directory
    #[command(alias = "x")]
    Extract {
        archive: PathBuf,
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Create a new archive from one or more files/folders
    #[command(alias = "a")]
    Add {
        archive: PathBuf,
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        #[arg(short, long)]
        password: Option<String>,
        /// Encrypt filenames/headers (supported on .7z)
        #[arg(long)]
        encrypt_names: bool,
        #[arg(short, long, value_enum, default_value_t = LevelArg::Normal)]
        level: LevelArg,
        #[arg(short, long)]
        threads: Option<usize>,
        /// Optional split volume size in MiB (creates .001, .002, …)
        #[arg(long)]
        split_mib: Option<u64>,
    },
    /// Test archive integrity without writing to disk
    #[command(alias = "t")]
    Test {
        archive: PathBuf,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Compute CRC32, SHA-256, and BLAKE3 checksums for a file
    Hash { file: PathBuf },
    /// SFTP / SSH / FTPS / FTP network directory, multi-threaded transfer & server-side operations
    Net {
        #[command(subcommand)]
        action: NetCommand,
    },
    /// ZipCat Encryption System — encrypted file containers & drives (create, mount, browse, extract, rekey, benchmark)
    #[command(alias = "vault")]
    Vc {
        #[command(subcommand)]
        action: VcCommand,
    },
    /// Multi-threaded chunked web downloader, link parser, BitTorrent client & VPN status check
    #[command(alias = "download")]
    Dl {
        #[command(subcommand)]
        action: DlCommand,
    },
    /// Check GitHub Releases for a newer version of ZipCat and install it
    Update {
        /// Only check if an update is available without installing
        #[arg(long)]
        check_only: bool,
    },
    /// Register or unregister the Windows Explorer context-menu shell extension
    Shell {
        #[arg(value_enum)]
        action: ShellActionArg,
    },
}

#[derive(Subcommand)]
enum NetCommand {
    /// List a remote SFTP / FTPS / FTP directory (e.g. sftp://user@host/var/backups)
    Ls {
        uri: String,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(short = 'i', long)]
        identity_file: Option<PathBuf>,
        #[arg(long)]
        trust_host_key: bool,
    },
    /// Download a remote file or directory using concurrent transfer workers
    Get {
        uri: String,
        #[arg(default_value = ".")]
        local_dest: PathBuf,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(short = 'i', long)]
        identity_file: Option<PathBuf>,
        #[arg(short, long, default_value_t = DEFAULT_CONCURRENT_TRANSFERS)]
        threads: usize,
        #[arg(long)]
        trust_host_key: bool,
    },
    /// Upload local file(s) or folder(s) to a remote SFTP / FTPS / FTP directory
    Put {
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        #[arg(short = 'd', long)]
        dest_uri: String,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(short = 'i', long)]
        identity_file: Option<PathBuf>,
        #[arg(short, long, default_value_t = DEFAULT_CONCURRENT_TRANSFERS)]
        threads: usize,
        #[arg(long)]
        trust_host_key: bool,
    },
    /// Instant server-side copy or move on the remote server without local download/upload
    ServerOp {
        #[arg(value_enum)]
        op: ServerOpKind,
        src_uri: String,
        dest_remote_dir: String,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(short = 'i', long)]
        identity_file: Option<PathBuf>,
        #[arg(long)]
        trust_host_key: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ServerOpKind {
    Copy,
    Move,
}

#[derive(Subcommand)]
enum DlCommand {
    /// Download a file over HTTP/HTTPS using multi-threaded byte-range chunks & work-stealing
    Get {
        url: String,
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
        #[arg(short = 'c', long, default_value_t = DEFAULT_HTTP_CHUNKS)]
        chunks: usize,
        #[arg(long, default_value_t = 0)]
        limit_kib: u64,
        #[arg(long)]
        sha256: Option<String>,
    },
    /// Parse and probe downloadable links & magnets from a text file or scraped webpage URL
    Parse {
        /// Webpage URL (with --scrape) or path to a local text/HTML file
        source: String,
        #[arg(long)]
        scrape: bool,
    },
    /// Download a .torrent file or magnet:? URI via ZipCat's pure-Rust BitTorrent + DHT engine
    Torrent {
        /// Path to a .torrent file or a magnet:?xt=urn:btih:... URI
        target: String,
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
        #[arg(long, default_value_t = DEFAULT_BT_LISTEN_PORT)]
        port: u16,
        #[arg(long)]
        no_dht: bool,
        #[arg(long)]
        no_upnp: bool,
        #[arg(long, default_value_t = 0)]
        down_kib: u64,
        #[arg(long, default_value_t = 0)]
        up_kib: u64,
        #[arg(long)]
        sequential: bool,
        /// Abort unless an active full-tunnel VPN connection is detected (also pauses if VPN drops)
        #[arg(long)]
        require_vpn: bool,
    },
    /// Check current Windows VPN tunnel & split-tunnel routing protection status
    Vpn,
    /// Register, unregister, or inspect per-user `magnet:` & `.torrent` association
    Magnet {
        #[arg(value_enum)]
        action: MagnetActionArg,
    },
    /// Remotely inspect or trigger downloads on an external qBittorrent WebUI server
    Qbt {
        /// qBittorrent WebUI URL (e.g. http://192.168.1.50:8080)
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        server: String,
        #[arg(short, long, default_value = "admin")]
        username: String,
        #[arg(short, long, default_value = "")]
        password: String,
        #[arg(long)]
        insecure: bool,
        /// Optional magnet:? URI, URL, or .torrent file path to add remotely (lists torrents if omitted)
        #[arg(long)]
        add: Option<String>,
        #[arg(long)]
        save_path: Option<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum MagnetActionArg {
    Register,
    Unregister,
    Status,
}

#[derive(Subcommand)]
enum VcCommand {
    /// Create and format a new encrypted (.hc) file container
    Create {
        container: PathBuf,
        /// Container size in MiB (minimum 2 MiB)
        #[arg(short, long)]
        size_mib: u64,
        #[arg(short, long)]
        password: String,
        #[arg(short = 'k', long = "keyfile")]
        keyfiles: Vec<PathBuf>,
        #[arg(short, long, value_enum, default_value_t = VcCipherArg::Aes)]
        cipher: VcCipherArg,
        #[arg(long, value_enum, default_value_t = VcKdfArg::Argon2id)]
        kdf: VcKdfArg,
        #[arg(long)]
        pim: Option<u32>,
        #[arg(long, value_enum, default_value_t = VcFsArg::Exfat)]
        fs: VcFsArg,
        #[arg(long, default_value = "ZCVAULT")]
        label: String,
        /// Skip full free-space XTS random wipe (faster, less plausible deniability)
        #[arg(long)]
        quick: bool,
    },
    /// Inspect an existing encrypted container or drive header & capacity
    Info {
        volume: PathBuf,
        #[arg(short, long, default_value = "")]
        password: String,
        #[arg(short = 'k', long = "keyfile")]
        keyfiles: Vec<PathBuf>,
        #[arg(long)]
        pim: Option<u32>,
        #[arg(long, alias = "truecrypt")]
        legacy: bool,
        #[arg(long)]
        backup_header: bool,
    },
    /// List files and directories inside an encrypted container without mounting a drive letter
    Ls {
        volume: PathBuf,
        #[arg(default_value = "")]
        vc_dir: String,
        #[arg(short, long, default_value = "")]
        password: String,
        #[arg(short = 'k', long = "keyfile")]
        keyfiles: Vec<PathBuf>,
        #[arg(long)]
        pim: Option<u32>,
        #[arg(long, alias = "truecrypt")]
        legacy: bool,
    },
    /// Extract a file or folder from inside an encrypted container to local disk
    Get {
        volume: PathBuf,
        vc_path: String,
        #[arg(default_value = ".")]
        local_dest: PathBuf,
        #[arg(short, long, default_value = "")]
        password: String,
        #[arg(short = 'k', long = "keyfile")]
        keyfiles: Vec<PathBuf>,
        #[arg(long)]
        pim: Option<u32>,
        #[arg(long, alias = "truecrypt")]
        legacy: bool,
    },
    /// Copy local file(s) or folder(s) directly into an encrypted container
    Put {
        volume: PathBuf,
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        #[arg(short = 'd', long, default_value = "")]
        dest_dir: String,
        #[arg(short, long, default_value = "")]
        password: String,
        #[arg(short = 'k', long = "keyfile")]
        keyfiles: Vec<PathBuf>,
        #[arg(long)]
        pim: Option<u32>,
    },
    /// Mount an encrypted container onto a real Windows drive letter (requires WinFsp) until Enter is pressed
    Mount {
        volume: PathBuf,
        #[arg(short, long)]
        drive: char,
        #[arg(short, long, default_value = "")]
        password: String,
        #[arg(short = 'k', long = "keyfile")]
        keyfiles: Vec<PathBuf>,
        #[arg(long)]
        pim: Option<u32>,
        #[arg(long)]
        read_only: bool,
        #[arg(long, alias = "truecrypt")]
        legacy: bool,
    },
    /// Instantly re-key an encrypted volume's password, KDF, or PIM without re-encrypting volume data
    Rekey {
        volume: PathBuf,
        #[arg(short, long)]
        password: String,
        #[arg(long)]
        new_password: String,
        #[arg(long, value_enum)]
        new_kdf: Option<VcKdfArg>,
        #[arg(long)]
        pim: Option<u32>,
        #[arg(long)]
        new_pim: Option<u32>,
    },
    /// Generate a 1,024-byte CSPRNG container keyfile
    Keyfile { output: PathBuf },
    /// Benchmark multi-core XTS encryption/decryption speed across all 15 XTS cipher suites
    Bench,
}

#[derive(Clone, Copy, ValueEnum)]
enum VcCipherArg {
    Aes,
    Serpent,
    Twofish,
    Camellia,
    Kuznyechik,
    AesTwofish,
    SerpentAes,
    TwofishSerpent,
    CamelliaKuznyechik,
    CamelliaSerpent,
    AesTwofishSerpent,
    SerpentTwofishAes,
    KuznyechikTwofishCamellia,
    KuznyechikSerpentCamellia,
    TwofishCamelliaAes,
}

impl From<VcCipherArg> for VcCipherSuite {
    fn from(v: VcCipherArg) -> Self {
        match v {
            VcCipherArg::Aes => Self::Aes,
            VcCipherArg::Serpent => Self::Serpent,
            VcCipherArg::Twofish => Self::Twofish,
            VcCipherArg::Camellia => Self::Camellia,
            VcCipherArg::Kuznyechik => Self::Kuznyechik,
            VcCipherArg::AesTwofish => Self::AesTwofish,
            VcCipherArg::SerpentAes => Self::SerpentAes,
            VcCipherArg::TwofishSerpent => Self::TwofishSerpent,
            VcCipherArg::CamelliaKuznyechik => Self::CamelliaKuznyechik,
            VcCipherArg::CamelliaSerpent => Self::CamelliaSerpent,
            VcCipherArg::AesTwofishSerpent => Self::AesTwofishSerpent,
            VcCipherArg::SerpentTwofishAes => Self::SerpentTwofishAes,
            VcCipherArg::KuznyechikTwofishCamellia => Self::KuznyechikTwofishCamellia,
            VcCipherArg::KuznyechikSerpentCamellia => Self::KuznyechikSerpentCamellia,
            VcCipherArg::TwofishCamelliaAes => Self::TwofishCamelliaAes,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum VcKdfArg {
    Argon2id,
    Sha512,
    Sha256,
    Blake2s,
    Whirlpool,
    Streebog,
}

impl From<VcKdfArg> for VcKdf {
    fn from(v: VcKdfArg) -> Self {
        match v {
            VcKdfArg::Argon2id => Self::Argon2id,
            VcKdfArg::Sha512 => Self::Sha512,
            VcKdfArg::Sha256 => Self::Sha256,
            VcKdfArg::Blake2s => Self::Blake2s,
            VcKdfArg::Whirlpool => Self::Whirlpool,
            VcKdfArg::Streebog => Self::Streebog,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum VcFsArg {
    Fat32,
    Exfat,
}

impl From<VcFsArg> for VcFilesystemKind {
    fn from(v: VcFsArg) -> Self {
        match v {
            VcFsArg::Fat32 => Self::Fat32,
            VcFsArg::Exfat => Self::ExFat,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ShellActionArg {
    Register,
    Unregister,
    Status,
}

#[derive(Clone, Copy, ValueEnum)]
enum LevelArg {
    Store,
    Fast,
    Normal,
    High,
    Ultra,
}

impl From<LevelArg> for CompressionLevel {
    fn from(value: LevelArg) -> Self {
        match value {
            LevelArg::Store => Self::Store,
            LevelArg::Fast => Self::Fast,
            LevelArg::Normal => Self::Normal,
            LevelArg::High => Self::High,
            LevelArg::Ultra => Self::Ultra,
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::List { archive, password } => {
            let pw = password.map(Passphrase::new);
            let summary = list_archive(&archive, pw.as_ref())?;
            println!(
                "ZipCat v{} — {} ({} entries, {:.1}% ratio)",
                env!("CARGO_PKG_VERSION"),
                summary.format.display_name(),
                summary.entries.len(),
                summary.ratio_percent()
            );
            for e in summary.entries {
                let kind = if e.is_dir { "DIR " } else { "FILE" };
                let lock = if e.encrypted { "ENC" } else { "   " };
                println!("{kind} {lock} {:>10}  {}", e.size, e.path);
            }
        }
        Command::Extract {
            archive,
            output,
            password,
        } => {
            let pw = password.map(Passphrase::new);
            let count = extract_archive(&archive, &output, pw.as_ref())?;
            println!("Extracted {count} file(s) to {}", output.display());
        }
        Command::Add {
            archive,
            inputs,
            password,
            encrypt_names,
            level,
            threads,
            split_mib,
        } => {
            let format = ArchiveFormat::from_path(&archive).ok_or_else(|| {
                anyhow!("unsupported archive extension: {}", archive.display())
            })?;
            if encrypt_names && !format.supports_filename_encryption() {
                eprintln!(
                    "Warning: {} does not support filename encryption; use .7z to encrypt filenames.",
                    format.display_name()
                );
            }
            let opts = CreateOptions {
                format,
                level: level.into(),
                threads: threads.unwrap_or_else(num_threads),
                encryption: EncryptOptions {
                    passphrase: password.map(Passphrase::new),
                    encrypt_filenames: encrypt_names,
                },
                split_volume_bytes: split_mib.map(|m| m * 1024 * 1024),
            };
            let count = create_archive(&archive, &inputs, &opts)?;
            println!(
                "Created {} ({count} file(s), {} threads)",
                archive.display(),
                opts.threads
            );
        }
        Command::Test { archive, password } => {
            let pw = password.map(Passphrase::new);
            let count = test_archive(&archive, pw.as_ref())?;
            println!(
                "OK — verified {count} entry/entries in {}",
                archive.display()
            );
        }
        Command::Hash { file } => {
            let h = hash_file(&file)?;
            println!("File:   {}", file.display());
            println!("Bytes:  {}", h.bytes);
            println!("CRC32:  {:08x}", h.crc32);
            println!("SHA256: {}", h.sha256);
            println!("BLAKE3: {}", h.blake3);
        }
        Command::Net { action } => run_net_command(action)?,
        Command::Vc { action } => run_vc_command(action)?,
        Command::Dl { action } => run_dl_command(action)?,
        Command::Update { check_only } => {
            let mode = detect_install_mode();
            match check_for_update(env!("CARGO_PKG_VERSION"), mode)? {
                None => {
                    println!(
                        "ZipCat v{} is up to date.",
                        env!("CARGO_PKG_VERSION")
                    );
                }
                Some(rel) => {
                    println!("Update available: {} ({})", rel.tag, rel.asset_name);
                    if !check_only {
                        println!("Downloading and verifying SHA-256…");
                        let pkg = download_and_verify_package(&rel)?;
                        println!("Verified. Launching dedicated ZipCat Updater…");
                        launch_dedicated_updater(&pkg, false)?;
                    }
                }
            }
        }
        Command::Shell { action } => match action {
            ShellActionArg::Register => {
                let exe_dir = std::env::current_exe()?
                    .parent()
                    .ok_or_else(|| anyhow!("cannot resolve install directory"))?
                    .to_path_buf();
                let dll = exe_dir.join("zipcat_shell.dll");
                let gui_exe = exe_dir.join("zipcat.exe");
                zipcat_sys::register_shell_extension(&dll, &gui_exe)?;
                println!("Registered ZipCat Windows Explorer shell extension.");
            }
            ShellActionArg::Unregister => {
                zipcat_sys::unregister_shell_extension()?;
                println!("Unregistered ZipCat Windows Explorer shell extension.");
            }
            ShellActionArg::Status => {
                if zipcat_sys::is_shell_extension_registered() {
                    println!("ZipCat Windows Explorer shell extension: REGISTERED");
                } else {
                    println!("ZipCat Windows Explorer shell extension: NOT REGISTERED");
                }
            }
        },
    }
    Ok(())
}

fn resolve_cli_site(
    uri_str: &str,
    password: Option<String>,
    identity_file: Option<PathBuf>,
) -> Result<(SiteProfile, String)> {
    let parsed = parse_remote_uri(uri_str).ok_or_else(|| {
        anyhow!("Invalid remote URI '{uri_str}'. Expected sftp://, ssh://, ftps://, or ftp://")
    })?;
    if !parsed.protocol.is_encrypted() {
        eprintln!("Warning: Plain FTP connection to {} is UNENCRYPTED.", parsed.host);
    }

    let vault = CredentialVault::load_default();
    if password.is_none()
        && identity_file.is_none()
        && let Some(saved) = vault.find_matching_site(
            parsed.protocol,
            &parsed.host,
            parsed.port,
            parsed.username.as_deref(),
        )
    {
        return Ok((saved, parsed.path));
    }

    let auth = if let Some(key_path) = identity_file {
        AuthConfig::PrivateKeyFile { key_path }
    } else if password.is_some() {
        AuthConfig::Password
    } else if parsed.protocol.is_ssh_family() && zipcat_sys::is_openssh_agent_available() {
        AuthConfig::SshAgent
    } else {
        AuthConfig::Anonymous
    };

    let site = SiteProfile {
        label: parsed.host.clone(),
        protocol: parsed.protocol,
        host: parsed.host,
        port: parsed.port,
        username: parsed.username.unwrap_or_else(|| "anonymous".into()),
        auth,
        secret: SecretText::new(password.unwrap_or_default()),
        default_remote_dir: parsed.path.clone(),
        ..Default::default()
    };
    Ok((site, parsed.path))
}

fn connect_cli(
    net: &NetManager,
    site: SiteProfile,
    trust_host_key: bool,
) -> Result<std::sync::Arc<zipcat_net::RemoteConnection>> {
    match net.connect_blocking(site.clone()) {
        Ok((_, conn)) => Ok(conn),
        Err(NetError::HostKeyUntrusted {
            host,
            port,
            algorithm,
            fingerprint,
            ..
        }) if trust_host_key => {
            net.known_hosts
                .trust_host(&host, port, &algorithm, &fingerprint)?;
            let (_, conn) = net.connect_blocking(site)?;
            Ok(conn)
        }
        Err(e) => Err(anyhow!(e)),
    }
}

fn run_net_command(action: NetCommand) -> Result<()> {
    let net = NetManager::new();
    let rt = net.runtime_handle();

    match action {
        NetCommand::Ls {
            uri,
            password,
            identity_file,
            trust_host_key,
        } => {
            let (site, path) = resolve_cli_site(&uri, password, identity_file)?;
            let conn = connect_cli(&net, site, trust_host_key)?;
            let entries = rt.block_on(conn.list_dir(&path))?;
            for e in entries {
                let kind = if e.is_dir { "DIR " } else { "FILE" };
                println!(
                    "{kind} {:<10} {:>12}  {}  {}",
                    e.format_permissions(),
                    e.size,
                    e.modified,
                    e.name
                );
            }
        }
        NetCommand::Get {
            uri,
            local_dest,
            password,
            identity_file,
            threads,
            trust_host_key,
        } => {
            let (site, path) = resolve_cli_site(&uri, password, identity_file)?;
            net.transfers.set_max_workers(threads);
            let conn = connect_cli(&net, site, trust_host_key)?;
            let parent = parent_remote_path(&path).unwrap_or_else(|| "/".into());
            let target_name = path.rsplit('/').next().unwrap_or("");
            let entries = rt.block_on(conn.list_dir(&parent))?;
            let matched: Vec<_> = if target_name.is_empty() {
                entries
            } else {
                entries.into_iter().filter(|e| e.name == target_name).collect()
            };
            if matched.is_empty() {
                return Err(anyhow!("Remote path not found: {path}"));
            }
            net.transfers.enqueue(TransferRequest::Download {
                conn,
                entries: matched,
                local_dest_dir: local_dest.clone(),
                conflict: TransferConflictPolicy::Overwrite,
                preserve_motw: true,
            });
            wait_for_cli_transfers(&net)?;
            println!("Downloaded to {}", local_dest.display());
        }
        NetCommand::Put {
            inputs,
            dest_uri,
            password,
            identity_file,
            threads,
            trust_host_key,
        } => {
            let (site, remote_dest_dir) = resolve_cli_site(&dest_uri, password, identity_file)?;
            net.transfers.set_max_workers(threads);
            let conn = connect_cli(&net, site, trust_host_key)?;
            net.transfers.enqueue(TransferRequest::Upload {
                conn,
                local_paths: inputs,
                remote_dest_dir: remote_dest_dir.clone(),
                conflict: TransferConflictPolicy::Overwrite,
            });
            wait_for_cli_transfers(&net)?;
            println!("Uploaded to {remote_dest_dir}");
        }
        NetCommand::ServerOp {
            op,
            src_uri,
            dest_remote_dir,
            password,
            identity_file,
            trust_host_key,
        } => {
            let (site, src_path) = resolve_cli_site(&src_uri, password, identity_file)?;
            let conn = connect_cli(&net, site, trust_host_key)?;
            let report = rt.block_on(async {
                match op {
                    ServerOpKind::Copy => {
                        conn.server_side_copy(std::slice::from_ref(&src_path), &dest_remote_dir)
                            .await
                    }
                    ServerOpKind::Move => {
                        conn.server_side_move(std::slice::from_ref(&src_path), &dest_remote_dir)
                            .await
                    }
                }
            })?;
            println!(
                "Completed server-side operation ({} item(s) via {})",
                report.items_affected, report.method_used
            );
        }
    }
    Ok(())
}

fn wait_for_cli_transfers(net: &NetManager) -> Result<()> {
    std::thread::sleep(Duration::from_millis(120));
    loop {
        let snap = net.transfers.snapshot();
        if snap.active_count == 0 && snap.queued_count == 0 {
            if snap.failed_count > 0 {
                return Err(anyhow!("{} transfer item(s) failed", snap.failed_count));
            }
            return Ok(());
        }
        eprint!(
            "\rActive: {} ({} threads) · {:.1} MiB/s · {}/{} done   ",
            snap.active_count,
            snap.max_workers,
            snap.aggregate_mib_per_sec,
            snap.completed_count,
            snap.items.len()
        );
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn run_vc_command(action: VcCommand) -> Result<()> {
    match action {
        VcCommand::Create {
            container,
            size_mib,
            password,
            keyfiles,
            cipher,
            kdf,
            pim,
            fs,
            label,
            quick,
        } => {
            let opts = CreateContainerOptions {
                target_path: container.clone(),
                total_size_bytes: size_mib.saturating_mul(1024 * 1024),
                cipher: cipher.into(),
                kdf: kdf.into(),
                password,
                keyfiles,
                pim,
                filesystem: fs.into(),
                volume_label: label,
                quick_format: quick,
                hidden: None,
            };
            create_veracrypt_container(&opts, None)?;
            println!(
                "Created encrypted container {} ({size_mib} MiB · {} · {} · {})",
                container.display(),
                VcCipherSuite::from(cipher).short_badge(),
                VcKdf::from(kdf).short_badge(),
                VcFilesystemKind::from(fs).short_badge(),
            );
        }
        VcCommand::Info {
            volume,
            password,
            keyfiles,
            pim,
            legacy,
            backup_header,
        } => {
            let mgr = VcManager::new();
            let mut creds = VcCredentials::with_password(password);
            creds.keyfiles = keyfiles;
            creds.pim = pim;
            creds.truecrypt_legacy = legacy;
            let s = mgr.mount(&VcMountOptions {
                target_path: volume,
                credentials: creds,
                read_only: true,
                use_backup_header: backup_header,
                ..Default::default()
            })?;
            println!("Volume:      {}", s.source_path.display());
            println!("Label:       {}", s.volume_label);
            println!("Cipher:      {}", s.cipher.display_name());
            println!("Header KDF:  {}", s.kdf.display_name());
            println!("Filesystem:  {}", s.filesystem.short_badge());
            println!("Capacity:    {} bytes ({} free)", s.total_bytes, s.free_bytes);
            println!(
                "Volume Type: {}{}",
                if s.is_hidden_volume {
                    "Hidden Volume"
                } else {
                    "Standard Volume"
                },
                if s.is_legacy_truecrypt {
                    " (Legacy Container)"
                } else {
                    ""
                }
            );
            mgr.dismount_all();
        }
        VcCommand::Ls {
            volume,
            vc_dir,
            password,
            keyfiles,
            pim,
            legacy,
        } => {
            let mgr = VcManager::new();
            let mut creds = VcCredentials::with_password(password);
            creds.keyfiles = keyfiles;
            creds.pim = pim;
            creds.truecrypt_legacy = legacy;
            let s = mgr.mount(&VcMountOptions {
                target_path: volume,
                credentials: creds,
                read_only: true,
                ..Default::default()
            })?;
            let vol = mgr
                .get_volume(s.id)
                .ok_or_else(|| anyhow!("Volume unavailable"))?;
            println!(
                "[{} · {} · {}]",
                s.cipher.short_badge(),
                s.kdf.short_badge(),
                s.filesystem.short_badge()
            );
            for e in vol.list_entries(&vc_dir)? {
                let kind = if e.is_dir { "DIR " } else { "FILE" };
                println!("{kind} {:>12}  {}  {}", e.size, e.modified, e.name);
            }
            mgr.dismount_all();
        }
        VcCommand::Get {
            volume,
            vc_path,
            local_dest,
            password,
            keyfiles,
            pim,
            legacy,
        } => {
            let mgr = VcManager::new();
            let mut creds = VcCredentials::with_password(password);
            creds.keyfiles = keyfiles;
            creds.pim = pim;
            creds.truecrypt_legacy = legacy;
            let s = mgr.mount(&VcMountOptions {
                target_path: volume,
                credentials: creds,
                read_only: true,
                ..Default::default()
            })?;
            let vol = mgr
                .get_volume(s.id)
                .ok_or_else(|| anyhow!("Volume unavailable"))?;
            let out = vol.extract_to_local_dir(&vc_path, &local_dest, None)?;
            println!("Extracted to {}", out.display());
            mgr.dismount_all();
        }
        VcCommand::Put {
            volume,
            inputs,
            dest_dir,
            password,
            keyfiles,
            pim,
        } => {
            let mgr = VcManager::new();
            let mut creds = VcCredentials::with_password(password);
            creds.keyfiles = keyfiles;
            creds.pim = pim;
            let s = mgr.mount(&VcMountOptions {
                target_path: volume,
                credentials: creds,
                read_only: false,
                ..Default::default()
            })?;
            let vol = mgr
                .get_volume(s.id)
                .ok_or_else(|| anyhow!("Volume unavailable"))?;
            let mut bytes = 0u64;
            for src in &inputs {
                bytes += vol.import_local_path(src, &dest_dir, None)?;
            }
            println!("Imported {} item(s) ({bytes} bytes)", inputs.len());
            mgr.dismount_all();
        }
        VcCommand::Mount {
            volume,
            drive,
            password,
            keyfiles,
            pim,
            read_only,
            legacy,
        } => {
            if !zipcat_sys::is_winfsp_available() {
                return Err(anyhow!(
                    "WinFsp (winfsp-x64.dll) is not installed on this machine. Use `zc vc ls/get/put` or ZipCat's Zero-Driver In-App Vault Mode, or install WinFsp for Windows drive letters."
                ));
            }
            let mgr = VcManager::new();
            let mut creds = VcCredentials::with_password(password);
            creds.keyfiles = keyfiles;
            creds.pim = pim;
            creds.truecrypt_legacy = legacy;
            let s = mgr.mount(&VcMountOptions {
                target_path: volume,
                credentials: creds,
                read_only,
                drive_letter: Some(drive),
                ..Default::default()
            })?;
            let d = s.drive_letter.unwrap_or(drive);
            println!(
                "Mounted {} on {d}:\\ ({} · {} · {}). Press Enter to dismount…",
                s.container_name,
                s.cipher.short_badge(),
                s.kdf.short_badge(),
                s.filesystem.short_badge()
            );
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            mgr.dismount_all();
            println!("Dismounted {d}:\\ and zeroized volume master keys.");
        }
        VcCommand::Rekey {
            volume,
            password,
            new_password,
            new_kdf,
            pim,
            new_pim,
        } => {
            let mut cur = VcCredentials::with_password(password);
            cur.pim = pim;
            let mut next = VcCredentials::with_password(new_password);
            next.kdf = new_kdf.map(Into::into);
            next.pim = new_pim;
            rekey_volume_header(&volume, &cur, &next)?;
            println!(
                "Re-keyed Primary and Backup volume headers on {}.",
                volume.display()
            );
        }
        VcCommand::Keyfile { output } => {
            generate_random_keyfile(&output, &[])?;
            println!("Generated 1,024-byte CSPRNG keyfile at {}", output.display());
        }
        VcCommand::Bench => {
            println!(
                "{:<44} {:>14} {:>14}",
                "ZIPCAT XTS CIPHER SUITE", "ENCRYPT", "DECRYPT"
            );
            println!("{}", "-".repeat(74));
            for row in benchmark_all_cipher_suites(8 * 1024 * 1024) {
                println!(
                    "{:<44} {:>9.1} MiB/s {:>9.1} MiB/s",
                    row.suite.display_name(),
                    row.encrypt_mib_s,
                    row.decrypt_mib_s
                );
            }
        }
    }
    Ok(())
}

fn run_dl_command(action: DlCommand) -> Result<()> {
    use std::io::Write as _;

    match action {
        DlCommand::Vpn => {
            let rep = zipcat_sys::detect_vpn_status();
            println!("VPN Protection Status : {}", rep.state.label());
            println!("Summary               : {}", rep.detail);
            if let Some(ref name) = rep.active_vpn_name {
                println!("Active VPN Adapter    : {name}");
            }
            if let Some(ip) = rep.active_vpn_ip {
                println!("Active Tunnel IP      : {ip}");
            }
            if let Some(ref def_if) = rep.default_route_adapter {
                println!("Default Route Adapter : {def_if}");
            }
            if !rep.vpn_interfaces.is_empty() {
                println!("\nDetected VPN Tunnel Interfaces:");
                for vif in &rep.vpn_interfaces {
                    println!(
                        "  - {} ({}) [{}] IP={:?}",
                        vif.friendly_name,
                        vif.description,
                        if vif.is_up { "UP" } else { "DOWN" },
                        vif.primary_ip()
                    );
                }
            }
        }
        DlCommand::Magnet { action } => match action {
            MagnetActionArg::Status => {
                println!(
                    "Magnet & .torrent handler registered: {}",
                    zipcat_sys::is_magnet_handler_registered()
                );
            }
            MagnetActionArg::Register => {
                let exe = std::env::current_exe()?;
                let zipcat_gui = exe.with_file_name("zipcat.exe");
                let target_exe = if zipcat_gui.is_file() { zipcat_gui } else { exe };
                let res = zipcat_sys::register_magnet_handler(&target_exe)?;
                println!(
                    "Registered magnet: & .torrent handler -> {}",
                    target_exe.display()
                );
                if res.opened_system_default_apps {
                    println!(
                        "Opened Windows Default Apps — confirm ZipCat for magnet links if locked by UserChoice."
                    );
                }
            }
            MagnetActionArg::Unregister => {
                zipcat_sys::unregister_magnet_handler()?;
                println!("Unregistered ZipCat magnet: & .torrent associations.");
            }
        },
        DlCommand::Qbt {
            server,
            username,
            password,
            insecure,
            add,
            save_path,
        } => {
            let mgr = DownloadManager::default();
            mgr.set_mode(DownloaderMode::RemoteQbittorrent);
            mgr.connect_remote_qbittorrent(QbtServerConfig {
                base_url: server,
                username,
                password,
                accept_invalid_certs: insecure,
                remember_credentials: false,
            });
            for _ in 0..40 {
                std::thread::sleep(Duration::from_millis(200));
                match mgr.qbt.connection_state() {
                    QbtConnectionState::Connected { .. } => break,
                    QbtConnectionState::Error { endpoint, message } => {
                        return Err(anyhow!("Failed to connect to {endpoint}: {message}"));
                    }
                    _ => {}
                }
            }
            let snap = mgr.snapshot();
            if !snap.remote_conn.is_connected() {
                return Err(anyhow!("Timed out connecting to remote qBittorrent WebUI"));
            }
            println!("Connected: {}", snap.remote_conn.badge_text());

            if let Some(target) = add {
                let is_file = PathBuf::from(&target).is_file();
                let payload = if is_file {
                    let p = PathBuf::from(&target);
                    let fname = p
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "upload.torrent".into());
                    let bytes = std::fs::read(&p)?;
                    QbtAddTorrentPayload {
                        urls: Vec::new(),
                        torrent_file: Some((fname, bytes)),
                        save_path,
                        paused: false,
                        sequential: false,
                        ratio_limit: None,
                        down_limit_kib: 0,
                        up_limit_kib: 0,
                    }
                } else {
                    QbtAddTorrentPayload {
                        urls: vec![target.clone()],
                        torrent_file: None,
                        save_path,
                        paused: false,
                        sequential: false,
                        ratio_limit: None,
                        down_limit_kib: 0,
                        up_limit_kib: 0,
                    }
                };
                mgr.add_remote_qbittorrent(payload);
                std::thread::sleep(Duration::from_millis(600));
                println!("Triggered remote download on qBittorrent server: {target}");
            } else {
                println!(
                    "Global Speed: ⬇ {}/s · ⬆ {}/s · DHT: {} nodes · {} torrent(s)",
                    format_bytes(snap.global_down_bps),
                    format_bytes(snap.global_up_bps),
                    snap.dht_nodes,
                    snap.rows.len()
                );
                for r in snap.rows {
                    println!(
                        "  {:>5.1}%  [{:<12}]  {:>10}  {}",
                        r.progress * 100.0,
                        r.status.label(),
                        r.total_bytes
                            .map(format_bytes)
                            .unwrap_or_else(|| "—".into()),
                        r.name
                    );
                }
            }
        }
        DlCommand::Parse { source, scrape } => {
            let mgr = DownloadManager::default();
            let payload = if scrape {
                source
            } else if PathBuf::from(&source).is_file() {
                std::fs::read_to_string(&source)?
            } else {
                source
            };
            let rx = mgr.spawn_parse_and_probe(payload, scrape);
            let list = rx
                .recv()
                .map_err(|e| anyhow!("Probe channel closed: {e}"))?
                .map_err(|e| anyhow!(e))?;
            println!(
                "{:<10} {:<12} {:>12}  FILENAME & URL",
                "CATEGORY", "MODE", "SIZE"
            );
            println!("{}", "-".repeat(78));
            for c in list {
                let mode = if c.supports_ranges {
                    "MULTI-CHUNK"
                } else {
                    "1-STREAM"
                };
                let sz = c
                    .size_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "—".into());
                println!(
                    "{:<10} {:<12} {:>12}  {} ({})",
                    c.category.label(),
                    mode,
                    sz,
                    c.filename,
                    c.url
                );
            }
        }
        DlCommand::Get {
            url,
            output,
            chunks,
            limit_kib,
            sha256,
        } => {
            let mgr = DownloadManager::new(DownloadEngineSettings {
                default_http_chunks: chunks,
                dht_enabled: false,
                upnp_enabled: false,
                ..Default::default()
            });
            let mut cfg = HttpDownloadConfig::new(url, output);
            cfg.max_chunks = chunks;
            cfg.expected_sha256 = sha256;
            let id = mgr.enqueue_http_download(cfg, limit_kib, PostDownloadAction::None);

            loop {
                std::thread::sleep(Duration::from_millis(250));
                let snap = mgr.snapshot();
                let Some(row) = snap.rows.into_iter().find(|r| r.id == id) else {
                    break;
                };
                print!(
                    "\r{:>5.1}%  {}  ({}/s, {} chunks)   ",
                    row.progress * 100.0,
                    row.name,
                    format_bytes(row.down_bps),
                    row.chunk_or_worker_count
                );
                let _ = std::io::stdout().flush();
                if row.status == DownloadStatus::Completed {
                    println!(
                        "\nCompleted -> {}",
                        row.output_path.unwrap_or(row.save_dir).display()
                    );
                    break;
                } else if row.status == DownloadStatus::Failed {
                    println!();
                    return Err(anyhow!(row.status_detail));
                }
            }
        }
        DlCommand::Torrent {
            target,
            output,
            port,
            no_dht,
            no_upnp,
            down_kib,
            up_kib,
            sequential,
            require_vpn,
        } => {
            let vpn = zipcat_sys::detect_vpn_status();
            if !vpn.is_protected() {
                if require_vpn {
                    return Err(anyhow!(
                        "VPN required (--require-vpn), current status: {} — {}",
                        vpn.state.label(),
                        vpn.detail
                    ));
                }
                eprintln!(
                    "WARNING [{}]: {}\n(Connect to a VPN before torrenting, or pass --require-vpn to enforce VPN Kill-Switch.)",
                    vpn.state.label(),
                    vpn.detail
                );
            } else {
                println!("VPN Shield Verified: {}", vpn.toolbar_badge());
            }

            let source = if target.len() >= 8 && target[..8].eq_ignore_ascii_case("magnet:?") {
                TorrentSource::Magnet(MagnetUri::parse(&target)?)
            } else {
                let bytes = std::fs::read(&target)?;
                TorrentSource::Metainfo(Box::new(TorrentMetainfo::parse_bytes(&bytes)?))
            };

            let mgr = DownloadManager::new(DownloadEngineSettings {
                listen_port: port,
                upnp_enabled: !no_upnp,
                dht_enabled: !no_dht,
                vpn_killswitch: require_vpn,
                ..Default::default()
            });

            let id = mgr.enqueue_torrent(
                TorrentLaunchOptions {
                    source,
                    save_dir: output,
                    sequential,
                    initial_priorities: None,
                    seed_ratio_limit: Some(0.0),
                    start_paused: false,
                    wait_for_vpn: false,
                    dht_enabled: !no_dht,
                    pex_enabled: true,
                    lsd_enabled: true,
                    preserve_motw: true,
                    initial_peers: Vec::new(),
                },
                down_kib,
                up_kib,
                PostDownloadAction::None,
            );

            loop {
                std::thread::sleep(Duration::from_millis(500));
                let snap = mgr.snapshot();
                let Some(row) = snap.rows.into_iter().find(|r| r.id == id) else {
                    break;
                };
                print!(
                    "\r{:>5.1}%  [{}]  {}  ⬇ {}/s  ⬆ {}/s  ({} peers, DHT {})   ",
                    row.progress * 100.0,
                    row.status.label(),
                    row.name,
                    format_bytes(row.down_bps),
                    format_bytes(row.up_bps),
                    row.peers_connected,
                    snap.dht_nodes
                );
                let _ = std::io::stdout().flush();
                if matches!(row.status, DownloadStatus::Completed | DownloadStatus::Seeding) {
                    println!(
                        "\nCompleted -> {}",
                        row.output_path.unwrap_or(row.save_dir).display()
                    );
                    break;
                } else if matches!(
                    row.status,
                    DownloadStatus::Failed | DownloadStatus::PausedVpnDrop
                ) {
                    println!();
                    return Err(anyhow!(row.status_detail));
                }
            }
        }
    }
    Ok(())
}
