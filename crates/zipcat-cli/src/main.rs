use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, anyhow};
use clap::{Parser, Subcommand, ValueEnum};
use zipcat_core::archive::{
    CreateOptions, create_archive, extract_archive, list_archive, num_threads, test_archive,
};
use zipcat_core::crypto::{EncryptOptions, Passphrase, hash_file};
use zipcat_core::updater::{
    check_for_update, detect_install_mode, download_and_verify, launch_installer,
};
use zipcat_core::{ArchiveFormat, CompressionLevel};
use zipcat_net::{
    AuthConfig, CredentialVault, DEFAULT_CONCURRENT_TRANSFERS, NetError, NetManager, SecretText,
    SiteProfile, TransferConflictPolicy, TransferRequest, parent_remote_path, parse_remote_uri,
};

#[derive(Parser)]
#[command(
    name = "zc",
    version,
    about = "ZipCat — Fast, multi-threaded Rust archive & SFTP/FTPS transfer manager"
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
                        let pkg = download_and_verify(&rel)?;
                        println!("Verified. Launching installer…");
                        launch_installer(&pkg, rel.mode)?;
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
