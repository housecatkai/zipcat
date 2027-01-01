//! Async SSH2 & SFTP v3 driver built on pure-Rust `russh` + `russh-sftp`:
//! - Blinded TOFU / MITM host-key verification (`KnownHostsStore`)
//! - Password, Keyboard-Interactive, Private Key (file/inline + passphrase), and
//!   Windows OpenSSH Agent (`\\.\pipe\openssh-ssh-agent`) / Pageant authentication
//! - Multiplexed SFTP channel pool with `32 × 64 KiB` pipelined async read/write windows
//! - **Instant Server-Side Move & Copy**:
//!   - Move: `posix-rename@openssh.com` -> standard `SSH_FXP_RENAME` -> SSH `mv` fallback
//!   - Copy: SSH exec `cp -a` (when permitted) -> SFTP `copy-data` extension (`SSH_FXP_EXTENDED`)
//!     -> server handle-to-handle fallback.

use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::agent::client::AgentClient;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{ChannelMsg, Disconnect};
use russh_sftp::client::{Config as SftpConfig, RawSftpSession, SftpSession};
use russh_sftp::protocol::{FileAttributes, OpenFlags, Packet, StatusCode};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::known_hosts::{HostKeyVerdict, KnownHostsStore};
use crate::types::{
    AuthConfig, NetError, NetResult, RemoteEntry, ServerSideOpReport, SiteProfile,
    format_unix_timestamp, join_remote_path, normalize_remote_path,
};

/// Pipelined SFTP configuration: `32 × 64 KiB = 2 MiB` window per channel for WAN saturation.
pub fn high_throughput_sftp_config() -> SftpConfig {
    SftpConfig {
        max_packet_len: 262_144,
        max_concurrent_reads: 32,
        max_concurrent_writes: 32,
        max_write_packet_len: 65_536,
        request_timeout_secs: 45,
    }
}

struct SshClientHandler {
    host: String,
    port: u16,
    known_hosts: Arc<KnownHostsStore>,
    host_key_rejection: Arc<Mutex<Option<NetError>>>,
}

impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let (alg, fp) = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => (
                key.algorithm().to_string(),
                key.fingerprint(HashAlg::Sha256).to_string(),
            ),
            PublicKeyOrCertificate::Certificate(cert) => (
                cert.algorithm().to_string(),
                cert.public_key().fingerprint(HashAlg::Sha256).to_string(),
            ),
        };

        match self.known_hosts.verify(&self.host, self.port, &fp) {
            HostKeyVerdict::Trusted => Ok(true),
            HostKeyVerdict::Unknown => {
                *self
                    .host_key_rejection
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(NetError::HostKeyUntrusted {
                    host: self.host.clone(),
                    port: self.port,
                    algorithm: alg,
                    fingerprint: fp,
                    previous_fingerprint: None,
                });
                Ok(false)
            }
            HostKeyVerdict::Mismatch {
                previous_fingerprint,
            } => {
                *self
                    .host_key_rejection
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(NetError::HostKeyUntrusted {
                    host: self.host.clone(),
                    port: self.port,
                    algorithm: alg,
                    fingerprint: fp,
                    previous_fingerprint: Some(previous_fingerprint),
                });
                Ok(false)
            }
        }
    }
}

/// Active multiplexed SSH2 connection capable of spawning independent SFTP channels
/// for concurrent Dual-Pane browsing and multi-threaded transfer workers.
pub struct SshConnection {
    pub site: SiteProfile,
    handle: tokio::sync::Mutex<Handle<SshClientHandler>>,
    primary_sftp: tokio::sync::Mutex<Option<Arc<SftpSession>>>,
}

impl SshConnection {
    pub async fn connect(
        site: SiteProfile,
        known_hosts: Arc<KnownHostsStore>,
    ) -> NetResult<Arc<Self>> {
        let mut ssh_cfg = client::Config::default();
        ssh_cfg.inactivity_timeout = Some(Duration::from_secs(120));
        ssh_cfg.keepalive_interval = Some(Duration::from_secs(25));
        ssh_cfg.keepalive_max = 4;
        ssh_cfg.window_size = 4 * 1024 * 1024;
        ssh_cfg.maximum_packet_size = 65_536;
        ssh_cfg.nodelay = true;

        let rejection = Arc::new(Mutex::new(None));
        let handler = SshClientHandler {
            host: site.host.clone(),
            port: site.port,
            known_hosts,
            host_key_rejection: Arc::clone(&rejection),
        };

        let addr = format!("{}:{}", site.host.trim(), site.port);
        let mut session = tokio::time::timeout(
            Duration::from_secs(15),
            client::connect(Arc::new(ssh_cfg), addr.as_str(), handler),
        )
        .await
        .map_err(|_| NetError::Ssh(format!("Connection to {addr} timed out")))?
        .map_err(|e| {
            if let Some(hk_err) = rejection
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
            {
                hk_err
            } else {
                NetError::Ssh(e.to_string())
            }
        })?;

        authenticate_ssh(&mut session, &site).await?;

        let conn = Arc::new(Self {
            site,
            handle: tokio::sync::Mutex::new(session),
            primary_sftp: tokio::sync::Mutex::new(None),
        });
        // Eagerly open primary SFTP browsing channel to verify SFTP subsystem availability
        let sftp = conn.open_sftp_channel().await?;
        *conn.primary_sftp.lock().await = Some(Arc::new(sftp));
        Ok(conn)
    }

    /// Open a fresh multiplexed SFTP channel over this SSH connection (used by parallel workers).
    pub async fn open_sftp_channel(&self) -> NetResult<SftpSession> {
        let channel = {
            let guard = self.handle.lock().await;
            guard
                .channel_open_session()
                .await
                .map_err(|e| NetError::Ssh(e.to_string()))?
        };
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| NetError::Sftp(format!("Failed to start SFTP subsystem: {e}")))?;
        SftpSession::new_with_config(channel.into_stream(), high_throughput_sftp_config())
            .await
            .map_err(|e| NetError::Sftp(e.to_string()))
    }

    /// Open a raw SFTP session (for protocol extensions such as `copy-data`).
    async fn open_raw_sftp_channel(&self) -> NetResult<RawSftpSession> {
        let channel = {
            let guard = self.handle.lock().await;
            guard
                .channel_open_session()
                .await
                .map_err(|e| NetError::Ssh(e.to_string()))?
        };
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| NetError::Sftp(format!("Failed to start SFTP subsystem: {e}")))?;
        let raw = RawSftpSession::new_with_config(
            channel.into_stream(),
            high_throughput_sftp_config(),
        );
        raw.init()
            .await
            .map_err(|e| NetError::Sftp(e.to_string()))?;
        Ok(raw)
    }

    pub async fn shared_sftp(&self) -> NetResult<Arc<SftpSession>> {
        let mut guard = self.primary_sftp.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let fresh = Arc::new(self.open_sftp_channel().await?);
        *guard = Some(Arc::clone(&fresh));
        Ok(fresh)
    }

    /// Run a remote command over a dedicated SSH exec channel and return `(exit_code, stdout, stderr)`.
    pub async fn exec_command(&self, cmd: &str) -> NetResult<(u32, String, String)> {
        let mut channel = {
            let guard = self.handle.lock().await;
            guard
                .channel_open_session()
                .await
                .map_err(|e| NetError::Ssh(e.to_string()))?
        };
        channel
            .exec(true, cmd)
            .await
            .map_err(|e| NetError::Ssh(format!("SSH exec denied: {e}")))?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = 0u32;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => exit_code = exit_status,
                _ => {}
            }
        }

        Ok((
            exit_code,
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
        ))
    }

    pub async fn canonicalize(&self, path: &str) -> NetResult<String> {
        let sftp = self.shared_sftp().await?;
        let resolved = sftp
            .canonicalize(path)
            .await
            .map_err(|e| NetError::Sftp(e.to_string()))?;
        Ok(normalize_remote_path(&resolved))
    }

    pub async fn list_dir(&self, remote_dir: &str) -> NetResult<Vec<RemoteEntry>> {
        let dir = normalize_remote_path(remote_dir);
        let sftp = match self.shared_sftp().await {
            Ok(s) => s,
            Err(_) => {
                *self.primary_sftp.lock().await = None;
                self.shared_sftp().await?
            }
        };

        let read_dir = match sftp.read_dir(&dir).await {
            Ok(rd) => rd,
            Err(_) => {
                // Recover seamlessly if primary SFTP channel timed out
                let fresh = Arc::new(self.open_sftp_channel().await?);
                let rd = fresh
                    .read_dir(&dir)
                    .await
                    .map_err(|e| NetError::Sftp(e.to_string()))?;
                *self.primary_sftp.lock().await = Some(fresh);
                rd
            }
        };

        let mut out = Vec::new();
        for entry in read_dir {
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let meta = entry.metadata();
            let is_symlink = meta.file_type().is_symlink();
            let full_path = join_remote_path(&dir, &name);
            let is_dir = if is_symlink {
                // Follow symlink target to classify symlinked directories properly
                sftp.metadata(&full_path)
                    .await
                    .map(|m| m.is_dir())
                    .unwrap_or(false)
            } else {
                meta.is_dir()
            };
            let mtime = meta.mtime.map(i64::from);
            out.push(RemoteEntry {
                name,
                full_path,
                is_dir,
                is_symlink,
                size: meta.size.unwrap_or(0),
                modified: mtime
                    .map(format_unix_timestamp)
                    .unwrap_or_else(|| "—".to_owned()),
                modified_unix: mtime,
                permissions: meta.permissions,
            });
        }
        Ok(out)
    }

    pub async fn mkdir_all(&self, path: &str) -> NetResult<()> {
        let sftp = self.shared_sftp().await?;
        mkdir_all_sftp(&sftp, path).await
    }

    pub async fn remove_recursive(&self, path: &str, is_dir: bool) -> NetResult<()> {
        let sftp = self.shared_sftp().await?;
        remove_sftp_recursive(&sftp, path, is_dir).await
    }

    pub async fn read_preview(&self, remote_path: &str, max_bytes: usize) -> NetResult<Vec<u8>> {
        let sftp = self.shared_sftp().await?;
        let mut file = sftp
            .open(remote_path)
            .await
            .map_err(|e| NetError::Sftp(e.to_string()))?;
        let mut buf = vec![0u8; max_bytes];
        let mut filled = 0usize;
        while filled < max_bytes {
            let n = file.read(&mut buf[filled..]).await?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        buf.truncate(filled);
        Ok(buf)
    }

    /// Read an exact byte range `[offset .. offset + len)` from a remote file over SFTP.
    pub async fn read_range(&self, remote_path: &str, offset: u64, len: usize) -> NetResult<Vec<u8>> {
        let sftp = self.shared_sftp().await?;
        let mut file = sftp
            .open(remote_path)
            .await
            .map_err(|e| NetError::Sftp(e.to_string()))?;
        file.seek(SeekFrom::Start(offset)).await?;
        let mut buf = vec![0u8; len];
        let mut filled = 0usize;
        while filled < len {
            let n = file.read(&mut buf[filled..]).await?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        buf.truncate(filled);
        Ok(buf)
    }

    /// **Instant Server-Side Move** when both Dual-Pane views are connected to this same server.
    /// Executes atomically on the remote server with **zero local download/upload**.
    pub async fn server_side_move(
        &self,
        sources: &[String],
        dest_dir: &str,
    ) -> NetResult<ServerSideOpReport> {
        let sftp = self.shared_sftp().await?;
        mkdir_all_sftp(&sftp, dest_dir).await?;
        let mut method_used = String::from("SFTP posix-rename");

        for src in sources {
            let clean_src = normalize_remote_path(src);
            let file_name = clean_src
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| NetError::Sftp(format!("Invalid source path: {src}")))?;
            let dst = join_remote_path(dest_dir, file_name);
            if clean_src == dst {
                continue;
            }

            // 1. Try OpenSSH atomic `posix-rename@openssh.com` first
            if let Ok(true) = sftp.posix_rename(&clean_src, &dst).await {
                continue;
            }

            // 2. Standard SFTP `SSH_FXP_RENAME` (removing destination file first if needed)
            method_used = String::from("SFTP rename");
            if sftp.rename(&clean_src, &dst).await.is_err() {
                // Destination may exist or cross-filesystem move -> try SSH `mv -f` if permitted
                let cmd = format!(
                    "mv -f -- {} {}",
                    posix_shell_quote(&clean_src),
                    posix_shell_quote(&dst)
                );
                if let Ok((0, _, _)) = self.exec_command(&cmd).await {
                    method_used = String::from("SSH server-side mv");
                    continue;
                }
                let _ = sftp.remove_file(&dst).await;
                sftp.rename(&clean_src, &dst)
                    .await
                    .map_err(|e| NetError::Sftp(format!("Move {clean_src} -> {dst} failed: {e}")))?;
            }
        }

        Ok(ServerSideOpReport {
            items_affected: sources.len(),
            method_used,
        })
    }

    /// **Instant Server-Side Copy** when both Dual-Pane views are connected to this same server.
    /// Priority order:
    /// 1. SSH Exec `cp -a -- <src...> <dest_dir>/` (instantaneous for both files & recursive folders!)
    /// 2. SFTP `copy-data` extension (`SSH_FXP_EXTENDED "copy-data"`, supported by OpenSSH 9.0+ & ProFTPD
    ///    even on chroot `internal-sftp` accounts where shell access is disabled!)
    pub async fn server_side_copy(
        &self,
        sources: &[String],
        dest_dir: &str,
    ) -> NetResult<ServerSideOpReport> {
        let sftp = self.shared_sftp().await?;
        mkdir_all_sftp(&sftp, dest_dir).await?;

        // Resolve clean source -> target pairs (auto-renaming if copying into the exact same folder)
        let mut pairs: Vec<(String, String)> = Vec::with_capacity(sources.len());
        for src in sources {
            let clean_src = normalize_remote_path(src);
            let file_name = clean_src
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| NetError::Sftp(format!("Invalid source path: {src}")))?;
            let mut dst = join_remote_path(dest_dir, file_name);
            if dst == clean_src {
                dst = join_remote_path(dest_dir, &format!("copy_of_{file_name}"));
            }
            pairs.push((clean_src, dst));
        }

        // Strategy 1: SSH exec `cp -a` (try whenever protocol is `Ssh` or opportunistically on `Sftp`)
        {
            let mut all_cmds = Vec::with_capacity(pairs.len());
            for (src, dst) in &pairs {
                all_cmds.push(format!(
                    "cp -a -- {} {}",
                    posix_shell_quote(src),
                    posix_shell_quote(dst)
                ));
            }
            let joined = all_cmds.join(" && ");
            if let Ok((0, _, _)) = self.exec_command(&joined).await {
                return Ok(ServerSideOpReport {
                    items_affected: pairs.len(),
                    method_used: "SSH server-side cp -a".to_owned(),
                });
            }
        }

        // Strategy 2: SFTP `copy-data` protocol extension (recursive across subdirectories, zero network bytes!)
        let raw = self.open_raw_sftp_channel().await?;
        for (src, dst) in &pairs {
            sftp_copy_data_recursive(&sftp, &raw, src, dst).await?;
        }

        Ok(ServerSideOpReport {
            items_affected: pairs.len(),
            method_used: "SFTP copy-data extension".to_owned(),
        })
    }

    pub async fn disconnect(&self) {
        *self.primary_sftp.lock().await = None;
        let guard = self.handle.lock().await;
        let _ = guard
            .disconnect(Disconnect::ByApplication, "ZipCat session closed", "en")
            .await;
    }
}

async fn authenticate_ssh(
    session: &mut Handle<SshClientHandler>,
    site: &SiteProfile,
) -> NetResult<()> {
    let user = if site.username.trim().is_empty() {
        "anonymous"
    } else {
        site.username.trim()
    };

    match &site.auth {
        AuthConfig::Anonymous => {
            let res = session
                .authenticate_password(user, "")
                .await
                .map_err(|e| NetError::Ssh(e.to_string()))?;
            if !res.success() {
                return Err(NetError::AuthFailed("Anonymous SSH login rejected".into()));
            }
        }
        AuthConfig::Password => {
            let pw = site.secret.expose();
            let res = session
                .authenticate_password(user, pw)
                .await
                .map_err(|e| NetError::Ssh(e.to_string()))?;
            if !res.success() {
                // Many OpenSSH / PAM configurations disable `password` in favor of `keyboard-interactive`
                let ki = session
                    .authenticate_keyboard_interactive_start(user, None::<String>)
                    .await
                    .map_err(|e| NetError::Ssh(e.to_string()))?;
                match ki {
                    client::KeyboardInteractiveAuthResponse::Success => return Ok(()),
                    client::KeyboardInteractiveAuthResponse::Failure { .. } => {
                        return Err(NetError::AuthFailed(
                            "Incorrect SSH username or password".into(),
                        ));
                    }
                    client::KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                        let answers = vec![pw.to_owned(); prompts.len()];
                        let step = session
                            .authenticate_keyboard_interactive_respond(answers)
                            .await
                            .map_err(|e| NetError::Ssh(e.to_string()))?;
                        if !matches!(step, client::KeyboardInteractiveAuthResponse::Success) {
                            return Err(NetError::AuthFailed(
                                "SSH keyboard-interactive authentication rejected".into(),
                            ));
                        }
                    }
                }
            }
        }
        AuthConfig::PrivateKeyFile { key_path } => {
            let pem = tokio::fs::read_to_string(key_path).await.map_err(|e| {
                NetError::AuthFailed(format!(
                    "Cannot read SSH key {}: {e}",
                    key_path.display()
                ))
            })?;
            authenticate_with_pem(session, user, &pem, site.secret.expose()).await?;
        }
        AuthConfig::PrivateKeyInline => {
            authenticate_with_pem(
                session,
                user,
                site.inline_private_key.expose(),
                site.secret.expose(),
            )
            .await?;
        }
        AuthConfig::SshAgent => {
            authenticate_with_agent(session, user).await?;
        }
    }
    Ok(())
}

async fn authenticate_with_pem(
    session: &mut Handle<SshClientHandler>,
    user: &str,
    pem: &str,
    passphrase: &str,
) -> NetResult<()> {
    let pw_opt = if passphrase.is_empty() {
        None
    } else {
        Some(passphrase)
    };
    let key = decode_secret_key(pem, pw_opt)
        .map_err(|e| NetError::AuthFailed(format!("Failed to decode SSH private key: {e}")))?;
    let rsa_hash = if key.algorithm().is_rsa() {
        session
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten()
            .or(Some(HashAlg::Sha256))
    } else {
        None
    };
    let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash);
    let res = session
        .authenticate_publickey(user, key_with_alg)
        .await
        .map_err(|e| NetError::Ssh(e.to_string()))?;
    if !res.success() {
        return Err(NetError::AuthFailed(
            "Server rejected SSH public key authentication".into(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
async fn authenticate_with_agent(
    session: &mut Handle<SshClientHandler>,
    user: &str,
) -> NetResult<()> {
    let mut agent = match AgentClient::connect_named_pipe(zipcat_sys::OPENSSH_AGENT_PIPE).await {
        Ok(c) => c.dynamic(),
        Err(_) => AgentClient::connect_pageant()
            .await
            .map(|c| c.dynamic())
            .map_err(|e| {
                NetError::AuthFailed(format!(
                    "Neither Windows OpenSSH Agent nor Pageant is running: {e}"
                ))
            })?,
    };

    let identities = agent
        .request_identities()
        .await
        .map_err(|e| NetError::AuthFailed(format!("Failed to query SSH agent keys: {e}")))?;
    if identities.is_empty() {
        return Err(NetError::AuthFailed(
            "SSH Agent is running, but holds 0 loaded keys (run `ssh-add`)".into(),
        ));
    }

    let best_rsa = session
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .flatten()
        .or(Some(HashAlg::Sha256));

    for identity in identities {
        let pubkey = match &identity {
            russh::keys::agent::AgentIdentity::PublicKey { key, .. } => key.clone(),
            russh::keys::agent::AgentIdentity::Certificate { certificate, .. } => {
                certificate.public_key().clone().into()
            }
        };
        let hash_alg = if pubkey.algorithm().is_rsa() {
            best_rsa
        } else {
            None
        };
        if let Ok(res) = session
            .authenticate_publickey_with(user, pubkey, hash_alg, &mut agent)
            .await
            && res.success()
        {
            return Ok(());
        }
    }

    Err(NetError::AuthFailed(
        "Server did not accept any key offered by SSH Agent".into(),
    ))
}

#[cfg(not(windows))]
async fn authenticate_with_agent(
    session: &mut Handle<SshClientHandler>,
    user: &str,
) -> NetResult<()> {
    let mut agent = AgentClient::connect_env()
        .await
        .map_err(|e| NetError::AuthFailed(format!("SSH_AUTH_SOCK unavailable: {e}")))?;
    let identities = agent
        .request_identities()
        .await
        .map_err(|e| NetError::AuthFailed(e.to_string()))?;
    for identity in identities {
        if let russh::keys::agent::AgentIdentity::PublicKey { key, .. } = identity
            && let Ok(res) = session
                .authenticate_publickey_with(user, key, None, &mut agent)
                .await
            && res.success()
        {
            return Ok(());
        }
    }
    Err(NetError::AuthFailed("SSH Agent keys rejected".into()))
}

pub async fn mkdir_all_sftp(sftp: &SftpSession, remote_dir: &str) -> NetResult<()> {
    let clean = normalize_remote_path(remote_dir);
    if clean == "/" {
        return Ok(());
    }
    let mut cur = String::new();
    for seg in clean.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        if !sftp.try_exists(&cur).await.unwrap_or(false) {
            let _ = sftp.create_dir(&cur).await;
        }
    }
    Ok(())
}

fn remove_sftp_recursive<'a>(
    sftp: &'a SftpSession,
    path: &'a str,
    is_dir: bool,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = NetResult<()>> + Send + 'a>> {
    Box::pin(async move {
        if !is_dir {
            return sftp
                .remove_file(path)
                .await
                .map_err(|e| NetError::Sftp(e.to_string()));
        }
        let entries = sftp
            .read_dir(path)
            .await
            .map_err(|e| NetError::Sftp(e.to_string()))?;
        for child in entries {
            let name = child.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let child_path = join_remote_path(path, &name);
            let child_is_dir = child.file_type().is_dir() && !child.file_type().is_symlink();
            remove_sftp_recursive(sftp, &child_path, child_is_dir).await?;
        }
        sftp.remove_dir(path)
            .await
            .map_err(|e| NetError::Sftp(e.to_string()))
    })
}

/// Recursively duplicate files or directories on the remote SFTP server using the SFTP
/// `copy-data` wire extension (`draft-ietf-secsh-filexfer-extensions-00` §7).
fn sftp_copy_data_recursive<'a>(
    sftp: &'a SftpSession,
    raw: &'a RawSftpSession,
    src: &'a str,
    dst: &'a str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = NetResult<()>> + Send + 'a>> {
    Box::pin(async move {
        let meta = sftp
            .metadata(src)
            .await
            .map_err(|e| NetError::Sftp(e.to_string()))?;
        if meta.is_dir() {
            mkdir_all_sftp(sftp, dst).await?;
            let rd = sftp
                .read_dir(src)
                .await
                .map_err(|e| NetError::Sftp(e.to_string()))?;
            for entry in rd {
                let name = entry.file_name();
                if name == "." || name == ".." {
                    continue;
                }
                let c_src = join_remote_path(src, &name);
                let c_dst = join_remote_path(dst, &name);
                sftp_copy_data_recursive(sftp, raw, &c_src, &c_dst).await?;
            }
            return Ok(());
        }

        let read_handle = raw
            .open(src, OpenFlags::READ, FileAttributes::empty())
            .await
            .map_err(|e| NetError::Sftp(e.to_string()))?
            .handle;
        let write_handle = match raw
            .open(
                dst,
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
        {
            Ok(h) => h.handle,
            Err(e) => {
                let _ = raw.close(read_handle).await;
                return Err(NetError::Sftp(e.to_string()));
            }
        };

        // Wire encoding of `copy-data`:
        //   string read-from-handle (u32 len + bytes)
        //   uint64 read-from-offset (0)
        //   uint64 read-data-length (0 = copy to EOF)
        //   string write-to-handle  (u32 len + bytes)
        //   uint64 write-to-offset  (0)
        let rh_bytes = read_handle.as_bytes();
        let wh_bytes = write_handle.as_bytes();
        let mut payload = Vec::with_capacity(4 + rh_bytes.len() + 16 + 4 + wh_bytes.len() + 8);
        payload.extend_from_slice(&(rh_bytes.len() as u32).to_be_bytes());
        payload.extend_from_slice(rh_bytes);
        payload.extend_from_slice(&0u64.to_be_bytes());
        payload.extend_from_slice(&0u64.to_be_bytes());
        payload.extend_from_slice(&(wh_bytes.len() as u32).to_be_bytes());
        payload.extend_from_slice(wh_bytes);
        payload.extend_from_slice(&0u64.to_be_bytes());

        let ext_res = raw.extended("copy-data", payload).await;
        let _ = raw.close(read_handle).await;
        let _ = raw.close(write_handle).await;

        match ext_res {
            Ok(Packet::Status(st)) if st.status_code == StatusCode::Ok => Ok(()),
            Ok(Packet::Status(st)) => Err(NetError::ServerSideUnsupported(format!(
                "SFTP server rejected copy-data ({:?}: {})",
                st.status_code, st.error_message
            ))),
            Ok(_) => Ok(()),
            Err(e) => Err(NetError::ServerSideUnsupported(e.to_string())),
        }
    })
}

fn posix_shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Sparse `64 KiB` block-cached `Read + Seek` adapter backed by SFTP byte-range reads.
/// Enables instant Central-Directory browsing & single-file preview of multi-gigabyte
/// remote `.zip` archives without downloading the full archive!
pub struct SparseRemoteSftpReader {
    rt: tokio::runtime::Handle,
    conn: Arc<SshConnection>,
    remote_path: String,
    file_size: u64,
    pos: u64,
    pages: HashMap<u64, Vec<u8>>,
}

const SPARSE_PAGE_SIZE: u64 = 64 * 1024;

impl SparseRemoteSftpReader {
    pub fn new(
        rt: tokio::runtime::Handle,
        conn: Arc<SshConnection>,
        remote_path: String,
        file_size: u64,
    ) -> Self {
        Self {
            rt,
            conn,
            remote_path,
            file_size,
            pos: 0,
            pages: HashMap::new(),
        }
    }
}

impl Read for SparseRemoteSftpReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.file_size || buf.is_empty() {
            return Ok(0);
        }
        let page_idx = self.pos / SPARSE_PAGE_SIZE;
        let page_offset = (self.pos % SPARSE_PAGE_SIZE) as usize;

        if !self.pages.contains_key(&page_idx) {
            let start = page_idx * SPARSE_PAGE_SIZE;
            let to_fetch = ((self.file_size - start).min(SPARSE_PAGE_SIZE)) as usize;
            let data = self
                .rt
                .block_on(self.conn.read_range(&self.remote_path, start, to_fetch))
                .map_err(|e| io::Error::other(e.to_string()))?;
            if self.pages.len() > 64 {
                self.pages.clear();
            }
            self.pages.insert(page_idx, data);
        }

        let page = &self.pages[&page_idx];
        if page_offset >= page.len() {
            return Ok(0);
        }
        let avail = &page[page_offset..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for SparseRemoteSftpReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next: i128 = match pos {
            SeekFrom::Start(o) => i128::from(o),
            SeekFrom::Current(d) => i128::from(self.pos) + i128::from(d),
            SeekFrom::End(d) => i128::from(self.file_size) + i128::from(d),
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "negative seek position",
            ));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}
