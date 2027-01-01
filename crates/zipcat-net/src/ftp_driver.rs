//! Async FTP & FTPS (Explicit `AUTH TLS` & Implicit TLS `990`) driver built on
//! pure-Rust `suppaftp` + `rustls` (`ring` crypto provider):
//! - Supports `ProtocolKind::Ftp` (plain unencrypted, flagged with warning icon in UI),
//!   `ProtocolKind::FtpsExplicit`, and `ProtocolKind::FtpsImplicit`
//! - Structured `MLSD` directory listings with automatic `LIST` fallback
//! - Byte-offset `REST` resume (`resume_transfer`)
//! - **Instant Server-Side Move & Copy**:
//!   - Move: `RNFR` + `RNTO` (`ftp.rename`) — instant across directories on all FTP/FTPS servers
//!   - Copy: `SITE CPFR` + `SITE CPTO` (`mod_copy` / Pure-FTPd / NAS), with automatic fallback error
//!     so the caller can relay via concurrent memory streams if `SITE CPFR` is unsupported.

use std::str::FromStr;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use suppaftp::list::File as ParsedFtpFile;
use suppaftp::tokio::{AsyncFtpStream, AsyncRustlsConnector, AsyncRustlsFtpStream};
use suppaftp::types::FileType;
use tokio::io::AsyncReadExt;

use crate::types::{
    AuthConfig, NetError, NetResult, ProtocolKind, RemoteEntry, ServerSideOpReport, SiteProfile,
    format_unix_timestamp, join_remote_path, normalize_remote_path,
};

pub enum FtpClientStream {
    Plain(AsyncFtpStream),
    Tls(AsyncRustlsFtpStream),
}

impl FtpClientStream {
    pub async fn connect(site: &SiteProfile) -> NetResult<Self> {
        let addr = format!("{}:{}", site.host.trim(), site.port);
        let domain = site
            .host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');

        let mut client = match site.protocol {
            ProtocolKind::Ftp => {
                let s = AsyncFtpStream::connect(&addr)
                    .await
                    .map_err(|e| NetError::Ftp(e.to_string()))?;
                Self::Plain(s)
            }
            ProtocolKind::FtpsExplicit => {
                let connector = build_tls_connector(site.accept_invalid_tls_certs)?;
                let plain = AsyncRustlsFtpStream::connect(&addr)
                    .await
                    .map_err(|e| NetError::Ftp(e.to_string()))?;
                let tls = plain
                    .into_secure(connector, domain)
                    .await
                    .map_err(|e| NetError::Ftp(format!("FTPS AUTH TLS failed: {e}")))?;
                Self::Tls(tls)
            }
            ProtocolKind::FtpsImplicit => {
                let connector = build_tls_connector(site.accept_invalid_tls_certs)?;
                #[allow(deprecated)]
                let tls =
                    AsyncRustlsFtpStream::connect_secure_implicit(&addr, connector, domain)
                        .await
                        .map_err(|e| NetError::Ftp(format!("Implicit FTPS handshake failed: {e}")))?;
                Self::Tls(tls)
            }
            ProtocolKind::Sftp | ProtocolKind::Ssh => {
                return Err(NetError::Ftp("Not an FTP/FTPS site profile".into()));
            }
        };

        let (user, pass) = match site.auth {
            AuthConfig::Anonymous => ("anonymous", "anonymous@zipcat.local"),
            _ => {
                let u = if site.username.trim().is_empty() {
                    "anonymous"
                } else {
                    site.username.trim()
                };
                (u, site.secret.expose())
            }
        };

        client.login(user, pass).await?;
        client.set_binary_and_utf8().await?;
        Ok(client)
    }

    async fn login(&mut self, user: &str, pass: &str) -> NetResult<()> {
        let res = match self {
            Self::Plain(s) => s.login(user, pass).await,
            Self::Tls(s) => s.login(user, pass).await,
        };
        res.map_err(|e| NetError::AuthFailed(format!("FTP login rejected: {e}")))
    }

    async fn set_binary_and_utf8(&mut self) -> NetResult<()> {
        match self {
            Self::Plain(s) => {
                let _ = s.opts("UTF8", Some("ON")).await;
                s.transfer_type(FileType::Binary)
                    .await
                    .map_err(|e| NetError::Ftp(e.to_string()))?;
            }
            Self::Tls(s) => {
                let _ = s.opts("UTF8", Some("ON")).await;
                s.transfer_type(FileType::Binary)
                    .await
                    .map_err(|e| NetError::Ftp(e.to_string()))?;
            }
        }
        Ok(())
    }

    pub async fn pwd(&mut self) -> NetResult<String> {
        let p = match self {
            Self::Plain(s) => s.pwd().await,
            Self::Tls(s) => s.pwd().await,
        }
        .map_err(|e| NetError::Ftp(e.to_string()))?;
        Ok(normalize_remote_path(&p))
    }

    pub async fn list_dir(&mut self, remote_dir: &str) -> NetResult<Vec<RemoteEntry>> {
        let dir = normalize_remote_path(remote_dir);

        // Prefer RFC 3659 structured `MLSD`, falling back cleanly to `LIST`
        let mlsd_res = match self {
            Self::Plain(s) => s.mlsd(Some(&dir)).await,
            Self::Tls(s) => s.mlsd(Some(&dir)).await,
        };

        if let Ok(lines) = mlsd_res {
            let mut entries = Vec::with_capacity(lines.len());
            for line in lines {
                if let Some(entry) = parse_mlsd_line(&dir, &line) {
                    entries.push(entry);
                }
            }
            return Ok(entries);
        }

        let list_lines = match self {
            Self::Plain(s) => s.list(Some(&dir)).await,
            Self::Tls(s) => s.list(Some(&dir)).await,
        }
        .map_err(|e| NetError::Ftp(e.to_string()))?;

        let mut entries = Vec::with_capacity(list_lines.len());
        for line in list_lines {
            if let Ok(parsed) = ParsedFtpFile::from_str(&line) {
                let name = parsed.name().to_owned();
                if name == "." || name == ".." {
                    continue;
                }
                let full_path = join_remote_path(&dir, &name);
                let mtime_unix = parsed
                    .modified()
                    .duration_since(UNIX_EPOCH)
                    .ok()
                    .map(|d| d.as_secs() as i64);
                entries.push(RemoteEntry {
                    name,
                    full_path,
                    is_dir: parsed.is_directory(),
                    is_symlink: parsed.is_symlink(),
                    size: parsed.size() as u64,
                    modified: mtime_unix
                        .map(format_unix_timestamp)
                        .unwrap_or_else(|| "—".to_owned()),
                    modified_unix: mtime_unix,
                    permissions: None,
                });
            }
        }
        Ok(entries)
    }

    pub async fn mkdir_all(&mut self, remote_dir: &str) -> NetResult<()> {
        let clean = normalize_remote_path(remote_dir);
        if clean == "/" {
            return Ok(());
        }
        let mut cur = String::new();
        for seg in clean.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            match self {
                Self::Plain(s) => {
                    let _ = s.mkdir(&cur).await;
                }
                Self::Tls(s) => {
                    let _ = s.mkdir(&cur).await;
                }
            }
        }
        Ok(())
    }

    pub async fn remove_recursive(&mut self, path: &str, is_dir: bool) -> NetResult<()> {
        if !is_dir {
            return match self {
                Self::Plain(s) => s.rm(path).await,
                Self::Tls(s) => s.rm(path).await,
            }
            .map_err(|e| NetError::Ftp(e.to_string()));
        }
        let children = self.list_dir(path).await?;
        for child in children {
            Box::pin(self.remove_recursive(&child.full_path, child.is_dir && !child.is_symlink))
                .await?;
        }
        match self {
            Self::Plain(s) => s.rmdir(path).await,
            Self::Tls(s) => s.rmdir(path).await,
        }
        .map_err(|e| NetError::Ftp(e.to_string()))
    }

    pub async fn rename(&mut self, from: &str, to: &str) -> NetResult<()> {
        match self {
            Self::Plain(s) => s.rename(from, to).await,
            Self::Tls(s) => s.rename(from, to).await,
        }
        .map_err(|e| NetError::Ftp(e.to_string()))
    }

    pub async fn resume_transfer(&mut self, offset: u64) -> NetResult<()> {
        match self {
            Self::Plain(s) => s.resume_transfer(offset as usize).await,
            Self::Tls(s) => s.resume_transfer(offset as usize).await,
        }
        .map_err(|e| NetError::Ftp(e.to_string()))
    }

    pub async fn site_copy_file(&mut self, src: &str, dst: &str) -> NetResult<()> {
        match self {
            Self::Plain(s) => {
                s.site(format!("CPFR {src}"))
                    .await
                    .map_err(|e| NetError::ServerSideUnsupported(e.to_string()))?;
                s.site(format!("CPTO {dst}"))
                    .await
                    .map_err(|e| NetError::ServerSideUnsupported(e.to_string()))?;
            }
            Self::Tls(s) => {
                s.site(format!("CPFR {src}"))
                    .await
                    .map_err(|e| NetError::ServerSideUnsupported(e.to_string()))?;
                s.site(format!("CPTO {dst}"))
                    .await
                    .map_err(|e| NetError::ServerSideUnsupported(e.to_string()))?;
            }
        }
        Ok(())
    }

    pub async fn read_preview(&mut self, remote_path: &str, max_bytes: usize) -> NetResult<Vec<u8>> {
        let mut buf = vec![0u8; max_bytes];
        let mut filled = 0usize;
        match self {
            Self::Plain(s) => {
                let mut stream = s
                    .retr_as_stream(remote_path)
                    .await
                    .map_err(|e| NetError::Ftp(e.to_string()))?;
                while filled < max_bytes {
                    let n = stream.read(&mut buf[filled..]).await?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                let _ = s.abort(stream).await;
            }
            Self::Tls(s) => {
                let mut stream = s
                    .retr_as_stream(remote_path)
                    .await
                    .map_err(|e| NetError::Ftp(e.to_string()))?;
                while filled < max_bytes {
                    let n = stream.read(&mut buf[filled..]).await?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                let _ = s.abort(stream).await;
            }
        }
        buf.truncate(filled);
        Ok(buf)
    }

    pub async fn quit(&mut self) {
        match self {
            Self::Plain(s) => {
                let _ = s.quit().await;
            }
            Self::Tls(s) => {
                let _ = s.quit().await;
            }
        }
    }
}

/// Shared FTP/FTPS session handle for Dual-Pane browsing; parallel worker threads spawn
/// dedicated `FtpClientStream::connect(&site)` data sessions on demand.
pub struct FtpConnection {
    pub site: SiteProfile,
    control: tokio::sync::Mutex<FtpClientStream>,
}

impl FtpConnection {
    pub async fn connect(site: SiteProfile) -> NetResult<Arc<Self>> {
        let stream = FtpClientStream::connect(&site).await?;
        Ok(Arc::new(Self {
            site,
            control: tokio::sync::Mutex::new(stream),
        }))
    }

    pub async fn open_worker_stream(&self) -> NetResult<FtpClientStream> {
        FtpClientStream::connect(&self.site).await
    }

    pub async fn pwd(&self) -> NetResult<String> {
        self.control.lock().await.pwd().await
    }

    pub async fn list_dir(&self, remote_dir: &str) -> NetResult<Vec<RemoteEntry>> {
        let mut guard = self.control.lock().await;
        match guard.list_dir(remote_dir).await {
            Ok(list) => Ok(list),
            Err(_) => {
                // Transparently reconnect control channel after server idle timeout
                *guard = FtpClientStream::connect(&self.site).await?;
                guard.list_dir(remote_dir).await
            }
        }
    }

    pub async fn mkdir_all(&self, remote_dir: &str) -> NetResult<()> {
        self.control.lock().await.mkdir_all(remote_dir).await
    }

    pub async fn remove_recursive(&self, path: &str, is_dir: bool) -> NetResult<()> {
        self.control
            .lock()
            .await
            .remove_recursive(path, is_dir)
            .await
    }

    pub async fn read_preview(&self, remote_path: &str, max_bytes: usize) -> NetResult<Vec<u8>> {
        self.control
            .lock()
            .await
            .read_preview(remote_path, max_bytes)
            .await
    }

    /// **Instant Server-Side Move** via FTP `RNFR` + `RNTO` (`rename`).
    pub async fn server_side_move(
        &self,
        sources: &[String],
        dest_dir: &str,
    ) -> NetResult<ServerSideOpReport> {
        let mut guard = self.control.lock().await;
        guard.mkdir_all(dest_dir).await?;
        for src in sources {
            let clean_src = normalize_remote_path(src);
            let file_name = clean_src
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| NetError::Ftp(format!("Invalid source path: {src}")))?;
            let dst = join_remote_path(dest_dir, file_name);
            if clean_src == dst {
                continue;
            }
            if guard.rename(&clean_src, &dst).await.is_err() {
                let _ = guard.remove_recursive(&dst, false).await;
                guard.rename(&clean_src, &dst).await?;
            }
        }
        Ok(ServerSideOpReport {
            items_affected: sources.len(),
            method_used: "FTP server-side RNFR/RNTO".to_owned(),
        })
    }

    /// **Instant Server-Side Copy** via FTP `SITE CPFR` + `SITE CPTO` (`mod_copy` / Pure-FTPd / NAS).
    pub async fn server_side_copy(
        &self,
        sources: &[String],
        dest_dir: &str,
    ) -> NetResult<ServerSideOpReport> {
        let mut guard = self.control.lock().await;
        guard.mkdir_all(dest_dir).await?;
        for src in sources {
            let clean_src = normalize_remote_path(src);
            let file_name = clean_src
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| NetError::Ftp(format!("Invalid source path: {src}")))?;
            let mut dst = join_remote_path(dest_dir, file_name);
            if dst == clean_src {
                dst = join_remote_path(dest_dir, &format!("copy_of_{file_name}"));
            }
            guard.site_copy_file(&clean_src, &dst).await?;
        }
        Ok(ServerSideOpReport {
            items_affected: sources.len(),
            method_used: "FTP SITE CPFR/CPTO".to_owned(),
        })
    }

    pub async fn disconnect(&self) {
        self.control.lock().await.quit().await;
    }
}

fn parse_mlsd_line(parent_dir: &str, line: &str) -> Option<RemoteEntry> {
    let (facts_part, name_raw) = line.split_once(' ')?;
    let name = name_raw.trim();
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    let mut is_dir = false;
    let mut is_symlink = false;
    let mut size = 0u64;
    let mut modified_unix = None;
    let mut permissions = None;

    for fact in facts_part.split(';').filter(|f| !f.is_empty()) {
        let Some((k, v)) = fact.split_once('=') else {
            continue;
        };
        match k.to_ascii_lowercase().as_str() {
            "type" => {
                let vl = v.to_ascii_lowercase();
                if vl == "dir" {
                    is_dir = true;
                } else if vl == "cdir" || vl == "pdir" {
                    return None;
                } else if vl.starts_with("os.unix=slink") || vl == "symlink" {
                    is_symlink = true;
                }
            }
            "size" | "sizd" => {
                size = v.parse::<u64>().unwrap_or(0);
            }
            "modify" => {
                modified_unix = parse_ftp_timestamp(v);
            }
            "unix.mode" => {
                permissions = u32::from_str_radix(v.trim_start_matches('0'), 8).ok();
            }
            _ => {}
        }
    }

    Some(RemoteEntry {
        name: name.to_owned(),
        full_path: join_remote_path(parent_dir, name),
        is_dir,
        is_symlink,
        size,
        modified: modified_unix
            .map(format_unix_timestamp)
            .unwrap_or_else(|| "—".to_owned()),
        modified_unix,
        permissions,
    })
}

fn parse_ftp_timestamp(v: &str) -> Option<i64> {
    // RFC 3659 `YYYYMMDDHHMMSS`
    if v.len() < 14 {
        return None;
    }
    let year: i64 = v[0..4].parse().ok()?;
    let month: u64 = v[4..6].parse().ok()?;
    let day: u64 = v[6..8].parse().ok()?;
    let hour: i64 = v[8..10].parse().ok()?;
    let min: i64 = v[10..12].parse().ok()?;
    let sec: i64 = v[12..14].parse().ok()?;

    // Inverse civil-from-days
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    Some(days * 86_400 + hour * 3600 + min * 60 + sec)
}

#[allow(deprecated)]
fn build_tls_connector(accept_invalid_certs: bool) -> NetResult<AsyncRustlsConnector> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = if accept_invalid_certs {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| NetError::Ftp(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerification))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| NetError::Ftp(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };

    Ok(AsyncRustlsConnector::from(
        suppaftp::tokio_rustls::TlsConnector::from(Arc::new(config)),
    ))
}

#[derive(Debug)]
struct NoCertVerification;

impl ServerCertVerifier for NoCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}
