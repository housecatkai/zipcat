//! Pure-Rust async HTTP/1.1 & HTTPS (`tokio-rustls` + `webpki-roots`) client for ZipCat.
//!
//! Supports:
//! - `HEAD` and `GET` with optional `Range: bytes=start-end` & `If-Range`
//! - Automatic redirect following (`301`, `302`, `303`, `307`, `308`, up to 10 hops)
//! - `Content-Disposition` filename extraction (RFC 5987 `filename*=UTF-8''...` and `filename="..."`)
//! - `Content-Length`, `Content-Range`, `Accept-Ranges`, `ETag`, and `Transfer-Encoding: chunked`
//! - Optional local network interface IP binding (`local_bind_ip`) for strict interface routing.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

use crate::error::{DlError, DlResult};

pub const USER_AGENT: &str = concat!("ZipCat/", env!("CARGO_PKG_VERSION"), " (Windows; Rust)");

static TLS_CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
static INSECURE_TLS_CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();

#[allow(deprecated)]
fn shared_tls_connector(accept_invalid_certs: bool) -> TlsConnector {
    if accept_invalid_certs {
        return INSECURE_TLS_CONNECTOR
            .get_or_init(|| {
                let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .expect("TLS 1.2/1.3 supported by ring")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
                .with_no_client_auth();
                TlsConnector::from(Arc::new(cfg))
            })
            .clone();
    }
    TLS_CONNECTOR
        .get_or_init(|| {
            let mut root_store = RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            for der in zipcat_sys::load_windows_root_ca_ders() {
                let _ = root_store.add(rustls_pki_types::CertificateDer::from(der));
            }
            let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("TLS 1.2/1.3 supported by ring")
            .with_root_certificates(root_store)
            .with_no_client_auth();
            TlsConnector::from(Arc::new(cfg))
        })
        .clone()
}

#[derive(Debug)]
struct NoCertificateVerification;

impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

/// Parsed HTTP/HTTPS URL components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub auth_header: Option<String>,
}

impl ParsedHttpUrl {
    pub fn parse(raw: &str) -> DlResult<Self> {
        let trimmed = raw.trim();
        let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
            (true, &trimmed[8..])
        } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
            (false, &trimmed[7..])
        } else {
            return Err(DlError::InvalidUrl(format!(
                "Expected http:// or https:// URL, got '{trimmed}'"
            )));
        };

        let (authority, path_and_query) = match rest.find(['/', '?', '#']) {
            Some(idx) => {
                let tail = &rest[idx..];
                let without_frag = tail.split('#').next().unwrap_or("/");
                let pq = if without_frag.starts_with('/') {
                    without_frag.to_owned()
                } else {
                    format!("/{without_frag}")
                };
                (&rest[..idx], pq)
            }
            None => (rest, "/".to_owned()),
        };

        if authority.is_empty() {
            return Err(DlError::InvalidUrl("Missing hostname in URL".into()));
        }

        let (auth_header, host_port) = if let Some((userinfo, hp)) = authority.rsplit_once('@') {
            use std::fmt::Write as _;
            let decoded_user = percent_decode_lossy(userinfo);
            let b64 = simple_base64_encode(decoded_user.as_bytes());
            let mut h = String::with_capacity(6 + b64.len());
            let _ = write!(&mut h, "Basic {b64}");
            (Some(h), hp)
        } else {
            (None, authority)
        };

        let default_port = if is_https { 443 } else { 80 };
        let (host, port) = if let Some(bracketed) = host_port.strip_prefix('[') {
            let (v6, after) = bracketed
                .split_once(']')
                .ok_or_else(|| DlError::InvalidUrl("Unclosed IPv6 bracket in URL".into()))?;
            let p = if let Some(port_str) = after.strip_prefix(':') {
                port_str
                    .parse::<u16>()
                    .map_err(|_| DlError::InvalidUrl(format!("Invalid port '{port_str}'")))?
            } else {
                default_port
            };
            (v6.to_owned(), p)
        } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| DlError::InvalidUrl(format!("Invalid port '{p_str}'")))?;
            (h.to_owned(), p)
        } else {
            (host_port.to_owned(), default_port)
        };

        if host.is_empty() {
            return Err(DlError::InvalidUrl("Empty hostname".into()));
        }

        Ok(Self {
            is_https,
            host,
            port,
            path_and_query,
            auth_header,
        })
    }

    pub fn host_header(&self) -> String {
        let is_default = (self.is_https && self.port == 443) || (!self.is_https && self.port == 80);
        let fmt_host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if is_default {
            fmt_host
        } else {
            format!("{fmt_host}:{}", self.port)
        }
    }

    pub fn resolve_redirect(&self, location: &str) -> DlResult<String> {
        let loc = location.trim();
        if loc.starts_with("http://")
            || loc.starts_with("https://")
            || (loc.len() >= 8 && loc[..8].eq_ignore_ascii_case("https://"))
            || (loc.len() >= 7 && loc[..7].eq_ignore_ascii_case("http://"))
        {
            return Ok(loc.to_owned());
        }
        let scheme = if self.is_https { "https" } else { "http" };
        if let Some(proto_rel) = loc.strip_prefix("//") {
            return Ok(format!("{scheme}://{proto_rel}"));
        }
        let origin = format!("{scheme}://{}", self.host_header());
        if loc.starts_with('/') {
            Ok(format!("{origin}{loc}"))
        } else {
            let base_dir = self
                .path_and_query
                .split('?')
                .next()
                .unwrap_or("/")
                .rsplit_once('/')
                .map_or("/", |(dir, _)| if dir.is_empty() { "/" } else { dir });
            if base_dir == "/" {
                Ok(format!("{origin}/{loc}"))
            } else {
                Ok(format!("{origin}{base_dir}/{loc}"))
            }
        }
    }
}

/// Polymorphic async TCP or TLS byte stream.
pub enum HttpByteStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for HttpByteStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for HttpByteStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Options for an outbound HTTP/HTTPS request.
#[derive(Debug, Clone)]
pub struct HttpRequestOptions {
    pub method: &'static str,
    pub range: Option<(u64, Option<u64>)>,
    pub if_range: Option<String>,
    pub extra_headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub accept_invalid_certs: bool,
    pub allow_error_status: bool,
    pub local_bind_ip: Option<IpAddr>,
    pub connect_timeout: Duration,
}

impl Default for HttpRequestOptions {
    fn default() -> Self {
        Self {
            method: "GET",
            range: None,
            if_range: None,
            extra_headers: Vec::new(),
            body: None,
            accept_invalid_certs: false,
            allow_error_status: false,
            local_bind_ip: None,
            connect_timeout: Duration::from_secs(15),
        }
    }
}

/// Parsed HTTP response head + buffered body reader.
pub struct HttpResponse {
    pub status: u16,
    pub final_url: String,
    pub headers: HashMap<String, String>,
    pub set_cookies: Vec<String>,
    pub content_length: Option<u64>,
    pub total_resource_size: Option<u64>,
    pub accepts_byte_ranges: bool,
    pub is_chunked: bool,
    pub etag: Option<String>,
    pub content_type: Option<String>,
    pub suggested_filename: Option<String>,
    pub reader: BufReader<HttpByteStream>,
}

impl HttpResponse {
    /// Read the entire response body into memory (up to `max_bytes`).
    pub async fn read_all_bounded(&mut self, max_bytes: usize) -> DlResult<Vec<u8>> {
        if self.status == 204 || self.status == 304 || (100..200).contains(&self.status) {
            return Ok(Vec::new());
        }
        if self.is_chunked {
            let mut out = Vec::new();
            loop {
                let mut size_line = String::new();
                let n = self.reader.read_line(&mut size_line).await?;
                if n == 0 {
                    break;
                }
                let hex_part = size_line
                    .trim()
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim();
                if hex_part.is_empty() {
                    continue;
                }
                let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
                    DlError::Protocol(format!("Invalid HTTP chunk size '{hex_part}'"))
                })?;
                if chunk_len == 0 {
                    let mut tr = String::new();
                    let _ = self.reader.read_line(&mut tr).await;
                    break;
                }
                if out.len().saturating_add(chunk_len) > max_bytes {
                    return Err(DlError::Protocol(format!(
                        "HTTP body exceeds {max_bytes} byte limit"
                    )));
                }
                let start = out.len();
                out.resize(start + chunk_len, 0);
                self.reader.read_exact(&mut out[start..]).await?;
                let mut crlf = [0u8; 2];
                self.reader.read_exact(&mut crlf).await?;
            }
            Ok(out)
        } else if let Some(len) = self.content_length {
            if len == 0 {
                return Ok(Vec::new());
            }
            if len as usize > max_bytes {
                return Err(DlError::Protocol(format!(
                    "HTTP Content-Length {len} exceeds {max_bytes} byte limit"
                )));
            }
            let mut out = vec![0u8; len as usize];
            self.reader.read_exact(&mut out).await?;
            Ok(out)
        } else {
            let mut out = Vec::new();
            let mut buf = [0u8; 16 * 1024];
            loop {
                match self.reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if out.len() + n > max_bytes {
                            return Err(DlError::Protocol(format!(
                                "HTTP body exceeds {max_bytes} byte limit"
                            )));
                        }
                        out.extend_from_slice(&buf[..n]);
                    }
                    // Many HTTPS servers / reverse proxies (`nginx`, `Apache`, etc.) close TCP
                    // at the end of a `Connection: close` unframed body without sending a TLS
                    // `close_notify` alert, which `rustls` surfaces as `UnexpectedEof`.
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(DlError::Io(e)),
                }
            }
            Ok(out)
        }
    }
}

/// Connect TCP (optionally bound to a specific local interface IP) + TLS if `https://`.
pub async fn connect_tcp_with_optional_bind(
    host: &str,
    port: u16,
    local_bind_ip: Option<IpAddr>,
    timeout: Duration,
) -> DlResult<TcpStream> {
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        timeout,
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| DlError::Protocol(format!("DNS lookup timed out for {host}:{port}")))??
    .collect();

    if addrs.is_empty() {
        return Err(DlError::Protocol(format!(
            "No IP addresses resolved for {host}:{port}"
        )));
    }

    let mut last_err = None;
    for target in addrs {
        if let Some(bind_ip) = local_bind_ip {
            // Only attempt address families matching the bound VPN interface IP
            if bind_ip.is_ipv4() != target.is_ipv4() {
                continue;
            }
            let sock = if bind_ip.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            sock.bind(SocketAddr::new(bind_ip, 0))?;
            match tokio::time::timeout(timeout, sock.connect(target)).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Ok(Err(e)) => last_err = Some(DlError::Io(e)),
                Err(_) => {
                    last_err = Some(DlError::Protocol(format!(
                        "Connection timed out to {target}"
                    )))
                }
            }
        } else {
            match tokio::time::timeout(timeout, TcpStream::connect(target)).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Ok(Err(e)) => last_err = Some(DlError::Io(e)),
                Err(_) => {
                    last_err = Some(DlError::Protocol(format!(
                        "Connection timed out to {target}"
                    )))
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        DlError::Protocol(format!(
            "No compatible route to {host}:{port} from bound interface"
        ))
    }))
}

/// Send an HTTP/HTTPS request, automatically following up to 10 redirects.
pub async fn send_http_request(url: &str, opts: &HttpRequestOptions) -> DlResult<HttpResponse> {
    let mut current_url = url.trim().to_owned();
    let mut method = opts.method;
    let mut send_body: Option<&[u8]> = opts.body.as_deref();
    let mut all_set_cookies = Vec::new();

    for _hop in 0..=10 {
        let parsed = ParsedHttpUrl::parse(&current_url)?;
        let tcp = connect_tcp_with_optional_bind(
            &parsed.host,
            parsed.port,
            opts.local_bind_ip,
            opts.connect_timeout,
        )
        .await?;

        let stream = if parsed.is_https {
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|e| DlError::Tls(format!("Invalid TLS server name '{}': {e}", parsed.host)))?;
            let connector = shared_tls_connector(opts.accept_invalid_certs);
            let tls = tokio::time::timeout(opts.connect_timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| DlError::Tls(format!("TLS handshake timed out for {}", parsed.host)))?
                .map_err(|e| DlError::Tls(e.to_string()))?;
            HttpByteStream::Tls(Box::new(tls))
        } else {
            HttpByteStream::Plain(tcp)
        };

        let mut req = String::with_capacity(512);
        req.push_str(method);
        req.push(' ');
        req.push_str(&parsed.path_and_query);
        req.push_str(" HTTP/1.1\r\nHost: ");
        req.push_str(&parsed.host_header());
        req.push_str("\r\nUser-Agent: ");
        req.push_str(USER_AGENT);
        req.push_str("\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n");

        if let Some((start, end_opt)) = opts.range {
            if let Some(end) = end_opt {
                req.push_str(&format!("Range: bytes={start}-{end}\r\n"));
            } else {
                req.push_str(&format!("Range: bytes={start}-\r\n"));
            }
            if let Some(ref ifr) = opts.if_range
                && !ifr.is_empty()
            {
                req.push_str(&format!("If-Range: {ifr}\r\n"));
            }
        }

        let has_custom_auth = opts
            .extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization"));
        if !has_custom_auth && let Some(ref auth) = parsed.auth_header {
            req.push_str(&format!("Authorization: {auth}\r\n"));
        }

        for (k, v) in &opts.extra_headers {
            let clean_k = k.trim().replace(['\r', '\n'], "");
            if send_body.is_none()
                && (clean_k.eq_ignore_ascii_case("content-type")
                    || clean_k.eq_ignore_ascii_case("content-length"))
            {
                continue;
            }
            let clean_v = v.trim().replace(['\r', '\n'], "");
            if !clean_k.is_empty() {
                req.push_str(&format!("{clean_k}: {clean_v}\r\n"));
            }
        }
        if let Some(body_bytes) = send_body {
            let has_cl = opts
                .extra_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
            if !has_cl {
                req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
            }
        }
        req.push_str("\r\n");

        let mut stream = stream;
        stream.write_all(req.as_bytes()).await?;
        if let Some(body_bytes) = send_body
            && !body_bytes.is_empty()
        {
            stream.write_all(body_bytes).await?;
        }
        stream.flush().await?;

        let mut reader = BufReader::with_capacity(64 * 1024, stream);
        let mut status_line = String::new();
        let n = tokio::time::timeout(opts.connect_timeout, reader.read_line(&mut status_line))
            .await
            .map_err(|_| DlError::Protocol("Timed out waiting for HTTP response headers".into()))??;
        if n == 0 {
            return Err(DlError::Protocol("Server closed connection without HTTP status".into()));
        }

        let mut parts = status_line.trim().splitn(3, ' ');
        let _http_ver = parts.next().unwrap_or("");
        let status_str = parts.next().unwrap_or("");
        let reason = parts.next().unwrap_or("").to_owned();
        let status = status_str.parse::<u16>().map_err(|_| {
            DlError::Protocol(format!("Malformed HTTP status line: '{}'", status_line.trim()))
        })?;

        let mut headers = HashMap::new();
        loop {
            let mut line = String::new();
            let read_n = reader.read_line(&mut line).await?;
            if read_n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let key_low = k.trim().to_ascii_lowercase();
                let val_trim = v.trim().to_owned();
                if key_low == "set-cookie" {
                    all_set_cookies.push(val_trim.clone());
                }
                headers.insert(key_low, val_trim);
            }
            if headers.len() > 160 {
                break;
            }
        }

        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = headers.get("location")
        {
            current_url = parsed.resolve_redirect(loc)?;
            // Per RFC 9110: 303 (and 301/302 for POST) switch to GET without request body;
            // 307 and 308 preserve the original HTTP method and body.
            if (status == 303 && method != "HEAD")
                || (matches!(status, 301 | 302) && method == "POST")
            {
                method = "GET";
                send_body = None;
            }
            continue;
        }

        if status >= 400 && !opts.allow_error_status {
            return Err(DlError::HttpStatus {
                status,
                message: if reason.is_empty() {
                    format!("Request failed for {current_url}")
                } else {
                    reason
                },
            });
        }

        let content_length = headers
            .get("content-length")
            .and_then(|v| v.parse::<u64>().ok());

        let content_range_total = headers
            .get("content-range")
            .and_then(|cr| parse_content_range_total(cr));

        let total_resource_size =
            content_range_total.or(if status == 200 { content_length } else { None });

        let accepts_byte_ranges = status == 206
            || headers
                .get("accept-ranges")
                .is_some_and(|v| v.to_ascii_lowercase().contains("bytes"));

        let is_chunked = headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

        let etag = headers.get("etag").cloned();
        let content_type = headers.get("content-type").cloned();
        let suggested_filename = headers
            .get("content-disposition")
            .and_then(|cd| parse_content_disposition_filename(cd))
            .or_else(|| filename_from_url_path(&parsed.path_and_query));

        return Ok(HttpResponse {
            status,
            final_url: current_url,
            headers,
            set_cookies: all_set_cookies,
            content_length,
            total_resource_size,
            accepts_byte_ranges,
            is_chunked,
            etag,
            content_type,
            suggested_filename,
            reader,
        });
    }

    Err(DlError::Protocol("Too many HTTP redirects (> 10)".into()))
}

fn parse_content_range_total(cr: &str) -> Option<u64> {
    // e.g. `bytes 0-0/104857600`
    let (_, total_str) = cr.rsplit_once('/')?;
    let trimmed = total_str.trim();
    if trimmed == "*" {
        None
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Extract a safe local filename from an HTTP `Content-Disposition` header.
pub fn parse_content_disposition_filename(cd: &str) -> Option<String> {
    // 1. Prefer RFC 5987 `filename*=UTF-8''...`
    for part in cd.split(';') {
        let p = part.trim();
        if p.len() >= 9 && p[..9].eq_ignore_ascii_case("filename*")
            && let Some((_, val)) = p.split_once('=')
        {
            let v = val.trim().trim_matches('"');
            let encoded = v
                .split_once("''")
                .map_or(v, |(_, rest)| rest);
            let decoded = percent_decode_lossy(encoded);
            let clean = sanitize_download_filename(&decoded);
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    // 2. Fallback to `filename="..."`
    for part in cd.split(';') {
        let p = part.trim();
        if p.len() >= 8 && p[..8].eq_ignore_ascii_case("filename") && !p[..p.find('=').unwrap_or(p.len())].contains('*')
            && let Some((_, val)) = p.split_once('=')
        {
            let unquoted = val.trim().trim_matches('"').trim_matches('\'');
            let decoded = percent_decode_lossy(unquoted);
            let clean = sanitize_download_filename(&decoded);
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

pub fn filename_from_url_path(path_and_query: &str) -> Option<String> {
    let path_only = path_and_query.split('?').next().unwrap_or(path_and_query);
    let last_seg = path_only
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("");
    if last_seg.is_empty() {
        return None;
    }
    let decoded = percent_decode_lossy(last_seg);
    let clean = sanitize_download_filename(&decoded);
    (!clean.is_empty()).then_some(clean)
}

/// Sanitize a remote filename for Windows NTFS filesystems (stripping path separators, control chars,
/// trailing dots/spaces, and reserved DOS device names).
pub fn sanitize_download_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim();
    let mut cleaned: String = base
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            other => other,
        })
        .collect();

    while cleaned.ends_with(['.', ' ']) {
        cleaned.pop();
    }
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return String::new();
    }

    let stem_upper = cleaned
        .split('.')
        .next()
        .unwrap_or(&cleaned)
        .to_ascii_uppercase();
    if matches!(
        stem_upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        cleaned.insert(0, '_');
    }
    cleaned
}

pub fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn simple_base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
