//! Smart Link & Webpage Batch Parser + Parallel Pre-Flight HTTP Prober.
//!
//! Extracts direct HTTP/HTTPS links, `.torrent` URLs, and `magnet:?` URIs from single lines,
//! pasted clipboard text, Markdown, or scraped HTML pages, and probes server headers concurrently
//! to resolve real `Content-Disposition` filenames, exact sizes, and `Accept-Ranges` chunk support.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;

use crate::error::DlResult;
use crate::http_client::{
    HttpRequestOptions, ParsedHttpUrl, filename_from_url_path, sanitize_download_filename,
    send_http_request,
};
use crate::metainfo::MagnetUri;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ParsedLinkKind {
    DirectHttp,
    TorrentUrl,
    Magnet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum LinkCategory {
    #[default]
    All,
    Archive,
    DiskOrVault,
    Installer,
    Media,
    Document,
    Torrent,
    Other,
}

impl LinkCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Archive => "Archives",
            Self::DiskOrVault => "ISO / Vaults",
            Self::Installer => "Installers",
            Self::Media => "Media",
            Self::Document => "Documents",
            Self::Torrent => "Torrents",
            Self::Other => "Other",
        }
    }

    pub fn from_filename_or_kind(filename: &str, kind: ParsedLinkKind) -> Self {
        if matches!(kind, ParsedLinkKind::Magnet | ParsedLinkKind::TorrentUrl) {
            return Self::Torrent;
        }
        let lower = filename.to_ascii_lowercase();
        let ext = lower.rsplit_once('.').map_or("", |(_, e)| e);
        if ext == "torrent" {
            return Self::Torrent;
        }
        if matches!(
            ext,
            "7z" | "zip" | "rar" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "tzst" | "001"
        ) {
            return Self::Archive;
        }
        if matches!(ext, "iso" | "img" | "vhd" | "vhdx" | "hc" | "tc" | "wim") {
            return Self::DiskOrVault;
        }
        if matches!(ext, "msi" | "exe" | "msix" | "appx" | "cab") {
            return Self::Installer;
        }
        if matches!(
            ext,
            "mp4" | "mkv" | "webm" | "mov" | "avi" | "mp3" | "flac" | "wav" | "ogg" | "png" | "jpg" | "jpeg" | "webp"
        ) {
            return Self::Media;
        }
        if matches!(ext, "pdf" | "epub" | "docx" | "xlsx" | "pptx" | "txt" | "md" | "json" | "csv") {
            return Self::Document;
        }
        Self::Other
    }
}

#[derive(Debug, Clone)]
pub struct ParsedLinkCandidate {
    pub url: String,
    pub filename: String,
    pub kind: ParsedLinkKind,
    pub category: LinkCategory,
    pub size_bytes: Option<u64>,
    pub supports_ranges: bool,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub selected: bool,
    pub probed: bool,
    pub probe_error: Option<String>,
}

/// Extract and classify all unique HTTP/HTTPS URLs and `magnet:?` links from freeform text or HTML.
pub fn parse_links_from_text(input: &str, base_url: Option<&str>) -> Vec<ParsedLinkCandidate> {
    let base_parsed = base_url.and_then(|b| ParsedHttpUrl::parse(b).ok());
    let unescaped = input.replace("&amp;", "&");

    let mut raw_tokens = Vec::new();

    // 1. Extract quoted HTML href/src/data-url values if HTML markup is present
    for attr in ["href=", "src=", "data-url=", "data-href="] {
        let lower = unescaped.to_ascii_lowercase();
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(attr) {
            let val_start = search_from + rel + attr.len();
            let rest = &unescaped[val_start..];
            let trimmed = rest.trim_start();
            if let Some(quote) = trimmed.chars().next()
                && (quote == '"' || quote == '\'')
            {
                let inner = &trimmed[quote.len_utf8()..];
                if let Some(end_q) = inner.find(quote) {
                    let candidate = inner[..end_q].trim();
                    if !candidate.is_empty() {
                        raw_tokens.push(candidate.to_owned());
                    }
                    search_from = val_start + quote.len_utf8() + end_q + 1;
                    continue;
                }
            }
            search_from = val_start + 1;
        }
    }

    // 2. Extract bare URLs & magnet links from whitespace/delimiter-separated text (including Markdown)
    for token in unescaped.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']')
    }) {
        let cleaned = token
            .trim()
            .trim_end_matches([',', ';', '.']);
        if cleaned.len() >= 8 {
            let low = cleaned[..8.min(cleaned.len())].to_ascii_lowercase();
            if low.starts_with("https://")
                || low.starts_with("http://")
                || low.starts_with("magnet:?")
            {
                raw_tokens.push(cleaned.to_owned());
            }
        }
    }

    let mut seen = BTreeSet::new();
    let mut out = Vec::new();

    for tok in raw_tokens {
        if tok.starts_with('#')
            || tok.to_ascii_lowercase().starts_with("javascript:")
            || tok.to_ascii_lowercase().starts_with("mailto:")
            || tok.to_ascii_lowercase().starts_with("data:")
        {
            continue;
        }

        if tok.len() >= 8 && tok[..8].eq_ignore_ascii_case("magnet:?") {
            if let Ok(m) = MagnetUri::parse(&tok) {
                let canon = tok.clone();
                if seen.insert(format!("magnet:{}", m.info_hash.to_hex())) {
                    let filename = m
                        .display_name
                        .unwrap_or_else(|| format!("magnet_{}", &m.info_hash.to_hex()[..12]));
                    out.push(ParsedLinkCandidate {
                        url: canon,
                        filename,
                        kind: ParsedLinkKind::Magnet,
                        category: LinkCategory::Torrent,
                        size_bytes: None,
                        supports_ranges: false,
                        content_type: Some("application/x-magnet".into()),
                        etag: None,
                        selected: true,
                        probed: true,
                        probe_error: None,
                    });
                }
            }
            continue;
        }

        let resolved = if tok.len() >= 7
            && (tok[..7].eq_ignore_ascii_case("http://")
                || (tok.len() >= 8 && tok[..8].eq_ignore_ascii_case("https://")))
        {
            tok
        } else if let Some(ref base) = base_parsed {
            match base.resolve_redirect(&tok) {
                Ok(u) => u,
                Err(_) => continue,
            }
        } else {
            continue;
        };

        let Ok(parsed_u) = ParsedHttpUrl::parse(&resolved) else {
            continue;
        };
        if !seen.insert(resolved.clone()) {
            continue;
        }

        let guessed_name = filename_from_url_path(&parsed_u.path_and_query)
            .unwrap_or_else(|| sanitize_download_filename(&parsed_u.host));
        let filename = if guessed_name.is_empty() {
            "download.bin".to_owned()
        } else {
            guessed_name
        };

        let kind = if filename.to_ascii_lowercase().ends_with(".torrent") {
            ParsedLinkKind::TorrentUrl
        } else {
            ParsedLinkKind::DirectHttp
        };
        let category = LinkCategory::from_filename_or_kind(&filename, kind);
        let auto_select = base_url.is_none()
            || !matches!(category, LinkCategory::Other);

        out.push(ParsedLinkCandidate {
            url: resolved,
            filename,
            kind,
            category,
            size_bytes: None,
            supports_ranges: false,
            content_type: None,
            etag: None,
            selected: auto_select,
            probed: false,
            probe_error: None,
        });
    }

    out
}

/// Fetch an HTML webpage and extract all downloadable asset links & magnet URIs on it.
pub async fn scrape_webpage_links(
    page_url: &str,
    local_bind_ip: Option<IpAddr>,
) -> DlResult<Vec<ParsedLinkCandidate>> {
    let opts = HttpRequestOptions {
        method: "GET",
        local_bind_ip,
        connect_timeout: Duration::from_secs(12),
        ..Default::default()
    };
    let mut resp = send_http_request(page_url, &opts).await?;
    let ctype = resp
        .content_type
        .clone()
        .unwrap_or_default()
        .to_ascii_lowercase();

    // If the URL itself is already a direct binary file rather than an HTML page, return it directly!
    if !ctype.contains("text/html") && !ctype.contains("application/xhtml") && !ctype.is_empty() {
        let final_u = resp.final_url.clone();
        let filename = resp
            .suggested_filename
            .unwrap_or_else(|| "download.bin".into());
        let kind = if ctype.contains("bittorrent") || filename.to_ascii_lowercase().ends_with(".torrent") {
            ParsedLinkKind::TorrentUrl
        } else {
            ParsedLinkKind::DirectHttp
        };
        let category = LinkCategory::from_filename_or_kind(&filename, kind);
        return Ok(vec![ParsedLinkCandidate {
            url: final_u,
            filename,
            kind,
            category,
            size_bytes: resp.total_resource_size.or(resp.content_length),
            supports_ranges: resp.accepts_byte_ranges,
            content_type: resp.content_type,
            etag: resp.etag,
            selected: true,
            probed: true,
            probe_error: None,
        }]);
    }

    let body = resp.read_all_bounded(4 * 1024 * 1024).await?;
    let html = String::from_utf8_lossy(&body);
    Ok(parse_links_from_text(&html, Some(&resp.final_url)))
}

/// Probe a single candidate URL (`HEAD` first, falling back to `GET Range: bytes=0-0` if `HEAD` is rejected
/// or omits `Accept-Ranges`) to discover exact size, server filename, and multi-chunk capability.
pub async fn probe_single_candidate(
    mut cand: ParsedLinkCandidate,
    local_bind_ip: Option<IpAddr>,
) -> ParsedLinkCandidate {
    if cand.kind == ParsedLinkKind::Magnet {
        cand.probed = true;
        return cand;
    }

    let head_opts = HttpRequestOptions {
        method: "HEAD",
        local_bind_ip,
        connect_timeout: Duration::from_secs(8),
        ..Default::default()
    };

    let mut head_ok = send_http_request(&cand.url, &head_opts).await.ok();

    // Many CDNs/signed links disallow `HEAD` (403/405) or omit `Accept-Ranges` on `HEAD`;
    // verify with a 1-byte `Range: bytes=0-0` probe when needed!
    let needs_range_probe = match &head_ok {
        None => true,
        Some(r) => !r.accepts_byte_ranges || r.total_resource_size.is_none(),
    };

    if needs_range_probe {
        let range_opts = HttpRequestOptions {
            method: "GET",
            range: Some((0, Some(0))),
            local_bind_ip,
            connect_timeout: Duration::from_secs(8),
            ..Default::default()
        };
        match send_http_request(&cand.url, &range_opts).await {
            Ok(r) => head_ok = Some(r),
            Err(e) if head_ok.is_none() => {
                cand.probed = true;
                cand.probe_error = Some(e.to_string());
                return cand;
            }
            Err(_) => {}
        }
    }

    if let Some(resp) = head_ok {
        if let Some(name) = resp.suggested_filename
            && !name.is_empty()
        {
            cand.filename = name;
        }
        cand.size_bytes = resp.total_resource_size.or(resp.content_length);
        cand.supports_ranges = resp.accepts_byte_ranges;
        cand.etag = resp.etag;
        if let Some(ref ct) = resp.content_type
            && ct.to_ascii_lowercase().contains("bittorrent")
        {
            cand.kind = ParsedLinkKind::TorrentUrl;
        } else if cand.filename.to_ascii_lowercase().ends_with(".torrent") {
            cand.kind = ParsedLinkKind::TorrentUrl;
        }
        cand.content_type = resp.content_type;
        cand.category = LinkCategory::from_filename_or_kind(&cand.filename, cand.kind);
        cand.probed = true;
        cand.probe_error = None;
    }

    cand
}

/// Probe a batch of link candidates concurrently (bounded by `concurrency`).
pub async fn probe_links_parallel(
    candidates: Vec<ParsedLinkCandidate>,
    concurrency: usize,
    local_bind_ip: Option<IpAddr>,
) -> Vec<ParsedLinkCandidate> {
    let sem = Arc::new(Semaphore::new(concurrency.clamp(1, 16)));
    let mut handles = Vec::with_capacity(candidates.len());

    for cand in candidates {
        let sem_c = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await;
            probe_single_candidate(cand, local_bind_ip).await
        }));
    }

    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            out.push(res);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_mixed_http_html_and_magnet_links() {
        let sample = r#"
            Check out these mirrors:
            - Direct ISO: https://releases.example.org/files/os-24.04-amd64.iso
            - Archive: <a href="/downloads/zipcat-v1.5.0-portable.zip">Portable ZIP</a>
            - Magnet: <a href="magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&amp;dn=Test+Pack">Magnet</a>
        "#;
        let links = parse_links_from_text(sample, Some("https://releases.example.org/index.html"));
        assert_eq!(links.len(), 3);
        assert_eq!(links[0].category, LinkCategory::Archive);
        assert_eq!(links[0].url, "https://releases.example.org/downloads/zipcat-v1.5.0-portable.zip");
        assert_eq!(links[1].kind, ParsedLinkKind::Magnet);
        assert_eq!(links[2].category, LinkCategory::DiskOrVault);
    }
}
