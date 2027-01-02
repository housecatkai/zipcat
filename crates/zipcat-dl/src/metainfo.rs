//! BitTorrent `.torrent` metainfo parser, 20-byte SHA-1 `InfoHash` (Hex + RFC 4648 Base32),
//! `magnet:?xt=urn:btih:...` URI parser/builder, and piece-to-file byte span mapper.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

use sha1::{Digest, Sha1};

use crate::bencode::{BVal, decode_bencode, decode_bencode_with_spans};
use crate::error::{DlError, DlResult};
use crate::http_client::{percent_decode_lossy, sanitize_download_filename};

/// 20-byte BitTorrent v1 SHA-1 info-hash.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InfoHash(pub [u8; 20]);

impl fmt::Debug for InfoHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InfoHash({})", self.to_hex())
    }
}

impl fmt::Display for InfoHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl InfoHash {
    pub fn from_raw_info(raw_info: &[u8]) -> Self {
        let digest = Sha1::digest(raw_info);
        let mut arr = [0u8; 20];
        arr.copy_from_slice(&digest);
        Self(arr)
    }

    /// Parse either a 40-character hexadecimal string or a 32-character RFC 4648 Base32 `btih` hash.
    pub fn parse_hex_or_base32(raw: &str) -> DlResult<Self> {
        let s = raw.trim();
        if s.len() == 40 {
            let mut out = [0u8; 20];
            for (i, pair) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                let hi = hex_nibble(pair[0]).ok_or_else(|| {
                    DlError::Metainfo(format!("Invalid hex character in info-hash '{s}'"))
                })?;
                let lo = hex_nibble(pair[1]).ok_or_else(|| {
                    DlError::Metainfo(format!("Invalid hex character in info-hash '{s}'"))
                })?;
                out[i] = (hi << 4) | lo;
            }
            return Ok(Self(out));
        }

        let trimmed_b32 = s.trim_end_matches('=');
        if trimmed_b32.len() == 32 {
            let mut bits: u64 = 0;
            let mut bit_count: u32 = 0;
            let mut out = Vec::with_capacity(20);
            for ch in trimmed_b32.bytes() {
                let val = match ch {
                    b'A'..=b'Z' => ch - b'A',
                    b'a'..=b'z' => ch - b'a',
                    b'2'..=b'7' => ch - b'2' + 26,
                    _ => {
                        return Err(DlError::Metainfo(format!(
                            "Invalid Base32 character in magnet info-hash '{s}'"
                        )))
                    }
                };
                bits = (bits << 5) | (val as u64);
                bit_count += 5;
                if bit_count >= 8 {
                    bit_count -= 8;
                    out.push(((bits >> bit_count) & 0xff) as u8);
                }
            }
            if out.len() == 20 {
                let mut arr = [0u8; 20];
                arr.copy_from_slice(&out);
                return Ok(Self(arr));
            }
        }

        Err(DlError::Metainfo(format!(
            "Expected 40-char hex or 32-char Base32 BitTorrent v1 info-hash, got '{}'",
            s
        )))
    }

    pub fn to_hex(self) -> String {
        use fmt::Write as _;
        let mut s = String::with_capacity(40);
        for b in self.0 {
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    pub fn to_base32(self) -> String {
        const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::with_capacity(32);
        let mut bits: u64 = 0;
        let mut bit_count: u32 = 0;
        for b in self.0 {
            bits = (bits << 8) | u64::from(b);
            bit_count += 8;
            while bit_count >= 5 {
                bit_count -= 5;
                out.push(ALPHABET[((bits >> bit_count) & 0x1f) as usize] as char);
            }
        }
        out
    }

    /// Percent-encode raw 20 bytes for HTTP tracker query strings (`?info_hash=%xx...`).
    pub fn url_encoded(self) -> String {
        use fmt::Write as _;
        let mut out = String::with_capacity(60);
        for b in self.0 {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
        out
    }

    /// Kademlia XOR distance between two 160-bit node / info-hash IDs.
    pub fn xor_distance(self, other: [u8; 20]) -> [u8; 20] {
        let mut d = [0u8; 20];
        for i in 0..20 {
            d[i] = self.0[i] ^ other[i];
        }
        d
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Per-file download priority matching qBittorrent's file priority levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, serde::Serialize, serde::Deserialize)]
pub enum FilePriority {
    Skip,
    #[default]
    Normal,
    High,
    Maximum,
}

impl FilePriority {
    pub fn label(self) -> &'static str {
        match self {
            Self::Skip => "Do Not Download",
            Self::Normal => "Normal",
            Self::High => "High",
            Self::Maximum => "Maximum",
        }
    }

    pub fn is_wanted(self) -> bool {
        !matches!(self, Self::Skip)
    }
}

/// One file inside a single-file or multi-file BitTorrent swarm.
#[derive(Debug, Clone)]
pub struct TorrentFileEntry {
    pub index: usize,
    pub rel_path: PathBuf,
    pub display_path: String,
    pub length: u64,
    pub offset: u64,
    pub is_padding: bool,
}

/// Byte span mapping a slice of a BitTorrent piece onto a target file on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileByteSlice {
    pub file_index: usize,
    pub file_offset: u64,
    pub piece_offset: usize,
    pub len: usize,
}

/// Parsed `info` dictionary of a `.torrent` file or BEP-9 `ut_metadata` payload.
#[derive(Debug, Clone)]
pub struct TorrentInfo {
    pub name: String,
    pub piece_length: u64,
    pub pieces: Vec<[u8; 20]>,
    pub files: Vec<TorrentFileEntry>,
    pub total_length: u64,
    pub is_multi_file: bool,
    pub private: bool,
    pub raw_info_bytes: Vec<u8>,
    pub info_hash: InfoHash,
}

impl TorrentInfo {
    pub fn parse_from_raw_info(raw_info: Vec<u8>) -> DlResult<Self> {
        let info_val = decode_bencode(&raw_info)?;
        Self::from_bval_and_raw(&info_val, raw_info)
    }

    pub fn from_bval_and_raw(info_val: &BVal, raw_info: Vec<u8>) -> DlResult<Self> {
        let raw_name = info_val
            .dict_get(b"name.utf-8")
            .or_else(|| info_val.dict_get(b"name"))
            .and_then(BVal::as_str)
            .unwrap_or_else(|| "torrent_download".to_owned());
        let name = {
            let clean = sanitize_download_filename(&raw_name);
            if clean.is_empty() {
                "torrent_download".to_owned()
            } else {
                clean
            }
        };

        let piece_length = info_val
            .dict_get(b"piece length")
            .and_then(BVal::as_u64)
            .filter(|&n| n >= 1024)
            .ok_or_else(|| DlError::Metainfo("Invalid or missing 'piece length'".into()))?;

        let raw_pieces = info_val
            .dict_get(b"pieces")
            .and_then(BVal::as_bytes)
            .ok_or_else(|| DlError::Metainfo("Missing 'pieces' SHA-1 table".into()))?;
        if !raw_pieces.len().is_multiple_of(20) || raw_pieces.is_empty() {
            return Err(DlError::Metainfo(
                "'pieces' byte string must be a non-empty multiple of 20 bytes".into(),
            ));
        }

        let pieces: Vec<[u8; 20]> = raw_pieces
            .as_chunks::<20>()
            .0
            .to_vec();

        let private = info_val
            .dict_get(b"private")
            .and_then(BVal::as_int)
            .unwrap_or(0)
            == 1;

        let mut files = Vec::new();
        let mut offset = 0u64;
        let is_multi_file;

        if let Some(file_list) = info_val.dict_get(b"files").and_then(BVal::as_list) {
            is_multi_file = true;
            for (idx, fdict) in file_list.iter().enumerate() {
                let len = fdict
                    .dict_get(b"length")
                    .and_then(BVal::as_u64)
                    .ok_or_else(|| DlError::Metainfo("Missing file 'length' in torrent".into()))?;
                let path_elems = fdict
                    .dict_get(b"path.utf-8")
                    .or_else(|| fdict.dict_get(b"path"))
                    .and_then(BVal::as_list)
                    .ok_or_else(|| DlError::Metainfo("Missing file 'path' list in torrent".into()))?;

                let attr = fdict
                    .dict_get(b"attr")
                    .and_then(BVal::as_str)
                    .unwrap_or_default();
                let mut rel = PathBuf::from(&name);
                let mut disp_parts = Vec::with_capacity(path_elems.len() + 1);
                disp_parts.push(name.clone());

                for seg_val in path_elems {
                    if let Some(raw_seg) = seg_val.as_str() {
                        let clean_seg = sanitize_download_filename(&raw_seg);
                        if !clean_seg.is_empty() {
                            rel.push(&clean_seg);
                            disp_parts.push(clean_seg);
                        }
                    }
                }
                if disp_parts.len() == 1 {
                    let fallback = format!("file_{idx}");
                    rel.push(&fallback);
                    disp_parts.push(fallback);
                }
                let display_path = disp_parts.join("/");
                let is_padding = attr.contains('p') || display_path.contains("/.pad/");

                files.push(TorrentFileEntry {
                    index: idx,
                    rel_path: rel,
                    display_path,
                    length: len,
                    offset,
                    is_padding,
                });
                offset = offset.saturating_add(len);
            }
        } else {
            is_multi_file = false;
            let len = info_val
                .dict_get(b"length")
                .and_then(BVal::as_u64)
                .ok_or_else(|| DlError::Metainfo("Missing 'length' in single-file torrent".into()))?;
            files.push(TorrentFileEntry {
                index: 0,
                rel_path: PathBuf::from(&name),
                display_path: name.clone(),
                length: len,
                offset: 0,
                is_padding: false,
            });
            offset = len;
        }

        let expected_pieces = if offset == 0 {
            1
        } else {
            offset.div_ceil(piece_length) as usize
        };
        if pieces.len() != expected_pieces {
            return Err(DlError::Metainfo(format!(
                "Piece count mismatch: info table has {}, total size {} requires {}",
                pieces.len(),
                offset,
                expected_pieces
            )));
        }

        let info_hash = InfoHash::from_raw_info(&raw_info);
        Ok(Self {
            name,
            piece_length,
            pieces,
            files,
            total_length: offset,
            is_multi_file,
            private,
            raw_info_bytes: raw_info,
            info_hash,
        })
    }

    pub fn num_pieces(&self) -> usize {
        self.pieces.len()
    }

    /// Exact byte length of piece `piece_index` (handling the shorter final piece).
    pub fn piece_size(&self, piece_index: usize) -> usize {
        if piece_index >= self.pieces.len() || self.total_length == 0 {
            return 0;
        }
        let start = (piece_index as u64).saturating_mul(self.piece_length);
        let rem = self.total_length.saturating_sub(start);
        rem.min(self.piece_length) as usize
    }

    /// Verify a downloaded piece buffer against its expected 20-byte SHA-1 digest.
    pub fn verify_piece(&self, piece_index: usize, data: &[u8]) -> bool {
        if piece_index >= self.pieces.len() || data.len() != self.piece_size(piece_index) {
            return false;
        }
        let digest = Sha1::digest(data);
        digest.as_slice() == self.pieces[piece_index]
    }

    /// Map piece `piece_index` onto the exact sequence of `(file_index, file_offset, piece_offset, len)` slices.
    pub fn map_piece_slices(&self, piece_index: usize) -> Vec<FileByteSlice> {
        let p_len = self.piece_size(piece_index);
        if p_len == 0 {
            return Vec::new();
        }
        let piece_start = (piece_index as u64) * self.piece_length;
        let piece_end = piece_start + p_len as u64;

        // Binary search first potentially overlapping file
        let first_idx = self
            .files
            .partition_point(|f| f.offset.saturating_add(f.length) <= piece_start);

        let mut slices = Vec::new();
        for f in &self.files[first_idx..] {
            if f.offset >= piece_end {
                break;
            }
            if f.length == 0 {
                continue;
            }
            let f_end = f.offset + f.length;
            let overlap_start = piece_start.max(f.offset);
            let overlap_end = piece_end.min(f_end);
            if overlap_end > overlap_start {
                slices.push(FileByteSlice {
                    file_index: f.index,
                    file_offset: overlap_start - f.offset,
                    piece_offset: (overlap_start - piece_start) as usize,
                    len: (overlap_end - overlap_start) as usize,
                });
            }
        }
        slices
    }

    /// Compute effective priority of piece `piece_index` given per-file `FilePriority` settings.
    pub fn piece_priority(&self, piece_index: usize, file_priorities: &[FilePriority]) -> FilePriority {
        let mut best = FilePriority::Skip;
        for slice in self.map_piece_slices(piece_index) {
            if self.files[slice.file_index].is_padding {
                continue;
            }
            let prio = file_priorities
                .get(slice.file_index)
                .copied()
                .unwrap_or(FilePriority::Normal);
            if prio > best {
                best = prio;
            }
        }
        best
    }
}

/// Complete parsed `.torrent` file (including multi-tier BEP-12 trackers and BEP-19 webseeds).
#[derive(Debug, Clone)]
pub struct TorrentMetainfo {
    pub info: TorrentInfo,
    pub announce_tiers: Vec<Vec<String>>,
    pub webseeds: Vec<String>,
    pub comment: Option<String>,
    pub created_by: Option<String>,
    pub creation_date: Option<i64>,
}

impl TorrentMetainfo {
    pub fn parse_bytes(torrent_bytes: &[u8]) -> DlResult<Self> {
        let decoded = decode_bencode_with_spans(torrent_bytes)?;
        let root = &decoded.value;
        let info_val = root
            .dict_get(b"info")
            .ok_or_else(|| DlError::Metainfo("Missing 'info' dictionary in .torrent file".into()))?;
        let raw_info = if let Some((s, e)) = decoded.top_info_span {
            torrent_bytes[s..e].to_vec()
        } else {
            info_val.encode()
        };
        let info = TorrentInfo::from_bval_and_raw(info_val, raw_info)?;

        let mut seen_trackers = BTreeSet::new();
        let mut announce_tiers: Vec<Vec<String>> = Vec::new();

        if let Some(tiers) = root.dict_get(b"announce-list").and_then(BVal::as_list) {
            for tier_val in tiers {
                if let Some(list) = tier_val.as_list() {
                    let mut tier = Vec::new();
                    for item in list {
                        if let Some(u) = item.as_str() {
                            let tr = u.trim().to_owned();
                            if !tr.is_empty() && seen_trackers.insert(tr.clone()) {
                                tier.push(tr);
                            }
                        }
                    }
                    if !tier.is_empty() {
                        announce_tiers.push(tier);
                    }
                }
            }
        }

        if let Some(primary) = root.dict_get(b"announce").and_then(BVal::as_str) {
            let tr = primary.trim().to_owned();
            if !tr.is_empty() && seen_trackers.insert(tr.clone()) {
                announce_tiers.insert(0, vec![tr]);
            }
        }

        let mut webseeds = Vec::new();
        if let Some(ul) = root.dict_get(b"url-list") {
            if let Some(single) = ul.as_str() {
                let u = single.trim();
                if u.starts_with("http://") || u.starts_with("https://") {
                    webseeds.push(u.to_owned());
                }
            } else if let Some(list) = ul.as_list() {
                for item in list {
                    if let Some(s) = item.as_str() {
                        let u = s.trim();
                        if u.starts_with("http://") || u.starts_with("https://") {
                            webseeds.push(u.to_owned());
                        }
                    }
                }
            }
        }

        Ok(Self {
            info,
            announce_tiers,
            webseeds,
            comment: root.dict_get(b"comment").and_then(BVal::as_str),
            created_by: root.dict_get(b"created by").and_then(BVal::as_str),
            creation_date: root.dict_get(b"creation date").and_then(BVal::as_int),
        })
    }

    pub fn to_magnet_uri(&self) -> String {
        MagnetUri {
            info_hash: self.info.info_hash,
            display_name: Some(self.info.name.clone()),
            trackers: self.announce_tiers.iter().flatten().cloned().collect(),
            webseeds: self.webseeds.clone(),
            select_only: None,
        }
        .to_uri_string()
    }
}

/// Parsed `magnet:?xt=urn:btih:...` URI (supporting `dn`, `tr`, `ws`, and BEP-53 `so` file indices).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MagnetUri {
    pub info_hash: InfoHash,
    pub display_name: Option<String>,
    pub trackers: Vec<String>,
    pub webseeds: Vec<String>,
    pub select_only: Option<BTreeSet<usize>>,
}

impl MagnetUri {
    pub fn parse(uri: &str) -> DlResult<Self> {
        let trimmed = uri.trim();
        let query = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("magnet:?") {
            &trimmed[8..]
        } else {
            return Err(DlError::Metainfo(
                "Magnet link must start with 'magnet:?'".into(),
            ));
        };

        // Unescape `&amp;` in case the user copied raw HTML source
        let normalized = query.replace("&amp;", "&");

        let mut info_hash: Option<InfoHash> = None;
        let mut display_name: Option<String> = None;
        let mut trackers = Vec::new();
        let mut seen_tr = BTreeSet::new();
        let mut webseeds = Vec::new();
        let mut select_only: Option<BTreeSet<usize>> = None;

        for pair in normalized.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let key = raw_k.to_ascii_lowercase();
            let val_plus = raw_v.replace('+', " ");
            let val = percent_decode_lossy(&val_plus);

            if key == "xt" || key.starts_with("xt.") {
                let lower_v = val.to_ascii_lowercase();
                if let Some(btih) = lower_v.strip_prefix("urn:btih:") {
                    info_hash = Some(InfoHash::parse_hex_or_base32(btih)?);
                }
            } else if key == "dn" {
                let clean = sanitize_download_filename(&val);
                if !clean.is_empty() {
                    display_name = Some(clean);
                }
            } else if key == "tr" || key.starts_with("tr.") {
                let tr = percent_decode_lossy(raw_v).trim().to_owned();
                if !tr.is_empty() && seen_tr.insert(tr.clone()) {
                    trackers.push(tr);
                }
            } else if key == "ws" || key.starts_with("ws.") {
                let ws = percent_decode_lossy(raw_v).trim().to_owned();
                if ws.starts_with("http://") || ws.starts_with("https://") {
                    webseeds.push(ws);
                }
            } else if key == "so" {
                let set = select_only.get_or_insert_with(BTreeSet::new);
                for tok in val.split(',') {
                    if let Some((a, b)) = tok.split_once('-') {
                        if let (Ok(lo), Ok(hi)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>())
                        {
                            for idx in lo..=hi.min(lo.saturating_add(10_000)) {
                                set.insert(idx);
                            }
                        }
                    } else if let Ok(idx) = tok.trim().parse::<usize>() {
                        set.insert(idx);
                    }
                }
            }
        }

        let ih = info_hash.ok_or_else(|| {
            DlError::Metainfo("Magnet link is missing 'xt=urn:btih:<hash>'".into())
        })?;

        Ok(Self {
            info_hash: ih,
            display_name,
            trackers,
            webseeds,
            select_only,
        })
    }

    pub fn to_uri_string(&self) -> String {
        let mut s = format!("magnet:?xt=urn:btih:{}", self.info_hash.to_hex());
        if let Some(ref dn) = self.display_name {
            s.push_str("&dn=");
            s.push_str(&percent_encode_component(dn));
        }
        for tr in &self.trackers {
            s.push_str("&tr=");
            s.push_str(&percent_encode_component(tr));
        }
        for ws in &self.webseeds {
            s.push_str("&ws=");
            s.push_str(&percent_encode_component(ws));
        }
        s
    }
}

fn percent_encode_component(s: &str) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_and_base32_magnet_links() {
        // 20 bytes: 0123456789abcdef0123456789abcdef01234567
        // RFC 4648 Base32 of those exact 20 bytes: AERA2Z4JVPX66AJDI5T2TK6P54A==== (32 chars: AERA2Z4JVPX66AJDI5T2TK6P54ASGRLH)
        let hex = "0123456789abcdef0123456789abcdef01234567";
        let m1 = MagnetUri::parse(&format!(
            "magnet:?xt=urn:btih:{hex}&dn=Debian+12.8+AMD64.iso&tr=udp%3A%2F%2Ftracker.opentrackr.org%3A1337%2Fannounce&so=0,2-4"
        ))
        .expect("hex magnet valid");
        assert_eq!(m1.info_hash.to_hex(), hex);
        assert_eq!(m1.display_name.as_deref(), Some("Debian 12.8 AMD64.iso"));
        assert_eq!(m1.trackers, vec!["udp://tracker.opentrackr.org:1337/announce"]);
        assert_eq!(
            m1.select_only,
            Some(BTreeSet::from([0, 2, 3, 4]))
        );

        let b32 = m1.info_hash.to_base32();
        assert_eq!(b32.len(), 32);
        let m2 = MagnetUri::parse(&format!("magnet:?xt=urn:btih:{b32}")).expect("base32 magnet valid");
        assert_eq!(m2.info_hash, m1.info_hash);
    }
}
