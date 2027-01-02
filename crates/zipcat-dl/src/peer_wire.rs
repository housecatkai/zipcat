//! BitTorrent Peer Wire Protocol (BEP-3), Fast Extension (BEP-6), Extension Protocol (BEP-10),
//! Magnet Metadata Exchange (`ut_metadata`, BEP-9), and Peer Exchange (`ut_pex`, BEP-11).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::bencode::{BVal, decode_bencode, decode_bencode_prefix};
use crate::error::{DlError, DlResult};
use crate::metainfo::InfoHash;

pub const BLOCK_SIZE: u32 = 16 * 1024; // 16 KiB standard BitTorrent block
pub const EXT_LOCAL_UT_METADATA: u8 = 1;
pub const EXT_LOCAL_UT_PEX: u8 = 2;
const MAX_WIRE_FRAME: usize = 2 * 1024 * 1024;

/// Generate a fresh 20-byte Azureus-style ZipCat peer ID (`-ZC1500-<12 random alphanumeric>`).
pub fn generate_peer_id() -> [u8; 20] {
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut id = [0u8; 20];
    id[..8].copy_from_slice(b"-ZC1500-");
    let mut rng = rand::thread_rng();
    for slot in &mut id[8..] {
        *slot = CHARS[rng.gen_range(0..CHARS.len())];
    }
    id
}

/// Decode a human-readable BitTorrent client name from BEP-10 `v` string or 20-byte Azureus `peer_id`.
pub fn decode_peer_client(peer_id: &[u8; 20], ext_version: Option<&str>) -> String {
    if let Some(v) = ext_version {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return trimmed.chars().take(36).collect();
        }
    }
    if peer_id[0] == b'-' && peer_id[7] == b'-' {
        let code = &peer_id[1..3];
        let ver_raw = &peer_id[3..7];
        let client = match code {
            b"qB" => "qBittorrent",
            b"TR" => "Transmission",
            b"LT" | b"lt" => "libtorrent",
            b"DE" => "Deluge",
            b"UT" | b"UM" => "uTorrent",
            b"AZ" | b"BI" => "BiglyBT / Vuze",
            b"A2" => "aria2",
            b"BC" => "BitComet",
            b"BT" => "BitTorrent",
            b"RQ" => "rqbit",
            b"WW" => "WebTorrent",
            b"ZC" => "ZipCat",
            _ => "",
        };
        if !client.is_empty() {
            let maj = ver_raw[0] as char;
            let min = ver_raw[1] as char;
            let pat = ver_raw[2] as char;
            if maj.is_ascii_alphanumeric() && min.is_ascii_alphanumeric() {
                return format!("{client} {maj}.{min}.{pat}");
            }
            return client.to_owned();
        }
    }
    "BitTorrent Peer".to_owned()
}

/// Reserved handshake bytes advertising BEP-10 Extension Protocol (`reserved[5] |= 0x10`)
/// and BEP-6 Fast Extension (`reserved[7] |= 0x04`).
pub fn local_reserved_bytes() -> [u8; 8] {
    let mut r = [0u8; 8];
    r[5] = 0x10; // BEP-10 Extension Protocol
    r[7] = 0x04; // BEP-6 Fast Extension
    r
}

pub fn peer_supports_extensions(reserved: &[u8; 8]) -> bool {
    (reserved[5] & 0x10) != 0
}

pub fn peer_supports_fast(reserved: &[u8; 8]) -> bool {
    (reserved[7] & 0x04) != 0
}

/// Perform an outbound 68-byte BitTorrent handshake and validate the remote `info_hash`.
pub async fn handshake_outbound(
    stream: &mut TcpStream,
    info_hash: InfoHash,
    local_peer_id: &[u8; 20],
) -> DlResult<([u8; 20], [u8; 8])> {
    let hs = encode_handshake(info_hash, local_peer_id);
    tokio::time::timeout(Duration::from_secs(8), stream.write_all(&hs))
        .await
        .map_err(|_| DlError::Protocol("Peer handshake write timed out".into()))??;
    stream.flush().await?;

    let mut rx = [0u8; 68];
    tokio::time::timeout(Duration::from_secs(8), stream.read_exact(&mut rx))
        .await
        .map_err(|_| DlError::Protocol("Peer handshake read timed out".into()))??;

    if rx[0] != 19 || &rx[1..20] != b"BitTorrent protocol" {
        return Err(DlError::Protocol("Invalid BitTorrent handshake header".into()));
    }
    let mut reserved = [0u8; 8];
    reserved.copy_from_slice(&rx[20..28]);
    if rx[28..48] != info_hash.0 {
        return Err(DlError::Protocol("Peer info_hash mismatch".into()));
    }
    let mut remote_id = [0u8; 20];
    remote_id.copy_from_slice(&rx[48..68]);
    Ok((remote_id, reserved))
}

/// Reply with our 68-byte handshake on an already-accepted inbound peer connection.
pub async fn handshake_inbound_reply(
    stream: &mut TcpStream,
    info_hash: InfoHash,
    local_peer_id: &[u8; 20],
) -> DlResult<()> {
    let hs = encode_handshake(info_hash, local_peer_id);
    tokio::time::timeout(Duration::from_secs(6), stream.write_all(&hs))
        .await
        .map_err(|_| DlError::Protocol("Inbound handshake reply timed out".into()))??;
    stream.flush().await?;
    Ok(())
}

pub fn encode_handshake(info_hash: InfoHash, local_peer_id: &[u8; 20]) -> [u8; 68] {
    let mut buf = [0u8; 68];
    buf[0] = 19;
    buf[1..20].copy_from_slice(b"BitTorrent protocol");
    buf[20..28].copy_from_slice(&local_reserved_bytes());
    buf[28..48].copy_from_slice(&info_hash.0);
    buf[48..68].copy_from_slice(local_peer_id);
    buf
}

#[derive(Debug, Clone)]
pub enum PeerMessage {
    KeepAlive,
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    Have(u32),
    Bitfield(Vec<u8>),
    Request { index: u32, begin: u32, length: u32 },
    Piece { index: u32, begin: u32, block: Vec<u8> },
    Cancel { index: u32, begin: u32, length: u32 },
    Port(u16),
    HaveAll,
    HaveNone,
    RejectRequest { index: u32, begin: u32, length: u32 },
    AllowedFast(u32),
    Extended { ext_id: u8, payload: Vec<u8> },
    Unknown { id: u8, payload: Vec<u8> },
}

impl PeerMessage {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::KeepAlive => vec![0, 0, 0, 0],
            Self::Choke => vec![0, 0, 0, 1, 0],
            Self::Unchoke => vec![0, 0, 0, 1, 1],
            Self::Interested => vec![0, 0, 0, 1, 2],
            Self::NotInterested => vec![0, 0, 0, 1, 3],
            Self::Have(idx) => {
                let mut v = Vec::with_capacity(9);
                v.extend_from_slice(&5u32.to_be_bytes());
                v.push(4);
                v.extend_from_slice(&idx.to_be_bytes());
                v
            }
            Self::Bitfield(bf) => {
                let len = (1 + bf.len()) as u32;
                let mut v = Vec::with_capacity(4 + len as usize);
                v.extend_from_slice(&len.to_be_bytes());
                v.push(5);
                v.extend_from_slice(bf);
                v
            }
            Self::Request {
                index,
                begin,
                length,
            } => encode_triple(6, *index, *begin, *length),
            Self::Piece {
                index,
                begin,
                block,
            } => {
                let len = (9 + block.len()) as u32;
                let mut v = Vec::with_capacity(4 + len as usize);
                v.extend_from_slice(&len.to_be_bytes());
                v.push(7);
                v.extend_from_slice(&index.to_be_bytes());
                v.extend_from_slice(&begin.to_be_bytes());
                v.extend_from_slice(block);
                v
            }
            Self::Cancel {
                index,
                begin,
                length,
            } => encode_triple(8, *index, *begin, *length),
            Self::Port(p) => {
                let mut v = Vec::with_capacity(7);
                v.extend_from_slice(&3u32.to_be_bytes());
                v.push(9);
                v.extend_from_slice(&p.to_be_bytes());
                v
            }
            Self::HaveAll => vec![0, 0, 0, 1, 14],
            Self::HaveNone => vec![0, 0, 0, 1, 15],
            Self::RejectRequest {
                index,
                begin,
                length,
            } => encode_triple(16, *index, *begin, *length),
            Self::AllowedFast(idx) => {
                let mut v = Vec::with_capacity(9);
                v.extend_from_slice(&5u32.to_be_bytes());
                v.push(17);
                v.extend_from_slice(&idx.to_be_bytes());
                v
            }
            Self::Extended { ext_id, payload } => {
                let len = (2 + payload.len()) as u32;
                let mut v = Vec::with_capacity(4 + len as usize);
                v.extend_from_slice(&len.to_be_bytes());
                v.push(20);
                v.push(*ext_id);
                v.extend_from_slice(payload);
                v
            }
            Self::Unknown { id, payload } => {
                let len = (1 + payload.len()) as u32;
                let mut v = Vec::with_capacity(4 + len as usize);
                v.extend_from_slice(&len.to_be_bytes());
                v.push(*id);
                v.extend_from_slice(payload);
                v
            }
        }
    }
}

fn encode_triple(id: u8, a: u32, b: u32, c: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(17);
    v.extend_from_slice(&13u32.to_be_bytes());
    v.push(id);
    v.extend_from_slice(&a.to_be_bytes());
    v.extend_from_slice(&b.to_be_bytes());
    v.extend_from_slice(&c.to_be_bytes());
    v
}

/// Read one framed BitTorrent message from an async reader.
pub async fn read_peer_message<R: AsyncReadExt + Unpin>(reader: &mut R) -> DlResult<PeerMessage> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 {
        return Ok(PeerMessage::KeepAlive);
    }
    if frame_len > MAX_WIRE_FRAME {
        return Err(DlError::Protocol(format!(
            "Peer message frame ({frame_len} bytes) exceeds 2 MiB limit"
        )));
    }

    let mut body = vec![0u8; frame_len];
    reader.read_exact(&mut body).await?;
    let id = body[0];
    let p = &body[1..];

    match id {
        0 => Ok(PeerMessage::Choke),
        1 => Ok(PeerMessage::Unchoke),
        2 => Ok(PeerMessage::Interested),
        3 => Ok(PeerMessage::NotInterested),
        4 if p.len() == 4 => Ok(PeerMessage::Have(u32::from_be_bytes([
            p[0], p[1], p[2], p[3],
        ]))),
        5 => Ok(PeerMessage::Bitfield(p.to_vec())),
        6 if p.len() == 12 => Ok(PeerMessage::Request {
            index: u32::from_be_bytes([p[0], p[1], p[2], p[3]]),
            begin: u32::from_be_bytes([p[4], p[5], p[6], p[7]]),
            length: u32::from_be_bytes([p[8], p[9], p[10], p[11]]),
        }),
        7 if p.len() >= 8 => Ok(PeerMessage::Piece {
            index: u32::from_be_bytes([p[0], p[1], p[2], p[3]]),
            begin: u32::from_be_bytes([p[4], p[5], p[6], p[7]]),
            block: p[8..].to_vec(),
        }),
        8 if p.len() == 12 => Ok(PeerMessage::Cancel {
            index: u32::from_be_bytes([p[0], p[1], p[2], p[3]]),
            begin: u32::from_be_bytes([p[4], p[5], p[6], p[7]]),
            length: u32::from_be_bytes([p[8], p[9], p[10], p[11]]),
        }),
        9 if p.len() == 2 => Ok(PeerMessage::Port(u16::from_be_bytes([p[0], p[1]]))),
        14 => Ok(PeerMessage::HaveAll),
        15 => Ok(PeerMessage::HaveNone),
        16 if p.len() == 12 => Ok(PeerMessage::RejectRequest {
            index: u32::from_be_bytes([p[0], p[1], p[2], p[3]]),
            begin: u32::from_be_bytes([p[4], p[5], p[6], p[7]]),
            length: u32::from_be_bytes([p[8], p[9], p[10], p[11]]),
        }),
        17 if p.len() == 4 => Ok(PeerMessage::AllowedFast(u32::from_be_bytes([
            p[0], p[1], p[2], p[3],
        ]))),
        20 if !p.is_empty() => Ok(PeerMessage::Extended {
            ext_id: p[0],
            payload: p[1..].to_vec(),
        }),
        other => Ok(PeerMessage::Unknown {
            id: other,
            payload: p.to_vec(),
        }),
    }
}

pub async fn write_peer_message<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    msg: &PeerMessage,
) -> DlResult<()> {
    let encoded = msg.encode();
    writer.write_all(&encoded).await?;
    Ok(())
}

/// Parsed BEP-10 Extended Handshake (`ext_id = 0`).
#[derive(Debug, Clone, Default)]
pub struct PeerExtensionHandshake {
    pub ut_metadata_id: Option<u8>,
    pub ut_pex_id: Option<u8>,
    pub metadata_size: Option<usize>,
    pub client_version: Option<String>,
    pub reqq: usize,
}

impl PeerExtensionHandshake {
    pub fn parse(payload: &[u8]) -> DlResult<Self> {
        let d = decode_bencode(payload)?;
        let mut out = Self {
            reqq: 64,
            ..Default::default()
        };
        if let Some(m) = d.dict_get(b"m").and_then(BVal::as_dict) {
            if let Some(id) = m
                .get(b"ut_metadata".as_slice())
                .and_then(BVal::as_u64)
                .and_then(|v| u8::try_from(v).ok())
                .filter(|&v| v > 0)
            {
                out.ut_metadata_id = Some(id);
            }
            if let Some(id) = m
                .get(b"ut_pex".as_slice())
                .and_then(BVal::as_u64)
                .and_then(|v| u8::try_from(v).ok())
                .filter(|&v| v > 0)
            {
                out.ut_pex_id = Some(id);
            }
        }
        if let Some(sz) = d.dict_get(b"metadata_size").and_then(BVal::as_u64)
            && sz > 0
            && sz <= 16 * 1024 * 1024
        {
            out.metadata_size = Some(sz as usize);
        }
        out.client_version = d.dict_get(b"v").and_then(BVal::as_str);
        if let Some(rq) = d.dict_get(b"reqq").and_then(BVal::as_u64) {
            out.reqq = (rq as usize).clamp(8, 256);
        }
        Ok(out)
    }
}

/// Build our local BEP-10 Extended Handshake (`ext_id = 0`).
pub fn build_local_ext_handshake(
    listen_port: u16,
    metadata_size: Option<usize>,
    enable_pex: bool,
) -> PeerMessage {
    let mut m = BTreeMap::new();
    m.insert(
        b"ut_metadata".to_vec(),
        BVal::Int(i64::from(EXT_LOCAL_UT_METADATA)),
    );
    if enable_pex {
        m.insert(b"ut_pex".to_vec(), BVal::Int(i64::from(EXT_LOCAL_UT_PEX)));
    }

    let mut d = BTreeMap::new();
    d.insert(b"m".to_vec(), BVal::Dict(m));
    if listen_port > 0 {
        d.insert(b"p".to_vec(), BVal::Int(i64::from(listen_port)));
    }
    d.insert(b"reqq".to_vec(), BVal::Int(128));
    d.insert(
        b"v".to_vec(),
        BVal::Bytes(format!("ZipCat {}", env!("CARGO_PKG_VERSION")).into_bytes()),
    );
    if let Some(sz) = metadata_size {
        d.insert(b"metadata_size".to_vec(), BVal::Int(sz as i64));
    }

    PeerMessage::Extended {
        ext_id: 0,
        payload: BVal::Dict(d).encode(),
    }
}

/// Build a BEP-9 `ut_metadata` piece request (`msg_type = 0`).
pub fn build_ut_metadata_request(remote_ut_metadata_id: u8, piece: usize) -> PeerMessage {
    let mut d = BTreeMap::new();
    d.insert(b"msg_type".to_vec(), BVal::Int(0));
    d.insert(b"piece".to_vec(), BVal::Int(piece as i64));
    PeerMessage::Extended {
        ext_id: remote_ut_metadata_id,
        payload: BVal::Dict(d).encode(),
    }
}

/// Build a BEP-9 `ut_metadata` data response (`msg_type = 1`) or reject (`msg_type = 2`).
pub fn build_ut_metadata_response(
    remote_ut_metadata_id: u8,
    piece: usize,
    raw_info: Option<&[u8]>,
) -> PeerMessage {
    if let Some(info) = raw_info {
        let start = piece.saturating_mul(16 * 1024);
        if start < info.len() {
            let end = (start + 16 * 1024).min(info.len());
            let mut d = BTreeMap::new();
            d.insert(b"msg_type".to_vec(), BVal::Int(1));
            d.insert(b"piece".to_vec(), BVal::Int(piece as i64));
            d.insert(b"total_size".to_vec(), BVal::Int(info.len() as i64));
            let mut payload = BVal::Dict(d).encode();
            payload.extend_from_slice(&info[start..end]);
            return PeerMessage::Extended {
                ext_id: remote_ut_metadata_id,
                payload,
            };
        }
    }

    let mut d = BTreeMap::new();
    d.insert(b"msg_type".to_vec(), BVal::Int(2));
    d.insert(b"piece".to_vec(), BVal::Int(piece as i64));
    PeerMessage::Extended {
        ext_id: remote_ut_metadata_id,
        payload: BVal::Dict(d).encode(),
    }
}

/// Decoded BEP-9 `ut_metadata` message.
pub enum UtMetadataPacket {
    Request { piece: usize },
    Data {
        piece: usize,
        total_size: usize,
        chunk: Vec<u8>,
    },
    Reject { piece: usize },
}

pub fn parse_ut_metadata_packet(payload: &[u8]) -> DlResult<UtMetadataPacket> {
    let (hdr, consumed) = decode_bencode_prefix(payload)?;
    let msg_type = hdr
        .dict_get(b"msg_type")
        .and_then(BVal::as_int)
        .ok_or_else(|| DlError::Protocol("Missing msg_type in ut_metadata".into()))?;
    let piece = hdr
        .dict_get(b"piece")
        .and_then(BVal::as_u64)
        .ok_or_else(|| DlError::Protocol("Missing piece in ut_metadata".into()))?
        as usize;

    match msg_type {
        0 => Ok(UtMetadataPacket::Request { piece }),
        1 => {
            let chunk = payload[consumed..].to_vec();
            let total_size = hdr
                .dict_get(b"total_size")
                .and_then(BVal::as_u64)
                .map(|n| n as usize)
                .unwrap_or(chunk.len());
            Ok(UtMetadataPacket::Data {
                piece,
                total_size,
                chunk,
            })
        }
        _ => Ok(UtMetadataPacket::Reject { piece }),
    }
}

/// Parse newly added peers from a BEP-11 `ut_pex` payload (`added` IPv4 & `added6` IPv6).
pub fn parse_ut_pex_added(payload: &[u8]) -> Vec<SocketAddr> {
    let Ok(d) = decode_bencode(payload) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(added) = d.dict_get(b"added").and_then(BVal::as_bytes) {
        for c in added.as_chunks::<6>().0 {
            let ip = Ipv4Addr::new(c[0], c[1], c[2], c[3]);
            let port = u16::from_be_bytes([c[4], c[5]]);
            if !ip.is_unspecified() && port != 0 {
                out.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
            }
        }
    }
    if let Some(added6) = d.dict_get(b"added6").and_then(BVal::as_bytes) {
        for c in added6.as_chunks::<18>().0 {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&c[..16]);
            let ip = Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([c[16], c[17]]);
            if !ip.is_unspecified() && port != 0 {
                out.push(SocketAddr::new(IpAddr::V6(ip), port));
            }
        }
    }
    out
}

/// Bitfield helpers (`MSB` of byte `0` = piece `0`).
pub fn bitfield_has(bf: &[u8], piece: usize) -> bool {
    let byte_idx = piece / 8;
    let bit = 7 - (piece % 8);
    bf.get(byte_idx).is_some_and(|b| (b & (1 << bit)) != 0)
}

pub fn bitfield_set(bf: &mut [u8], piece: usize) {
    let byte_idx = piece / 8;
    let bit = 7 - (piece % 8);
    if let Some(slot) = bf.get_mut(byte_idx) {
        *slot |= 1 << bit;
    }
}

pub fn pack_bitfield(done: &[bool]) -> Vec<u8> {
    let mut bf = vec![0u8; done.len().div_ceil(8)];
    for (idx, &has) in done.iter().enumerate() {
        if has {
            bitfield_set(&mut bf, idx);
        }
    }
    bf
}
