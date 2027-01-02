//! BitTorrent Tracker Clients:
//! - HTTP / HTTPS (`rustls`) Tracker Announce (BEP-3 / BEP-23 Compact Peers / IPv6 `peers6`)
//! - UDP Tracker Protocol (BEP-15)
//! - Local Service Discovery / LSD Multicast (`239.192.152.143:6771`, BEP-14).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use rand::Rng;
use tokio::net::UdpSocket;

use crate::bencode::{BVal, decode_bencode};
use crate::error::{DlError, DlResult};
use crate::http_client::{HttpRequestOptions, send_http_request};
use crate::metainfo::InfoHash;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackerEvent {
    None,
    Started,
    Completed,
    Stopped,
}

impl TrackerEvent {
    fn http_param(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Started => Some("started"),
            Self::Completed => Some("completed"),
            Self::Stopped => Some("stopped"),
        }
    }

    fn udp_code(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Completed => 1,
            Self::Started => 2,
            Self::Stopped => 3,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TrackerAnnounceParams {
    pub info_hash: InfoHash,
    pub peer_id: [u8; 20],
    pub listen_port: u16,
    pub uploaded: u64,
    pub downloaded: u64,
    pub left: u64,
    pub event: TrackerEvent,
    pub local_bind_ip: Option<IpAddr>,
}

#[derive(Debug, Clone)]
pub struct TrackerAnnounceResponse {
    pub interval_secs: u64,
    pub seeders: Option<u32>,
    pub leechers: Option<u32>,
    pub peers: Vec<SocketAddr>,
}

/// Snapshot of a single tracker's status for the qBittorrent-style **Trackers** inspector tab.
#[derive(Debug, Clone)]
pub struct TrackerStatusSnapshot {
    pub tier: usize,
    pub url: String,
    pub status: String,
    pub seeds: u32,
    pub peers: u32,
    pub next_announce_secs: u64,
    pub message: String,
}

/// Perform a single tracker announce (`http://`, `https://`, or `udp://`).
pub async fn announce_tracker(
    tracker_url: &str,
    params: &TrackerAnnounceParams,
) -> DlResult<TrackerAnnounceResponse> {
    let trimmed = tracker_url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        announce_http_tracker(trimmed, params).await
    } else if lower.starts_with("udp://") {
        announce_udp_tracker(trimmed, params).await
    } else {
        Err(DlError::InvalidUrl(format!(
            "Unsupported tracker scheme in '{trimmed}'"
        )))
    }
}

async fn announce_http_tracker(
    tracker_url: &str,
    params: &TrackerAnnounceParams,
) -> DlResult<TrackerAnnounceResponse> {
    let sep = if tracker_url.contains('?') { '&' } else { '?' };
    let peer_id_enc = percent_encode_20(&params.peer_id);
    let mut full_url = format!(
        "{tracker_url}{sep}info_hash={}&peer_id={peer_id_enc}&port={}&uploaded={}&downloaded={}&left={}&compact=1&numwant=80",
        params.info_hash.url_encoded(),
        params.listen_port,
        params.uploaded,
        params.downloaded,
        params.left
    );
    if let Some(ev) = params.event.http_param() {
        full_url.push_str("&event=");
        full_url.push_str(ev);
    }

    let opts = HttpRequestOptions {
        method: "GET",
        local_bind_ip: params.local_bind_ip,
        connect_timeout: Duration::from_secs(10),
        ..Default::default()
    };
    let mut resp = send_http_request(&full_url, &opts).await?;
    let body = resp.read_all_bounded(2 * 1024 * 1024).await?;
    let val = decode_bencode(&body)?;

    if let Some(fail) = val.dict_get(b"failure reason").and_then(BVal::as_str) {
        return Err(DlError::Protocol(format!("Tracker error: {fail}")));
    }

    let interval_secs = val
        .dict_get(b"interval")
        .and_then(BVal::as_u64)
        .unwrap_or(1200)
        .clamp(30, 7200);
    let seeders = val
        .dict_get(b"complete")
        .and_then(BVal::as_u64)
        .map(|n| n as u32);
    let leechers = val
        .dict_get(b"incomplete")
        .and_then(BVal::as_u64)
        .map(|n| n as u32);

    let mut peers = Vec::new();

    if let Some(peers_val) = val.dict_get(b"peers") {
        if let Some(compact) = peers_val.as_bytes() {
            for c in compact.as_chunks::<6>().0 {
                let ip = Ipv4Addr::new(c[0], c[1], c[2], c[3]);
                let port = u16::from_be_bytes([c[4], c[5]]);
                if !ip.is_unspecified() && port != 0 {
                    peers.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
                }
            }
        } else if let Some(list) = peers_val.as_list() {
            for p in list {
                if let (Some(ip_s), Some(port)) = (
                    p.dict_get(b"ip").and_then(BVal::as_str),
                    p.dict_get(b"port").and_then(BVal::as_u64),
                ) && let Ok(ip) = ip_s.parse::<IpAddr>()
                    && let Ok(p16) = u16::try_from(port)
                    && p16 != 0
                {
                    peers.push(SocketAddr::new(ip, p16));
                }
            }
        }
    }

    if let Some(compact6) = val.dict_get(b"peers6").and_then(BVal::as_bytes) {
        for c in compact6.as_chunks::<18>().0 {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&c[..16]);
            let ip = Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([c[16], c[17]]);
            if !ip.is_unspecified() && port != 0 {
                peers.push(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)));
            }
        }
    }

    Ok(TrackerAnnounceResponse {
        interval_secs,
        seeders,
        leechers,
        peers,
    })
}

/// BEP-15 Binary UDP Tracker Protocol.
async fn announce_udp_tracker(
    tracker_url: &str,
    params: &TrackerAnnounceParams,
) -> DlResult<TrackerAnnounceResponse> {
    let rest = &tracker_url[6..];
    let authority = rest.split('/').next().unwrap_or(rest);
    let (host, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| DlError::InvalidUrl(format!("Invalid UDP tracker port in '{tracker_url}'")))?;
        (h.trim_matches(['[', ']']), p)
    } else {
        (authority, 80)
    };

    let target_addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(6),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| DlError::Protocol(format!("UDP tracker DNS timeout for {host}")))??
    .collect();

    let target = target_addrs
        .into_iter()
        .find(|a| match params.local_bind_ip {
            Some(b) => b.is_ipv4() == a.is_ipv4(),
            None => a.is_ipv4(),
        })
        .ok_or_else(|| DlError::Protocol(format!("No usable IPv4/IPv6 address for {tracker_url}")))?;

    let bind_addr = match (params.local_bind_ip, target) {
        (Some(ip), _) => SocketAddr::new(ip, 0),
        (None, SocketAddr::V4(_)) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        (None, SocketAddr::V6(_)) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };

    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(target).await?;

    // Step 1: BEP-15 Connect Request (16 bytes)
    let tx_connect: u32 = rand::thread_rng().r#gen();
    let mut conn_req = [0u8; 16];
    conn_req[0..8].copy_from_slice(&0x417_2710_1980u64.to_be_bytes());
    conn_req[8..12].copy_from_slice(&0u32.to_be_bytes()); // action = connect (0)
    conn_req[12..16].copy_from_slice(&tx_connect.to_be_bytes());

    sock.send(&conn_req).await?;
    let mut resp_buf = [0u8; 2048];
    let n1 = tokio::time::timeout(Duration::from_secs(6), sock.recv(&mut resp_buf))
        .await
        .map_err(|_| DlError::Protocol("UDP tracker connect timed out".into()))??;
    if n1 < 16 {
        return Err(DlError::Protocol("Short UDP tracker connect reply".into()));
    }
    let rx_action = u32::from_be_bytes([resp_buf[0], resp_buf[1], resp_buf[2], resp_buf[3]]);
    let rx_tx = u32::from_be_bytes([resp_buf[4], resp_buf[5], resp_buf[6], resp_buf[7]]);
    if rx_action != 0 || rx_tx != tx_connect {
        return Err(DlError::Protocol("UDP tracker connect handshake mismatch".into()));
    }
    let connection_id = u64::from_be_bytes(resp_buf[8..16].try_into().unwrap_or([0; 8]));

    // Step 2: BEP-15 Announce Request (98 bytes)
    let tx_ann: u32 = rand::thread_rng().r#gen();
    let key: u32 = rand::thread_rng().r#gen();
    let mut ann = [0u8; 98];
    ann[0..8].copy_from_slice(&connection_id.to_be_bytes());
    ann[8..12].copy_from_slice(&1u32.to_be_bytes()); // action = announce (1)
    ann[12..16].copy_from_slice(&tx_ann.to_be_bytes());
    ann[16..36].copy_from_slice(&params.info_hash.0);
    ann[36..56].copy_from_slice(&params.peer_id);
    ann[56..64].copy_from_slice(&params.downloaded.to_be_bytes());
    ann[64..72].copy_from_slice(&params.left.to_be_bytes());
    ann[72..80].copy_from_slice(&params.uploaded.to_be_bytes());
    ann[80..84].copy_from_slice(&params.event.udp_code().to_be_bytes());
    ann[84..88].copy_from_slice(&0u32.to_be_bytes()); // IP default
    ann[88..92].copy_from_slice(&key.to_be_bytes());
    ann[92..96].copy_from_slice(&80i32.to_be_bytes()); // num_want = 80
    ann[96..98].copy_from_slice(&params.listen_port.to_be_bytes());

    sock.send(&ann).await?;
    let n2 = tokio::time::timeout(Duration::from_secs(6), sock.recv(&mut resp_buf))
        .await
        .map_err(|_| DlError::Protocol("UDP tracker announce timed out".into()))??;
    if n2 < 20 {
        if n2 >= 8 {
            let act = u32::from_be_bytes([resp_buf[0], resp_buf[1], resp_buf[2], resp_buf[3]]);
            if act == 3 {
                let err_msg = String::from_utf8_lossy(&resp_buf[8..n2]).into_owned();
                return Err(DlError::Protocol(format!("UDP tracker error: {err_msg}")));
            }
        }
        return Err(DlError::Protocol("Short UDP tracker announce response".into()));
    }

    let act2 = u32::from_be_bytes([resp_buf[0], resp_buf[1], resp_buf[2], resp_buf[3]]);
    let tx2 = u32::from_be_bytes([resp_buf[4], resp_buf[5], resp_buf[6], resp_buf[7]]);
    if tx2 != tx_ann || act2 != 1 {
        return Err(DlError::Protocol("UDP tracker transaction mismatch".into()));
    }

    let interval = u32::from_be_bytes([resp_buf[8], resp_buf[9], resp_buf[10], resp_buf[11]]);
    let leechers = u32::from_be_bytes([resp_buf[12], resp_buf[13], resp_buf[14], resp_buf[15]]);
    let seeders = u32::from_be_bytes([resp_buf[16], resp_buf[17], resp_buf[18], resp_buf[19]]);

    let mut peers = Vec::new();
    let peer_bytes = &resp_buf[20..n2];
    if target.is_ipv4() {
        for c in peer_bytes.as_chunks::<6>().0 {
            let ip = Ipv4Addr::new(c[0], c[1], c[2], c[3]);
            let p = u16::from_be_bytes([c[4], c[5]]);
            if !ip.is_unspecified() && p != 0 {
                peers.push(SocketAddr::V4(SocketAddrV4::new(ip, p)));
            }
        }
    } else {
        for c in peer_bytes.as_chunks::<18>().0 {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&c[..16]);
            let ip = Ipv6Addr::from(oct);
            let p = u16::from_be_bytes([c[16], c[17]]);
            if !ip.is_unspecified() && p != 0 {
                peers.push(SocketAddr::V6(SocketAddrV6::new(ip, p, 0, 0)));
            }
        }
    }

    Ok(TrackerAnnounceResponse {
        interval_secs: u64::from(interval).clamp(30, 7200),
        seeders: Some(seeders),
        leechers: Some(leechers),
        peers,
    })
}

/// BEP-14 Local Service Discovery (LSD) multicast announce (`239.192.152.143:6771`).
pub async fn send_lsd_multicast_announce(info_hash: InfoHash, listen_port: u16) {
    let multicast_dest = SocketAddrV4::new(Ipv4Addr::new(239, 192, 152, 143), 6771);
    let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).await else {
        return;
    };
    let pkt = format!(
        "BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\nPort: {listen_port}\r\nInfohash: {}\r\n\r\n\r\n",
        info_hash.to_hex()
    );
    let _ = sock.send_to(pkt.as_bytes(), SocketAddr::V4(multicast_dest)).await;
}

fn percent_encode_20(bytes: &[u8; 20]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(60);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            s.push(b as char);
        } else {
            let _ = write!(&mut s, "%{b:02X}");
        }
    }
    s
}
