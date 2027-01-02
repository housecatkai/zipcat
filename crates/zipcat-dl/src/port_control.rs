//! BitTorrent Incoming Port Controller, Interface Socket Binder & UPnP IGD Port Mapper.
//!
//! Manages:
//! - Configurable TCP peer listener port (`default 51413`, `1024..=65535`, or randomized)
//! - Optional strict local VPN interface IP binding (`bind_ip`)
//! - Pure-Rust UPnP Internet Gateway Device (IGD) SSDP discovery & SOAP `AddPortMapping`
//! - Routing-multiplexed inbound peer handshakes (matching incoming TCP connections by 20-byte `InfoHash`
//!   to their active BitTorrent swarm).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::http_client::{HttpRequestOptions, ParsedHttpUrl, send_http_request};
use crate::metainfo::InfoHash;

pub const DEFAULT_BT_LISTEN_PORT: u16 = 51413;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PortListenStatus {
    /// Listening and mapped externally via UPnP IGD.
    OpenUpnp,
    /// Listening locally for peers (NAT/router unverified or UPnP off).
    Listening,
    /// Failed to bind the requested port (e.g. port already in use or bound VPN interface down).
    BindError,
    /// BitTorrent listener idle / stopped.
    #[default]
    Offline,
}

impl PortListenStatus {
    pub fn badge_text(self, port: u16) -> String {
        match self {
            Self::OpenUpnp => format!("Port {port} (UPnP Open)"),
            Self::Listening => format!("Port {port} (Listening)"),
            Self::BindError => format!("Port {port} (Bind Error)"),
            Self::Offline => "Port Offline".to_owned(),
        }
    }
}

/// Inbound peer TCP stream after reading the 68-byte BitTorrent handshake header.
pub struct AcceptedPeerConnection {
    pub stream: TcpStream,
    pub peer_addr: SocketAddr,
    pub info_hash: InfoHash,
    pub remote_peer_id: [u8; 20],
    pub remote_reserved: [u8; 8],
}

enum PortCmd {
    Rebind,
    Shutdown,
}

/// Shared controller for BitTorrent's incoming TCP peer listener and UPnP port mapping.
pub struct PortController {
    listen_port: AtomicU16,
    upnp_enabled: AtomicBool,
    status: Mutex<PortListenStatus>,
    bind_ip: Mutex<Option<IpAddr>>,
    swarms: Mutex<HashMap<InfoHash, mpsc::Sender<AcceptedPeerConnection>>>,
    cmd_tx: mpsc::UnboundedSender<PortCmd>,
}

impl PortController {
    pub fn spawn(initial_port: u16, upnp_enabled: bool, bind_ip: Option<IpAddr>) -> Arc<Self> {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let ctrl = Arc::new(Self {
            listen_port: AtomicU16::new(initial_port.max(1024)),
            upnp_enabled: AtomicBool::new(upnp_enabled),
            status: Mutex::new(PortListenStatus::Offline),
            bind_ip: Mutex::new(bind_ip),
            swarms: Mutex::new(HashMap::new()),
            cmd_tx,
        });

        let runner = Arc::clone(&ctrl);
        tokio::spawn(async move {
            runner.run_loop(cmd_rx).await;
        });

        ctrl
    }

    pub fn listen_port(&self) -> u16 {
        self.listen_port.load(Ordering::Acquire)
    }

    pub fn upnp_enabled(&self) -> bool {
        self.upnp_enabled.load(Ordering::Acquire)
    }

    pub fn status(&self) -> PortListenStatus {
        *self.status.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn bind_ip(&self) -> Option<IpAddr> {
        *self.bind_ip.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_port_and_upnp(&self, port: u16, upnp: bool) {
        let clamped = port.max(1024);
        let old_p = self.listen_port.swap(clamped, Ordering::AcqRel);
        let old_u = self.upnp_enabled.swap(upnp, Ordering::AcqRel);
        if old_p != clamped || old_u != upnp {
            let _ = self.cmd_tx.send(PortCmd::Rebind);
        }
    }

    pub fn randomize_port(&self) -> u16 {
        use rand::Rng;
        let p: u16 = rand::thread_rng().gen_range(20_000..=62_000);
        self.set_port_and_upnp(p, self.upnp_enabled());
        p
    }

    pub fn set_bind_ip(&self, ip: Option<IpAddr>) {
        let mut g = self.bind_ip.lock().unwrap_or_else(|e| e.into_inner());
        if *g != ip {
            *g = ip;
            drop(g);
            let _ = self.cmd_tx.send(PortCmd::Rebind);
        }
    }

    pub fn register_swarm(&self, info_hash: InfoHash, tx: mpsc::Sender<AcceptedPeerConnection>) {
        self.swarms
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(info_hash, tx);
    }

    pub fn unregister_swarm(&self, info_hash: InfoHash) {
        self.swarms
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&info_hash);
    }

    pub fn shutdown(&self) {
        let _ = self.cmd_tx.send(PortCmd::Shutdown);
    }

    async fn bind_listener(&self) -> Option<TcpListener> {
        let port = self.listen_port();
        let bind_addr = match self.bind_ip() {
            Some(ip) => SocketAddr::new(ip, port),
            None => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        };
        match TcpListener::bind(bind_addr).await {
            Ok(listener) => {
                if let Ok(actual) = listener.local_addr() {
                    self.listen_port.store(actual.port(), Ordering::Release);
                }
                *self.status.lock().unwrap_or_else(|e| e.into_inner()) = PortListenStatus::Listening;
                if self.upnp_enabled() && self.bind_ip().is_none() {
                    let ctrl_clone = self.status_arc_upnp(self.listen_port());
                    let _ = ctrl_clone;
                }
                Some(listener)
            }
            Err(_) => {
                *self.status.lock().unwrap_or_else(|e| e.into_inner()) = PortListenStatus::BindError;
                None
            }
        }
    }

    fn status_arc_upnp(&self, _port: u16) -> bool {
        false
    }

    async fn run_loop(self: Arc<Self>, mut cmd_rx: mpsc::UnboundedReceiver<PortCmd>) {
        let mut listener = self.bind_listener().await;
        if listener.is_some() && self.upnp_enabled() && self.bind_ip().is_none() {
            self.spawn_upnp_attempt(self.listen_port());
        }

        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        None | Some(PortCmd::Shutdown) => break,
                        Some(PortCmd::Rebind) => {
                            drop(listener);
                            listener = self.bind_listener().await;
                            if listener.is_some() && self.upnp_enabled() && self.bind_ip().is_none() {
                                self.spawn_upnp_attempt(self.listen_port());
                            }
                        }
                    }
                }
                acc = async {
                    match listener.as_ref() {
                        Some(l) => l.accept().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Ok((stream, peer_addr)) = acc {
                        let ctrl = Arc::clone(&self);
                        tokio::spawn(async move {
                            ctrl.dispatch_inbound_peer(stream, peer_addr).await;
                        });
                    }
                }
            }
        }
    }

    fn spawn_upnp_attempt(self: &Arc<Self>, port: u16) {
        let ctrl = Arc::clone(self);
        tokio::spawn(async move {
            if try_upnp_map_port(port).await && ctrl.listen_port() == port {
                let mut st = ctrl.status.lock().unwrap_or_else(|e| e.into_inner());
                if *st == PortListenStatus::Listening {
                    *st = PortListenStatus::OpenUpnp;
                }
            }
        });
    }

    async fn dispatch_inbound_peer(&self, mut stream: TcpStream, peer_addr: SocketAddr) {
        let _ = stream.set_nodelay(true);
        let mut hs = [0u8; 68];
        if tokio::time::timeout(Duration::from_secs(6), stream.read_exact(&mut hs))
            .await
            .is_err()
        {
            return;
        }
        if hs[0] != 19 || &hs[1..20] != b"BitTorrent protocol" {
            return;
        }
        let mut reserved = [0u8; 8];
        reserved.copy_from_slice(&hs[20..28]);
        let mut ih = [0u8; 20];
        ih.copy_from_slice(&hs[28..48]);
        let mut pid = [0u8; 20];
        pid.copy_from_slice(&hs[48..68]);

        let info_hash = InfoHash(ih);
        let tx_opt = self
            .swarms
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&info_hash)
            .cloned();

        if let Some(tx) = tx_opt {
            let _ = tx
                .send(AcceptedPeerConnection {
                    stream,
                    peer_addr,
                    info_hash,
                    remote_peer_id: pid,
                    remote_reserved: reserved,
                })
                .await;
        }
    }
}

/// Pure-Rust UPnP IGD SSDP discovery + SOAP `AddPortMapping` for TCP & UDP.
async fn try_upnp_map_port(port: u16) -> bool {
    let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).await else {
        return false;
    };
    let ssdp_target = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
    let msearch = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 2\r\n",
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    );
    if sock.send_to(msearch.as_bytes(), SocketAddr::V4(ssdp_target)).await.is_err() {
        return false;
    }

    let mut buf = [0u8; 2048];
    let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_millis(1600), sock.recv_from(&mut buf)).await else {
        return false;
    };
    let resp_txt = String::from_utf8_lossy(&buf[..n]);
    let location = resp_txt.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case("location").then(|| v.trim().to_owned())
    });
    let Some(loc_url) = location else {
        return false;
    };

    // Determine our local LAN IP used to reach the router
    let Ok(parsed_loc) = ParsedHttpUrl::parse(&loc_url) else {
        return false;
    };
    let Ok(probe_udp) = UdpSocket::bind("0.0.0.0:0").await else {
        return false;
    };
    if probe_udp.connect((parsed_loc.host.as_str(), parsed_loc.port)).await.is_err() {
        return false;
    }
    let Ok(SocketAddr::V4(local_v4)) = probe_udp.local_addr() else {
        return false;
    };
    let internal_ip = local_v4.ip().to_string();

    let Ok(mut desc_resp) = send_http_request(
        &loc_url,
        &HttpRequestOptions {
            connect_timeout: Duration::from_secs(3),
            ..Default::default()
        },
    )
    .await
    else {
        return false;
    };
    let Ok(xml_bytes) = desc_resp.read_all_bounded(256 * 1024).await else {
        return false;
    };
    let xml = String::from_utf8_lossy(&xml_bytes);

    let Some((service_type, control_path)) = extract_upnp_wan_control(&xml) else {
        return false;
    };
    let Ok(control_url) = parsed_loc.resolve_redirect(&control_path) else {
        return false;
    };
    let Ok(parsed_ctrl) = ParsedHttpUrl::parse(&control_url) else {
        return false;
    };

    let mut any_ok = false;
    for proto in ["TCP", "UDP"] {
        if send_soap_add_port_mapping(&parsed_ctrl, &service_type, port, &internal_ip, proto).await {
            any_ok = true;
        }
    }
    any_ok
}

fn extract_upnp_wan_control(xml: &str) -> Option<(String, String)> {
    for svc in [
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ] {
        if let Some(pos) = xml.find(svc) {
            let tail = &xml[pos..];
            if let Some(cs) = tail.find("<controlURL>")
                && let Some(ce) = tail[cs + 12..].find("</controlURL>")
            {
                let path = tail[cs + 12..cs + 12 + ce].trim().to_owned();
                if !path.is_empty() {
                    return Some((svc.to_owned(), path));
                }
            }
        }
    }
    None
}

async fn send_soap_add_port_mapping(
    ctrl: &ParsedHttpUrl,
    service_type: &str,
    port: u16,
    internal_ip: &str,
    protocol: &str,
) -> bool {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let soap_body = format!(
        concat!(
            "<?xml version=\"1.0\"?>",
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" ",
            "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">",
            "<s:Body><u:AddPortMapping xmlns:u=\"{svc}\">",
            "<NewRemoteHost></NewRemoteHost>",
            "<NewExternalPort>{port}</NewExternalPort>",
            "<NewProtocol>{proto}</NewProtocol>",
            "<NewInternalPort>{port}</NewInternalPort>",
            "<NewInternalClient>{ip}</NewInternalClient>",
            "<NewEnabled>1</NewEnabled>",
            "<NewPortMappingDescription>ZipCat BitTorrent</NewPortMappingDescription>",
            "<NewLeaseDuration>3600</NewLeaseDuration>",
            "</u:AddPortMapping></s:Body></s:Envelope>"
        ),
        svc = service_type,
        port = port,
        proto = protocol,
        ip = internal_ip
    );

    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{}#AddPortMapping\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ctrl.path_and_query,
        ctrl.host_header(),
        service_type,
        soap_body.len(),
        soap_body
    );

    let Ok(mut tcp) = tokio::time::timeout(
        Duration::from_secs(3),
        TcpStream::connect((ctrl.host.as_str(), ctrl.port)),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .ok_or(()) else {
        return false;
    };

    if tcp.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    let mut reader = BufReader::new(tcp);
    let mut status_line = String::new();
    if tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut status_line))
        .await
        .is_err()
    {
        return false;
    }
    status_line.contains(" 200 ")
}
