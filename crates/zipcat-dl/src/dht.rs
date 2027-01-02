//! BEP-5 Mainline Kademlia UDP Distributed Hash Table (DHT) Engine.
//!
//! Provides trackerless peer discovery (`ping`, `find_node`, `get_peers`, `announce_peer`)
//! over a single lightweight async UDP socket with:
//! - Live routing-table node counter (`live_node_count()`)
//! - Instant global enable/disable toggle (`set_enabled(bool)`)
//! - Optional local VPN interface IP binding so DHT UDP packets never leak outside a bound VPN.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::RngCore;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::bencode::{BVal, decode_bencode};
use crate::metainfo::InfoHash;

const BOOTSTRAP_HOSTS: &[(&str, u16)] = &[
    ("router.bittorrent.com", 6881),
    ("dht.transmissionbt.com", 6881),
    ("router.utorrent.com", 6881),
    ("dht.aelitis.com", 6881),
];

const MAX_ROUTING_NODES: usize = 400;

#[derive(Debug, Clone)]
struct DhtNodeEntry {
    id: [u8; 20],
    addr: SocketAddrV4,
    last_seen: Instant,
}

#[derive(Clone)]
struct ActiveLookup {
    announce_port: u16,
    peer_tx: mpsc::Sender<SocketAddr>,
    tokens: BTreeMap<SocketAddrV4, Vec<u8>>,
}

/// Shared handle to ZipCat's Mainline Kademlia DHT service.
pub struct DhtService {
    node_id: [u8; 20],
    enabled: AtomicBool,
    node_count: AtomicUsize,
    bind_ip: Mutex<Option<Ipv4Addr>>,
    nodes: Mutex<Vec<DhtNodeEntry>>,
    lookups: Mutex<BTreeMap<InfoHash, ActiveLookup>>,
    cmd_tx: mpsc::UnboundedSender<DhtCommand>,
}

enum DhtCommand {
    Rebind,
    Lookup(InfoHash),
    Shutdown,
}

impl DhtService {
    pub fn spawn(initial_enabled: bool, initial_bind_ip: Option<IpAddr>) -> Arc<Self> {
        let mut node_id = [0u8; 20];
        rand::thread_rng().fill_bytes(&mut node_id);
        let v4_bind = match initial_bind_ip {
            Some(IpAddr::V4(v4)) => Some(v4),
            _ => None,
        };

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let svc = Arc::new(Self {
            node_id,
            enabled: AtomicBool::new(initial_enabled),
            node_count: AtomicUsize::new(0),
            bind_ip: Mutex::new(v4_bind),
            nodes: Mutex::new(Vec::new()),
            lookups: Mutex::new(BTreeMap::new()),
            cmd_tx,
        });

        let runner = Arc::clone(&svc);
        tokio::spawn(async move {
            runner.run_loop(cmd_rx).await;
        });

        svc
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub fn set_enabled(&self, on: bool) {
        let prev = self.enabled.swap(on, Ordering::AcqRel);
        if !on {
            self.node_count.store(0, Ordering::Release);
            self.nodes.lock().unwrap_or_else(|e| e.into_inner()).clear();
        } else if !prev {
            let _ = self.cmd_tx.send(DhtCommand::Rebind);
        }
    }

    pub fn set_bind_ip(&self, ip: Option<IpAddr>) {
        let v4 = match ip {
            Some(IpAddr::V4(addr)) => Some(addr),
            _ => None,
        };
        let mut g = self.bind_ip.lock().unwrap_or_else(|e| e.into_inner());
        if *g != v4 {
            *g = v4;
            drop(g);
            let _ = self.cmd_tx.send(DhtCommand::Rebind);
        }
    }

    pub fn live_node_count(&self) -> usize {
        if !self.is_enabled() {
            0
        } else {
            self.node_count.load(Ordering::Acquire)
        }
    }

    /// Register a swarm info-hash for continuous DHT `get_peers` + `announce_peer` discovery.
    pub fn start_lookup(
        &self,
        info_hash: InfoHash,
        announce_port: u16,
        peer_tx: mpsc::Sender<SocketAddr>,
    ) {
        self.lookups.lock().unwrap_or_else(|e| e.into_inner()).insert(
            info_hash,
            ActiveLookup {
                announce_port,
                peer_tx,
                tokens: BTreeMap::new(),
            },
        );
        if self.is_enabled() {
            let _ = self.cmd_tx.send(DhtCommand::Lookup(info_hash));
        }
    }

    pub fn stop_lookup(&self, info_hash: InfoHash) {
        self.lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&info_hash);
    }

    pub fn shutdown(&self) {
        let _ = self.cmd_tx.send(DhtCommand::Shutdown);
    }

    async fn open_socket(&self) -> Option<UdpSocket> {
        let bind_addr = self
            .bind_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        UdpSocket::bind(SocketAddrV4::new(bind_addr, 0)).await.ok()
    }

    async fn run_loop(self: Arc<Self>, mut cmd_rx: mpsc::UnboundedReceiver<DhtCommand>) {
        let mut sock: Option<UdpSocket> = if self.is_enabled() {
            self.open_socket().await
        } else {
            None
        };
        if let Some(ref s) = sock {
            self.bootstrap(s).await;
        }

        let mut buf = vec![0u8; 4096];
        let mut tick = tokio::time::interval(Duration::from_secs(12));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        None | Some(DhtCommand::Shutdown) => break,
                        Some(DhtCommand::Rebind) => {
                            if self.is_enabled() {
                                sock = self.open_socket().await;
                                if let Some(ref s) = sock {
                                    self.bootstrap(s).await;
                                    self.pulse_all_lookups(s).await;
                                }
                            } else {
                                sock = None;
                            }
                        }
                        Some(DhtCommand::Lookup(ih)) => {
                            if self.is_enabled() {
                                if sock.is_none() {
                                    sock = self.open_socket().await;
                                    if let Some(ref s) = sock {
                                        self.bootstrap(s).await;
                                    }
                                }
                                if let Some(ref s) = sock {
                                    self.query_get_peers_round(s, ih).await;
                                }
                            }
                        }
                    }
                }
                _ = tick.tick() => {
                    if !self.is_enabled() {
                        sock = None;
                        continue;
                    }
                    if sock.is_none() {
                        sock = self.open_socket().await;
                    }
                    if let Some(ref s) = sock {
                        if self.live_node_count() < 8 {
                            self.bootstrap(s).await;
                        }
                        self.pulse_all_lookups(s).await;
                    }
                }
                recv_res = async {
                    match sock.as_ref() {
                        Some(s) => s.recv_from(&mut buf).await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Ok((n, SocketAddr::V4(src))) = recv_res
                        && self.is_enabled()
                        && let Some(ref s) = sock
                    {
                        self.handle_packet(s, &buf[..n], src).await;
                    }
                }
            }
        }
    }

    async fn bootstrap(&self, sock: &UdpSocket) {
        let mut target = self.node_id;
        target[19] ^= 0x5a;
        let msg = build_find_node_query(&self.node_id, &target, b"fn");

        for &(host, port) in BOOTSTRAP_HOSTS {
            if let Ok(Ok(addrs)) =
                tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((host, port)))
                    .await
            {
                for addr in addrs {
                    if let SocketAddr::V4(v4) = addr {
                        let _ = sock.send_to(&msg, SocketAddr::V4(v4)).await;
                    }
                }
            }
        }
    }

    async fn pulse_all_lookups(&self, sock: &UdpSocket) {
        let hashes: Vec<InfoHash> = self
            .lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect();
        for ih in hashes {
            self.query_get_peers_round(sock, ih).await;
        }
    }

    async fn query_get_peers_round(&self, sock: &UdpSocket, ih: InfoHash) {
        let closest = self.closest_nodes(ih, 16);
        if closest.is_empty() {
            self.bootstrap(sock).await;
            return;
        }
        // Encode the first 2 bytes of the info_hash in the transaction ID so responses map right back
        let tid = [b'g', b'p', ih.0[0], ih.0[1]];
        let pkt = build_get_peers_query(&self.node_id, &ih.0, &tid);
        for node in closest {
            let _ = sock.send_to(&pkt, SocketAddr::V4(node.addr)).await;
        }
    }

    fn closest_nodes(&self, target: InfoHash, limit: usize) -> Vec<DhtNodeEntry> {
        let mut list = self.nodes.lock().unwrap_or_else(|e| e.into_inner()).clone();
        list.sort_by_key(|n| target.xor_distance(n.id));
        list.truncate(limit);
        list
    }

    fn remember_node(&self, id: [u8; 20], addr: SocketAddrV4) {
        if addr.ip().is_unspecified() || addr.ip().is_loopback() || addr.port() == 0 || id == self.node_id {
            return;
        }
        let mut g = self.nodes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = g.iter_mut().find(|n| n.addr == addr || n.id == id) {
            existing.last_seen = Instant::now();
            existing.addr = addr;
        } else {
            if g.len() >= MAX_ROUTING_NODES {
                // Evict oldest node
                if let Some((oldest_idx, _)) = g
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, n)| n.last_seen)
                {
                    g.swap_remove(oldest_idx);
                }
            }
            g.push(DhtNodeEntry {
                id,
                addr,
                last_seen: Instant::now(),
            });
        }
        self.node_count.store(g.len(), Ordering::Release);
    }

    async fn handle_packet(&self, sock: &UdpSocket, raw: &[u8], src: SocketAddrV4) {
        let Ok(msg) = decode_bencode(raw) else {
            return;
        };
        let Some(msg_type) = msg.dict_get(b"y").and_then(BVal::as_bytes) else {
            return;
        };
        let tid = msg
            .dict_get(b"t")
            .and_then(BVal::as_bytes)
            .unwrap_or(b"zc")
            .to_vec();

        if msg_type == b"q" {
            // Respond politely to `ping` and `find_node` queries
            let q = msg.dict_get(b"q").and_then(BVal::as_bytes).unwrap_or(b"");
            if let Some(a) = msg.dict_get(b"a")
                && let Some(id_b) = a.dict_get(b"id").and_then(BVal::as_bytes)
                && id_b.len() == 20
            {
                let mut nid = [0u8; 20];
                nid.copy_from_slice(id_b);
                self.remember_node(nid, src);
            }
            if q == b"ping" {
                let resp = build_ping_response(&self.node_id, &tid);
                let _ = sock.send_to(&resp, SocketAddr::V4(src)).await;
            } else if q == b"find_node" || q == b"get_peers" {
                let neighbors = self.closest_nodes(InfoHash(self.node_id), 8);
                let resp = build_nodes_response(&self.node_id, &tid, &neighbors);
                let _ = sock.send_to(&resp, SocketAddr::V4(src)).await;
            }
            return;
        }

        if msg_type != b"r" {
            return;
        }

        let Some(r) = msg.dict_get(b"r") else {
            return;
        };

        if let Some(id_b) = r.dict_get(b"id").and_then(BVal::as_bytes)
            && id_b.len() == 20
        {
            let mut nid = [0u8; 20];
            nid.copy_from_slice(id_b);
            self.remember_node(nid, src);
        }

        // Parse compact 26-byte `(20B node_id + 4B IPv4 + 2B port)` `nodes`
        let mut new_nodes = Vec::new();
        if let Some(nodes_bytes) = r.dict_get(b"nodes").and_then(BVal::as_bytes) {
            for chunk in nodes_bytes.as_chunks::<26>().0 {
                let mut nid = [0u8; 20];
                nid.copy_from_slice(&chunk[..20]);
                let ip = Ipv4Addr::new(chunk[20], chunk[21], chunk[22], chunk[23]);
                let port = u16::from_be_bytes([chunk[24], chunk[25]]);
                let naddr = SocketAddrV4::new(ip, port);
                self.remember_node(nid, naddr);
                new_nodes.push((nid, naddr));
            }
        }

        // Match response back to an active `get_peers` lookup if `tid` starts with `b"gp"`
        let matched_ih: Option<InfoHash> = if tid.len() == 4 && &tid[..2] == b"gp" {
            let g = self.lookups.lock().unwrap_or_else(|e| e.into_inner());
            g.keys()
                .find(|ih| ih.0[0] == tid[2] && ih.0[1] == tid[3])
                .copied()
        } else {
            None
        };

        if let Some(ih) = matched_ih {
            let mut discovered_peers = BTreeSet::new();
            if let Some(vals) = r.dict_get(b"values").and_then(BVal::as_list) {
                for v in vals {
                    if let Some(b) = v.as_bytes()
                        && b.len() == 6
                    {
                        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                        let port = u16::from_be_bytes([b[4], b[5]]);
                        if !ip.is_unspecified() && port != 0 {
                            discovered_peers.insert(SocketAddr::V4(SocketAddrV4::new(ip, port)));
                        }
                    }
                }
            }

            let mut announce_pkt: Option<Vec<u8>> = None;
            let mut tx_opt = None;
            {
                let mut g = self.lookups.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(lk) = g.get_mut(&ih) {
                    tx_opt = Some(lk.peer_tx.clone());
                    if let Some(tok) = r.dict_get(b"token").and_then(BVal::as_bytes)
                        && !lk.tokens.contains_key(&src)
                    {
                        lk.tokens.insert(src, tok.to_vec());
                        if lk.announce_port > 0 {
                            announce_pkt = Some(build_announce_peer_query(
                                &self.node_id,
                                &ih.0,
                                lk.announce_port,
                                tok,
                            ));
                        }
                    }
                }
            }

            if let Some(pkt) = announce_pkt {
                let _ = sock.send_to(&pkt, SocketAddr::V4(src)).await;
            }

            if let Some(tx) = tx_opt {
                for peer in discovered_peers {
                    let _ = tx.try_send(peer);
                }
            }

            // Iteratively walk newly returned closer nodes for rapid magnet peer discovery!
            let follow_tid = [b'g', b'p', ih.0[0], ih.0[1]];
            let gp_pkt = build_get_peers_query(&self.node_id, &ih.0, &follow_tid);
            for (_, addr) in new_nodes.into_iter().take(6) {
                let _ = sock.send_to(&gp_pkt, SocketAddr::V4(addr)).await;
            }
        }
    }
}

fn build_find_node_query(node_id: &[u8; 20], target: &[u8; 20], tid: &[u8]) -> Vec<u8> {
    let mut a = BTreeMap::new();
    a.insert(b"id".to_vec(), BVal::Bytes(node_id.to_vec()));
    a.insert(b"target".to_vec(), BVal::Bytes(target.to_vec()));

    let mut d = BTreeMap::new();
    d.insert(b"a".to_vec(), BVal::Dict(a));
    d.insert(b"q".to_vec(), BVal::Bytes(b"find_node".to_vec()));
    d.insert(b"t".to_vec(), BVal::Bytes(tid.to_vec()));
    d.insert(b"y".to_vec(), BVal::Bytes(b"q".to_vec()));
    BVal::Dict(d).encode()
}

fn build_get_peers_query(node_id: &[u8; 20], info_hash: &[u8; 20], tid: &[u8]) -> Vec<u8> {
    let mut a = BTreeMap::new();
    a.insert(b"id".to_vec(), BVal::Bytes(node_id.to_vec()));
    a.insert(b"info_hash".to_vec(), BVal::Bytes(info_hash.to_vec()));

    let mut d = BTreeMap::new();
    d.insert(b"a".to_vec(), BVal::Dict(a));
    d.insert(b"q".to_vec(), BVal::Bytes(b"get_peers".to_vec()));
    d.insert(b"t".to_vec(), BVal::Bytes(tid.to_vec()));
    d.insert(b"y".to_vec(), BVal::Bytes(b"q".to_vec()));
    BVal::Dict(d).encode()
}

fn build_announce_peer_query(
    node_id: &[u8; 20],
    info_hash: &[u8; 20],
    port: u16,
    token: &[u8],
) -> Vec<u8> {
    let mut a = BTreeMap::new();
    a.insert(b"id".to_vec(), BVal::Bytes(node_id.to_vec()));
    a.insert(b"implied_port".to_vec(), BVal::Int(0));
    a.insert(b"info_hash".to_vec(), BVal::Bytes(info_hash.to_vec()));
    a.insert(b"port".to_vec(), BVal::Int(i64::from(port)));
    a.insert(b"token".to_vec(), BVal::Bytes(token.to_vec()));

    let mut d = BTreeMap::new();
    d.insert(b"a".to_vec(), BVal::Dict(a));
    d.insert(b"q".to_vec(), BVal::Bytes(b"announce_peer".to_vec()));
    d.insert(b"t".to_vec(), BVal::Bytes(b"ap".to_vec()));
    d.insert(b"y".to_vec(), BVal::Bytes(b"q".to_vec()));
    BVal::Dict(d).encode()
}

fn build_ping_response(node_id: &[u8; 20], tid: &[u8]) -> Vec<u8> {
    let mut r = BTreeMap::new();
    r.insert(b"id".to_vec(), BVal::Bytes(node_id.to_vec()));
    let mut d = BTreeMap::new();
    d.insert(b"r".to_vec(), BVal::Dict(r));
    d.insert(b"t".to_vec(), BVal::Bytes(tid.to_vec()));
    d.insert(b"y".to_vec(), BVal::Bytes(b"r".to_vec()));
    BVal::Dict(d).encode()
}

fn build_nodes_response(node_id: &[u8; 20], tid: &[u8], neighbors: &[DhtNodeEntry]) -> Vec<u8> {
    let mut compact = Vec::with_capacity(neighbors.len() * 26);
    for n in neighbors {
        compact.extend_from_slice(&n.id);
        compact.extend_from_slice(&n.addr.ip().octets());
        compact.extend_from_slice(&n.addr.port().to_be_bytes());
    }
    let mut r = BTreeMap::new();
    r.insert(b"id".to_vec(), BVal::Bytes(node_id.to_vec()));
    r.insert(b"nodes".to_vec(), BVal::Bytes(compact));
    let mut d = BTreeMap::new();
    d.insert(b"r".to_vec(), BVal::Dict(r));
    d.insert(b"t".to_vec(), BVal::Bytes(tid.to_vec()));
    d.insert(b"y".to_vec(), BVal::Bytes(b"r".to_vec()));
    BVal::Dict(d).encode()
}
