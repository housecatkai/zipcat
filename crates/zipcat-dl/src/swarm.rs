//! Pure-Rust BitTorrent Swarm Engine (`TorrentSession`).
//!
//! Coordinates:
//! - `.torrent` & `magnet:?` initialization + BEP-9 (`ut_metadata`) live metadata resolution
//! - Tracker announces (HTTP/HTTPS + BEP-15 UDP), Mainline DHT (`DhtService`), PEX (BEP-11), and LSD (BEP-14)
//! - Outbound & inbound TCP peer sessions, pipelined `16 KiB` block requests, Rarest-First & Sequential
//!   piece picking, per-file `FilePriority` (`Skip` / `Normal` / `High` / `Maximum`), and Endgame mode
//! - SHA-1 piece verification, multi-file positioned disk I/O, BEP-19 WebSeeds, and tit-for-tat seeding
//! - Instant VPN Auto-Start (`WaitingForVpn`) & VPN Kill-Switch Drop Protection (`PausedVpnDrop`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha1::{Digest, Sha1};
use tokio::net::TcpSocket;
use tokio::sync::{Notify, mpsc};

use crate::dht::DhtService;
use crate::error::DlError;
use crate::http_client::{HttpRequestOptions, send_http_request};
use crate::metainfo::{FilePriority, InfoHash, MagnetUri, TorrentInfo, TorrentMetainfo};
use crate::peer_wire::{
    BLOCK_SIZE, EXT_LOCAL_UT_METADATA, EXT_LOCAL_UT_PEX, PeerExtensionHandshake, PeerMessage,
    UtMetadataPacket, bitfield_has, bitfield_set, build_local_ext_handshake,
    build_ut_metadata_request, build_ut_metadata_response, decode_peer_client, generate_peer_id,
    handshake_inbound_reply, handshake_outbound, pack_bitfield, parse_ut_metadata_packet,
    parse_ut_pex_added, peer_supports_extensions, peer_supports_fast, read_peer_message,
    write_peer_message,
};
use crate::port_control::{AcceptedPeerConnection, PortController};
use crate::throttle::{HierarchicalThrottle, SpeedMeter};
use crate::tracker::{
    TrackerAnnounceParams, TrackerEvent, TrackerStatusSnapshot, announce_tracker,
    send_lsd_multicast_announce,
};

const MAX_ACTIVE_PEERS: usize = 50;
const PIPELINE_DEPTH: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorrentPhase {
    WaitingForVpn,
    PausedVpnDrop,
    CheckingFiles,
    ResolvingMetadata,
    Downloading,
    Seeding,
    Paused,
    Completed,
    Error,
}

impl TorrentPhase {
    pub fn label(self) -> &'static str {
        match self {
            Self::WaitingForVpn => "Queued (Waiting for VPN)",
            Self::PausedVpnDrop => "Paused (VPN Disconnected)",
            Self::CheckingFiles => "Checking SHA-1…",
            Self::ResolvingMetadata => "Fetching Magnet Metadata…",
            Self::Downloading => "Downloading",
            Self::Seeding => "Seeding",
            Self::Paused => "Paused",
            Self::Completed => "Completed",
            Self::Error => "Error",
        }
    }

    pub fn is_network_active(self) -> bool {
        matches!(
            self,
            Self::CheckingFiles | Self::ResolvingMetadata | Self::Downloading | Self::Seeding
        )
    }
}

/// Visual state of a single piece for the GUI Piece Availability Map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PieceVisualState {
    Skipped,
    Missing,
    InProgress,
    Verified,
}

/// Per-file snapshot for the qBittorrent-style **Files** inspector tab.
#[derive(Debug, Clone)]
pub struct TorrentFileSnapshot {
    pub index: usize,
    pub display_path: String,
    pub rel_path: PathBuf,
    pub size_bytes: u64,
    pub downloaded_bytes: u64,
    pub progress: f32,
    pub priority: FilePriority,
}

/// Connected peer snapshot for the qBittorrent-style **Peers** inspector tab.
#[derive(Debug, Clone)]
pub struct PeerSnapshot {
    pub addr: SocketAddr,
    pub client: String,
    pub flags: String,
    pub progress: f32,
    pub down_bps: u64,
    pub up_bps: u64,
    pub downloaded_total: u64,
    pub uploaded_total: u64,
}

/// High-level source used to create a [`TorrentSession`].
#[derive(Debug, Clone)]
pub enum TorrentSource {
    Metainfo(Box<TorrentMetainfo>),
    Magnet(MagnetUri),
}

impl TorrentSource {
    pub fn info_hash(&self) -> InfoHash {
        match self {
            Self::Metainfo(m) => m.info.info_hash,
            Self::Magnet(m) => m.info_hash,
        }
    }

    pub fn initial_name(&self) -> String {
        match self {
            Self::Metainfo(m) => m.info.name.clone(),
            Self::Magnet(m) => m
                .display_name
                .clone()
                .unwrap_or_else(|| format!("magnet_{}", &m.info_hash.to_hex()[..12])),
        }
    }
}

/// Launch configuration for a BitTorrent download/seed session.
#[derive(Debug, Clone)]
pub struct TorrentLaunchOptions {
    pub source: TorrentSource,
    pub save_dir: PathBuf,
    pub sequential: bool,
    pub initial_priorities: Option<Vec<FilePriority>>,
    pub seed_ratio_limit: Option<f64>,
    pub start_paused: bool,
    pub wait_for_vpn: bool,
    pub dht_enabled: bool,
    pub pex_enabled: bool,
    pub lsd_enabled: bool,
    pub preserve_motw: bool,
    pub initial_peers: Vec<SocketAddr>,
}

struct InProgressPiece {
    data: Vec<u8>,
    block_received: Vec<bool>,
    block_requested_at: Vec<Option<Instant>>,
}

impl InProgressPiece {
    fn new(piece_len: usize) -> Self {
        let n_blocks = piece_len.div_ceil(BLOCK_SIZE as usize);
        Self {
            data: vec![0u8; piece_len],
            block_received: vec![false; n_blocks],
            block_requested_at: vec![None; n_blocks],
        }
    }

    fn is_complete(&self) -> bool {
        self.block_received.iter().all(|&b| b)
    }
}

struct MetadataAssembly {
    total_size: usize,
    chunks: Vec<Option<Vec<u8>>>,
    requested_at: Vec<Option<Instant>>,
}

impl MetadataAssembly {
    fn new(total_size: usize) -> Self {
        let n = total_size.div_ceil(16 * 1024);
        Self {
            total_size,
            chunks: vec![None; n],
            requested_at: vec![None; n],
        }
    }

    fn next_piece_to_request(&mut self) -> Option<usize> {
        let now = Instant::now();
        for i in 0..self.chunks.len() {
            if self.chunks[i].is_none() {
                let stale = self.requested_at[i]
                    .is_none_or(|t| now.saturating_duration_since(t) > Duration::from_secs(6));
                if stale {
                    self.requested_at[i] = Some(now);
                    return Some(i);
                }
            }
        }
        None
    }

    fn insert_chunk(&mut self, piece: usize, data: Vec<u8>) -> Option<Vec<u8>> {
        if piece >= self.chunks.len() {
            return None;
        }
        self.chunks[piece] = Some(data);
        if self.chunks.iter().all(Option::is_some) {
            let mut full = Vec::with_capacity(self.total_size);
            for bytes in self.chunks.iter().flatten() {
                full.extend_from_slice(bytes);
            }
            if full.len() == self.total_size {
                return Some(full);
            }
        }
        None
    }
}

struct TrackerEntry {
    tier: usize,
    url: String,
    status: String,
    seeds: u32,
    peers: u32,
    next_announce: Instant,
    message: String,
}

struct ConnectedPeerEntry {
    addr: SocketAddr,
    client: String,
    remote_choking: bool,
    local_choking: bool,
    peer_interested: bool,
    encrypted_ext: bool,
    progress: f32,
    down_meter: SpeedMeter,
    up_meter: SpeedMeter,
    downloaded_total: AtomicU64,
    uploaded_total: AtomicU64,
}

struct SwarmPieceState {
    info: Option<Arc<TorrentInfo>>,
    file_priorities: Vec<FilePriority>,
    piece_done: Vec<bool>,
    piece_availability: Vec<u16>,
    active_pieces: BTreeMap<usize, InProgressPiece>,
    metadata_assembly: Option<MetadataAssembly>,
    wanted_total_bytes: u64,
    wanted_done_bytes: u64,
}

impl SwarmPieceState {
    fn new_empty() -> Self {
        Self {
            info: None,
            file_priorities: Vec::new(),
            piece_done: Vec::new(),
            piece_availability: Vec::new(),
            active_pieces: BTreeMap::new(),
            metadata_assembly: None,
            wanted_total_bytes: 0,
            wanted_done_bytes: 0,
        }
    }

    fn attach_info(&mut self, info: Arc<TorrentInfo>, initial_prios: Option<&[FilePriority]>) {
        let n_files = info.files.len();
        let mut prios = vec![FilePriority::Normal; n_files];
        for (idx, f) in info.files.iter().enumerate() {
            if f.is_padding {
                prios[idx] = FilePriority::Skip;
            } else if let Some(init) = initial_prios
                && let Some(&p) = init.get(idx)
            {
                prios[idx] = p;
            }
        }
        let n_pieces = info.num_pieces();
        self.file_priorities = prios;
        self.piece_done = vec![false; n_pieces];
        self.piece_availability = vec![0u16; n_pieces];
        self.active_pieces.clear();
        self.metadata_assembly = None;
        self.info = Some(info);
        self.recompute_wanted_totals();
    }

    fn recompute_wanted_totals(&mut self) {
        let Some(ref info) = self.info else {
            self.wanted_total_bytes = 0;
            self.wanted_done_bytes = 0;
            return;
        };
        let mut total = 0u64;
        let mut done = 0u64;
        for p in 0..info.num_pieces() {
            if info.piece_priority(p, &self.file_priorities).is_wanted() {
                let sz = info.piece_size(p) as u64;
                total += sz;
                if self.piece_done.get(p).copied().unwrap_or(false) {
                    done += sz;
                }
            }
        }
        self.wanted_total_bytes = total;
        self.wanted_done_bytes = done;
    }

    fn all_wanted_complete(&self) -> bool {
        self.info.is_some()
            && self
                .info
                .as_ref()
                .is_some_and(|info| {
                    (0..info.num_pieces()).all(|p| {
                        !info.piece_priority(p, &self.file_priorities).is_wanted()
                            || self.piece_done[p]
                    })
                })
    }
}

/// Live handle to a running or paused BitTorrent swarm.
pub struct TorrentSession {
    pub info_hash: InfoHash,
    pub peer_id: [u8; 20],
    pub save_dir: PathBuf,
    pub throttle: HierarchicalThrottle,
    pub down_meter: SpeedMeter,
    pub up_meter: SpeedMeter,
    global_down_meter: Option<Arc<SpeedMeter>>,
    global_up_meter: Option<Arc<SpeedMeter>>,

    name: Mutex<String>,
    phase: Mutex<TorrentPhase>,
    error_message: Mutex<Option<String>>,
    state: Mutex<SwarmPieceState>,
    trackers: Mutex<Vec<TrackerEntry>>,
    webseeds: Mutex<Vec<String>>,
    known_peers: Mutex<BTreeSet<SocketAddr>>,
    connected_peers: Mutex<HashMap<SocketAddr, Arc<ConnectedPeerEntry>>>,

    pub downloaded_wire_bytes: AtomicU64,
    pub uploaded_wire_bytes: AtomicU64,
    pub wasted_bytes: AtomicU64,
    pub hash_fails: AtomicU64,

    sequential: AtomicBool,
    dht_enabled: AtomicBool,
    pex_enabled: AtomicBool,
    lsd_enabled: AtomicBool,
    preserve_motw: bool,
    seed_ratio_limit: Mutex<Option<f64>>,
    local_bind_ip: Mutex<Option<IpAddr>>,
    magnet_select_only: Option<BTreeSet<usize>>,

    cancelled: AtomicBool,
    wake_notify: Notify,
    peer_rx_tx: mpsc::Sender<SocketAddr>,
    dht: Arc<DhtService>,
    port_ctrl: Arc<PortController>,
}

impl TorrentSession {
    pub fn spawn(
        opts: TorrentLaunchOptions,
        throttle: HierarchicalThrottle,
        dht: Arc<DhtService>,
        port_ctrl: Arc<PortController>,
        local_bind_ip: Option<IpAddr>,
        global_down_meter: Option<Arc<SpeedMeter>>,
        global_up_meter: Option<Arc<SpeedMeter>>,
    ) -> Arc<Self> {
        let info_hash = opts.source.info_hash();
        let initial_name = opts.source.initial_name();
        let peer_id = generate_peer_id();

        let mut swarm_state = SwarmPieceState::new_empty();
        let mut tracker_entries = Vec::new();
        let mut magnet_select_only = None;

        let webseeds = match &opts.source {
            TorrentSource::Metainfo(meta) => {
                let info_arc = Arc::new(meta.info.clone());
                swarm_state.attach_info(info_arc, opts.initial_priorities.as_deref());
                for (tier_idx, tier) in meta.announce_tiers.iter().enumerate() {
                    for url in tier {
                        tracker_entries.push(TrackerEntry {
                            tier: tier_idx,
                            url: url.clone(),
                            status: "Queued".into(),
                            seeds: 0,
                            peers: 0,
                            next_announce: Instant::now(),
                            message: String::new(),
                        });
                    }
                }
                meta.webseeds.clone()
            }
            TorrentSource::Magnet(mag) => {
                magnet_select_only = mag.select_only.clone();
                for (idx, url) in mag.trackers.iter().enumerate() {
                    tracker_entries.push(TrackerEntry {
                        tier: idx,
                        url: url.clone(),
                        status: "Queued".into(),
                        seeds: 0,
                        peers: 0,
                        next_announce: Instant::now(),
                        message: String::new(),
                    });
                }
                mag.webseeds.clone()
            }
        };

        let initial_phase = if opts.wait_for_vpn {
            TorrentPhase::WaitingForVpn
        } else if opts.start_paused {
            TorrentPhase::Paused
        } else if swarm_state.info.is_some() {
            TorrentPhase::CheckingFiles
        } else {
            TorrentPhase::ResolvingMetadata
        };

        let mut initial_peer_set = BTreeSet::new();
        for p in opts.initial_peers {
            initial_peer_set.insert(p);
        }

        let (peer_tx, peer_rx) = mpsc::channel(256);

        let session = Arc::new(Self {
            info_hash,
            peer_id,
            save_dir: opts.save_dir,
            throttle,
            down_meter: SpeedMeter::new(),
            up_meter: SpeedMeter::new(),
            global_down_meter,
            global_up_meter,
            name: Mutex::new(initial_name),
            phase: Mutex::new(initial_phase),
            error_message: Mutex::new(None),
            state: Mutex::new(swarm_state),
            trackers: Mutex::new(tracker_entries),
            webseeds: Mutex::new(webseeds),
            known_peers: Mutex::new(initial_peer_set),
            connected_peers: Mutex::new(HashMap::new()),
            downloaded_wire_bytes: AtomicU64::new(0),
            uploaded_wire_bytes: AtomicU64::new(0),
            wasted_bytes: AtomicU64::new(0),
            hash_fails: AtomicU64::new(0),
            sequential: AtomicBool::new(opts.sequential),
            dht_enabled: AtomicBool::new(opts.dht_enabled),
            pex_enabled: AtomicBool::new(opts.pex_enabled),
            lsd_enabled: AtomicBool::new(opts.lsd_enabled),
            preserve_motw: opts.preserve_motw,
            seed_ratio_limit: Mutex::new(opts.seed_ratio_limit),
            local_bind_ip: Mutex::new(local_bind_ip),
            magnet_select_only,
            cancelled: AtomicBool::new(false),
            wake_notify: Notify::new(),
            peer_rx_tx: peer_tx,
            dht,
            port_ctrl,
        });

        let runner = Arc::clone(&session);
        tokio::spawn(async move {
            runner.run_coordinator(peer_rx).await;
        });

        session
    }

    pub fn name(&self) -> String {
        self.name.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn phase(&self) -> TorrentPhase {
        *self.phase.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn error_message(&self) -> Option<String> {
        self.error_message
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_private(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .info
            .as_ref()
            .is_some_and(|i| i.private)
    }

    pub fn is_sequential(&self) -> bool {
        self.sequential.load(Ordering::Acquire)
    }

    pub fn set_sequential(&self, seq: bool) {
        self.sequential.store(seq, Ordering::Release);
    }

    pub fn set_dht_pex_lsd(&self, dht: bool, pex: bool, lsd: bool) {
        self.dht_enabled.store(dht, Ordering::Release);
        self.pex_enabled.store(pex, Ordering::Release);
        self.lsd_enabled.store(lsd, Ordering::Release);
        self.wake_notify.notify_waiters();
    }

    pub fn set_seed_ratio_limit(&self, ratio: Option<f64>) {
        *self.seed_ratio_limit.lock().unwrap_or_else(|e| e.into_inner()) = ratio;
        self.wake_notify.notify_waiters();
    }

    pub fn seed_ratio_limit(&self) -> Option<f64> {
        *self.seed_ratio_limit.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_local_bind_ip(&self, ip: Option<IpAddr>) {
        *self.local_bind_ip.lock().unwrap_or_else(|e| e.into_inner()) = ip;
    }

    pub fn add_peer_addr(&self, addr: SocketAddr) {
        self.known_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(addr);
        let _ = self.peer_rx_tx.try_send(addr);
        self.wake_notify.notify_waiters();
    }

    pub fn add_tracker(&self, url: String) {
        let trimmed = url.trim().to_owned();
        if trimmed.is_empty() {
            return;
        }
        let mut g = self.trackers.lock().unwrap_or_else(|e| e.into_inner());
        if !g.iter().any(|t| t.url == trimmed) {
            let tier = g.len();
            g.push(TrackerEntry {
                tier,
                url: trimmed,
                status: "Queued".into(),
                seeds: 0,
                peers: 0,
                next_announce: Instant::now(),
                message: String::new(),
            });
            drop(g);
            self.wake_notify.notify_waiters();
        }
    }

    pub fn pause(&self) {
        let mut ph = self.phase.lock().unwrap_or_else(|e| e.into_inner());
        if !matches!(*ph, TorrentPhase::Completed) {
            *ph = TorrentPhase::Paused;
        }
        drop(ph);
        self.dht.stop_lookup(self.info_hash);
        self.wake_notify.notify_waiters();
    }

    pub fn pause_on_vpn_drop(&self) {
        let mut ph = self.phase.lock().unwrap_or_else(|e| e.into_inner());
        if ph.is_network_active() || *ph == TorrentPhase::CheckingFiles {
            *ph = TorrentPhase::PausedVpnDrop;
            drop(ph);
            self.dht.stop_lookup(self.info_hash);
            self.wake_notify.notify_waiters();
        }
    }

    pub fn resume(&self) {
        let has_info = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .info
            .is_some();
        let all_done = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .all_wanted_complete();
        let mut ph = self.phase.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(
            *ph,
            TorrentPhase::Paused
                | TorrentPhase::WaitingForVpn
                | TorrentPhase::PausedVpnDrop
                | TorrentPhase::Error
                | TorrentPhase::Completed
        ) {
            *self.error_message.lock().unwrap_or_else(|e| e.into_inner()) = None;
            *ph = if !has_info {
                TorrentPhase::ResolvingMetadata
            } else if all_done {
                TorrentPhase::Seeding
            } else {
                TorrentPhase::Downloading
            };
        }
        drop(ph);
        self.wake_notify.notify_waiters();
    }

    pub fn force_reannounce(&self) {
        let now = Instant::now();
        let mut trs = self.trackers.lock().unwrap_or_else(|e| e.into_inner());
        for t in trs.iter_mut() {
            t.next_announce = now;
        }
        drop(trs);
        if self.dht_enabled.load(Ordering::Acquire) && !self.is_private() {
            self.dht.start_lookup(
                self.info_hash,
                self.port_ctrl.listen_port(),
                self.peer_rx_tx.clone(),
            );
        }
        self.wake_notify.notify_waiters();
    }

    pub fn force_recheck(self: &Arc<Self>) {
        let has_info = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .info
            .is_some();
        if !has_info {
            return;
        }
        *self.phase.lock().unwrap_or_else(|e| e.into_inner()) = TorrentPhase::CheckingFiles;
        self.wake_notify.notify_waiters();
    }

    pub fn set_file_priority(&self, file_index: usize, priority: FilePriority) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = st.file_priorities.get_mut(file_index)
            && *slot != priority
        {
            *slot = priority;
            st.recompute_wanted_totals();
            let done = st.all_wanted_complete();
            drop(st);
            let mut ph = self.phase.lock().unwrap_or_else(|e| e.into_inner());
            if *ph == TorrentPhase::Seeding && !done {
                *ph = TorrentPhase::Downloading;
            }
            drop(ph);
            self.wake_notify.notify_waiters();
        }
    }

    pub fn cancel(&self, delete_downloaded_files: bool) {
        self.cancelled.store(true, Ordering::Release);
        self.dht.stop_lookup(self.info_hash);
        self.port_ctrl.unregister_swarm(self.info_hash);
        self.wake_notify.notify_waiters();

        if delete_downloaded_files
            && let Some(info) = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .info
                .clone()
        {
            if info.is_multi_file {
                let root = self.save_dir.join(&info.name);
                let _ = fs::remove_dir_all(root);
            } else if let Some(first) = info.files.first() {
                let _ = fs::remove_file(self.save_dir.join(&first.rel_path));
            }
        }
    }

    pub fn magnet_uri(&self) -> String {
        let trs: Vec<String> = self
            .trackers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|t| t.url.clone())
            .collect();
        let ws = self.webseeds.lock().unwrap_or_else(|e| e.into_inner()).clone();
        MagnetUri {
            info_hash: self.info_hash,
            display_name: Some(self.name()),
            trackers: trs,
            webseeds: ws,
            select_only: None,
        }
        .to_uri_string()
    }

    /// Destination path to reveal or open in ZipCat's Dual-Pane Explorer.
    pub fn primary_output_path(&self) -> PathBuf {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref info) = st.info {
            if info.is_multi_file {
                return self.save_dir.join(&info.name);
            } else if let Some(f) = info.files.first() {
                return self.save_dir.join(&f.rel_path);
            }
        }
        self.save_dir.clone()
    }

    /// Fast progress metrics `(wanted_done_bytes, wanted_total_bytes, share_ratio, connected_peers, known_seeds)`.
    pub fn progress_metrics(&self) -> (u64, u64, f64, usize, u32) {
        let (done, total) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (st.wanted_done_bytes, st.wanted_total_bytes)
        };
        let up = self.uploaded_wire_bytes.load(Ordering::Relaxed);
        let dl_base = done.max(self.downloaded_wire_bytes.load(Ordering::Relaxed));
        let ratio = if dl_base == 0 {
            0.0
        } else {
            up as f64 / dl_base as f64
        };
        let peers = self
            .connected_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        let seeds: u32 = self
            .trackers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|t| t.seeds)
            .max()
            .unwrap_or(0);
        (done, total, ratio, peers, seeds)
    }

    pub fn piece_visual_map(&self, max_buckets: usize) -> Vec<PieceVisualState> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref info) = st.info else {
            return Vec::new();
        };
        let n = info.num_pieces();
        if n == 0 || max_buckets == 0 {
            return Vec::new();
        }
        let buckets = n.min(max_buckets);
        let mut out = Vec::with_capacity(buckets);
        for b in 0..buckets {
            let start = b * n / buckets;
            let end = ((b + 1) * n / buckets).max(start + 1).min(n);
            let mut any_in_prog = false;
            let mut any_wanted = false;
            let mut all_done = true;
            for p in start..end {
                let wanted = info.piece_priority(p, &st.file_priorities).is_wanted();
                if wanted {
                    any_wanted = true;
                    if !st.piece_done[p] {
                        all_done = false;
                    }
                    if st.active_pieces.contains_key(&p) {
                        any_in_prog = true;
                    }
                }
            }
            let vis = if !any_wanted {
                PieceVisualState::Skipped
            } else if all_done {
                PieceVisualState::Verified
            } else if any_in_prog {
                PieceVisualState::InProgress
            } else {
                PieceVisualState::Missing
            };
            out.push(vis);
        }
        out
    }

    pub fn file_snapshots(&self) -> Vec<TorrentFileSnapshot> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref info) = st.info else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(info.files.len());
        for f in &info.files {
            if f.is_padding {
                continue;
            }
            let prio = st
                .file_priorities
                .get(f.index)
                .copied()
                .unwrap_or(FilePriority::Normal);
            let (dl_bytes, prog) = if f.length == 0 {
                (0, 1.0)
            } else {
                let first_p = (f.offset / info.piece_length) as usize;
                let last_p = ((f.offset + f.length - 1) / info.piece_length) as usize;
                let mut verified_for_file = 0u64;
                let end_p = last_p.min(info.num_pieces().saturating_sub(1));
                for (p, &is_done) in st
                    .piece_done
                    .iter()
                    .enumerate()
                    .take(end_p + 1)
                    .skip(first_p)
                {
                    if is_done {
                        let p_start = p as u64 * info.piece_length;
                        let p_end = p_start + info.piece_size(p) as u64;
                        let ov_s = f.offset.max(p_start);
                        let ov_e = (f.offset + f.length).min(p_end);
                        if ov_e > ov_s {
                            verified_for_file += ov_e - ov_s;
                        }
                    }
                }
                (
                    verified_for_file,
                    (verified_for_file as f32 / f.length as f32).clamp(0.0, 1.0),
                )
            };
            out.push(TorrentFileSnapshot {
                index: f.index,
                display_path: f.display_path.clone(),
                rel_path: f.rel_path.clone(),
                size_bytes: f.length,
                downloaded_bytes: dl_bytes,
                progress: prog,
                priority: prio,
            });
        }
        out
    }

    pub fn tracker_snapshots(&self) -> Vec<TrackerStatusSnapshot> {
        let now = Instant::now();
        self.trackers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|t| TrackerStatusSnapshot {
                tier: t.tier,
                url: t.url.clone(),
                status: t.status.clone(),
                seeds: t.seeds,
                peers: t.peers,
                next_announce_secs: t.next_announce.saturating_duration_since(now).as_secs(),
                message: t.message.clone(),
            })
            .collect()
    }

    pub fn peer_snapshots(&self) -> Vec<PeerSnapshot> {
        let g = self.connected_peers.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(g.len());
        for p in g.values() {
            let mut flags = String::new();
            if !p.remote_choking {
                flags.push('D');
            }
            if p.peer_interested && !p.local_choking {
                flags.push('U');
            }
            if p.encrypted_ext {
                flags.push('E');
            }
            if flags.is_empty() {
                flags.push('-');
            }
            out.push(PeerSnapshot {
                addr: p.addr,
                client: p.client.clone(),
                flags,
                progress: p.progress,
                down_bps: p.down_meter.current_bps(),
                up_bps: p.up_meter.current_bps(),
                downloaded_total: p.downloaded_total.load(Ordering::Relaxed),
                uploaded_total: p.uploaded_total.load(Ordering::Relaxed),
            });
        }
        out.sort_by(|a, b| b.down_bps.cmp(&a.down_bps).then_with(|| a.addr.cmp(&b.addr)));
        out
    }

    async fn run_coordinator(self: Arc<Self>, mut dht_peer_rx: mpsc::Receiver<SocketAddr>) {
        let _ = fs::create_dir_all(&self.save_dir);
        let (inbound_tx, mut inbound_rx) = mpsc::channel::<AcceptedPeerConnection>(32);
        self.port_ctrl.register_swarm(self.info_hash, inbound_tx);

        let mut tick = tokio::time::interval(Duration::from_millis(900));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_lsd = Instant::now()
            .checked_sub(Duration::from_secs(300))
            .unwrap_or_else(Instant::now);
        let mut dht_registered = false;
        let mut webseeds_launched = false;

        loop {
            if self.cancelled.load(Ordering::Acquire) {
                break;
            }

            let phase = self.phase();

            if phase == TorrentPhase::CheckingFiles {
                self.perform_blocking_sha1_recheck().await;
                continue;
            }

            if !phase.is_network_active() {
                if dht_registered {
                    self.dht.stop_lookup(self.info_hash);
                    dht_registered = false;
                }
                tokio::select! {
                    _ = self.wake_notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
                continue;
            }

            // 1. Check Share Ratio cap while seeding
            if phase == TorrentPhase::Seeding
                && let Some(limit) = self.seed_ratio_limit()
            {
                let (_, _, ratio, _, _) = self.progress_metrics();
                if ratio >= limit {
                    *self.phase.lock().unwrap_or_else(|e| e.into_inner()) = TorrentPhase::Completed;
                    self.dht.stop_lookup(self.info_hash);
                    dht_registered = false;
                    continue;
                }
            }

            // 2. Register DHT lookup if enabled & not a private torrent
            let want_dht = self.dht_enabled.load(Ordering::Acquire) && !self.is_private();
            if want_dht && !dht_registered {
                self.dht.start_lookup(
                    self.info_hash,
                    self.port_ctrl.listen_port(),
                    self.peer_rx_tx.clone(),
                );
                dht_registered = true;
            } else if !want_dht && dht_registered {
                self.dht.stop_lookup(self.info_hash);
                dht_registered = false;
            }

            // 3. Periodic LSD multicast announce (every 120s when enabled, non-private, and not VPN-bound)
            let bind_ip = *self.local_bind_ip.lock().unwrap_or_else(|e| e.into_inner());
            if self.lsd_enabled.load(Ordering::Acquire)
                && !self.is_private()
                && bind_ip.is_none()
                && last_lsd.elapsed() >= Duration::from_secs(120)
            {
                last_lsd = Instant::now();
                let ih = self.info_hash;
                let port = self.port_ctrl.listen_port();
                tokio::spawn(async move {
                    send_lsd_multicast_announce(ih, port).await;
                });
            }

            // 4. Due Tracker Announces
            self.poll_due_trackers(bind_ip);

            // 5. Launch BEP-19 HTTP WebSeeds once `TorrentInfo` is available
            if !webseeds_launched && phase == TorrentPhase::Downloading {
                let has_info = self
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .info
                    .is_some();
                let ws_list = self.webseeds.lock().unwrap_or_else(|e| e.into_inner()).clone();
                if has_info && !ws_list.is_empty() {
                    webseeds_launched = true;
                    for ws_url in ws_list {
                        let s = Arc::clone(&self);
                        tokio::spawn(async move {
                            s.run_webseed_worker(ws_url).await;
                        });
                    }
                }
            }

            // 6. Dial known unconnected peers up to `MAX_ACTIVE_PEERS`
            self.dial_available_peers(bind_ip);

            tokio::select! {
                _ = tick.tick() => {}
                _ = self.wake_notify.notified() => {}
                Some(new_peer) = dht_peer_rx.recv() => {
                    self.known_peers.lock().unwrap_or_else(|e| e.into_inner()).insert(new_peer);
                    self.dial_available_peers(bind_ip);
                }
                Some(inbound) = inbound_rx.recv() => {
                    if self.phase().is_network_active() {
                        let active_n = self.connected_peers.lock().unwrap_or_else(|e| e.into_inner()).len();
                        if active_n < MAX_ACTIVE_PEERS {
                            let s = Arc::clone(&self);
                            tokio::spawn(async move {
                                s.run_inbound_peer(inbound).await;
                            });
                        }
                    }
                }
            }
        }

        self.dht.stop_lookup(self.info_hash);
        self.port_ctrl.unregister_swarm(self.info_hash);
    }

    async fn perform_blocking_sha1_recheck(self: &Arc<Self>) {
        let info_opt = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .info
            .clone();
        let Some(info) = info_opt else {
            *self.phase.lock().unwrap_or_else(|e| e.into_inner()) = TorrentPhase::ResolvingMetadata;
            return;
        };

        let save_dir = self.save_dir.clone();
        let verified_bits = tokio::task::spawn_blocking(move || {
            let mut done = vec![false; info.num_pieces()];
            for (p, slot) in done.iter_mut().enumerate() {
                if let Ok(buf) = read_piece_from_disk(&info, &save_dir, p)
                    && info.verify_piece(p, &buf)
                {
                    *slot = true;
                }
            }
            done
        })
        .await
        .unwrap_or_default();

        let all_done = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if verified_bits.len() == st.piece_done.len() {
                st.piece_done = verified_bits;
                st.active_pieces.clear();
                st.recompute_wanted_totals();
            }
            st.all_wanted_complete()
        };

        let mut ph = self.phase.lock().unwrap_or_else(|e| e.into_inner());
        if *ph == TorrentPhase::CheckingFiles {
            *ph = if all_done {
                if self.seed_ratio_limit() == Some(0.0) {
                    TorrentPhase::Completed
                } else {
                    TorrentPhase::Seeding
                }
            } else {
                TorrentPhase::Downloading
            };
        }
        drop(ph);
        self.wake_notify.notify_waiters();
    }

    fn poll_due_trackers(self: &Arc<Self>, bind_ip: Option<IpAddr>) {
        let now = Instant::now();
        let mut due = Vec::new();
        {
            let mut trs = self.trackers.lock().unwrap_or_else(|e| e.into_inner());
            for (idx, t) in trs.iter_mut().enumerate() {
                if now >= t.next_announce && t.status != "Updating…" {
                    t.status = "Updating…".into();
                    t.next_announce = now + Duration::from_secs(60);
                    due.push((idx, t.url.clone()));
                }
            }
        }
        if due.is_empty() {
            return;
        }

        let (done, total, _, _, _) = self.progress_metrics();
        let left = total.saturating_sub(done);
        let params = TrackerAnnounceParams {
            info_hash: self.info_hash,
            peer_id: self.peer_id,
            listen_port: self.port_ctrl.listen_port(),
            uploaded: self.uploaded_wire_bytes.load(Ordering::Relaxed),
            downloaded: self.downloaded_wire_bytes.load(Ordering::Relaxed),
            left,
            event: TrackerEvent::Started,
            local_bind_ip: bind_ip,
        };

        for (idx, url) in due {
            let s = Arc::clone(self);
            let p = params.clone();
            tokio::spawn(async move {
                match announce_tracker(&url, &p).await {
                    Ok(resp) => {
                        {
                            let mut trs = s.trackers.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(entry) = trs.get_mut(idx) {
                                entry.status = "Working".into();
                                entry.seeds = resp.seeders.unwrap_or(0);
                                entry.peers = resp.leechers.unwrap_or(resp.peers.len() as u32);
                                entry.next_announce =
                                    Instant::now() + Duration::from_secs(resp.interval_secs);
                                entry.message.clear();
                            }
                        }
                        if !resp.peers.is_empty() {
                            let mut kp = s.known_peers.lock().unwrap_or_else(|e| e.into_inner());
                            for addr in resp.peers {
                                kp.insert(addr);
                            }
                            drop(kp);
                            s.wake_notify.notify_waiters();
                        }
                    }
                    Err(e) => {
                        let mut trs = s.trackers.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(entry) = trs.get_mut(idx) {
                            entry.status = "Error".into();
                            entry.next_announce = Instant::now() + Duration::from_secs(120);
                            entry.message = e.to_string();
                        }
                    }
                }
            });
        }
    }

    fn dial_available_peers(self: &Arc<Self>, bind_ip: Option<IpAddr>) {
        let connected: BTreeSet<SocketAddr> = self
            .connected_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect();
        if connected.len() >= MAX_ACTIVE_PEERS {
            return;
        }
        let slots = (MAX_ACTIVE_PEERS - connected.len()).min(12);

        let candidates: Vec<SocketAddr> = {
            let kp = self.known_peers.lock().unwrap_or_else(|e| e.into_inner());
            kp.iter()
                .copied()
                .filter(|addr| !connected.contains(addr))
                .take(slots)
                .collect()
        };

        for addr in candidates {
            let s = Arc::clone(self);
            tokio::spawn(async move {
                s.run_outbound_peer(addr, bind_ip).await;
            });
        }
    }

    async fn run_outbound_peer(self: Arc<Self>, addr: SocketAddr, bind_ip: Option<IpAddr>) {
        if addr.port() == self.port_ctrl.listen_port() && addr.ip().is_loopback() {
            // Still allow localhost tests on distinct ports!
        }

        let stream_res = async {
            if let Some(bip) = bind_ip {
                if bip.is_ipv4() != addr.is_ipv4() {
                    return Err(DlError::Protocol("Address family mismatch for bound VPN IP".into()));
                }
                let sock = if bip.is_ipv4() {
                    TcpSocket::new_v4()?
                } else {
                    TcpSocket::new_v6()?
                };
                sock.bind(SocketAddr::new(bip, 0))?;
                tokio::time::timeout(Duration::from_secs(7), sock.connect(addr))
                    .await
                    .map_err(|_| DlError::Protocol("Peer connect timeout".into()))?
                    .map_err(DlError::Io)
            } else {
                tokio::time::timeout(Duration::from_secs(7), tokio::net::TcpStream::connect(addr))
                    .await
                    .map_err(|_| DlError::Protocol("Peer connect timeout".into()))?
                    .map_err(DlError::Io)
            }
        }
        .await;

        let Ok(mut stream) = stream_res else {
            return;
        };
        let _ = stream.set_nodelay(true);

        let Ok((remote_id, reserved)) =
            handshake_outbound(&mut stream, self.info_hash, &self.peer_id).await
        else {
            return;
        };

        self.drive_peer_session(stream, addr, remote_id, reserved)
            .await;
    }

    async fn run_inbound_peer(self: Arc<Self>, mut acc: AcceptedPeerConnection) {
        if acc.remote_peer_id == self.peer_id {
            return;
        }
        if handshake_inbound_reply(&mut acc.stream, self.info_hash, &self.peer_id)
            .await
            .is_err()
        {
            return;
        }
        self.drive_peer_session(
            acc.stream,
            acc.peer_addr,
            acc.remote_peer_id,
            acc.remote_reserved,
        )
        .await;
    }

    async fn drive_peer_session(
        self: Arc<Self>,
        mut stream: tokio::net::TcpStream,
        addr: SocketAddr,
        remote_peer_id: [u8; 20],
        remote_reserved: [u8; 8],
    ) {
        if remote_peer_id == self.peer_id {
            return;
        }
        let supports_ext = peer_supports_extensions(&remote_reserved);
        let supports_fast = peer_supports_fast(&remote_reserved);

        let entry = Arc::new(ConnectedPeerEntry {
            addr,
            client: decode_peer_client(&remote_peer_id, None),
            remote_choking: true,
            local_choking: false,
            peer_interested: false,
            encrypted_ext: supports_ext,
            progress: 0.0,
            down_meter: SpeedMeter::new(),
            up_meter: SpeedMeter::new(),
            downloaded_total: AtomicU64::new(0),
            uploaded_total: AtomicU64::new(0),
        });

        {
            let mut cp = self.connected_peers.lock().unwrap_or_else(|e| e.into_inner());
            if cp.contains_key(&addr) || cp.len() >= MAX_ACTIVE_PEERS {
                return;
            }
            cp.insert(addr, Arc::clone(&entry));
        }

        let _cleanup = PeerCleanupGuard {
            session: Arc::clone(&self),
            addr,
            peer_bitfield: Vec::new(),
        };

        // Send BEP-10 Extended Handshake + our current Bitfield + Unchoke + Interested
        if supports_ext {
            let meta_sz = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .info
                .as_ref()
                .map(|i| i.raw_info_bytes.len());
            let allow_pex = self.pex_enabled.load(Ordering::Acquire) && !self.is_private();
            let ext_hs = build_local_ext_handshake(self.port_ctrl.listen_port(), meta_sz, allow_pex);
            if write_peer_message(&mut stream, &ext_hs).await.is_err() {
                return;
            }
        }

        {
            let bf_msg = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.info.is_some() {
                    let any_done = st.piece_done.iter().any(|&b| b);
                    let all_done = !st.piece_done.is_empty() && st.piece_done.iter().all(|&b| b);
                    if all_done && supports_fast {
                        Some(PeerMessage::HaveAll)
                    } else if any_done {
                        Some(PeerMessage::Bitfield(pack_bitfield(&st.piece_done)))
                    } else if supports_fast {
                        Some(PeerMessage::HaveNone)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(m) = bf_msg
                && write_peer_message(&mut stream, &m).await.is_err()
            {
                return;
            }
        }

        let _ = write_peer_message(&mut stream, &PeerMessage::Unchoke).await;
        let _ = write_peer_message(&mut stream, &PeerMessage::Interested).await;

        let mut remote_ext = PeerExtensionHandshake::default();
        let mut remote_choking = true;
        let mut peer_bf: Vec<u8> = Vec::new();
        let mut peer_has_all = false;
        let mut in_flight: BTreeSet<(usize, usize)> = BTreeSet::new(); // (piece_idx, block_idx)
        let mut known_piece_count = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .piece_done
            .len();

        let mut keepalive_tick = tokio::time::interval(Duration::from_secs(30));
        keepalive_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            if self.cancelled.load(Ordering::Acquire) || !self.phase().is_network_active() {
                break;
            }

            // Resize peer bitfield once metadata finishes resolving
            if known_piece_count == 0 {
                let cur_n = self
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .piece_done
                    .len();
                if cur_n > 0 {
                    known_piece_count = cur_n;
                    if peer_bf.len() < cur_n.div_ceil(8) {
                        peer_bf.resize(cur_n.div_ceil(8), if peer_has_all { 0xff } else { 0 });
                    }
                }
            }

            // 1. If we still need magnet metadata & peer supports BEP-9 `ut_metadata`, request next metadata chunk
            if self.phase() == TorrentPhase::ResolvingMetadata
                && let (Some(ut_id), Some(meta_sz)) =
                    (remote_ext.ut_metadata_id, remote_ext.metadata_size)
            {
                let mut meta_reqs = Vec::new();
                {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if st.info.is_none() {
                        let asm = st
                            .metadata_assembly
                            .get_or_insert_with(|| MetadataAssembly::new(meta_sz));
                        for _ in 0..4 {
                            if let Some(p) = asm.next_piece_to_request() {
                                meta_reqs.push(build_ut_metadata_request(ut_id, p));
                            } else {
                                break;
                            }
                        }
                    }
                }
                for req in meta_reqs {
                    if write_peer_message(&mut stream, &req).await.is_err() {
                        return;
                    }
                }
            }

            // 2. Fill block request pipeline when unchoked and downloading
            if !remote_choking && self.phase() == TorrentPhase::Downloading {
                let max_pipe = PIPELINE_DEPTH.min(remote_ext.reqq.max(8));
                if in_flight.len() < max_pipe {
                    let reqs = self.claim_blocks_for_peer(
                        &peer_bf,
                        peer_has_all,
                        max_pipe - in_flight.len(),
                        &mut in_flight,
                    );
                    for r in reqs {
                        if write_peer_message(&mut stream, &r).await.is_err() {
                            return;
                        }
                    }
                }
            }

            tokio::select! {
                _ = self.wake_notify.notified() => {}
                _ = keepalive_tick.tick() => {
                    if write_peer_message(&mut stream, &PeerMessage::KeepAlive).await.is_err() {
                        break;
                    }
                }
                msg_res = tokio::time::timeout(Duration::from_secs(90), read_peer_message(&mut stream)) => {
                    let Ok(Ok(msg)) = msg_res else {
                        break;
                    };
                    match msg {
                        PeerMessage::KeepAlive => {}
                        PeerMessage::Choke => {
                            remote_choking = true;
                            in_flight.clear();
                            self.update_peer_flags(addr, Some(true), None, None, None);
                        }
                        PeerMessage::Unchoke => {
                            remote_choking = false;
                            self.update_peer_flags(addr, Some(false), None, None, None);
                        }
                        PeerMessage::Interested => {
                            self.update_peer_flags(addr, None, Some(true), None, None);
                            let _ = write_peer_message(&mut stream, &PeerMessage::Unchoke).await;
                        }
                        PeerMessage::NotInterested => {
                            self.update_peer_flags(addr, None, Some(false), None, None);
                        }
                        PeerMessage::Have(idx) => {
                            let p = idx as usize;
                            if known_piece_count > 0 && p < known_piece_count {
                                if peer_bf.len() < known_piece_count.div_ceil(8) {
                                    peer_bf.resize(known_piece_count.div_ceil(8), 0);
                                }
                                if !bitfield_has(&peer_bf, p) {
                                    bitfield_set(&mut peer_bf, p);
                                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                                    if let Some(av) = st.piece_availability.get_mut(p) {
                                        *av = av.saturating_add(1);
                                    }
                                }
                                let prog = count_peer_progress(&peer_bf, known_piece_count);
                                self.update_peer_flags(addr, None, None, Some(prog), None);
                            }
                        }
                        PeerMessage::Bitfield(bf) => {
                            peer_bf = bf;
                            if known_piece_count > 0 {
                                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                                for p in 0..known_piece_count {
                                    if bitfield_has(&peer_bf, p)
                                        && let Some(av) = st.piece_availability.get_mut(p)
                                    {
                                        *av = av.saturating_add(1);
                                    }
                                }
                                drop(st);
                                let prog = count_peer_progress(&peer_bf, known_piece_count);
                                self.update_peer_flags(addr, None, None, Some(prog), None);
                            }
                        }
                        PeerMessage::HaveAll => {
                            peer_has_all = true;
                            if known_piece_count > 0 {
                                peer_bf = vec![0xff; known_piece_count.div_ceil(8)];
                                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                                for av in &mut st.piece_availability {
                                    *av = av.saturating_add(1);
                                }
                            }
                            self.update_peer_flags(addr, None, None, Some(1.0), None);
                        }
                        PeerMessage::HaveNone => {
                            peer_has_all = false;
                            self.update_peer_flags(addr, None, None, Some(0.0), None);
                        }
                        PeerMessage::RejectRequest { index, begin, .. } => {
                            let blk = (begin / BLOCK_SIZE) as usize;
                            in_flight.remove(&(index as usize, blk));
                        }
                        PeerMessage::Request { index, begin, length } => {
                            if length > 0
                                && length <= 128 * 1024
                                && let Some(block) = self.read_verified_block_for_upload(
                                    index as usize,
                                    begin as usize,
                                    length as usize,
                                )
                            {
                                self.throttle.consume_upload(block.len()).await;
                                let len_u64 = block.len() as u64;
                                let piece_msg = PeerMessage::Piece { index, begin, block };
                                if write_peer_message(&mut stream, &piece_msg).await.is_err() {
                                    break;
                                }
                                self.uploaded_wire_bytes.fetch_add(len_u64, Ordering::Relaxed);
                                self.up_meter.record(len_u64);
                                if let Some(ref gup) = self.global_up_meter {
                                    gup.record(len_u64);
                                }
                                entry.up_meter.record(len_u64);
                                entry.uploaded_total.fetch_add(len_u64, Ordering::Relaxed);
                            }
                        }
                        PeerMessage::Piece { index, begin, block } => {
                            let len = block.len();
                            self.throttle.consume_download(len).await;
                            let len_u64 = len as u64;
                            self.downloaded_wire_bytes.fetch_add(len_u64, Ordering::Relaxed);
                            self.down_meter.record(len_u64);
                            if let Some(ref gdn) = self.global_down_meter {
                                gdn.record(len_u64);
                            }
                            entry.down_meter.record(len_u64);
                            entry.downloaded_total.fetch_add(len_u64, Ordering::Relaxed);

                            let blk_idx = (begin / BLOCK_SIZE) as usize;
                            in_flight.remove(&(index as usize, blk_idx));

                            if let Some(have_idx) = self.ingest_downloaded_block(
                                index as usize,
                                begin as usize,
                                &block,
                            ).await {
                                let _ = write_peer_message(&mut stream, &PeerMessage::Have(have_idx as u32)).await;
                            }
                        }
                        PeerMessage::Extended { ext_id, payload } => {
                            if ext_id == 0 {
                                if let Ok(parsed_hs) = PeerExtensionHandshake::parse(&payload) {
                                    let cname = decode_peer_client(
                                        &remote_peer_id,
                                        parsed_hs.client_version.as_deref(),
                                    );
                                    self.update_peer_flags(addr, None, None, None, Some(cname));
                                    remote_ext = parsed_hs;
                                }
                            } else if ext_id == EXT_LOCAL_UT_METADATA {
                                if let Ok(pkt) = parse_ut_metadata_packet(&payload) {
                                    match pkt {
                                        UtMetadataPacket::Request { piece } => {
                                            if let Some(ut_id) = remote_ext.ut_metadata_id {
                                                let raw_opt = self
                                                    .state
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner())
                                                    .info
                                                    .as_ref()
                                                    .map(|i| i.raw_info_bytes.clone());
                                                let reply = build_ut_metadata_response(
                                                    ut_id,
                                                    piece,
                                                    raw_opt.as_deref(),
                                                );
                                                let _ = write_peer_message(&mut stream, &reply).await;
                                            }
                                        }
                                        UtMetadataPacket::Data { piece, total_size, chunk } => {
                                            self.ingest_ut_metadata_chunk(piece, total_size, chunk).await;
                                        }
                                        UtMetadataPacket::Reject { .. } => {}
                                    }
                                }
                            } else if ext_id == EXT_LOCAL_UT_PEX
                                && self.pex_enabled.load(Ordering::Acquire)
                                && !self.is_private()
                            {
                                let added = parse_ut_pex_added(&payload);
                                if !added.is_empty() {
                                    let mut kp = self.known_peers.lock().unwrap_or_else(|e| e.into_inner());
                                    for p in added {
                                        kp.insert(p);
                                    }
                                    drop(kp);
                                    self.wake_notify.notify_waiters();
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn update_peer_flags(
        &self,
        addr: SocketAddr,
        remote_choking: Option<bool>,
        peer_interested: Option<bool>,
        progress: Option<f32>,
        client_name: Option<String>,
    ) {
        let mut cp = self.connected_peers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = cp.get(&addr) {
            let updated = ConnectedPeerEntry {
                addr: existing.addr,
                client: client_name.unwrap_or_else(|| existing.client.clone()),
                remote_choking: remote_choking.unwrap_or(existing.remote_choking),
                local_choking: existing.local_choking,
                peer_interested: peer_interested.unwrap_or(existing.peer_interested),
                encrypted_ext: existing.encrypted_ext,
                progress: progress.unwrap_or(existing.progress),
                down_meter: SpeedMeter::new(),
                up_meter: SpeedMeter::new(),
                downloaded_total: AtomicU64::new(existing.downloaded_total.load(Ordering::Relaxed)),
                uploaded_total: AtomicU64::new(existing.uploaded_total.load(Ordering::Relaxed)),
            };
            // Preserve live meters when only metadata changed
            cp.insert(addr, Arc::new(updated));
        }
    }

    async fn ingest_ut_metadata_chunk(&self, piece: usize, total_size: usize, chunk: Vec<u8>) {
        if total_size == 0 || total_size > 16 * 1024 * 1024 {
            return;
        }
        let assembled_opt = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.info.is_some() {
                return;
            }
            let asm = st
                .metadata_assembly
                .get_or_insert_with(|| MetadataAssembly::new(total_size));
            if asm.total_size != total_size {
                *asm = MetadataAssembly::new(total_size);
            }
            asm.insert_chunk(piece, chunk)
        };

        let Some(raw_info) = assembled_opt else {
            return;
        };

        // Verify SHA-1 digest of assembled BEP-9 `info` dictionary matches our magnet `info_hash`!
        let digest = Sha1::digest(&raw_info);
        if digest.as_slice() != self.info_hash.0 {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.metadata_assembly = None;
            return;
        }

        let Ok(parsed_info) = TorrentInfo::parse_from_raw_info(raw_info) else {
            return;
        };

        let mut init_prios = None;
        if let Some(ref so_set) = self.magnet_select_only {
            let mut v = vec![FilePriority::Skip; parsed_info.files.len()];
            for &idx in so_set {
                if let Some(slot) = v.get_mut(idx) {
                    *slot = FilePriority::Normal;
                }
            }
            if v.iter().any(|p| p.is_wanted()) {
                init_prios = Some(v);
            }
        }

        *self.name.lock().unwrap_or_else(|e| e.into_inner()) = parsed_info.name.clone();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.attach_info(Arc::new(parsed_info), init_prios.as_deref());
        }
        // Immediately wake the coordinator + connected peer loops once metadata is attached!
        let mut ph = self.phase.lock().unwrap_or_else(|e| e.into_inner());
        if *ph == TorrentPhase::ResolvingMetadata {
            *ph = TorrentPhase::CheckingFiles;
        }
        drop(ph);
        self.wake_notify.notify_waiters();
    }

    fn claim_blocks_for_peer(
        &self,
        peer_bf: &[u8],
        peer_has_all: bool,
        max_to_claim: usize,
        in_flight: &mut BTreeSet<(usize, usize)>,
    ) -> Vec<PeerMessage> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(info) = st.info.clone() else {
            return Vec::new();
        };

        let now = Instant::now();
        let sequential = self.is_sequential();
        let remaining_wanted = (0..info.num_pieces())
            .filter(|&p| {
                !st.piece_done[p] && info.piece_priority(p, &st.file_priorities).is_wanted()
            })
            .count();
        let endgame = remaining_wanted <= 3;
        let stale_timeout = if endgame {
            Duration::from_millis(1800)
        } else {
            Duration::from_secs(12)
        };

        let peer_has = |p: usize| -> bool { peer_has_all || bitfield_has(peer_bf, p) };

        let mut msgs = Vec::with_capacity(max_to_claim);

        // 1. First claim unrequested blocks from already-started `active_pieces`
        let active_keys: Vec<usize> = st.active_pieces.keys().copied().collect();
        for p_idx in active_keys {
            if msgs.len() >= max_to_claim {
                return msgs;
            }
            if st.piece_done[p_idx] || !peer_has(p_idx) {
                continue;
            }
            let p_size = info.piece_size(p_idx);
            if let Some(ip) = st.active_pieces.get_mut(&p_idx) {
                for b_idx in 0..ip.block_received.len() {
                    if msgs.len() >= max_to_claim {
                        return msgs;
                    }
                    if ip.block_received[b_idx] || in_flight.contains(&(p_idx, b_idx)) {
                        continue;
                    }
                    let can_claim = ip.block_requested_at[b_idx]
                        .is_none_or(|t| now.saturating_duration_since(t) >= stale_timeout);
                    if can_claim {
                        ip.block_requested_at[b_idx] = Some(now);
                        in_flight.insert((p_idx, b_idx));
                        let begin = b_idx * BLOCK_SIZE as usize;
                        let len = (p_size - begin).min(BLOCK_SIZE as usize);
                        msgs.push(PeerMessage::Request {
                            index: p_idx as u32,
                            begin: begin as u32,
                            length: len as u32,
                        });
                    }
                }
            }
        }

        // 2. Pick new pieces (Priority tier first -> Sequential OR Rarest-First)
        while msgs.len() < max_to_claim {
            let mut best_piece: Option<(FilePriority, u16, usize)> = None;
            for p_idx in 0..info.num_pieces() {
                if st.piece_done[p_idx]
                    || st.active_pieces.contains_key(&p_idx)
                    || !peer_has(p_idx)
                {
                    continue;
                }
                let prio = info.piece_priority(p_idx, &st.file_priorities);
                if !prio.is_wanted() {
                    continue;
                }
                let rarity = if sequential {
                    0
                } else {
                    st.piece_availability.get(p_idx).copied().unwrap_or(0)
                };
                match best_piece {
                    None => best_piece = Some((prio, rarity, p_idx)),
                    Some((b_prio, b_rar, b_idx)) => {
                        let better = if prio != b_prio {
                            prio > b_prio
                        } else if sequential {
                            p_idx < b_idx
                        } else {
                            rarity < b_rar || (rarity == b_rar && p_idx < b_idx)
                        };
                        if better {
                            best_piece = Some((prio, rarity, p_idx));
                        }
                    }
                }
            }

            let Some((_, _, chosen)) = best_piece else {
                break;
            };
            let p_size = info.piece_size(chosen);
            let mut ip = InProgressPiece::new(p_size);
            for b_idx in 0..ip.block_received.len() {
                if msgs.len() >= max_to_claim {
                    break;
                }
                ip.block_requested_at[b_idx] = Some(now);
                in_flight.insert((chosen, b_idx));
                let begin = b_idx * BLOCK_SIZE as usize;
                let len = (p_size - begin).min(BLOCK_SIZE as usize);
                msgs.push(PeerMessage::Request {
                    index: chosen as u32,
                    begin: begin as u32,
                    length: len as u32,
                });
            }
            st.active_pieces.insert(chosen, ip);
        }

        msgs
    }

    async fn ingest_downloaded_block(
        &self,
        piece_index: usize,
        begin: usize,
        block: &[u8],
    ) -> Option<usize> {
        let completed_piece: Option<(Arc<TorrentInfo>, Vec<u8>)> = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let info = st.info.clone()?;
            if piece_index >= info.num_pieces() || st.piece_done[piece_index] {
                self.wasted_bytes
                    .fetch_add(block.len() as u64, Ordering::Relaxed);
                return None;
            }
            let p_size = info.piece_size(piece_index);
            if begin + block.len() > p_size || !begin.is_multiple_of(BLOCK_SIZE as usize) {
                return None;
            }
            let b_idx = begin / BLOCK_SIZE as usize;
            let ip = st
                .active_pieces
                .entry(piece_index)
                .or_insert_with(|| InProgressPiece::new(p_size));
            if b_idx >= ip.block_received.len() {
                return None;
            }
            if ip.block_received[b_idx] {
                self.wasted_bytes
                    .fetch_add(block.len() as u64, Ordering::Relaxed);
                return None;
            }
            ip.data[begin..begin + block.len()].copy_from_slice(block);
            ip.block_received[b_idx] = true;
            if ip.is_complete() {
                let finished = st.active_pieces.remove(&piece_index)?;
                Some((info, finished.data))
            } else {
                None
            }
        };

        let (info, full_piece) = completed_piece?;

        // Verify SHA-1 digest of completed piece!
        if !info.verify_piece(piece_index, &full_piece) {
            self.hash_fails.fetch_add(1, Ordering::Relaxed);
            self.wasted_bytes
                .fetch_add(full_piece.len() as u64, Ordering::Relaxed);
            return None;
        }

        let priorities = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .file_priorities
            .clone();
        let save_dir = self.save_dir.clone();
        let preserve_motw = self.preserve_motw;

        let write_res = tokio::task::spawn_blocking(move || {
            write_verified_piece_to_disk(&info, &save_dir, piece_index, &full_piece, &priorities)
        })
        .await;

        match write_res {
            Ok(Ok(())) => {
                let (became_complete, info_clone, prios_clone) = {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.piece_done[piece_index] = true;
                    st.recompute_wanted_totals();
                    (
                        st.all_wanted_complete(),
                        st.info.clone(),
                        st.file_priorities.clone(),
                    )
                };

                if became_complete {
                    if preserve_motw && let Some(inf) = info_clone {
                        for f in &inf.files {
                            if !f.is_padding
                                && prios_clone
                                    .get(f.index)
                                    .copied()
                                    .unwrap_or(FilePriority::Normal)
                                    .is_wanted()
                            {
                                let _ = zipcat_sys::write_internet_zone_identifier(
                                    &self.save_dir.join(&f.rel_path),
                                );
                            }
                        }
                    }
                    let mut ph = self.phase.lock().unwrap_or_else(|e| e.into_inner());
                    if *ph == TorrentPhase::Downloading {
                        *ph = if self.seed_ratio_limit() == Some(0.0) {
                            TorrentPhase::Completed
                        } else {
                            TorrentPhase::Seeding
                        };
                    }
                    drop(ph);
                    self.wake_notify.notify_waiters();
                }
                Some(piece_index)
            }
            Ok(Err(e)) => {
                *self.error_message.lock().unwrap_or_else(|er| er.into_inner()) =
                    Some(format!("Disk write error: {e}"));
                *self.phase.lock().unwrap_or_else(|er| er.into_inner()) = TorrentPhase::Error;
                None
            }
            Err(_) => None,
        }
    }

    fn read_verified_block_for_upload(
        &self,
        piece_index: usize,
        begin: usize,
        length: usize,
    ) -> Option<Vec<u8>> {
        let info = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.piece_done.get(piece_index).copied().unwrap_or(false) {
                return None;
            }
            st.info.clone()?
        };
        let p_size = info.piece_size(piece_index);
        if begin + length > p_size {
            return None;
        }
        let piece_bytes = read_piece_from_disk(&info, &self.save_dir, piece_index).ok()?;
        Some(piece_bytes[begin..begin + length].to_vec())
    }

    /// BEP-19 HTTP/HTTPS WebSeed range downloader for single-file torrents.
    async fn run_webseed_worker(self: Arc<Self>, base_url: String) {
        loop {
            if self.cancelled.load(Ordering::Acquire) || self.phase() != TorrentPhase::Downloading {
                break;
            }
            let next_piece = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let Some(info) = st.info.clone() else {
                    break;
                };
                if info.is_multi_file {
                    break;
                }
                let found = (0..info.num_pieces()).find(|&p| {
                    !st.piece_done[p]
                        && !st.active_pieces.contains_key(&p)
                        && info.piece_priority(p, &st.file_priorities).is_wanted()
                });
                if let Some(p) = found {
                    let sz = info.piece_size(p);
                    st.active_pieces.insert(p, InProgressPiece::new(sz));
                    Some((p, p as u64 * info.piece_length, sz))
                } else {
                    None
                }
            };

            let Some((p_idx, offset, sz)) = next_piece else {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            };

            let bind_ip = *self.local_bind_ip.lock().unwrap_or_else(|e| e.into_inner());
            let url = if base_url.ends_with('/') {
                format!("{base_url}{}", self.name())
            } else {
                base_url.clone()
            };
            let opts = HttpRequestOptions {
                method: "GET",
                range: Some((offset, Some(offset + sz as u64 - 1))),
                local_bind_ip: bind_ip,
                connect_timeout: Duration::from_secs(12),
                ..Default::default()
            };

            let fetched = match send_http_request(&url, &opts).await {
                Ok(mut resp) if resp.status == 206 || offset == 0 => {
                    resp.read_all_bounded(sz + 1024).await.ok()
                }
                _ => None,
            };

            if let Some(bytes) = fetched
                && bytes.len() == sz
            {
                self.throttle.consume_download(bytes.len()).await;
                self.downloaded_wire_bytes
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                self.down_meter.record(bytes.len() as u64);
                // Clear pre-reservation so `ingest_downloaded_block` accepts all blocks
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .active_pieces
                    .remove(&p_idx);
                for (b_i, chunk) in bytes.chunks(BLOCK_SIZE as usize).enumerate() {
                    let _ = self
                        .ingest_downloaded_block(p_idx, b_i * BLOCK_SIZE as usize, chunk)
                        .await;
                }
            } else {
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .active_pieces
                    .remove(&p_idx);
                break;
            }
        }
    }
}

struct PeerCleanupGuard {
    session: Arc<TorrentSession>,
    addr: SocketAddr,
    peer_bitfield: Vec<u8>,
}

impl Drop for PeerCleanupGuard {
    fn drop(&mut self) {
        self.session
            .connected_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.addr);
        if !self.peer_bitfield.is_empty() {
            let mut st = self
                .session
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (p, av) in st.piece_availability.iter_mut().enumerate() {
                if bitfield_has(&self.peer_bitfield, p) {
                    *av = av.saturating_sub(1);
                }
            }
        }
    }
}

fn count_peer_progress(bf: &[u8], total_pieces: usize) -> f32 {
    if total_pieces == 0 {
        return 0.0;
    }
    let have = (0..total_pieces).filter(|&p| bitfield_has(bf, p)).count();
    (have as f32 / total_pieces as f32).clamp(0.0, 1.0)
}

fn write_verified_piece_to_disk(
    info: &TorrentInfo,
    save_dir: &Path,
    piece_index: usize,
    piece_data: &[u8],
    priorities: &[FilePriority],
) -> std::io::Result<()> {
    for slice in info.map_piece_slices(piece_index) {
        let f_meta = &info.files[slice.file_index];
        if f_meta.is_padding {
            continue;
        }
        let prio = priorities
            .get(slice.file_index)
            .copied()
            .unwrap_or(FilePriority::Normal);
        if !prio.is_wanted() {
            continue;
        }

        let full_path = save_dir.join(&f_meta.rel_path);
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&full_path)?;
        let cur_len = file.metadata()?.len();
        if cur_len < f_meta.length {
            file.set_len(f_meta.length)?;
        }
        let bytes = &piece_data[slice.piece_offset..slice.piece_offset + slice.len];
        write_file_at(&file, bytes, slice.file_offset)?;
    }
    Ok(())
}

fn read_piece_from_disk(
    info: &TorrentInfo,
    save_dir: &Path,
    piece_index: usize,
) -> std::io::Result<Vec<u8>> {
    let p_len = info.piece_size(piece_index);
    if p_len == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Empty piece",
        ));
    }
    let mut out = vec![0u8; p_len];
    for slice in info.map_piece_slices(piece_index) {
        let f_meta = &info.files[slice.file_index];
        if f_meta.is_padding {
            continue;
        }
        let full_path = save_dir.join(&f_meta.rel_path);
        let file = File::open(&full_path)?;
        read_file_at(
            &file,
            &mut out[slice.piece_offset..slice.piece_offset + slice.len],
            slice.file_offset,
        )?;
    }
    Ok(out)
}

#[cfg(windows)]
fn write_file_at(file: &File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "seek_write returned 0",
            ));
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(not(windows))]
fn write_file_at(file: &File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset)
}

#[cfg(windows)]
fn read_file_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_read(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Unexpected EOF reading piece",
            ));
        }
        buf = &mut buf[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(not(windows))]
fn read_file_at(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bencode::BVal;

    #[tokio::test]
    async fn localhost_magnet_metadata_fetch_and_multi_file_sha1_piece_transfer() {
        let base_temp = std::env::temp_dir().join(format!(
            "zipcat_bt_swarm_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base_temp);
        let seed_dir = base_temp.join("seeder");
        let leech_dir = base_temp.join("leecher");
        fs::create_dir_all(seed_dir.join("test_pack")).unwrap();
        fs::create_dir_all(&leech_dir).unwrap();

        // Create two files spanning multiple 32 KiB pieces (2 x 16 KiB blocks per piece)
        let file_a: Vec<u8> = (0..70_000).map(|i| ((i * 7 + 3) & 0xff) as u8).collect();
        let file_b: Vec<u8> = (0..45_000).map(|i| ((i * 13 + 9) & 0xff) as u8).collect();
        fs::write(seed_dir.join("test_pack").join("alpha.bin"), &file_a).unwrap();
        fs::write(seed_dir.join("test_pack").join("beta.bin"), &file_b).unwrap();

        let piece_len = 32 * 1024usize;
        let mut concat = Vec::new();
        concat.extend_from_slice(&file_a);
        concat.extend_from_slice(&file_b);
        let mut pieces_blob = Vec::new();
        for chunk in concat.chunks(piece_len) {
            pieces_blob.extend_from_slice(&Sha1::digest(chunk));
        }

        let mut f1 = BTreeMap::new();
        f1.insert(b"length".to_vec(), BVal::Int(file_a.len() as i64));
        f1.insert(
            b"path".to_vec(),
            BVal::List(vec![BVal::Bytes(b"alpha.bin".to_vec())]),
        );
        let mut f2 = BTreeMap::new();
        f2.insert(b"length".to_vec(), BVal::Int(file_b.len() as i64));
        f2.insert(
            b"path".to_vec(),
            BVal::List(vec![BVal::Bytes(b"beta.bin".to_vec())]),
        );

        let mut info_dict = BTreeMap::new();
        info_dict.insert(b"files".to_vec(), BVal::List(vec![BVal::Dict(f1), BVal::Dict(f2)]));
        info_dict.insert(b"name".to_vec(), BVal::Bytes(b"test_pack".to_vec()));
        info_dict.insert(b"piece length".to_vec(), BVal::Int(piece_len as i64));
        info_dict.insert(b"pieces".to_vec(), BVal::Bytes(pieces_blob));
        info_dict.insert(b"private".to_vec(), BVal::Int(1));

        let mut root_dict = BTreeMap::new();
        root_dict.insert(b"info".to_vec(), BVal::Dict(info_dict));
        let torrent_bytes = BVal::Dict(root_dict).encode();
        let metainfo = TorrentMetainfo::parse_bytes(&torrent_bytes).expect("valid torrent");
        let magnet_str = metainfo.to_magnet_uri();

        // Spawn Seeder listening on a random localhost port
        let dht_seed = DhtService::spawn(false, None);
        let port_seed = PortController::spawn(45_911, false, None);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let seeder_port = port_seed.listen_port();

        let seed_session = TorrentSession::spawn(
            TorrentLaunchOptions {
                source: TorrentSource::Metainfo(Box::new(metainfo)),
                save_dir: seed_dir.clone(),
                sequential: false,
                initial_priorities: None,
                seed_ratio_limit: None,
                start_paused: false,
                wait_for_vpn: false,
                dht_enabled: false,
                pex_enabled: false,
                lsd_enabled: false,
                preserve_motw: false,
                initial_peers: Vec::new(),
            },
            HierarchicalThrottle::unlimited(),
            Arc::clone(&dht_seed),
            Arc::clone(&port_seed),
            None,
            None,
            None,
        );

        // Wait until Seeder finishes SHA-1 check and enters Seeding
        for _ in 0..40 {
            if seed_session.phase() == TorrentPhase::Seeding {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert_eq!(seed_session.phase(), TorrentPhase::Seeding);

        // Spawn Leecher with ONLY the `magnet:?` URI + Seeder's socket address!
        let magnet = MagnetUri::parse(&magnet_str).expect("valid magnet");
        let dht_leech = DhtService::spawn(false, None);
        let port_leech = PortController::spawn(45_912, false, None);

        let leech_session = TorrentSession::spawn(
            TorrentLaunchOptions {
                source: TorrentSource::Magnet(magnet),
                save_dir: leech_dir.clone(),
                sequential: true,
                initial_priorities: None,
                seed_ratio_limit: Some(0.0), // Stop immediately on completion
                start_paused: false,
                wait_for_vpn: false,
                dht_enabled: false,
                pex_enabled: false,
                lsd_enabled: false,
                preserve_motw: false,
                initial_peers: vec![SocketAddr::from(([127, 0, 0, 1], seeder_port))],
            },
            HierarchicalThrottle::unlimited(),
            Arc::clone(&dht_leech),
            Arc::clone(&port_leech),
            None,
            None,
            None,
        );

        for _ in 0..100 {
            if leech_session.phase() == TorrentPhase::Completed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(leech_session.phase(), TorrentPhase::Completed);

        // Verify downloaded files match byte-for-byte!
        let dl_a = fs::read(leech_dir.join("test_pack").join("alpha.bin")).unwrap();
        let dl_b = fs::read(leech_dir.join("test_pack").join("beta.bin")).unwrap();
        assert_eq!(dl_a, file_a);
        assert_eq!(dl_b, file_b);

        seed_session.cancel(false);
        leech_session.cancel(false);
        dht_seed.shutdown();
        dht_leech.shutdown();
        port_seed.shutdown();
        port_leech.shutdown();
        let _ = fs::remove_dir_all(&base_temp);
    }
}
