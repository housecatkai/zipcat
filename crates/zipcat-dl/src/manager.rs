//! Unified Multi-Threaded Download & BitTorrent Session Manager (`DownloadManager`).
//!
//! Owns a dedicated background `tokio` runtime, hierarchical Global + Per-Task speed limiters,
//! Mainline DHT (`DhtService`), incoming BitTorrent listener + UPnP (`PortController`),
//! and a continuous 2-second Win32 VPN routing monitor enforcing pre-torrent VPN queuing
//! and mid-download VPN Kill-Switch protection.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zipcat_sys::{VpnProtectionState, VpnStatusReport, detect_vpn_status};

use crate::dht::DhtService;
use crate::error::DlError;
use crate::http_chunk::{
    ChunkSegmentSnapshot, DEFAULT_HTTP_CHUNKS, HttpDownloadConfig, HttpLiveProgress,
    RUN_STATE_RUNNING, run_http_download,
};
use crate::link_parser::{
    ParsedLinkCandidate, parse_links_from_text, probe_links_parallel, scrape_webpage_links,
};
use crate::metainfo::{FilePriority, InfoHash, TorrentMetainfo};
use crate::port_control::{DEFAULT_BT_LISTEN_PORT, PortController, PortListenStatus};
use crate::qbittorrent::{
    DownloaderMode, QbtAddTorrentPayload, QbtConnectionState, QbtRemoteController, QbtServerConfig,
};
use crate::swarm::{
    PeerSnapshot, PieceVisualState, TorrentFileSnapshot, TorrentLaunchOptions, TorrentPhase,
    TorrentSession, TorrentSource,
};
use crate::throttle::{HierarchicalThrottle, SpeedLimiter, SpeedMeter};
use crate::tracker::TrackerStatusSnapshot;

pub type DownloadId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PostDownloadAction {
    #[default]
    None,
    OpenInExplorer,
    AutoExtract,
}

impl PostDownloadAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "Do Nothing",
            Self::OpenInExplorer => "Open in ZipCat Explorer",
            Self::AutoExtract => "Auto-Extract Archive",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadKind {
    WebHttp,
    Torrent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadStatus {
    WaitingForVpn,
    PausedVpnDrop,
    ProbingOrMetadata,
    Checking,
    Downloading,
    Seeding,
    Paused,
    Completed,
    Failed,
}

impl DownloadStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::WaitingForVpn => "Queued (Wait VPN)",
            Self::PausedVpnDrop => "VPN Dropped",
            Self::ProbingOrMetadata => "Metadata / Probe…",
            Self::Checking => "Checking SHA-1…",
            Self::Downloading => "Downloading",
            Self::Seeding => "Seeding",
            Self::Paused => "Paused",
            Self::Completed => "Completed",
            Self::Failed => "Error",
        }
    }

    pub fn is_active(self) -> bool {
        matches!(
            self,
            Self::ProbingOrMetadata | Self::Checking | Self::Downloading | Self::Seeding
        )
    }
}

/// High-level row snapshot for the unified Downloads Table (zero blocking locks).
#[derive(Debug, Clone)]
pub struct DownloadRowSnapshot {
    pub id: DownloadId,
    pub kind: DownloadKind,
    pub name: String,
    pub source_label: String,
    pub status: DownloadStatus,
    pub status_detail: String,
    pub total_bytes: Option<u64>,
    pub downloaded_bytes: u64,
    pub uploaded_bytes: u64,
    pub progress: f32,
    pub down_bps: u64,
    pub up_bps: u64,
    pub eta_secs: Option<u64>,
    pub share_ratio: f64,
    pub peers_connected: usize,
    pub seeds_known: u32,
    pub chunk_or_worker_count: usize,
    pub supports_ranges: bool,
    pub save_dir: PathBuf,
    pub output_path: Option<PathBuf>,
    pub down_limit_kib: u64,
    pub up_limit_kib: u64,
    pub post_action: PostDownloadAction,
}

/// Detailed inspector data for the currently selected download row (5 qBittorrent-style tabs).
#[derive(Debug, Clone)]
pub struct DownloadInspectorDetail {
    pub id: DownloadId,
    pub kind: DownloadKind,
    pub name: String,
    pub source_url_or_magnet: String,
    pub info_hash_hex: Option<String>,
    pub save_path: PathBuf,
    pub status_text: String,
    pub error_message: Option<String>,
    pub total_bytes: Option<u64>,
    pub downloaded_bytes: u64,
    pub uploaded_bytes: u64,
    pub wasted_bytes: u64,
    pub hash_fails: u64,
    pub share_ratio: f64,
    pub seed_ratio_limit: Option<f64>,
    pub sequential: bool,
    pub is_private: bool,
    pub down_limit_kib: u64,
    pub up_limit_kib: u64,
    pub down_history_60s: Vec<u64>,
    pub up_history_60s: Vec<u64>,
    pub http_segments: Vec<ChunkSegmentSnapshot>,
    pub torrent_pieces: Vec<PieceVisualState>,
    pub torrent_files: Vec<TorrentFileSnapshot>,
    pub torrent_trackers: Vec<TrackerStatusSnapshot>,
    pub torrent_peers: Vec<PeerSnapshot>,
}

/// Global manager snapshot rendered at 60fps by `downloads_ui.rs` and `chrome.rs`.
#[derive(Debug, Clone)]
pub struct ManagerSnapshot {
    pub mode: DownloaderMode,
    pub remote_conn: QbtConnectionState,
    pub global_down_bps: u64,
    pub global_up_bps: u64,
    pub global_down_history: Vec<u64>,
    pub global_up_history: Vec<u64>,
    pub global_down_limit_kib: u64,
    pub global_up_limit_kib: u64,
    pub dht_enabled: bool,
    pub dht_nodes: usize,
    pub pex_enabled: bool,
    pub lsd_enabled: bool,
    pub listen_port: u16,
    pub upnp_enabled: bool,
    pub port_status: PortListenStatus,
    pub vpn_status: VpnStatusReport,
    pub vpn_killswitch: bool,
    pub bound_vpn_adapter: Option<String>,
    pub active_downloads: usize,
    pub seeding_torrents: usize,
    pub rows: Vec<DownloadRowSnapshot>,
}

/// Notification emitted when a download finishes with a `PostDownloadAction` != `None`.
#[derive(Debug, Clone)]
pub struct CompletedActionEvent {
    pub id: DownloadId,
    pub name: String,
    pub output_path: PathBuf,
    pub action: PostDownloadAction,
}

enum TaskBackend {
    WebHttp(Arc<WebDownloadRecord>),
    Torrent(Arc<TorrentRecord>),
}

struct WebDownloadRecord {
    id: DownloadId,
    cfg: Mutex<HttpDownloadConfig>,
    throttle: HierarchicalThrottle,
    live: Arc<HttpLiveProgress>,
    phase: Mutex<WebPhase>,
    error_msg: Mutex<Option<String>>,
    post_action: Mutex<PostDownloadAction>,
    notified_complete: AtomicBool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WebPhase {
    Running,
    Paused,
    Completed,
    Failed,
}

struct TorrentRecord {
    id: DownloadId,
    session: Arc<TorrentSession>,
    post_action: Mutex<PostDownloadAction>,
    notified_complete: AtomicBool,
}

#[derive(Debug, Clone)]
pub struct DownloadEngineSettings {
    pub default_http_chunks: usize,
    pub global_down_limit_kib: u64,
    pub global_up_limit_kib: u64,
    pub listen_port: u16,
    pub upnp_enabled: bool,
    pub dht_enabled: bool,
    pub pex_enabled: bool,
    pub lsd_enabled: bool,
    pub vpn_killswitch: bool,
    pub bound_vpn_adapter: Option<String>,
    pub default_seed_ratio: Option<f64>,
}

impl Default for DownloadEngineSettings {
    fn default() -> Self {
        Self {
            default_http_chunks: DEFAULT_HTTP_CHUNKS,
            global_down_limit_kib: 0,
            global_up_limit_kib: 0,
            listen_port: DEFAULT_BT_LISTEN_PORT,
            upnp_enabled: true,
            dht_enabled: true,
            pex_enabled: true,
            lsd_enabled: true,
            vpn_killswitch: false,
            bound_vpn_adapter: None,
            default_seed_ratio: Some(1.0),
        }
    }
}

pub struct DownloadManager {
    rt: tokio::runtime::Runtime,
    next_id: AtomicU64,
    global_down_limiter: Arc<SpeedLimiter>,
    global_up_limiter: Arc<SpeedLimiter>,
    global_down_meter: Arc<SpeedMeter>,
    global_up_meter: Arc<SpeedMeter>,
    dht: Arc<DhtService>,
    port_ctrl: Arc<PortController>,
    pex_enabled: Arc<AtomicBool>,
    lsd_enabled: Arc<AtomicBool>,
    vpn_killswitch: Arc<AtomicBool>,
    bound_vpn_adapter: Arc<Mutex<Option<String>>>,
    vpn_report: Arc<Mutex<VpnStatusReport>>,
    tasks: Arc<Mutex<Vec<TaskBackend>>>,
    completed_events: Arc<Mutex<Vec<CompletedActionEvent>>>,
    pub qbt: Arc<QbtRemoteController>,
}

impl Default for DownloadManager {
    fn default() -> Self {
        Self::new(DownloadEngineSettings::default())
    }
}

impl DownloadManager {
    pub fn new(settings: DownloadEngineSettings) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_name("zipcat-dl")
            .enable_all()
            .build()
            .expect("initialize zipcat-dl tokio runtime");

        let initial_vpn = detect_vpn_status();
        let bind_ip = resolve_bound_vpn_ip(&initial_vpn, settings.bound_vpn_adapter.as_deref());

        let global_down_limiter =
            Arc::new(SpeedLimiter::from_kib_per_sec(settings.global_down_limit_kib));
        let global_up_limiter =
            Arc::new(SpeedLimiter::from_kib_per_sec(settings.global_up_limit_kib));
        let global_down_meter = Arc::new(SpeedMeter::new());
        let global_up_meter = Arc::new(SpeedMeter::new());

        let (dht, port_ctrl) = rt.block_on(async {
            let d = DhtService::spawn(settings.dht_enabled, bind_ip);
            let p = PortController::spawn(settings.listen_port, settings.upnp_enabled, bind_ip);
            (d, p)
        });

        let vpn_killswitch = Arc::new(AtomicBool::new(settings.vpn_killswitch));
        let bound_vpn_adapter = Arc::new(Mutex::new(settings.bound_vpn_adapter));
        let vpn_report = Arc::new(Mutex::new(initial_vpn));
        let tasks: Arc<Mutex<Vec<TaskBackend>>> = Arc::new(Mutex::new(Vec::new()));
        let completed_events: Arc<Mutex<Vec<CompletedActionEvent>>> =
            Arc::new(Mutex::new(Vec::new()));

        // Spawn continuous 2-second VPN Routing & Kill-Switch / Completion Monitor
        {
            let vpn_rep_c = Arc::clone(&vpn_report);
            let ks_c = Arc::clone(&vpn_killswitch);
            let bound_c = Arc::clone(&bound_vpn_adapter);
            let tasks_c = Arc::clone(&tasks);
            let dht_c = Arc::clone(&dht);
            let port_c = Arc::clone(&port_ctrl);
            let events_c = Arc::clone(&completed_events);

            rt.spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(2));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tick.tick().await;

                    let fresh_vpn = tokio::task::spawn_blocking(detect_vpn_status)
                        .await
                        .unwrap_or_else(|_| detect_vpn_status());

                    let bound_name = bound_c.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    let strict_ip = resolve_bound_vpn_ip(&fresh_vpn, bound_name.as_deref());
                    let ks_on = ks_c.load(Ordering::Acquire) || bound_name.is_some();

                    let vpn_ok = if let Some(ref req_adapter) = bound_name {
                        fresh_vpn.state == VpnProtectionState::Protected
                            && strict_ip.is_some()
                            && fresh_vpn
                                .active_vpn_name
                                .as_deref()
                                .is_some_and(|n| n.eq_ignore_ascii_case(req_adapter))
                    } else {
                        fresh_vpn.state == VpnProtectionState::Protected
                    };

                    if bound_name.is_some() {
                        dht_c.set_bind_ip(strict_ip);
                        port_c.set_bind_ip(strict_ip);
                    } else {
                        dht_c.set_bind_ip(None);
                        port_c.set_bind_ip(None);
                    }

                    *vpn_rep_c.lock().unwrap_or_else(|e| e.into_inner()) = fresh_vpn;

                    let list: Vec<TaskBackend> = {
                        let g = tasks_c.lock().unwrap_or_else(|e| e.into_inner());
                        g.iter()
                            .map(|tb| match tb {
                                TaskBackend::WebHttp(w) => TaskBackend::WebHttp(Arc::clone(w)),
                                TaskBackend::Torrent(t) => TaskBackend::Torrent(Arc::clone(t)),
                            })
                            .collect()
                    };

                    for item in list {
                        match item {
                            TaskBackend::Torrent(tr) => {
                                if bound_name.is_some() {
                                    tr.session.set_local_bind_ip(strict_ip);
                                } else {
                                    tr.session.set_local_bind_ip(None);
                                }
                                let ph = tr.session.phase();
                                if vpn_ok
                                    && matches!(
                                        ph,
                                        TorrentPhase::WaitingForVpn | TorrentPhase::PausedVpnDrop
                                    )
                                {
                                    tr.session.resume();
                                } else if !vpn_ok && ks_on && ph.is_network_active() {
                                    tr.session.pause_on_vpn_drop();
                                }

                                // Fire one-shot completion action when torrent finishes downloading
                                if matches!(ph, TorrentPhase::Seeding | TorrentPhase::Completed)
                                    && !tr.notified_complete.swap(true, Ordering::AcqRel)
                                {
                                    let act = *tr
                                        .post_action
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if act != PostDownloadAction::None {
                                        events_c
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .push(CompletedActionEvent {
                                                id: tr.id,
                                                name: tr.session.name(),
                                                output_path: tr.session.primary_output_path(),
                                                action: act,
                                            });
                                    }
                                }
                            }
                            TaskBackend::WebHttp(_) => {}
                        }
                    }
                }
            });
        }

        let qbt = QbtRemoteController::spawn(&rt);

        Self {
            rt,
            next_id: AtomicU64::new(1),
            global_down_limiter,
            global_up_limiter,
            global_down_meter,
            global_up_meter,
            dht,
            port_ctrl,
            pex_enabled: Arc::new(AtomicBool::new(settings.pex_enabled)),
            lsd_enabled: Arc::new(AtomicBool::new(settings.lsd_enabled)),
            vpn_killswitch,
            bound_vpn_adapter,
            vpn_report,
            tasks,
            completed_events,
            qbt,
        }
    }

    pub fn mode(&self) -> DownloaderMode {
        if self.qbt.is_remote_mode() {
            DownloaderMode::RemoteQbittorrent
        } else {
            DownloaderMode::LocalEngine
        }
    }

    pub fn set_mode(&self, mode: DownloaderMode) {
        self.qbt.set_remote_mode(mode.is_remote());
    }

    pub fn connect_remote_qbittorrent(&self, cfg: QbtServerConfig) {
        self.qbt.connect(cfg);
    }

    pub fn disconnect_remote_qbittorrent(&self, forget_saved: bool) {
        self.qbt.disconnect(forget_saved);
    }

    pub fn add_remote_qbittorrent(&self, payload: QbtAddTorrentPayload) {
        self.qbt.add_remote_torrent(payload);
    }

    /// Lightweight summary of local engine background activity `(active_downloads, seeding, down_bps, up_bps)`
    /// for updating the Windows System Tray tooltip even while viewing Remote qBittorrent mode.
    pub fn local_background_summary(&self) -> (usize, usize, u64, u64) {
        let down_bps = self.global_down_meter.current_bps();
        let up_bps = self.global_up_meter.current_bps();
        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let mut active = 0usize;
        let mut seeding = 0usize;
        for t in g.iter() {
            match t {
                TaskBackend::WebHttp(w) => {
                    if *w.phase.lock().unwrap_or_else(|e| e.into_inner()) == WebPhase::Running {
                        active += 1;
                    }
                }
                TaskBackend::Torrent(tr) => match tr.session.phase() {
                    TorrentPhase::Downloading
                    | TorrentPhase::ResolvingMetadata
                    | TorrentPhase::CheckingFiles => active += 1,
                    TorrentPhase::Seeding => seeding += 1,
                    _ => {}
                },
            }
        }
        (active, seeding, down_bps, up_bps)
    }

    pub fn refresh_vpn_now(&self) -> VpnStatusReport {
        let fresh = detect_vpn_status();
        *self.vpn_report.lock().unwrap_or_else(|e| e.into_inner()) = fresh.clone();
        fresh
    }

    pub fn current_vpn_status(&self) -> VpnStatusReport {
        self.vpn_report
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_vpn_killswitch(&self, enabled: bool, adapter_name: Option<String>) {
        self.vpn_killswitch.store(enabled, Ordering::Release);
        *self
            .bound_vpn_adapter
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = adapter_name.clone();

        let vpn = self.refresh_vpn_now();
        let bind_ip = resolve_bound_vpn_ip(&vpn, adapter_name.as_deref());
        self.dht.set_bind_ip(bind_ip);
        self.port_ctrl.set_bind_ip(bind_ip);
    }

    pub fn set_global_down_limit_kib(&self, kib: u64) {
        if self.qbt.is_remote_mode() {
            self.qbt.set_global_down_limit_kib(kib);
        } else {
            self.global_down_limiter.set_limit_kib(kib);
        }
    }

    pub fn set_global_up_limit_kib(&self, kib: u64) {
        if self.qbt.is_remote_mode() {
            self.qbt.set_global_up_limit_kib(kib);
        } else {
            self.global_up_limiter.set_limit_kib(kib);
        }
    }

    pub fn set_task_limits_kib(&self, id: DownloadId, down_kib: u64, up_kib: u64) {
        if is_remote_task_id(id) {
            self.qbt.set_task_limits_kib(id, down_kib, up_kib);
            return;
        }
        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for t in g.iter() {
            match t {
                TaskBackend::WebHttp(w) if w.id == id => {
                    w.throttle.task_down.set_limit_kib(down_kib);
                    w.throttle.task_up.set_limit_kib(up_kib);
                }
                TaskBackend::Torrent(tr) if tr.id == id => {
                    tr.session.throttle.task_down.set_limit_kib(down_kib);
                    tr.session.throttle.task_up.set_limit_kib(up_kib);
                }
                _ => {}
            }
        }
    }

    pub fn set_dht_pex_lsd(&self, dht: bool, pex: bool, lsd: bool) {
        self.dht.set_enabled(dht);
        self.pex_enabled.store(pex, Ordering::Release);
        self.lsd_enabled.store(lsd, Ordering::Release);
        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for t in g.iter() {
            if let TaskBackend::Torrent(tr) = t {
                tr.session.set_dht_pex_lsd(dht, pex, lsd);
            }
        }
    }

    pub fn set_listen_port_and_upnp(&self, port: u16, upnp: bool) {
        self.port_ctrl.set_port_and_upnp(port, upnp);
    }

    pub fn randomize_listen_port(&self) -> u16 {
        self.port_ctrl.randomize_port()
    }

    /// Asynchronously parse & probe links from pasted text or scrape a webpage URL, delivering results over `mpsc::Receiver`.
    pub fn spawn_parse_and_probe(
        &self,
        raw_input: String,
        scrape_as_webpage: bool,
    ) -> mpsc::Receiver<Result<Vec<ParsedLinkCandidate>, String>> {
        let (tx, rx) = mpsc::channel();
        self.rt.spawn(async move {
            let candidates_res = if scrape_as_webpage {
                scrape_webpage_links(raw_input.trim(), None)
                    .await
                    .map_err(|e| e.to_string())
            } else {
                Ok(parse_links_from_text(&raw_input, None))
            };
            match candidates_res {
                Ok(cands) => {
                    let probed = probe_links_parallel(cands, 6, None).await;
                    let _ = tx.send(Ok(probed));
                }
                Err(e) => {
                    let _ = tx.send(Err(e));
                }
            }
        });
        rx
    }

    /// Fetch a `.torrent` file from an `http://` or `https://` URL asynchronously.
    pub fn spawn_fetch_remote_torrent(
        &self,
        url: String,
    ) -> mpsc::Receiver<Result<TorrentMetainfo, String>> {
        let (tx, rx) = mpsc::channel();
        self.rt.spawn(async move {
            let res = async {
                let mut resp = crate::http_client::send_http_request(
                    &url,
                    &crate::http_client::HttpRequestOptions::default(),
                )
                .await?;
                let bytes = resp.read_all_bounded(16 * 1024 * 1024).await?;
                TorrentMetainfo::parse_bytes(&bytes)
            }
            .await
            .map_err(|e| e.to_string());
            let _ = tx.send(res);
        });
        rx
    }

    /// Enqueue and start a Multi-Threaded Segmented HTTP/HTTPS download.
    pub fn enqueue_http_download(
        &self,
        cfg: HttpDownloadConfig,
        down_limit_kib: u64,
        post_action: PostDownloadAction,
    ) -> DownloadId {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let throttle = HierarchicalThrottle::new(
            Arc::clone(&self.global_down_limiter),
            Arc::clone(&self.global_up_limiter),
            down_limit_kib,
            0,
        );
        let live = Arc::new(HttpLiveProgress::new(Some(Arc::clone(
            &self.global_down_meter,
        ))));
        if let Some(ref ov) = cfg.override_filename {
            *live.filename.lock().unwrap_or_else(|e| e.into_inner()) = ov.clone();
        } else if let Ok(parsed) = crate::http_client::ParsedHttpUrl::parse(&cfg.url)
            && let Some(guessed) = crate::http_client::filename_from_url_path(&parsed.path_and_query)
        {
            *live.filename.lock().unwrap_or_else(|e| e.into_inner()) = guessed;
        }

        let rec = Arc::new(WebDownloadRecord {
            id,
            cfg: Mutex::new(cfg),
            throttle,
            live,
            phase: Mutex::new(WebPhase::Running),
            error_msg: Mutex::new(None),
            post_action: Mutex::new(post_action),
            notified_complete: AtomicBool::new(false),
        });

        self.tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(TaskBackend::WebHttp(Arc::clone(&rec)));

        self.spawn_web_worker(rec);
        id
    }

    fn spawn_web_worker(&self, rec: Arc<WebDownloadRecord>) {
        let events_c = Arc::clone(&self.completed_events);
        self.rt.spawn(async move {
            let cfg = rec.cfg.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let throttle = rec.throttle.clone();
            let live = Arc::clone(&rec.live);
            *rec.phase.lock().unwrap_or_else(|e| e.into_inner()) = WebPhase::Running;
            *rec.error_msg.lock().unwrap_or_else(|e| e.into_inner()) = None;

            match run_http_download(cfg, throttle, live).await {
                Ok(final_path) => {
                    *rec.phase.lock().unwrap_or_else(|e| e.into_inner()) = WebPhase::Completed;
                    if !rec.notified_complete.swap(true, Ordering::AcqRel) {
                        let act = *rec.post_action.lock().unwrap_or_else(|e| e.into_inner());
                        if act != PostDownloadAction::None {
                            let name = rec
                                .live
                                .filename
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone();
                            events_c
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(CompletedActionEvent {
                                    id: rec.id,
                                    name,
                                    output_path: final_path,
                                    action: act,
                                });
                        }
                    }
                }
                Err(DlError::Paused) => {
                    *rec.phase.lock().unwrap_or_else(|e| e.into_inner()) = WebPhase::Paused;
                }
                Err(DlError::Cancelled) => {
                    *rec.phase.lock().unwrap_or_else(|e| e.into_inner()) = WebPhase::Paused;
                }
                Err(err) => {
                    let msg = err.to_string();
                    *rec.live.status_text.lock().unwrap_or_else(|e| e.into_inner()) =
                        format!("Error: {msg}");
                    *rec.error_msg.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg);
                    *rec.phase.lock().unwrap_or_else(|e| e.into_inner()) = WebPhase::Failed;
                }
            }
        });
    }

    /// Enqueue a BitTorrent `.torrent` or `magnet:?` session.
    /// If a torrent with the exact same 20-byte `InfoHash` is already in the queue, merges any new trackers
    /// and returns its existing `DownloadId`.
    pub fn enqueue_torrent(
        &self,
        mut opts: TorrentLaunchOptions,
        down_limit_kib: u64,
        up_limit_kib: u64,
        post_action: PostDownloadAction,
    ) -> DownloadId {
        let target_ih: InfoHash = opts.source.info_hash();
        {
            let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            for item in g.iter() {
                if let TaskBackend::Torrent(existing) = item
                    && existing.session.info_hash == target_ih
                {
                    if let TorrentSource::Magnet(ref m) = opts.source {
                        for tr in &m.trackers {
                            existing.session.add_tracker(tr.clone());
                        }
                    }
                    return existing.id;
                }
            }
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        opts.dht_enabled &= self.dht.is_enabled();
        opts.pex_enabled &= self.pex_enabled.load(Ordering::Acquire);
        opts.lsd_enabled &= self.lsd_enabled.load(Ordering::Acquire);

        let vpn = self.current_vpn_status();
        let bound_name = self
            .bound_vpn_adapter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let bind_ip = resolve_bound_vpn_ip(&vpn, bound_name.as_deref());

        let throttle = HierarchicalThrottle::new(
            Arc::clone(&self.global_down_limiter),
            Arc::clone(&self.global_up_limiter),
            down_limit_kib,
            up_limit_kib,
        );
        let dht_c = Arc::clone(&self.dht);
        let port_c = Arc::clone(&self.port_ctrl);
        let gdn = Some(Arc::clone(&self.global_down_meter));
        let gup = Some(Arc::clone(&self.global_up_meter));

        let session = self.rt.block_on(async move {
            TorrentSession::spawn(opts, throttle, dht_c, port_c, bind_ip, gdn, gup)
        });

        let rec = Arc::new(TorrentRecord {
            id,
            session,
            post_action: Mutex::new(post_action),
            notified_complete: AtomicBool::new(false),
        });
        self.tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(TaskBackend::Torrent(rec));
        id
    }

    pub fn pause_task(&self, id: DownloadId) {
        if is_remote_task_id(id) {
            self.qbt.pause_id(id);
            return;
        }
        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for t in g.iter() {
            match t {
                TaskBackend::WebHttp(w) if w.id == id => {
                    w.live.request_pause();
                }
                TaskBackend::Torrent(tr) if tr.id == id => {
                    tr.session.pause();
                }
                _ => {}
            }
        }
    }

    pub fn resume_task(&self, id: DownloadId) {
        if is_remote_task_id(id) {
            self.qbt.resume_id(id);
            return;
        }
        let mut to_respawn_web: Option<Arc<WebDownloadRecord>> = None;
        {
            let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            for t in g.iter() {
                match t {
                    TaskBackend::WebHttp(w) if w.id == id => {
                        let ph = *w.phase.lock().unwrap_or_else(|e| e.into_inner());
                        if matches!(ph, WebPhase::Paused | WebPhase::Failed) {
                            w.live.run_state.store(RUN_STATE_RUNNING, Ordering::Release);
                            to_respawn_web = Some(Arc::clone(w));
                        }
                    }
                    TaskBackend::Torrent(tr) if tr.id == id => {
                        tr.session.resume();
                    }
                    _ => {}
                }
            }
        }
        if let Some(w) = to_respawn_web {
            self.spawn_web_worker(w);
        }
    }

    pub fn pause_all(&self) {
        if self.qbt.is_remote_mode() {
            self.qbt.pause_all();
            return;
        }
        self.pause_all_local();
    }

    pub fn pause_all_local(&self) {
        let ids: Vec<DownloadId> = self
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|t| match t {
                TaskBackend::WebHttp(w) => w.id,
                TaskBackend::Torrent(tr) => tr.id,
            })
            .collect();
        for id in ids {
            self.pause_task(id);
        }
    }

    pub fn resume_all(&self) {
        if self.qbt.is_remote_mode() {
            self.qbt.resume_all();
            return;
        }
        self.resume_all_local();
    }

    pub fn resume_all_local(&self) {
        let ids: Vec<DownloadId> = self
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|t| match t {
                TaskBackend::WebHttp(w) => w.id,
                TaskBackend::Torrent(tr) => tr.id,
            })
            .collect();
        for id in ids {
            self.resume_task(id);
        }
    }

    pub fn remove_task(&self, id: DownloadId, delete_files: bool) {
        if is_remote_task_id(id) {
            self.qbt.remove_id(id, delete_files);
            return;
        }
        let mut g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = g.iter().position(|t| match t {
            TaskBackend::WebHttp(w) => w.id == id,
            TaskBackend::Torrent(tr) => tr.id == id,
        }) {
            match g.remove(pos) {
                TaskBackend::WebHttp(w) => {
                    w.live.request_cancel();
                    if delete_files
                        && let Some(p) = w
                            .live
                            .final_path
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone()
                    {
                        let _ = std::fs::remove_file(p);
                    }
                }
                TaskBackend::Torrent(tr) => {
                    tr.session.cancel(delete_files);
                }
            }
        }
    }

    pub fn clear_completed(&self) {
        if self.qbt.is_remote_mode() {
            self.qbt.clear_completed();
            return;
        }
        let mut g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|t| match t {
            TaskBackend::WebHttp(w) => {
                *w.phase.lock().unwrap_or_else(|e| e.into_inner()) != WebPhase::Completed
            }
            TaskBackend::Torrent(tr) => tr.session.phase() != TorrentPhase::Completed,
        });
    }

    pub fn set_torrent_file_priority(&self, id: DownloadId, file_idx: usize, prio: FilePriority) {
        if is_remote_task_id(id) {
            self.qbt.set_file_priority_id(id, file_idx, prio);
            return;
        }
        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for t in g.iter() {
            if let TaskBackend::Torrent(tr) = t
                && tr.id == id
            {
                tr.session.set_file_priority(file_idx, prio);
            }
        }
    }

    pub fn set_torrent_sequential(&self, id: DownloadId, sequential: bool) {
        if is_remote_task_id(id) {
            self.qbt.set_sequential_id(id, sequential);
            return;
        }
        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for t in g.iter() {
            if let TaskBackend::Torrent(tr) = t
                && tr.id == id
            {
                tr.session.set_sequential(sequential);
            }
        }
    }

    pub fn set_torrent_seed_ratio_limit(&self, id: DownloadId, ratio: Option<f64>) {
        if is_remote_task_id(id) {
            self.qbt.set_task_ratio_limit(id, ratio);
            return;
        }
        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for t in g.iter() {
            if let TaskBackend::Torrent(tr) = t
                && tr.id == id
            {
                tr.session.set_seed_ratio_limit(ratio);
            }
        }
    }

    pub fn force_reannounce_torrent(&self, id: DownloadId) {
        if is_remote_task_id(id) {
            self.qbt.reannounce_id(id);
            return;
        }
        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for t in g.iter() {
            if let TaskBackend::Torrent(tr) = t
                && tr.id == id
            {
                tr.session.force_reannounce();
            }
        }
    }

    pub fn force_recheck_torrent(&self, id: DownloadId) {
        if is_remote_task_id(id) {
            self.qbt.recheck_id(id);
            return;
        }
        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for t in g.iter() {
            if let TaskBackend::Torrent(tr) = t
                && tr.id == id
            {
                tr.session.force_recheck();
            }
        }
    }

    pub fn add_torrent_tracker(&self, id: DownloadId, tracker_url: String) {
        if is_remote_task_id(id) {
            self.qbt.add_tracker_id(id, tracker_url);
            return;
        }
        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for t in g.iter() {
            if let TaskBackend::Torrent(tr) = t
                && tr.id == id
            {
                tr.session.add_tracker(tracker_url);
                break;
            }
        }
    }

    pub fn drain_completed_actions(&self) -> Vec<CompletedActionEvent> {
        let mut g = self
            .completed_events
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *g)
    }

    /// Capture a full snapshot of global download/torrent status and all queued tasks.
    pub fn snapshot(&self) -> ManagerSnapshot {
        if self.qbt.is_remote_mode() {
            return self.qbt.snapshot_into(self.current_vpn_status());
        }

        let (global_down_bps, global_down_history) = self.global_down_meter.snapshot();
        let (global_up_bps, global_up_history) = self.global_up_meter.snapshot();

        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let mut rows = Vec::with_capacity(g.len());
        let mut active_downloads = 0usize;
        let mut seeding_torrents = 0usize;

        for t in g.iter() {
            let row = match t {
                TaskBackend::WebHttp(w) => snapshot_web_row(w),
                TaskBackend::Torrent(tr) => snapshot_torrent_row(tr),
            };
            if matches!(
                row.status,
                DownloadStatus::Downloading
                    | DownloadStatus::ProbingOrMetadata
                    | DownloadStatus::Checking
            ) {
                active_downloads += 1;
            } else if row.status == DownloadStatus::Seeding {
                seeding_torrents += 1;
            }
            rows.push(row);
        }

        ManagerSnapshot {
            mode: DownloaderMode::LocalEngine,
            remote_conn: self.qbt.connection_state(),
            global_down_bps,
            global_up_bps,
            global_down_history,
            global_up_history,
            global_down_limit_kib: self.global_down_limiter.limit_kib(),
            global_up_limit_kib: self.global_up_limiter.limit_kib(),
            dht_enabled: self.dht.is_enabled(),
            dht_nodes: self.dht.live_node_count(),
            pex_enabled: self.pex_enabled.load(Ordering::Acquire),
            lsd_enabled: self.lsd_enabled.load(Ordering::Acquire),
            listen_port: self.port_ctrl.listen_port(),
            upnp_enabled: self.port_ctrl.upnp_enabled(),
            port_status: self.port_ctrl.status(),
            vpn_status: self.current_vpn_status(),
            vpn_killswitch: self.vpn_killswitch.load(Ordering::Acquire),
            bound_vpn_adapter: self
                .bound_vpn_adapter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            active_downloads,
            seeding_torrents,
            rows,
        }
    }

    /// Capture rich inspector details for a single selected `DownloadId`.
    pub fn inspector_detail(&self, id: DownloadId) -> Option<DownloadInspectorDetail> {
        if self.qbt.is_remote_mode() || is_remote_task_id(id) {
            return self.qbt.inspector_detail(id);
        }
        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for t in g.iter() {
            match t {
                TaskBackend::WebHttp(w) if w.id == id => {
                    let cfg = w.cfg.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    let name = w
                        .live
                        .filename
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    let total = w.live.total_bytes.load(Ordering::Acquire);
                    let dl = w.live.downloaded_bytes.load(Ordering::Acquire);
                    let (_, down_hist) = w.live.down_meter.snapshot();
                    let save_path = w
                        .live
                        .final_path
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone()
                        .unwrap_or_else(|| cfg.dest_dir.join(&name));
                    return Some(DownloadInspectorDetail {
                        id,
                        kind: DownloadKind::WebHttp,
                        name: if name.is_empty() { cfg.url.clone() } else { name },
                        source_url_or_magnet: cfg.url,
                        info_hash_hex: None,
                        save_path,
                        status_text: w
                            .live
                            .status_text
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone(),
                        error_message: w
                            .error_msg
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone(),
                        total_bytes: (total > 0).then_some(total),
                        downloaded_bytes: dl,
                        uploaded_bytes: 0,
                        wasted_bytes: 0,
                        hash_fails: 0,
                        share_ratio: 0.0,
                        seed_ratio_limit: None,
                        sequential: false,
                        is_private: false,
                        down_limit_kib: w.throttle.task_down.limit_kib(),
                        up_limit_kib: 0,
                        down_history_60s: down_hist,
                        up_history_60s: vec![0; 60],
                        http_segments: w.live.segment_snapshots(),
                        torrent_pieces: Vec::new(),
                        torrent_files: Vec::new(),
                        torrent_trackers: Vec::new(),
                        torrent_peers: Vec::new(),
                    });
                }
                TaskBackend::Torrent(tr) if tr.id == id => {
                    let s = &tr.session;
                    let (done, total, ratio, _, _) = s.progress_metrics();
                    let (_, down_hist) = s.down_meter.snapshot();
                    let (_, up_hist) = s.up_meter.snapshot();
                    return Some(DownloadInspectorDetail {
                        id,
                        kind: DownloadKind::Torrent,
                        name: s.name(),
                        source_url_or_magnet: s.magnet_uri(),
                        info_hash_hex: Some(s.info_hash.to_hex()),
                        save_path: s.primary_output_path(),
                        status_text: s.phase().label().to_owned(),
                        error_message: s.error_message(),
                        total_bytes: (total > 0).then_some(total),
                        downloaded_bytes: done,
                        uploaded_bytes: s.uploaded_wire_bytes.load(Ordering::Relaxed),
                        wasted_bytes: s.wasted_bytes.load(Ordering::Relaxed),
                        hash_fails: s.hash_fails.load(Ordering::Relaxed),
                        share_ratio: ratio,
                        seed_ratio_limit: s.seed_ratio_limit(),
                        sequential: s.is_sequential(),
                        is_private: s.is_private(),
                        down_limit_kib: s.throttle.task_down.limit_kib(),
                        up_limit_kib: s.throttle.task_up.limit_kib(),
                        down_history_60s: down_hist,
                        up_history_60s: up_hist,
                        http_segments: Vec::new(),
                        torrent_pieces: s.piece_visual_map(96),
                        torrent_files: s.file_snapshots(),
                        torrent_trackers: s.tracker_snapshots(),
                        torrent_peers: s.peer_snapshots(),
                    });
                }
                _ => {}
            }
        }
        None
    }
}

impl Drop for DownloadManager {
    fn drop(&mut self) {
        self.qbt.shutdown();
        self.dht.shutdown();
        self.port_ctrl.shutdown();
    }
}

fn is_remote_task_id(id: DownloadId) -> bool {
    (id & 0x8000_0000_0000_0000) != 0
}

fn resolve_bound_vpn_ip(vpn: &VpnStatusReport, adapter_name: Option<&str>) -> Option<IpAddr> {
    let target_name = adapter_name?;
    vpn.vpn_interfaces
        .iter()
        .find(|i| i.is_up && i.friendly_name.eq_ignore_ascii_case(target_name))
        .and_then(|i| i.primary_ip())
}

fn snapshot_web_row(w: &WebDownloadRecord) -> DownloadRowSnapshot {
    let cfg = w.cfg.lock().unwrap_or_else(|e| e.into_inner());
    let raw_name = w
        .live
        .filename
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let name = if raw_name.is_empty() {
        cfg.url.clone()
    } else {
        raw_name
    };
    let total = w.live.total_bytes.load(Ordering::Acquire);
    let dl = w.live.downloaded_bytes.load(Ordering::Acquire);
    let down_bps = w.live.down_meter.current_bps();
    let workers = w.live.active_workers.load(Ordering::Acquire) as usize;
    let supports_ranges = w.live.supports_ranges.load(Ordering::Acquire);
    let phase = *w.phase.lock().unwrap_or_else(|e| e.into_inner());

    let status = match phase {
        WebPhase::Running => {
            if total == 0 && dl == 0 {
                DownloadStatus::ProbingOrMetadata
            } else {
                DownloadStatus::Downloading
            }
        }
        WebPhase::Paused => DownloadStatus::Paused,
        WebPhase::Completed => DownloadStatus::Completed,
        WebPhase::Failed => DownloadStatus::Failed,
    };

    let progress = if phase == WebPhase::Completed {
        1.0
    } else if total > 0 {
        (dl as f32 / total as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let eta_secs = if status == DownloadStatus::Downloading && down_bps > 0 && total > dl {
        Some((total - dl) / down_bps)
    } else {
        None
    };

    let status_detail = w
        .live
        .status_text
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let output_path = w
        .live
        .final_path
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    DownloadRowSnapshot {
        id: w.id,
        kind: DownloadKind::WebHttp,
        name,
        source_label: cfg.url.clone(),
        status,
        status_detail,
        total_bytes: (total > 0).then_some(total),
        downloaded_bytes: dl,
        uploaded_bytes: 0,
        progress,
        down_bps: if status.is_active() { down_bps } else { 0 },
        up_bps: 0,
        eta_secs,
        share_ratio: 0.0,
        peers_connected: 0,
        seeds_known: 0,
        chunk_or_worker_count: workers.max(usize::from(phase == WebPhase::Running)),
        supports_ranges,
        save_dir: cfg.dest_dir.clone(),
        output_path,
        down_limit_kib: w.throttle.task_down.limit_kib(),
        up_limit_kib: 0,
        post_action: *w.post_action.lock().unwrap_or_else(|e| e.into_inner()),
    }
}

fn snapshot_torrent_row(tr: &TorrentRecord) -> DownloadRowSnapshot {
    let s = &tr.session;
    let ph = s.phase();
    let (done, total, ratio, peers, seeds) = s.progress_metrics();
    let down_bps = s.down_meter.current_bps();
    let up_bps = s.up_meter.current_bps();

    let status = match ph {
        TorrentPhase::WaitingForVpn => DownloadStatus::WaitingForVpn,
        TorrentPhase::PausedVpnDrop => DownloadStatus::PausedVpnDrop,
        TorrentPhase::CheckingFiles => DownloadStatus::Checking,
        TorrentPhase::ResolvingMetadata => DownloadStatus::ProbingOrMetadata,
        TorrentPhase::Downloading => DownloadStatus::Downloading,
        TorrentPhase::Seeding => DownloadStatus::Seeding,
        TorrentPhase::Paused => DownloadStatus::Paused,
        TorrentPhase::Completed => DownloadStatus::Completed,
        TorrentPhase::Error => DownloadStatus::Failed,
    };

    let progress = if matches!(ph, TorrentPhase::Seeding | TorrentPhase::Completed) {
        1.0
    } else if total > 0 {
        (done as f32 / total as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let eta_secs = if status == DownloadStatus::Downloading && down_bps > 0 && total > done {
        Some((total - done) / down_bps)
    } else {
        None
    };

    let status_detail = s
        .error_message()
        .unwrap_or_else(|| ph.label().to_owned());

    let output_path = matches!(ph, TorrentPhase::Seeding | TorrentPhase::Completed)
        .then(|| s.primary_output_path());

    DownloadRowSnapshot {
        id: tr.id,
        kind: DownloadKind::Torrent,
        name: s.name(),
        source_label: format!("btih:{}", &s.info_hash.to_hex()[..12]),
        status,
        status_detail,
        total_bytes: (total > 0).then_some(total),
        downloaded_bytes: done,
        uploaded_bytes: s.uploaded_wire_bytes.load(Ordering::Relaxed),
        progress,
        down_bps: if status.is_active() { down_bps } else { 0 },
        up_bps: if status.is_active() { up_bps } else { 0 },
        eta_secs,
        share_ratio: ratio,
        peers_connected: peers,
        seeds_known: seeds,
        chunk_or_worker_count: peers,
        supports_ranges: true,
        save_dir: s.save_dir.clone(),
        output_path,
        down_limit_kib: s.throttle.task_down.limit_kib(),
        up_limit_kib: s.throttle.task_up.limit_kib(),
        post_action: *tr.post_action.lock().unwrap_or_else(|e| e.into_inner()),
    }
}
