//! Pure-Rust qBittorrent WebUI API v2 Remote Control Client (`QbtRemoteController`).
//!
//! Allows ZipCat's Downloads section (and `zc dl qbt` CLI) to switch seamlessly between:
//! - **`DownloaderMode::LocalEngine`** — Built-in ZipCat Multi-Chunk HTTP & BitTorrent Engine on this PC
//! - **`DownloaderMode::RemoteQbittorrent`** — Full remote control of an external qBittorrent 4.x / 5.x+ server
//!   (seedbox, NAS, Docker, or LAN server) over HTTP or HTTPS (`rustls`).
//!
//! Saved server credentials are encrypted exclusively with Windows DPAPI (`qbt_remote.zc`) when
//! the user opts into "Remember Server", and zeroized in RAM on disconnect.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::error::{DlError, DlResult};
use crate::http_client::{HttpRequestOptions, ParsedHttpUrl, send_http_request};
use crate::manager::{
    DownloadId, DownloadInspectorDetail, DownloadKind, DownloadRowSnapshot, DownloadStatus,
    PostDownloadAction,
};
use crate::metainfo::FilePriority;
use crate::port_control::PortListenStatus;
use crate::swarm::{PeerSnapshot, PieceVisualState, TorrentFileSnapshot};
use crate::tracker::TrackerStatusSnapshot;

const DPAPI_QBT_ENTROPY: &[u8] = b"ZipCat-qBittorrent-Remote-Profile-v2";

/// Active operating mode of ZipCat's Downloads workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DownloaderMode {
    /// Run downloads & torrents locally on this PC using ZipCat's built-in Rust engine.
    #[default]
    LocalEngine,
    /// Trigger, throttle, and manage downloads remotely on an external qBittorrent server.
    RemoteQbittorrent,
}

impl DownloaderMode {
    pub fn is_remote(self) -> bool {
        matches!(self, Self::RemoteQbittorrent)
    }
}

/// Connection settings for an external qBittorrent WebUI server.
#[derive(Clone, Serialize, Deserialize)]
pub struct QbtServerConfig {
    pub base_url: String,
    pub username: String,
    pub password: String,
    pub accept_invalid_certs: bool,
    pub remember_credentials: bool,
}

impl Default for QbtServerConfig {
    fn default() -> Self {
        Self {
            base_url: "http://127.0.0.1:8080".to_owned(),
            username: "admin".to_owned(),
            password: String::new(),
            accept_invalid_certs: false,
            remember_credentials: false,
        }
    }
}

impl std::fmt::Debug for QbtServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QbtServerConfig")
            .field("base_url", &self.base_url)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("accept_invalid_certs", &self.accept_invalid_certs)
            .field("remember_credentials", &self.remember_credentials)
            .finish()
    }
}

impl QbtServerConfig {
    pub fn normalized_base_url(&self) -> String {
        normalize_qbt_base_url(&self.base_url)
    }

    pub fn display_endpoint(&self) -> String {
        let norm = self.normalized_base_url();
        ParsedHttpUrl::parse(&norm)
            .map(|u| u.host_header())
            .unwrap_or(norm)
    }
}

pub fn normalize_qbt_base_url(raw: &str) -> String {
    let mut trimmed = raw.trim();
    if let Some((before_frag, _)) = trimmed.split_once('#') {
        trimmed = before_frag.trim();
    }
    if let Some((before_query, _)) = trimmed.split_once('?') {
        trimmed = before_query.trim();
    }
    trimmed = trimmed.trim_end_matches('/');
    if trimmed.len() >= 11 && trimmed[trimmed.len() - 11..].eq_ignore_ascii_case("/index.html") {
        trimmed = trimmed[..trimmed.len() - 11].trim_end_matches('/');
    }
    if trimmed.is_empty() {
        return "http://127.0.0.1:8080".to_owned();
    }
    if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        return format!("https://{}", &trimmed[8..]);
    }
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        return format!("http://{}", &trimmed[7..]);
    }

    // Scheme was omitted: inspect host & optional port to choose `https://` for public/domain
    // hosts (e.g. `qbittorrent.hckcloud.com`) and `http://` for localhost, LAN IPs, `.local`,
    // or explicit non-443 ports (e.g. `192.168.1.50:8080`).
    let authority = trimmed.split('/').next().unwrap_or(trimmed);
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hp)| hp);
    let (host, explicit_port) = if let Some(bracketed) = host_port.strip_prefix('[') {
        if let Some((v6, rest)) = bracketed.split_once(']') {
            let p = rest.strip_prefix(':').and_then(|s| s.parse::<u16>().ok());
            (v6, p)
        } else {
            (host_port, None)
        }
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        (h, p_str.parse::<u16>().ok())
    } else {
        (host_port, None)
    };

    let use_https = match explicit_port {
        Some(443) => true,
        Some(_) => false,
        None => !is_local_or_lan_host(host),
    };

    if use_https {
        format!("https://{trimmed}")
    } else {
        format!("http://{trimmed}")
    }
}

fn is_local_or_lan_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".local")
        || h.ends_with(".lan")
        || h.ends_with(".home")
        || h.ends_with(".internal")
    {
        return true;
    }
    h.parse::<std::net::IpAddr>().is_ok()
}

fn qbt_profile_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("APPDATA"))
        .map(PathBuf::from)?;
    let dir = base.join("ZipCat");
    let _ = std::fs::create_dir_all(&dir);
    Some(dir.join("qbt_remote.zc"))
}

/// Save qBittorrent server profile sealed with Windows DPAPI (zero plaintext credentials on disk).
pub fn save_qbt_profile_dpapi(cfg: &QbtServerConfig) -> std::io::Result<()> {
    let Some(path) = qbt_profile_path() else {
        return Ok(());
    };
    if !cfg.remember_credentials {
        let _ = std::fs::remove_file(path);
        return Ok(());
    }
    let plain = Zeroizing::new(
        serde_json::to_vec(cfg)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
    );
    let sealed = zipcat_sys::dpapi_seal(&plain, DPAPI_QBT_ENTROPY)?;
    std::fs::write(path, sealed)
}

/// Load a previously saved Windows-DPAPI-sealed qBittorrent server profile (if present).
pub fn load_qbt_profile_dpapi() -> Option<QbtServerConfig> {
    let path = qbt_profile_path()?;
    let sealed = std::fs::read(path).ok()?;
    let plain = zipcat_sys::dpapi_unseal(&sealed, DPAPI_QBT_ENTROPY).ok()?;
    serde_json::from_slice(&plain).ok()
}

pub fn clear_saved_qbt_profile() {
    if let Some(path) = qbt_profile_path() {
        let _ = std::fs::remove_file(path);
    }
}

/// Live connection state of the remote qBittorrent server.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum QbtConnectionState {
    #[default]
    Disconnected,
    Connecting {
        endpoint: String,
    },
    Connected {
        endpoint: String,
        app_version: String,
        api_version: String,
    },
    Error {
        endpoint: String,
        message: String,
    },
}

impl QbtConnectionState {
    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Connected { .. })
    }

    pub fn badge_text(&self) -> String {
        match self {
            Self::Disconnected => "Remote Server: Not Connected".to_owned(),
            Self::Connecting { endpoint } => format!("Connecting to {endpoint}…"),
            Self::Connected {
                endpoint,
                app_version,
                ..
            } => format!("qBittorrent {app_version} @ {endpoint}"),
            Self::Error { endpoint, message } => format!("{endpoint} — {message}"),
        }
    }
}

/// Options when triggering a new download/torrent on a remote qBittorrent server.
#[derive(Debug, Clone)]
pub struct QbtAddTorrentPayload {
    pub urls: Vec<String>,
    pub torrent_file: Option<(String, Vec<u8>)>, // (filename, raw .torrent bytes)
    pub save_path: Option<String>,
    pub paused: bool,
    pub sequential: bool,
    pub ratio_limit: Option<f64>,
    pub down_limit_kib: u64,
    pub up_limit_kib: u64,
}

enum QbtCmd {
    Connect(QbtServerConfig),
    Disconnect,
    RefreshNow,
    AddTorrent(QbtAddTorrentPayload),
    PauseHashes(Vec<String>),
    ResumeHashes(Vec<String>),
    DeleteHashes {
        hashes: Vec<String>,
        delete_files: bool,
    },
    ClearCompleted,
    Reannounce(String),
    Recheck(String),
    SetSequential {
        hash: String,
        enable: bool,
    },
    SetFilePriority {
        hash: String,
        file_index: usize,
        priority: FilePriority,
    },
    AddTracker {
        hash: String,
        tracker_url: String,
    },
    SetGlobalDownLimitKib(u64),
    SetGlobalUpLimitKib(u64),
    SetTorrentLimitsKib {
        hash: String,
        down_kib: u64,
        up_kib: u64,
    },
    SetTorrentRatioLimit {
        hash: String,
        ratio: Option<f64>,
    },
    SetRemotePreferences {
        listen_port: u16,
        upnp: bool,
        dht: bool,
        pex: bool,
        lsd: bool,
    },
    Shutdown,
}

/// Cached remote state updated every 1.5s while connected in `RemoteQbittorrent` mode.
#[derive(Default)]
struct QbtRemoteCache {
    conn_state: QbtConnectionState,
    last_action_notice: Option<String>,
    global_down_bps: u64,
    global_up_bps: u64,
    global_down_history: VecDeque<u64>,
    global_up_history: VecDeque<u64>,
    global_down_limit_kib: u64,
    global_up_limit_kib: u64,
    dht_nodes: usize,
    dht_enabled: bool,
    pex_enabled: bool,
    lsd_enabled: bool,
    listen_port: u16,
    upnp_enabled: bool,
    port_status: PortListenStatus,
    active_downloads: usize,
    seeding_torrents: usize,
    rows: Vec<DownloadRowSnapshot>,
    hash_by_id: HashMap<DownloadId, String>,
    seq_by_id: HashMap<DownloadId, bool>,
    focused_detail: Option<DownloadInspectorDetail>,
    focused_down_history: HashMap<DownloadId, VecDeque<u64>>,
    focused_up_history: HashMap<DownloadId, VecDeque<u64>>,
}

/// Background controller managing live polling and commands against a remote qBittorrent server.
pub struct QbtRemoteController {
    active_mode: AtomicBool,
    focused_id: AtomicU64,
    config: Mutex<Option<QbtServerConfig>>,
    cache: Mutex<QbtRemoteCache>,
    cmd_tx: mpsc::UnboundedSender<QbtCmd>,
}

impl QbtRemoteController {
    pub fn spawn(rt: &tokio::runtime::Runtime) -> Arc<Self> {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let saved = load_qbt_profile_dpapi();

        let mut init_cache = QbtRemoteCache {
            dht_enabled: true,
            pex_enabled: true,
            lsd_enabled: true,
            listen_port: 51413,
            upnp_enabled: true,
            port_status: PortListenStatus::Offline,
            ..Default::default()
        };
        init_cache.global_down_history.resize(60, 0);
        init_cache.global_up_history.resize(60, 0);

        let ctrl = Arc::new(Self {
            active_mode: AtomicBool::new(false),
            focused_id: AtomicU64::new(0),
            config: Mutex::new(saved),
            cache: Mutex::new(init_cache),
            cmd_tx,
        });

        let runner = Arc::clone(&ctrl);
        rt.spawn(async move {
            runner.run_loop(cmd_rx).await;
        });

        ctrl
    }

    pub fn is_remote_mode(&self) -> bool {
        self.active_mode.load(Ordering::Acquire)
    }

    pub fn set_remote_mode(&self, remote: bool) {
        let prev = self.active_mode.swap(remote, Ordering::AcqRel);
        if remote && !prev {
            // Auto-connect if a server config is already configured and currently Disconnected
            let cfg_opt = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let is_disc = matches!(
                self.connection_state(),
                QbtConnectionState::Disconnected
            );
            if let Some(cfg) = cfg_opt
                && is_disc
            {
                let _ = self.cmd_tx.send(QbtCmd::Connect(cfg));
            } else {
                let _ = self.cmd_tx.send(QbtCmd::RefreshNow);
            }
        }
    }

    pub fn current_config(&self) -> Option<QbtServerConfig> {
        self.config.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn connection_state(&self) -> QbtConnectionState {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .conn_state
            .clone()
    }

    pub fn take_action_notice(&self) -> Option<String> {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_action_notice
            .take()
    }

    pub fn set_focused_id(&self, id: Option<DownloadId>) {
        let v = id.unwrap_or(0);
        let prev = self.focused_id.swap(v, Ordering::AcqRel);
        if v != prev && v != 0 && self.is_remote_mode() {
            let _ = self.cmd_tx.send(QbtCmd::RefreshNow);
        }
    }

    pub fn connect(&self, cfg: QbtServerConfig) {
        let _ = save_qbt_profile_dpapi(&cfg);
        let endpoint = cfg.display_endpoint();
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = Some(cfg.clone());
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .conn_state = QbtConnectionState::Connecting { endpoint };
        self.active_mode.store(true, Ordering::Release);
        let _ = self.cmd_tx.send(QbtCmd::Connect(cfg));
    }

    pub fn disconnect(&self, forget_saved: bool) {
        if forget_saved {
            clear_saved_qbt_profile();
            *self.config.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        let _ = self.cmd_tx.send(QbtCmd::Disconnect);
    }

    pub fn add_remote_torrent(&self, payload: QbtAddTorrentPayload) {
        let _ = self.cmd_tx.send(QbtCmd::AddTorrent(payload));
    }

    pub fn hash_for_id(&self, id: DownloadId) -> Option<String> {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .hash_by_id
            .get(&id)
            .cloned()
    }

    pub fn pause_id(&self, id: DownloadId) {
        if let Some(h) = self.hash_for_id(id) {
            let _ = self.cmd_tx.send(QbtCmd::PauseHashes(vec![h]));
        }
    }

    pub fn resume_id(&self, id: DownloadId) {
        if let Some(h) = self.hash_for_id(id) {
            let _ = self.cmd_tx.send(QbtCmd::ResumeHashes(vec![h]));
        }
    }

    pub fn pause_all(&self) {
        let _ = self.cmd_tx.send(QbtCmd::PauseHashes(vec!["all".into()]));
    }

    pub fn resume_all(&self) {
        let _ = self.cmd_tx.send(QbtCmd::ResumeHashes(vec!["all".into()]));
    }

    pub fn remove_id(&self, id: DownloadId, delete_files: bool) {
        if let Some(h) = self.hash_for_id(id) {
            let _ = self.cmd_tx.send(QbtCmd::DeleteHashes {
                hashes: vec![h],
                delete_files,
            });
        }
    }

    pub fn clear_completed(&self) {
        let _ = self.cmd_tx.send(QbtCmd::ClearCompleted);
    }

    pub fn reannounce_id(&self, id: DownloadId) {
        if let Some(h) = self.hash_for_id(id) {
            let _ = self.cmd_tx.send(QbtCmd::Reannounce(h));
        }
    }

    pub fn recheck_id(&self, id: DownloadId) {
        if let Some(h) = self.hash_for_id(id) {
            let _ = self.cmd_tx.send(QbtCmd::Recheck(h));
        }
    }

    pub fn set_sequential_id(&self, id: DownloadId, sequential: bool) {
        if let Some(h) = self.hash_for_id(id) {
            let _ = self.cmd_tx.send(QbtCmd::SetSequential {
                hash: h,
                enable: sequential,
            });
        }
    }

    pub fn set_file_priority_id(&self, id: DownloadId, file_index: usize, priority: FilePriority) {
        if let Some(h) = self.hash_for_id(id) {
            let _ = self.cmd_tx.send(QbtCmd::SetFilePriority {
                hash: h,
                file_index,
                priority,
            });
        }
    }

    pub fn add_tracker_id(&self, id: DownloadId, tracker_url: String) {
        if let Some(h) = self.hash_for_id(id) {
            let _ = self.cmd_tx.send(QbtCmd::AddTracker {
                hash: h,
                tracker_url,
            });
        }
    }

    pub fn set_global_down_limit_kib(&self, kib: u64) {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .global_down_limit_kib = kib;
        let _ = self.cmd_tx.send(QbtCmd::SetGlobalDownLimitKib(kib));
    }

    pub fn set_global_up_limit_kib(&self, kib: u64) {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .global_up_limit_kib = kib;
        let _ = self.cmd_tx.send(QbtCmd::SetGlobalUpLimitKib(kib));
    }

    pub fn set_task_limits_kib(&self, id: DownloadId, down_kib: u64, up_kib: u64) {
        if let Some(h) = self.hash_for_id(id) {
            let _ = self.cmd_tx.send(QbtCmd::SetTorrentLimitsKib {
                hash: h,
                down_kib,
                up_kib,
            });
        }
    }

    pub fn set_task_ratio_limit(&self, id: DownloadId, ratio: Option<f64>) {
        if let Some(h) = self.hash_for_id(id) {
            let _ = self.cmd_tx.send(QbtCmd::SetTorrentRatioLimit { hash: h, ratio });
        }
    }

    pub fn set_remote_preferences(
        &self,
        listen_port: u16,
        upnp: bool,
        dht: bool,
        pex: bool,
        lsd: bool,
    ) {
        {
            let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            c.listen_port = listen_port;
            c.upnp_enabled = upnp;
            c.dht_enabled = dht;
            c.pex_enabled = pex;
            c.lsd_enabled = lsd;
        }
        let _ = self.cmd_tx.send(QbtCmd::SetRemotePreferences {
            listen_port,
            upnp,
            dht,
            pex,
            lsd,
        });
    }

    pub fn shutdown(&self) {
        let _ = self.cmd_tx.send(QbtCmd::Shutdown);
    }

    pub fn snapshot_into(&self, vpn_status: zipcat_sys::VpnStatusReport) -> crate::manager::ManagerSnapshot {
        let c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        crate::manager::ManagerSnapshot {
            mode: DownloaderMode::RemoteQbittorrent,
            remote_conn: c.conn_state.clone(),
            global_down_bps: c.global_down_bps,
            global_up_bps: c.global_up_bps,
            global_down_history: c.global_down_history.iter().copied().collect(),
            global_up_history: c.global_up_history.iter().copied().collect(),
            global_down_limit_kib: c.global_down_limit_kib,
            global_up_limit_kib: c.global_up_limit_kib,
            dht_enabled: c.dht_enabled,
            dht_nodes: c.dht_nodes,
            pex_enabled: c.pex_enabled,
            lsd_enabled: c.lsd_enabled,
            listen_port: c.listen_port,
            upnp_enabled: c.upnp_enabled,
            port_status: c.port_status,
            vpn_status,
            vpn_killswitch: false,
            bound_vpn_adapter: None,
            active_downloads: c.active_downloads,
            seeding_torrents: c.seeding_torrents,
            rows: c.rows.clone(),
        }
    }

    pub fn inspector_detail(&self, id: DownloadId) -> Option<DownloadInspectorDetail> {
        let cur = self.focused_id.load(Ordering::Acquire);
        if cur != id {
            self.set_focused_id(Some(id));
        }
        let c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref det) = c.focused_detail
            && det.id == id
        {
            return Some(det.clone());
        }
        // Fallback immediate summary from `rows` while detail endpoint is in flight
        let row = c.rows.iter().find(|r| r.id == id)?;
        let hash = c.hash_by_id.get(&id).cloned().unwrap_or_default();
        let dn_hist = c
            .focused_down_history
            .get(&id)
            .map(|q| q.iter().copied().collect())
            .unwrap_or_else(|| vec![0; 60]);
        let up_hist = c
            .focused_up_history
            .get(&id)
            .map(|q| q.iter().copied().collect())
            .unwrap_or_else(|| vec![0; 60]);

        Some(DownloadInspectorDetail {
            id,
            kind: DownloadKind::Torrent,
            name: row.name.clone(),
            source_url_or_magnet: format!("magnet:?xt=urn:btih:{hash}"),
            info_hash_hex: Some(hash),
            save_path: row.save_dir.clone(),
            status_text: row.status_detail.clone(),
            error_message: None,
            total_bytes: row.total_bytes,
            downloaded_bytes: row.downloaded_bytes,
            uploaded_bytes: row.uploaded_bytes,
            wasted_bytes: 0,
            hash_fails: 0,
            share_ratio: row.share_ratio,
            seed_ratio_limit: None,
            sequential: c.seq_by_id.get(&id).copied().unwrap_or(false),
            is_private: false,
            down_limit_kib: row.down_limit_kib,
            up_limit_kib: row.up_limit_kib,
            down_history_60s: dn_hist,
            up_history_60s: up_hist,
            http_segments: Vec::new(),
            torrent_pieces: Vec::new(),
            torrent_files: Vec::new(),
            torrent_trackers: Vec::new(),
            torrent_peers: Vec::new(),
        })
    }

    async fn run_loop(self: Arc<Self>, mut cmd_rx: mpsc::UnboundedReceiver<QbtCmd>) {
        let mut session: Option<QbtHttpSession> = None;
        let mut tick = tokio::time::interval(Duration::from_millis(1500));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        None | Some(QbtCmd::Shutdown) => break,
                        Some(QbtCmd::Connect(cfg)) => {
                            let fallback_endpoint = cfg.display_endpoint();
                            match QbtHttpSession::connect(cfg).await {
                                Ok(mut sess) => {
                                    let endpoint = sess.display_endpoint();
                                    let _ = sess.fetch_initial_prefs(&self).await;
                                    if let Err(e) = self.poll_once(&mut sess).await {
                                        session = None;
                                        self.set_conn_state(QbtConnectionState::Error {
                                            endpoint,
                                            message: e.to_string(),
                                        });
                                    } else {
                                        self.set_conn_state(QbtConnectionState::Connected {
                                            endpoint: endpoint.clone(),
                                            app_version: sess.app_version.clone(),
                                            api_version: sess.api_version.clone(),
                                        });
                                        self.set_notice(format!(
                                            "Connected to qBittorrent {} at {endpoint}",
                                            sess.app_version
                                        ));
                                        session = Some(sess);
                                    }
                                }
                                Err(e) => {
                                    session = None;
                                    self.set_conn_state(QbtConnectionState::Error {
                                        endpoint: fallback_endpoint,
                                        message: e.to_string(),
                                    });
                                }
                            }
                        }
                        Some(QbtCmd::Disconnect) => {
                            if let Some(mut s) = session.take() {
                                let _ = s.post_form("/api/v2/auth/logout", &[]).await;
                            }
                            let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                            c.conn_state = QbtConnectionState::Disconnected;
                            c.rows.clear();
                            c.focused_detail = None;
                            c.global_down_bps = 0;
                            c.global_up_bps = 0;
                            c.active_downloads = 0;
                            c.seeding_torrents = 0;
                        }
                        Some(QbtCmd::RefreshNow) => {
                            if let Some(ref mut sess) = session {
                                let _ = self.poll_once(sess).await;
                            }
                        }
                        Some(other) => {
                            if let Some(ref mut sess) = session {
                                if let Err(e) = self.execute_command(sess, other).await {
                                    self.set_notice(format!("qBittorrent error: {e}"));
                                } else {
                                    let _ = self.poll_once(sess).await;
                                }
                            }
                        }
                    }
                }
                _ = tick.tick() => {
                    if !self.is_remote_mode() {
                        continue;
                    }
                    if let Some(ref mut sess) = session
                        && let Err(e) = self.poll_once(sess).await
                    {
                        let ep = sess.cfg.display_endpoint();
                        self.set_conn_state(QbtConnectionState::Error {
                            endpoint: ep,
                            message: e.to_string(),
                        });
                    }
                }
            }
        }
    }

    fn set_conn_state(&self, st: QbtConnectionState) {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .conn_state = st;
    }

    fn set_notice(&self, msg: String) {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_action_notice = Some(msg);
    }

    async fn execute_command(&self, sess: &mut QbtHttpSession, cmd: QbtCmd) -> DlResult<()> {
        match cmd {
            QbtCmd::AddTorrent(payload) => {
                sess.add_torrent(&payload).await?;
                self.set_notice("Sent download job to remote qBittorrent server".into());
            }
            QbtCmd::PauseHashes(hashes) => {
                let joined = hashes.join("|");
                // qBittorrent v5.0+ uses `/torrents/stop`; v4.x uses `/torrents/pause`
                let st = sess
                    .post_form_status("/api/v2/torrents/stop", &[("hashes", &joined)])
                    .await?;
                if st == 404 {
                    sess.post_form("/api/v2/torrents/pause", &[("hashes", &joined)])
                        .await?;
                }
            }
            QbtCmd::ResumeHashes(hashes) => {
                let joined = hashes.join("|");
                // qBittorrent v5.0+ uses `/torrents/start`; v4.x uses `/torrents/resume`
                let st = sess
                    .post_form_status("/api/v2/torrents/start", &[("hashes", &joined)])
                    .await?;
                if st == 404 {
                    sess.post_form("/api/v2/torrents/resume", &[("hashes", &joined)])
                        .await?;
                }
            }
            QbtCmd::DeleteHashes {
                hashes,
                delete_files,
            } => {
                let joined = hashes.join("|");
                let del_s = if delete_files { "true" } else { "false" };
                sess.post_form(
                    "/api/v2/torrents/delete",
                    &[("hashes", &joined), ("deleteFiles", del_s)],
                )
                .await?;
            }
            QbtCmd::ClearCompleted => {
                let done_hashes: Vec<String> = {
                    let c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                    c.rows
                        .iter()
                        .filter(|r| r.status == DownloadStatus::Completed)
                        .filter_map(|r| c.hash_by_id.get(&r.id).cloned())
                        .collect()
                };
                if !done_hashes.is_empty() {
                    let joined = done_hashes.join("|");
                    sess.post_form(
                        "/api/v2/torrents/delete",
                        &[("hashes", &joined), ("deleteFiles", "false")],
                    )
                    .await?;
                }
            }
            QbtCmd::Reannounce(hash) => {
                sess.post_form("/api/v2/torrents/reannounce", &[("hashes", &hash)])
                    .await?;
            }
            QbtCmd::Recheck(hash) => {
                sess.post_form("/api/v2/torrents/recheck", &[("hashes", &hash)])
                    .await?;
            }
            QbtCmd::SetSequential { hash, enable } => {
                let cur_seq = {
                    let c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                    c.hash_by_id
                        .iter()
                        .find(|(_, h)| h.as_str() == hash)
                        .and_then(|(id, _)| c.seq_by_id.get(id).copied())
                        .unwrap_or(false)
                };
                if cur_seq != enable {
                    sess.post_form(
                        "/api/v2/torrents/toggleSequentialDownload",
                        &[("hashes", &hash)],
                    )
                    .await?;
                }
            }
            QbtCmd::SetFilePriority {
                hash,
                file_index,
                priority,
            } => {
                let id_s = file_index.to_string();
                let prio_s = match priority {
                    FilePriority::Skip => "0",
                    FilePriority::Normal => "1",
                    FilePriority::High => "6",
                    FilePriority::Maximum => "7",
                };
                sess.post_form(
                    "/api/v2/torrents/filePrio",
                    &[("hash", &hash), ("id", &id_s), ("priority", prio_s)],
                )
                .await?;
            }
            QbtCmd::AddTracker { hash, tracker_url } => {
                sess.post_form(
                    "/api/v2/torrents/addTrackers",
                    &[("hash", &hash), ("urls", &tracker_url)],
                )
                .await?;
            }
            QbtCmd::SetGlobalDownLimitKib(kib) => {
                let bps = kib.saturating_mul(1024).to_string();
                sess.post_form("/api/v2/transfer/setDownloadLimit", &[("limit", &bps)])
                    .await?;
            }
            QbtCmd::SetGlobalUpLimitKib(kib) => {
                let bps = kib.saturating_mul(1024).to_string();
                sess.post_form("/api/v2/transfer/setUploadLimit", &[("limit", &bps)])
                    .await?;
            }
            QbtCmd::SetTorrentLimitsKib {
                hash,
                down_kib,
                up_kib,
            } => {
                let dn_s = down_kib.saturating_mul(1024).to_string();
                let up_s = up_kib.saturating_mul(1024).to_string();
                sess.post_form(
                    "/api/v2/torrents/setDownloadLimit",
                    &[("hashes", &hash), ("limit", &dn_s)],
                )
                .await?;
                sess.post_form(
                    "/api/v2/torrents/setUploadLimit",
                    &[("hashes", &hash), ("limit", &up_s)],
                )
                .await?;
            }
            QbtCmd::SetTorrentRatioLimit { hash, ratio } => {
                // qBittorrent: -1 = unlimited, -2 = global, >= 0 = explicit ratio
                let r_str = match ratio {
                    Some(v) => format!("{v:.2}"),
                    None => "-1".to_owned(),
                };
                sess.post_form(
                    "/api/v2/torrents/setShareLimits",
                    &[
                        ("hashes", &hash),
                        ("ratioLimit", &r_str),
                        ("seedingTimeLimit", "-1"),
                        ("inactiveSeedingTimeLimit", "-1"),
                    ],
                )
                .await?;
            }
            QbtCmd::SetRemotePreferences {
                listen_port,
                upnp,
                dht,
                pex,
                lsd,
            } => {
                let json = serde_json::json!({
                    "listen_port": listen_port,
                    "upnp": upnp,
                    "dht": dht,
                    "pex": pex,
                    "lsd": lsd,
                })
                .to_string();
                sess.post_form("/api/v2/app/setPreferences", &[("json", &json)])
                    .await?;
                self.set_notice("Updated remote qBittorrent server network preferences".into());
            }
            _ => {}
        }
        Ok(())
    }

    async fn poll_once(&self, sess: &mut QbtHttpSession) -> DlResult<()> {
        let tx_json = sess.get_json("/api/v2/transfer/info").await?;
        let torrents_json = sess.get_json("/api/v2/torrents/info").await?;

        let global_down_bps = tx_json
            .get("dl_info_speed")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let global_up_bps = tx_json
            .get("up_info_speed")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let dl_limit_bps = tx_json
            .get("dl_rate_limit")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let up_limit_bps = tx_json
            .get("up_rate_limit")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let dht_nodes = tx_json
            .get("dht_nodes")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as usize;
        let conn_status_str = tx_json
            .get("connection_status")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("connected");

        let port_status = match conn_status_str {
            "connected" => PortListenStatus::OpenUpnp,
            "firewalled" => PortListenStatus::Listening,
            _ => PortListenStatus::Offline,
        };

        let mut rows = Vec::new();
        let mut hash_by_id = HashMap::new();
        let mut seq_by_id = HashMap::new();
        let mut active_downloads = 0usize;
        let mut seeding_torrents = 0usize;

        if let Some(arr) = torrents_json.as_array() {
            for item in arr {
                let Some(hash) = item.get("hash").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let id = stable_remote_id_for_hash(hash);
                let name = item
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(hash)
                    .to_owned();
                let total_sz = item
                    .get("total_size")
                    .or_else(|| item.get("size"))
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u64;
                let dl_done = item
                    .get("completed")
                    .or_else(|| item.get("downloaded"))
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u64;
                let up_done = item
                    .get("uploaded")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u64;
                let progress = item
                    .get("progress")
                    .and_then(serde_json::Value::as_f64)
                    .unwrap_or(0.0)
                    .clamp(0.0, 1.0) as f32;
                let down_bps = item
                    .get("dlspeed")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u64;
                let up_bps = item
                    .get("upspeed")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u64;
                let ratio = item
                    .get("ratio")
                    .and_then(serde_json::Value::as_f64)
                    .unwrap_or(0.0)
                    .max(0.0);
                let raw_eta = item
                    .get("eta")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(8_640_000);
                let eta_secs = (raw_eta > 0 && raw_eta < 8_640_000).then_some(raw_eta as u64);

                let num_seeds = item
                    .get("num_complete")
                    .or_else(|| item.get("num_seeds"))
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u32;
                let active_peers = (item
                    .get("num_seeds")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0)
                    + item
                        .get("num_leechs")
                        .and_then(serde_json::Value::as_i64)
                        .unwrap_or(0)
                        .max(0)) as usize;

                let state_s = item
                    .get("state")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                let (status, status_detail) = map_qbt_state(state_s, progress);

                if matches!(
                    status,
                    DownloadStatus::Downloading
                        | DownloadStatus::ProbingOrMetadata
                        | DownloadStatus::Checking
                ) {
                    active_downloads += 1;
                } else if status == DownloadStatus::Seeding {
                    seeding_torrents += 1;
                }

                let save_path_s = item
                    .get("save_path")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let dl_lim = item
                    .get("dl_limit")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u64
                    / 1024;
                let up_lim = item
                    .get("up_limit")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u64
                    / 1024;
                let seq = item
                    .get("seq_dl")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);

                hash_by_id.insert(id, hash.to_owned());
                seq_by_id.insert(id, seq);

                rows.push(DownloadRowSnapshot {
                    id,
                    kind: DownloadKind::Torrent,
                    name,
                    source_label: format!("qbt:{}", &hash[..hash.len().min(10)]),
                    status,
                    status_detail,
                    total_bytes: (total_sz > 0).then_some(total_sz),
                    downloaded_bytes: dl_done,
                    uploaded_bytes: up_done,
                    progress,
                    down_bps,
                    up_bps,
                    eta_secs,
                    share_ratio: ratio,
                    peers_connected: active_peers,
                    seeds_known: num_seeds,
                    chunk_or_worker_count: active_peers,
                    supports_ranges: true,
                    save_dir: PathBuf::from(save_path_s),
                    output_path: None,
                    down_limit_kib: dl_lim,
                    up_limit_kib: up_lim,
                    post_action: PostDownloadAction::None,
                });
            }
        }

        // Fetch rich inspector details for the currently focused remote torrent (if any)
        let foc_id = self.focused_id.load(Ordering::Acquire);
        let foc_row = rows
            .iter()
            .find(|r| r.id == foc_id)
            .or_else(|| rows.first())
            .cloned();

        let mut built_detail = None;
        if let Some(ref r) = foc_row
            && let Some(hash) = hash_by_id.get(&r.id)
        {
            built_detail = Some(
                self.fetch_remote_inspector_detail(
                    sess,
                    r,
                    hash,
                    seq_by_id.get(&r.id).copied().unwrap_or(false),
                )
                .await,
            );
        }

        let endpoint = sess.cfg.display_endpoint();
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        c.conn_state = QbtConnectionState::Connected {
            endpoint,
            app_version: sess.app_version.clone(),
            api_version: sess.api_version.clone(),
        };
        c.global_down_bps = global_down_bps;
        c.global_up_bps = global_up_bps;
        push_60s(&mut c.global_down_history, global_down_bps);
        push_60s(&mut c.global_up_history, global_up_bps);
        c.global_down_limit_kib = dl_limit_bps / 1024;
        c.global_up_limit_kib = up_limit_bps / 1024;
        c.dht_nodes = dht_nodes;
        c.port_status = port_status;
        c.active_downloads = active_downloads;
        c.seeding_torrents = seeding_torrents;

        for r in &rows {
            let dh = c
                .focused_down_history
                .entry(r.id)
                .or_insert_with(|| VecDeque::from(vec![0; 60]));
            push_60s(dh, r.down_bps);
            let uh = c
                .focused_up_history
                .entry(r.id)
                .or_insert_with(|| VecDeque::from(vec![0; 60]));
            push_60s(uh, r.up_bps);
        }

        if let Some(mut det) = built_detail {
            if let Some(dh) = c.focused_down_history.get(&det.id) {
                det.down_history_60s = dh.iter().copied().collect();
            }
            if let Some(uh) = c.focused_up_history.get(&det.id) {
                det.up_history_60s = uh.iter().copied().collect();
            }
            c.focused_detail = Some(det);
        } else {
            c.focused_detail = None;
        }

        c.rows = rows;
        c.hash_by_id = hash_by_id;
        c.seq_by_id = seq_by_id;
        Ok(())
    }

    async fn fetch_remote_inspector_detail(
        &self,
        sess: &mut QbtHttpSession,
        row: &DownloadRowSnapshot,
        hash: &str,
        sequential: bool,
    ) -> DownloadInspectorDetail {
        let props = sess
            .get_json(&format!("/api/v2/torrents/properties?hash={hash}"))
            .await
            .ok();
        let pieces_json = sess
            .get_json(&format!("/api/v2/torrents/pieceStates?hash={hash}"))
            .await
            .ok();
        let files_json = sess
            .get_json(&format!("/api/v2/torrents/files?hash={hash}"))
            .await
            .ok();
        let trackers_json = sess
            .get_json(&format!("/api/v2/torrents/trackers?hash={hash}"))
            .await
            .ok();
        let peers_json = sess
            .get_json(&format!("/api/v2/sync/torrentPeers?hash={hash}"))
            .await
            .ok();

        let wasted_bytes = props
            .as_ref()
            .and_then(|p| p.get("total_wasted"))
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0)
            .max(0) as u64;
        let is_private = props
            .as_ref()
            .and_then(|p| p.get("is_private"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        // Piece visual map (downsampled to <= 96 cells)
        let mut torrent_pieces = Vec::new();
        if let Some(arr) = pieces_json.as_ref().and_then(serde_json::Value::as_array)
            && !arr.is_empty()
        {
            let n = arr.len();
            let buckets = n.min(96);
            for b in 0..buckets {
                let st = b * n / buckets;
                let en = ((b + 1) * n / buckets).max(st + 1).min(n);
                let mut all_done = true;
                let mut any_prog = false;
                for v in &arr[st..en] {
                    match v.as_u64().unwrap_or(0) {
                        2 => {}
                        1 => {
                            all_done = false;
                            any_prog = true;
                        }
                        _ => {
                            all_done = false;
                        }
                    }
                }
                torrent_pieces.push(if all_done {
                    PieceVisualState::Verified
                } else if any_prog {
                    PieceVisualState::InProgress
                } else {
                    PieceVisualState::Missing
                });
            }
        }

        let mut torrent_files = Vec::new();
        if let Some(arr) = files_json.as_ref().and_then(serde_json::Value::as_array) {
            for (idx, f) in arr.iter().enumerate() {
                let file_idx = f
                    .get("index")
                    .and_then(serde_json::Value::as_u64)
                    .map_or(idx, |v| v as usize);
                let fname = f
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("file")
                    .to_owned();
                let sz = f
                    .get("size")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u64;
                let prog = f
                    .get("progress")
                    .and_then(serde_json::Value::as_f64)
                    .unwrap_or(0.0)
                    .clamp(0.0, 1.0) as f32;
                let prio_num = f
                    .get("priority")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(1);
                let priority = match prio_num {
                    0 => FilePriority::Skip,
                    6 => FilePriority::High,
                    7 => FilePriority::Maximum,
                    _ => FilePriority::Normal,
                };
                torrent_files.push(TorrentFileSnapshot {
                    index: file_idx,
                    display_path: fname.clone(),
                    rel_path: PathBuf::from(fname),
                    size_bytes: sz,
                    downloaded_bytes: (sz as f64 * f64::from(prog)) as u64,
                    progress: prog,
                    priority,
                });
            }
        }

        let mut torrent_trackers = Vec::new();
        if let Some(arr) = trackers_json.as_ref().and_then(serde_json::Value::as_array) {
            for tr in arr {
                let url = tr
                    .get("url")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if url.starts_with("** [") {
                    // Skip synthetic `** [DHT] **` pseudo-rows or format nicely
                }
                let tier = tr
                    .get("tier")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as usize;
                let st_code = tr
                    .get("status")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let status = match st_code {
                    2 => "Working",
                    3 => "Updating…",
                    4 => "Error",
                    0 => "Disabled",
                    _ => "Queued",
                }
                .to_owned();
                let seeds = tr
                    .get("num_seeds")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u32;
                let peers = tr
                    .get("num_peers")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u32;
                let msg = tr
                    .get("msg")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                torrent_trackers.push(TrackerStatusSnapshot {
                    tier,
                    url: url.to_owned(),
                    status,
                    seeds,
                    peers,
                    next_announce_secs: 0,
                    message: msg,
                });
            }
        }

        let mut torrent_peers = Vec::new();
        if let Some(peers_obj) = peers_json
            .as_ref()
            .and_then(|v| v.get("peers"))
            .and_then(serde_json::Value::as_object)
        {
            for (key, p) in peers_obj {
                let ip_s = p
                    .get("ip")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let port = p
                    .get("port")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as u16;
                let addr = format!("{ip_s}:{port}")
                    .parse::<SocketAddr>()
                    .or_else(|_| key.parse::<SocketAddr>())
                    .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], port)));
                let client = p
                    .get("client")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Peer")
                    .to_owned();
                let flags = p
                    .get("flags")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("-")
                    .to_owned();
                let progress = p
                    .get("progress")
                    .and_then(serde_json::Value::as_f64)
                    .unwrap_or(0.0) as f32;
                let down_bps = p
                    .get("dl_speed")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u64;
                let up_bps = p
                    .get("up_speed")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u64;
                let dl_tot = p
                    .get("downloaded")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u64;
                let up_tot = p
                    .get("uploaded")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
                    .max(0) as u64;
                torrent_peers.push(PeerSnapshot {
                    addr,
                    client,
                    flags,
                    progress,
                    down_bps,
                    up_bps,
                    downloaded_total: dl_tot,
                    uploaded_total: up_tot,
                });
            }
        }

        DownloadInspectorDetail {
            id: row.id,
            kind: DownloadKind::Torrent,
            name: row.name.clone(),
            source_url_or_magnet: format!("magnet:?xt=urn:btih:{hash}"),
            info_hash_hex: Some(hash.to_owned()),
            save_path: row.save_dir.clone(),
            status_text: format!("Remote qBittorrent · {}", row.status_detail),
            error_message: None,
            total_bytes: row.total_bytes,
            downloaded_bytes: row.downloaded_bytes,
            uploaded_bytes: row.uploaded_bytes,
            wasted_bytes,
            hash_fails: 0,
            share_ratio: row.share_ratio,
            seed_ratio_limit: None,
            sequential,
            is_private,
            down_limit_kib: row.down_limit_kib,
            up_limit_kib: row.up_limit_kib,
            down_history_60s: vec![0; 60],
            up_history_60s: vec![0; 60],
            http_segments: Vec::new(),
            torrent_pieces,
            torrent_files,
            torrent_trackers,
            torrent_peers,
        }
    }
}

struct QbtHttpSession {
    cfg: QbtServerConfig,
    base_url: String,
    origin: String,
    /// Full session cookie jar (`SID`, qBittorrent 5.x HTTPS `__Host-SID`, `__Secure-SID`,
    /// and any reverse-proxy / load-balancer sticky or clearance cookies).
    cookies: BTreeMap<String, String>,
    app_version: String,
    api_version: String,
}

impl QbtHttpSession {
    async fn connect(cfg: QbtServerConfig) -> DlResult<Self> {
        let base_url = cfg.normalized_base_url();
        let parsed = ParsedHttpUrl::parse(&base_url)?;
        let scheme = if parsed.is_https { "https" } else { "http" };
        let origin = format!("{scheme}://{}", parsed.host_header());

        let mut sess = Self {
            cfg,
            base_url,
            origin,
            cookies: BTreeMap::new(),
            app_version: String::new(),
            api_version: String::new(),
        };
        sess.login().await?;
        // Strictly verify the authenticated session works against `/api/v2/app/version`
        // rather than swallowing HTTP 403/401 errors at connect time.
        let ver = sess.get_text("/api/v2/app/version").await?;
        let trimmed_ver = ver.trim();
        sess.app_version = if trimmed_ver.is_empty() {
            "WebUI".to_owned()
        } else {
            trimmed_ver.to_owned()
        };
        sess.api_version = sess
            .get_text("/api/v2/app/webapiVersion")
            .await
            .unwrap_or_else(|_| "2.x".into())
            .trim()
            .to_owned();
        Ok(sess)
    }

    fn display_endpoint(&self) -> String {
        ParsedHttpUrl::parse(&self.base_url)
            .map(|u| u.host_header())
            .unwrap_or_else(|_| self.cfg.display_endpoint())
    }

    fn ingest_set_cookies(&mut self, set_cookies: &[String]) {
        for raw in set_cookies {
            let mut segments = raw.split(';');
            let Some(first) = segments.next() else {
                continue;
            };
            let Some((raw_name, raw_val)) = first.split_once('=') else {
                continue;
            };
            let name = raw_name.trim();
            if name.is_empty() {
                continue;
            }
            let val = raw_val.trim();
            let expired = segments.any(|attr| {
                if let Some((ak, av)) = attr.split_once('=') {
                    ak.trim().eq_ignore_ascii_case("max-age")
                        && av.trim().parse::<i64>().is_ok_and(|age| age <= 0)
                } else {
                    false
                }
            });
            if val.is_empty() || expired {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), val.to_owned());
            }
        }
    }

    async fn login(&mut self) -> DlResult<()> {
        let form = format!(
            "username={}&password={}",
            form_urlencode(&self.cfg.username),
            form_urlencode(&self.cfg.password)
        );

        for redirect_upgrade in 0..2 {
            let url = format!("{}/api/v2/auth/login", self.base_url);
            let mut headers = vec![
                (
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded".into(),
                ),
                ("Referer".into(), format!("{}/", self.base_url)),
                ("Origin".into(), self.origin.clone()),
            ];
            if let Some(cookie_val) = self.cookie_header_value() {
                headers.push(("Cookie".into(), cookie_val));
            }
            let opts = HttpRequestOptions {
                method: "POST",
                extra_headers: headers,
                body: Some(form.as_bytes().to_vec()),
                accept_invalid_certs: self.cfg.accept_invalid_certs,
                allow_error_status: true,
                connect_timeout: Duration::from_secs(10),
                ..Default::default()
            };

            let mut resp = send_http_request(&url, &opts).await?;
            self.ingest_set_cookies(&resp.set_cookies);

            // If an `http://` WebUI URL redirected to `https://` (or another canonical host/port),
            // upgrade `self.base_url` and `self.origin` and re-issue the POST with matching
            // HTTPS `Origin` & `Referer` headers so qBittorrent CSRF validation and `__Host-SID` succeed.
            if redirect_upgrade == 0
                && let Ok(final_parsed) = ParsedHttpUrl::parse(&resp.final_url)
            {
                let final_scheme = if final_parsed.is_https {
                    "https"
                } else {
                    "http"
                };
                let final_origin = format!("{final_scheme}://{}", final_parsed.host_header());
                if !final_origin.eq_ignore_ascii_case(&self.origin) {
                    let path_only = final_parsed
                        .path_and_query
                        .split('?')
                        .next()
                        .unwrap_or("");
                    let sub_prefix = path_only
                        .strip_suffix("/api/v2/auth/login")
                        .unwrap_or("")
                        .trim_end_matches('/');
                    self.origin = final_origin.clone();
                    self.base_url = format!("{final_origin}{sub_prefix}");

                    let body_bytes = resp.read_all_bounded(64 * 1024).await?;
                    let body_txt = String::from_utf8_lossy(&body_bytes).trim().to_owned();
                    if resp.status == 200
                        && body_txt.eq_ignore_ascii_case("Ok.")
                        && !self.cookies.is_empty()
                    {
                        return Ok(());
                    }
                    continue;
                }
            }

            let body_bytes = resp.read_all_bounded(64 * 1024).await?;
            let body_txt = String::from_utf8_lossy(&body_bytes).trim().to_owned();

            if resp.status == 401 {
                return Err(DlError::Protocol(
                    "Invalid qBittorrent WebUI username or password (HTTP 401).".into(),
                ));
            }
            if resp.status == 403 {
                return Err(DlError::Protocol(format!(
                    "qBittorrent rejected login (403 Forbidden: {})",
                    if body_txt.is_empty() {
                        "IP banned or CSRF check failed"
                    } else {
                        &body_txt
                    }
                )));
            }
            if resp.status >= 400 {
                return Err(DlError::HttpStatus {
                    status: resp.status,
                    message: if body_txt.is_empty() {
                        "POST /api/v2/auth/login failed".into()
                    } else {
                        body_txt
                    },
                });
            }
            if body_txt.eq_ignore_ascii_case("Fails.") {
                return Err(DlError::Protocol(
                    "Invalid qBittorrent WebUI username or password.".into(),
                ));
            }
            let body_low = body_txt.to_ascii_lowercase();
            if body_low.starts_with("<!doctype") || body_low.contains("<html") {
                return Err(DlError::Protocol(
                    "Received an HTML webpage instead of qBittorrent WebUI API — check the WebUI URL or reverse-proxy SSO.".into(),
                ));
            }

            return Ok(());
        }

        Ok(())
    }

    fn cookie_header_value(&self) -> Option<String> {
        if self.cookies.is_empty() {
            None
        } else {
            Some(
                self.cookies
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        }
    }

    fn auth_headers(&self, content_type: Option<&str>) -> Vec<(String, String)> {
        let mut h = vec![
            ("Referer".into(), format!("{}/", self.base_url)),
            ("Origin".into(), self.origin.clone()),
        ];
        if let Some(cookie_hdr) = self.cookie_header_value() {
            h.push(("Cookie".into(), cookie_hdr));
        }
        if let Some(ct) = content_type {
            h.push(("Content-Type".into(), ct.to_owned()));
        }
        h
    }

    async fn get_text(&mut self, api_path: &str) -> DlResult<String> {
        for attempt in 0..2 {
            let url = format!("{}{api_path}", self.base_url);
            let opts = HttpRequestOptions {
                method: "GET",
                extra_headers: self.auth_headers(None),
                accept_invalid_certs: self.cfg.accept_invalid_certs,
                allow_error_status: true,
                connect_timeout: Duration::from_secs(10),
                ..Default::default()
            };
            let mut resp = send_http_request(&url, &opts).await?;
            self.ingest_set_cookies(&resp.set_cookies);
            if (resp.status == 401 || resp.status == 403) && attempt == 0 {
                self.login().await?;
                continue;
            }
            if resp.status == 401 || resp.status == 403 {
                return Err(DlError::Protocol(format!(
                    "qBittorrent denied access to {api_path} (HTTP {}) — verify username/password",
                    resp.status
                )));
            }
            if resp.status >= 400 {
                return Err(DlError::HttpStatus {
                    status: resp.status,
                    message: format!("GET {api_path} failed"),
                });
            }
            let bytes = resp.read_all_bounded(8 * 1024 * 1024).await?;
            return Ok(String::from_utf8_lossy(&bytes).into_owned());
        }
        Err(DlError::Protocol("qBittorrent session unauthorized".into()))
    }

    async fn get_json(&mut self, api_path: &str) -> DlResult<serde_json::Value> {
        let txt = self.get_text(api_path).await?;
        serde_json::from_str(&txt)
            .map_err(|e| DlError::Protocol(format!("Invalid JSON from {api_path}: {e}")))
    }

    async fn post_form_status(&mut self, api_path: &str, fields: &[(&str, &str)]) -> DlResult<u16> {
        let encoded: String = fields
            .iter()
            .enumerate()
            .map(|(i, (k, v))| {
                if i == 0 {
                    format!("{}={}", form_urlencode(k), form_urlencode(v))
                } else {
                    format!("&{}={}", form_urlencode(k), form_urlencode(v))
                }
            })
            .collect();

        for attempt in 0..2 {
            let url = format!("{}{api_path}", self.base_url);
            let opts = HttpRequestOptions {
                method: "POST",
                extra_headers: self.auth_headers(Some("application/x-www-form-urlencoded")),
                body: Some(encoded.as_bytes().to_vec()),
                accept_invalid_certs: self.cfg.accept_invalid_certs,
                allow_error_status: true,
                connect_timeout: Duration::from_secs(10),
                ..Default::default()
            };
            let mut resp = send_http_request(&url, &opts).await?;
            self.ingest_set_cookies(&resp.set_cookies);
            let _ = resp.read_all_bounded(64 * 1024).await;
            if (resp.status == 401 || resp.status == 403) && attempt == 0 {
                self.login().await?;
                continue;
            }
            return Ok(resp.status);
        }
        Ok(403)
    }

    async fn post_form(&mut self, api_path: &str, fields: &[(&str, &str)]) -> DlResult<()> {
        let st = self.post_form_status(api_path, fields).await?;
        if st >= 400 {
            return Err(DlError::HttpStatus {
                status: st,
                message: format!("POST {api_path} returned HTTP {st}"),
            });
        }
        Ok(())
    }

    async fn fetch_initial_prefs(&mut self, ctrl: &QbtRemoteController) -> DlResult<()> {
        let prefs = self.get_json("/api/v2/app/preferences").await?;
        let mut c = ctrl.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = prefs.get("listen_port").and_then(serde_json::Value::as_u64) {
            c.listen_port = p as u16;
        }
        if let Some(u) = prefs.get("upnp").and_then(serde_json::Value::as_bool) {
            c.upnp_enabled = u;
        }
        if let Some(d) = prefs.get("dht").and_then(serde_json::Value::as_bool) {
            c.dht_enabled = d;
        }
        if let Some(px) = prefs.get("pex").and_then(serde_json::Value::as_bool) {
            c.pex_enabled = px;
        }
        if let Some(ls) = prefs.get("lsd").and_then(serde_json::Value::as_bool) {
            c.lsd_enabled = ls;
        }
        Ok(())
    }

    async fn add_torrent(&mut self, payload: &QbtAddTorrentPayload) -> DlResult<()> {
        let boundary = format!("----ZipCatQbtBoundary{:016x}", rand::random::<u64>());
        let mut body = Vec::with_capacity(4096);

        let write_field = |buf: &mut Vec<u8>, name: &str, val: &str| {
            buf.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            buf.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            );
            buf.extend_from_slice(val.as_bytes());
            buf.extend_from_slice(b"\r\n");
        };

        if !payload.urls.is_empty() {
            let joined = payload.urls.join("\n");
            write_field(&mut body, "urls", &joined);
        }

        if let Some((ref filename, ref bytes)) = payload.torrent_file {
            let safe_fn = filename.replace(['"', '\r', '\n'], "_");
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            body.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"torrents\"; filename=\"{safe_fn}\"\r\nContent-Type: application/x-bittorrent\r\n\r\n"
                )
                .as_bytes(),
            );
            body.extend_from_slice(bytes);
            body.extend_from_slice(b"\r\n");
        }

        if let Some(ref sp) = payload.save_path
            && !sp.trim().is_empty()
        {
            write_field(&mut body, "savepath", sp.trim());
        }

        if payload.paused {
            // Send both `paused` (qBittorrent 4.x) and `stopped` (qBittorrent 5.x+)
            write_field(&mut body, "paused", "true");
            write_field(&mut body, "stopped", "true");
        }
        if payload.sequential {
            write_field(&mut body, "sequentialDownload", "true");
        }
        if payload.down_limit_kib > 0 {
            write_field(
                &mut body,
                "dlLimit",
                &payload.down_limit_kib.saturating_mul(1024).to_string(),
            );
        }
        if payload.up_limit_kib > 0 {
            write_field(
                &mut body,
                "upLimit",
                &payload.up_limit_kib.saturating_mul(1024).to_string(),
            );
        }
        if let Some(ratio) = payload.ratio_limit {
            write_field(&mut body, "ratioLimit", &format!("{ratio:.2}"));
        }

        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());

        let ct = format!("multipart/form-data; boundary={boundary}");

        for attempt in 0..2 {
            let url = format!("{}/api/v2/torrents/add", self.base_url);
            let opts = HttpRequestOptions {
                method: "POST",
                extra_headers: self.auth_headers(Some(&ct)),
                body: Some(body.clone()),
                accept_invalid_certs: self.cfg.accept_invalid_certs,
                allow_error_status: true,
                connect_timeout: Duration::from_secs(15),
                ..Default::default()
            };
            let mut resp = send_http_request(&url, &opts).await?;
            self.ingest_set_cookies(&resp.set_cookies);
            let resp_bytes = resp.read_all_bounded(64 * 1024).await?;
            if (resp.status == 401 || resp.status == 403) && attempt == 0 {
                self.login().await?;
                continue;
            }
            if resp.status >= 400 {
                return Err(DlError::HttpStatus {
                    status: resp.status,
                    message: String::from_utf8_lossy(&resp_bytes).into_owned(),
                });
            }
            return Ok(());
        }
        Err(DlError::Protocol("qBittorrent rejected /torrents/add".into()))
    }
}

fn stable_remote_id_for_hash(hash: &str) -> DownloadId {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in hash.bytes() {
        h ^= u64::from(b.to_ascii_lowercase());
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    0x8000_0000_0000_0000 | (h & 0x7fff_ffff_ffff_ffff).max(1)
}

fn map_qbt_state(state: &str, progress: f32) -> (DownloadStatus, String) {
    match state {
        "downloading" | "forcedDL" => (DownloadStatus::Downloading, "Downloading".into()),
        "stalledDL" => (
            DownloadStatus::Downloading,
            "Stalled (Waiting for Peers)".into(),
        ),
        "queuedDL" => (DownloadStatus::Downloading, "Queued on Server".into()),
        "metaDL" | "forcedMetaDL" => (
            DownloadStatus::ProbingOrMetadata,
            "Fetching Magnet Metadata…".into(),
        ),
        "allocating" => (DownloadStatus::Checking, "Allocating Disk Space…".into()),
        "checkingDL" | "checkingUP" | "checkingResumeData" | "moving" => {
            (DownloadStatus::Checking, "Checking SHA-1 on Server…".into())
        }
        "uploading" | "forcedUP" => (DownloadStatus::Seeding, "Seeding".into()),
        "stalledUP" | "queuedUP" => (DownloadStatus::Seeding, "Seeding (Idle)".into()),
        "pausedUP" | "stoppedUP" => (DownloadStatus::Completed, "Completed (Stopped)".into()),
        "pausedDL" | "stoppedDL" => {
            if progress >= 0.9999 {
                (DownloadStatus::Completed, "Completed".into())
            } else {
                (DownloadStatus::Paused, "Paused on Server".into())
            }
        }
        "error" | "missingFiles" => (DownloadStatus::Failed, format!("Server Error ({state})")),
        other => (DownloadStatus::Paused, other.to_owned()),
    }
}

fn push_60s(q: &mut VecDeque<u64>, sample: u64) {
    if q.len() >= 60 {
        q.pop_front();
    }
    q.push_back(sample);
}

fn form_urlencode(s: &str) -> String {
    use std::fmt::Write as _;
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
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn qbittorrent_v2_login_sync_add_and_v4_fallback_work_end_to_end() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let added_count = Arc::new(AtomicU64::new(0));
        let paused_v4_count = Arc::new(AtomicU64::new(0));

        let added_c = Arc::clone(&added_count);
        let paused_c = Arc::clone(&paused_v4_count);

        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let added_i = Arc::clone(&added_c);
                let paused_i = Arc::clone(&paused_c);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut cl = 0usize;
                    let mut cookie = String::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                cl = v.trim().parse().unwrap_or(0);
                            } else if k.trim().eq_ignore_ascii_case("cookie") {
                                cookie = v.trim().to_owned();
                            }
                        }
                    }
                    let mut body = vec![0u8; cl];
                    if cl > 0 {
                        let _ = reader.read_exact(&mut body).await;
                    }
                    let mut s = reader.into_inner();
                    let path = req_line.split_whitespace().nth(1).unwrap_or("");

                    if path == "/api/v2/auth/login" {
                        let b_str = String::from_utf8_lossy(&body);
                        assert!(b_str.contains("username=admin&password=secret"));
                        let resp = "HTTP/1.1 200 OK\r\nSet-Cookie: SID=test_sid_99; HttpOnly; path=/\r\nContent-Length: 3\r\n\r\nOk.";
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        assert_eq!(cookie, "SID=test_sid_99");
                        let (status, payload) = match path {
                            "/api/v2/app/version" => (200, "v5.0.3"),
                            "/api/v2/app/webapiVersion" => (200, "2.11.2"),
                            "/api/v2/app/preferences" => {
                                (200, r#"{"listen_port":51413,"upnp":true,"dht":true,"pex":true,"lsd":false}"#)
                            }
                            "/api/v2/transfer/info" => (
                                200,
                                r#"{"dl_info_speed":4194304,"up_info_speed":524288,"dl_rate_limit":0,"up_rate_limit":0,"dht_nodes":312,"connection_status":"connected"}"#,
                            ),
                            "/api/v2/torrents/info" => (
                                200,
                                r#"[{"hash":"0123456789abcdef0123456789abcdef01234567","name":"Ubuntu-24.04.iso","total_size":2097152,"completed":1048576,"uploaded":262144,"progress":0.5,"dlspeed":4194304,"upspeed":524288,"ratio":0.25,"eta":12,"num_seeds":18,"num_complete":45,"num_leechs":4,"state":"downloading","save_path":"/downloads","seq_dl":false}]"#,
                            ),
                            "/api/v2/torrents/add" => {
                                added_i.fetch_add(1, Ordering::Relaxed);
                                (200, "Ok.")
                            }
                            "/api/v2/torrents/stop" => (404, "Not Found"), // Simulate qBittorrent 4.x so client falls back to /pause!
                            "/api/v2/torrents/pause" => {
                                paused_i.fetch_add(1, Ordering::Relaxed);
                                (200, "Ok.")
                            }
                            _ => (200, "{}"),
                        };
                        let hdr = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\n\r\n{payload}",
                            payload.len()
                        );
                        let _ = s.write_all(hdr.as_bytes()).await;
                    }
                });
            }
        });

        let mut sess = QbtHttpSession::connect(QbtServerConfig {
            base_url: format!("http://{addr}"),
            username: "admin".into(),
            password: "secret".into(),
            accept_invalid_certs: false,
            remember_credentials: false,
        })
        .await
        .expect("qbt login succeeded");

        assert_eq!(sess.app_version, "v5.0.3");
        sess.add_torrent(&QbtAddTorrentPayload {
            urls: vec!["magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567".into()],
            torrent_file: None,
            save_path: Some("/downloads".into()),
            paused: false,
            sequential: true,
            ratio_limit: Some(1.0),
            down_limit_kib: 0,
            up_limit_kib: 0,
        })
        .await
        .expect("add torrent ok");
        assert_eq!(added_count.load(Ordering::Relaxed), 1);

        // Verify v5 `/stop` -> v4 `/pause` fallback
        let st = sess
            .post_form_status("/api/v2/torrents/stop", &[("hashes", "all")])
            .await
            .unwrap();
        if st == 404 {
            sess.post_form("/api/v2/torrents/pause", &[("hashes", "all")])
                .await
                .unwrap();
        }
        assert_eq!(paused_v4_count.load(Ordering::Relaxed), 1);
        srv.abort();
    }

    #[test]
    fn normalize_qbt_base_url_defaults_domains_to_https_and_lan_to_http() {
        assert_eq!(
            normalize_qbt_base_url("https://qbittorrent.hckcloud.com/"),
            "https://qbittorrent.hckcloud.com"
        );
        assert_eq!(
            normalize_qbt_base_url("qbittorrent.hckcloud.com"),
            "https://qbittorrent.hckcloud.com"
        );
        assert_eq!(
            normalize_qbt_base_url("https://qbittorrent.hckcloud.com/index.html#/torrents"),
            "https://qbittorrent.hckcloud.com"
        );
        assert_eq!(
            normalize_qbt_base_url("192.168.1.50:8080/"),
            "http://192.168.1.50:8080"
        );
        assert_eq!(
            normalize_qbt_base_url("192.168.1.50"),
            "http://192.168.1.50"
        );
        assert_eq!(
            normalize_qbt_base_url("localhost:8080"),
            "http://localhost:8080"
        );
        assert_eq!(
            normalize_qbt_base_url("nas.local"),
            "http://nas.local"
        );
        assert_eq!(
            normalize_qbt_base_url("seedbox.example.com:443"),
            "https://seedbox.example.com:443"
        );
    }

    #[tokio::test]
    async fn qbittorrent_v5_https_host_sid_proxy_cookies_and_redirect_upgrade_work() {
        // Target server simulates qBittorrent 5.x behind an HTTPS reverse proxy (`nginx`),
        // issuing `__Host-SID=...` + a proxy cookie, and strictly requiring BOTH cookies
        // and matching `Origin` header on all API calls.
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let expected_origin = format!("http://{target_addr}");

        let target_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = target_listener.accept().await {
                let exp_orig = expected_origin.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut cl = 0usize;
                    let mut cookie = String::new();
                    let mut origin = String::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                cl = v.trim().parse().unwrap_or(0);
                            } else if k.trim().eq_ignore_ascii_case("cookie") {
                                cookie = v.trim().to_owned();
                            } else if k.trim().eq_ignore_ascii_case("origin") {
                                origin = v.trim().to_owned();
                            }
                        }
                    }
                    let mut body = vec![0u8; cl];
                    if cl > 0 {
                        let _ = reader.read_exact(&mut body).await;
                    }
                    let mut s = reader.into_inner();
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");

                    if path == "/api/v2/auth/login" {
                        if method != "POST" || origin != exp_orig {
                            let _ = s
                                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                                .await;
                            return;
                        }
                        let b_str = String::from_utf8_lossy(&body);
                        assert!(b_str.contains("username=housecat&password=pw"));
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Set-Cookie: __Host-SID=qbt5_https_sid_token; HttpOnly; Secure; SameSite=Strict; path=/\r\n",
                            "Set-Cookie: nginx_route=backend_a; Path=/; Secure\r\n",
                            "Content-Length: 3\r\n\r\nOk."
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let has_host_sid = cookie.contains("__Host-SID=qbt5_https_sid_token");
                        let has_proxy_cookie = cookie.contains("nginx_route=backend_a");
                        if !has_host_sid || !has_proxy_cookie {
                            let _ = s
                                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden")
                                .await;
                            return;
                        }
                        let payload = match path {
                            "/api/v2/app/version" => "v5.1.0",
                            "/api/v2/app/webapiVersion" => "2.11.4",
                            "/api/v2/transfer/info" => {
                                r#"{"dl_info_speed":0,"up_info_speed":0,"dl_rate_limit":0,"up_rate_limit":0,"dht_nodes":200,"connection_status":"connected"}"#
                            }
                            _ => "[]",
                        };
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}",
                            payload.len()
                        );
                        let _ = s.write_all(hdr.as_bytes()).await;
                    }
                });
            }
        });

        // Front redirector simulates an HTTP -> canonical authority 301 redirect
        let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        let redirect_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = redirect_listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut req_line = String::new();
                    let _ = reader.read_line(&mut req_line).await;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let mut s = reader.into_inner();
                    let resp = format!(
                        "HTTP/1.1 301 Moved Permanently\r\nLocation: http://{target_addr}{path}\r\nContent-Length: 0\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mut sess = QbtHttpSession::connect(QbtServerConfig {
            base_url: format!("http://{redirect_addr}"),
            username: "housecat".into(),
            password: "pw".into(),
            accept_invalid_certs: false,
            remember_credentials: false,
        })
        .await
        .expect("__Host-SID + redirect upgrade succeeded");

        assert_eq!(sess.app_version, "v5.1.0");
        assert_eq!(sess.api_version, "2.11.4");
        let xfer = sess
            .get_json("/api/v2/transfer/info")
            .await
            .expect("/api/v2/transfer/info succeeded with __Host-SID");
        assert_eq!(xfer["dht_nodes"], 200);

        redirect_srv.abort();
        target_srv.abort();
    }

    #[tokio::test]
    async fn qbittorrent_connect_fails_fast_when_session_remains_unauthorized() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("");
                    let mut s = reader.into_inner();
                    if path == "/api/v2/auth/login" {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nOk.")
                            .await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden")
                            .await;
                    }
                });
            }
        });

        let res = QbtHttpSession::connect(QbtServerConfig {
            base_url: format!("http://{addr}"),
            username: "housecat".into(),
            password: "wrong".into(),
            accept_invalid_certs: false,
            remember_credentials: false,
        })
        .await;

        assert!(
            res.is_err(),
            "connect() must fail immediately when /api/v2/app/version returns 403"
        );
        srv.abort();
    }
}
