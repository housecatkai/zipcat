//! Complete Obsidian Studio "Downloads" Section for ZipCat:
//! - Multi-Threaded Work-Stealing Chunked Web Downloader & Batch Link / Webpage Parser
//! - Pure-Rust qBittorrent-Class BitTorrent Client (Magnet Links, Speed Throttling, DHT, Port Control & UPnP)
//! - Win32 VPN Routing Detector, Pre-Torrent VPN Safety Advisory Modal & VPN Kill-Switch Interface Binding
//! - 5-Tab Bottom Inspector (`General + Chunk/Piece Map`, `Files`, `Trackers`, `Peers`, `Speed Graph`).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Id, Layout, Margin, Pos2, Rect, RichText, Sense,
    Stroke, StrokeKind, Ui, Vec2,
};
use egui_extras::{Column, TableBuilder};
use zipcat_core::ArchiveFormat;
use zipcat_core::fs_nav::{default_start_dir, format_bytes};
use zipcat_dl::{
    ChunkSegmentSnapshot, DEFAULT_BT_LISTEN_PORT, DEFAULT_HTTP_CHUNKS, DownloadId,
    DownloadInspectorDetail, DownloadKind, DownloadRowSnapshot, DownloadStatus, DownloaderMode,
    FilePriority, HttpDownloadConfig, LinkCategory, MAX_HTTP_CHUNKS, MagnetUri, ManagerSnapshot,
    ParsedLinkCandidate, ParsedLinkKind, PieceVisualState, PortListenStatus, PostDownloadAction,
    QbtConnectionState, QbtServerConfig, TorrentLaunchOptions, TorrentMetainfo,
    parse_links_from_text,
};
use zipcat_sys::VpnProtectionState;

use crate::state::{ZipCatApp, reveal_in_explorer};
use crate::theme::{self, ACCENT, BAD, BLUE, GREEN, PURPLE, Palette, WARN, icon};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DownloadsFilterTab {
    #[default]
    All,
    Web,
    Torrents,
    Downloading,
    Seeding,
    Paused,
    Completed,
}

impl DownloadsFilterTab {
    pub const ALL: [Self; 7] = [
        Self::All,
        Self::Web,
        Self::Torrents,
        Self::Downloading,
        Self::Seeding,
        Self::Paused,
        Self::Completed,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Web => "Web (Chunked)",
            Self::Torrents => "Torrents",
            Self::Downloading => "Active",
            Self::Seeding => "Seeding",
            Self::Paused => "Paused / VPN",
            Self::Completed => "Completed",
        }
    }

    pub fn matches(self, row: &DownloadRowSnapshot) -> bool {
        match self {
            Self::All => true,
            Self::Web => row.kind == DownloadKind::WebHttp,
            Self::Torrents => row.kind == DownloadKind::Torrent,
            Self::Downloading => matches!(
                row.status,
                DownloadStatus::Downloading
                    | DownloadStatus::ProbingOrMetadata
                    | DownloadStatus::Checking
            ),
            Self::Seeding => row.status == DownloadStatus::Seeding,
            Self::Paused => matches!(
                row.status,
                DownloadStatus::Paused
                    | DownloadStatus::WaitingForVpn
                    | DownloadStatus::PausedVpnDrop
                    | DownloadStatus::Failed
            ),
            Self::Completed => row.status == DownloadStatus::Completed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DlInspectorTab {
    #[default]
    General,
    Files,
    Trackers,
    Peers,
    Speed,
}

/// Persistent UI state for the Downloads workspace, modals, and bottom inspector.
pub struct DownloadsUiState {
    pub filter_tab: DownloadsFilterTab,
    pub search_query: String,
    pub selected_ids: BTreeSet<DownloadId>,
    pub anchor_id: Option<DownloadId>,
    pub focused_id: Option<DownloadId>,
    pub inspector_open: bool,
    pub inspector_tab: DlInspectorTab,
    pub new_tracker_input: String,
    pub speed_graph_global: bool,
    pub magnet_registered: bool,

    pub link_modal: LinkGrabberModalState,
    pub torrent_modal: AddTorrentModalState,
    pub vpn_advisory: Option<PendingVpnTorrentLaunch>,
    pub net_settings_modal: BtNetworkSettingsModalState,
    pub qbt_modal: QbtServerModalState,
}

impl Default for DownloadsUiState {
    fn default() -> Self {
        Self {
            filter_tab: DownloadsFilterTab::All,
            search_query: String::new(),
            selected_ids: BTreeSet::new(),
            anchor_id: None,
            focused_id: None,
            inspector_open: true,
            inspector_tab: DlInspectorTab::General,
            new_tracker_input: String::new(),
            speed_graph_global: false,
            magnet_registered: zipcat_sys::is_magnet_handler_registered(),
            link_modal: LinkGrabberModalState::default(),
            torrent_modal: AddTorrentModalState::default(),
            vpn_advisory: None,
            net_settings_modal: BtNetworkSettingsModalState::default(),
            qbt_modal: QbtServerModalState::default(),
        }
    }
}

impl DownloadsUiState {
    pub fn any_modal_open(&self) -> bool {
        self.vpn_advisory.is_some()
            || self.qbt_modal.open
            || self.link_modal.open
            || self.torrent_modal.open
            || self.net_settings_modal.open
    }
}

pub struct QbtServerModalState {
    pub open: bool,
    pub base_url: String,
    pub username: String,
    pub password: String,
    pub show_password: bool,
    pub accept_invalid_certs: bool,
    pub remember_credentials: bool,
    pub awaiting_connect: bool,
    pub error: Option<String>,
}

impl Default for QbtServerModalState {
    fn default() -> Self {
        let cfg = zipcat_dl::load_qbt_profile_dpapi().unwrap_or_default();
        Self {
            open: false,
            base_url: cfg.base_url,
            username: cfg.username,
            password: cfg.password,
            show_password: false,
            accept_invalid_certs: cfg.accept_invalid_certs,
            remember_credentials: cfg.remember_credentials,
            awaiting_connect: false,
            error: None,
        }
    }
}

impl QbtServerModalState {
    pub fn load_from(&mut self, cfg: &QbtServerConfig) {
        self.base_url = cfg.base_url.clone();
        self.username = cfg.username.clone();
        self.password = cfg.password.clone();
        self.accept_invalid_certs = cfg.accept_invalid_certs;
        self.remember_credentials = cfg.remember_credentials;
        self.awaiting_connect = false;
        self.error = None;
    }

    pub fn to_config(&self) -> Result<QbtServerConfig, String> {
        let url = self.base_url.trim();
        if url.is_empty() {
            return Err("Enter your qBittorrent WebUI URL (e.g. http://192.168.1.50:8080).".into());
        }
        Ok(QbtServerConfig {
            base_url: zipcat_dl::normalize_qbt_base_url(url),
            username: self.username.trim().to_owned(),
            password: self.password.clone(),
            accept_invalid_certs: self.accept_invalid_certs,
            remember_credentials: self.remember_credentials,
        })
    }
}

pub struct LinkGrabberModalState {
    pub open: bool,
    pub raw_text: String,
    pub category_filter: LinkCategory,
    pub candidates: Vec<ParsedLinkCandidate>,
    pub probing: bool,
    pub probe_rx: Option<Receiver<Result<Vec<ParsedLinkCandidate>, String>>>,
    pub dest_dir: String,
    pub chunks_per_file: usize,
    pub limit_kib_input: String,
    pub expected_sha256: String,
    pub post_action: PostDownloadAction,
    pub error: Option<String>,
}

impl Default for LinkGrabberModalState {
    fn default() -> Self {
        let dl_dir = default_downloads_folder();
        Self {
            open: false,
            raw_text: String::new(),
            category_filter: LinkCategory::All,
            candidates: Vec::new(),
            probing: false,
            probe_rx: None,
            dest_dir: dl_dir.display().to_string(),
            chunks_per_file: DEFAULT_HTTP_CHUNKS,
            limit_kib_input: String::new(),
            expected_sha256: String::new(),
            post_action: PostDownloadAction::None,
            error: None,
        }
    }
}

pub struct AddTorrentModalState {
    pub open: bool,
    pub magnet_or_path_input: String,
    pub loaded_metainfo: Option<TorrentMetainfo>,
    pub raw_torrent_file: Option<(String, Vec<u8>)>,
    pub parsed_magnet: Option<MagnetUri>,
    pub file_priorities: Vec<FilePriority>,
    pub remote_torrent_rx: Option<Receiver<Result<TorrentMetainfo, String>>>,
    pub save_dir: String,
    pub sequential: bool,
    pub start_paused: bool,
    pub seed_ratio_choice: usize, // 0 = 1.0 (Default), 1 = 0.0 (Stop on Finish), 2 = 2.0, 3 = Unlimited
    pub down_limit_kib: String,
    pub up_limit_kib: String,
    pub post_action: PostDownloadAction,
    pub error: Option<String>,
}

impl Default for AddTorrentModalState {
    fn default() -> Self {
        Self {
            open: false,
            magnet_or_path_input: String::new(),
            loaded_metainfo: None,
            raw_torrent_file: None,
            parsed_magnet: None,
            file_priorities: Vec::new(),
            remote_torrent_rx: None,
            save_dir: default_downloads_folder().display().to_string(),
            sequential: false,
            start_paused: false,
            seed_ratio_choice: 0,
            down_limit_kib: String::new(),
            up_limit_kib: String::new(),
            post_action: PostDownloadAction::None,
            error: None,
        }
    }
}

impl AddTorrentModalState {
    pub fn load_torrent_file(&mut self, path: &std::path::Path) {
        self.magnet_or_path_input = path.display().to_string();
        let fname = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "upload.torrent".into());
        match std::fs::read(path) {
            Ok(bytes) => match TorrentMetainfo::parse_bytes(&bytes) {
                Ok(meta) => {
                    self.file_priorities = meta
                        .info
                        .files
                        .iter()
                        .map(|f| {
                            if f.is_padding {
                                FilePriority::Skip
                            } else {
                                FilePriority::Normal
                            }
                        })
                        .collect();
                    self.raw_torrent_file = Some((fname, bytes));
                    self.loaded_metainfo = Some(meta);
                    self.parsed_magnet = None;
                    self.error = None;
                }
                Err(e) => {
                    self.error = Some(format!("Invalid .torrent file: {e}"));
                }
            },
            Err(e) => {
                self.error = Some(format!("Could not read .torrent file: {e}"));
            }
        }
    }

    pub fn parse_input_string(&mut self) {
        let trimmed = self.magnet_or_path_input.trim();
        if trimmed.is_empty() {
            self.loaded_metainfo = None;
            self.raw_torrent_file = None;
            self.parsed_magnet = None;
            self.error = None;
            return;
        }
        if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("magnet:?") {
            match MagnetUri::parse(trimmed) {
                Ok(m) => {
                    self.parsed_magnet = Some(m);
                    self.loaded_metainfo = None;
                    self.raw_torrent_file = None;
                    self.file_priorities.clear();
                    self.error = None;
                }
                Err(e) => {
                    self.parsed_magnet = None;
                    self.error = Some(e.to_string());
                }
            }
        } else {
            let p = PathBuf::from(trimmed.trim_matches('"'));
            if p.is_file() {
                self.load_torrent_file(&p);
            }
        }
    }

    pub fn selected_seed_ratio(&self) -> Option<f64> {
        match self.seed_ratio_choice {
            1 => Some(0.0),
            2 => Some(2.0),
            3 => None,
            _ => Some(1.0),
        }
    }
}

/// Queued torrent launch held by the Pre-Torrent VPN Safety Advisory prompt when no VPN is active.
#[derive(Clone)]
pub enum PendingVpnAction {
    LaunchNew {
        opts: Box<TorrentLaunchOptions>,
        down_kib: u64,
        up_kib: u64,
        post_action: PostDownloadAction,
    },
    ResumeExisting(DownloadId),
}

#[derive(Clone)]
pub struct PendingVpnTorrentLaunch {
    pub title: String,
    pub action: PendingVpnAction,
    pub enable_killswitch: bool,
}

pub struct BtNetworkSettingsModalState {
    pub open: bool,
    pub port_input: String,
    pub upnp_enabled: bool,
    pub dht_enabled: bool,
    pub pex_enabled: bool,
    pub lsd_enabled: bool,
    pub global_down_kib_input: String,
    pub global_up_kib_input: String,
    pub default_http_chunks: usize,
    pub vpn_killswitch: bool,
    pub selected_vpn_adapter: String, // "" = Any interface
}

impl Default for BtNetworkSettingsModalState {
    fn default() -> Self {
        Self {
            open: false,
            port_input: DEFAULT_BT_LISTEN_PORT.to_string(),
            upnp_enabled: true,
            dht_enabled: true,
            pex_enabled: true,
            lsd_enabled: true,
            global_down_kib_input: "0".into(),
            global_up_kib_input: "0".into(),
            default_http_chunks: DEFAULT_HTTP_CHUNKS,
            vpn_killswitch: false,
            selected_vpn_adapter: String::new(),
        }
    }
}

pub fn default_downloads_folder() -> PathBuf {
    zipcat_core::fs_nav::user_pinned_folders()
        .into_iter()
        .find(|p| p.kind == zipcat_core::fs_nav::PinnedKind::Downloads)
        .map(|p| p.path)
        .unwrap_or_else(default_start_dir)
}

// ============================================================================
// Main Downloads Section Workspace (`CentralPanel`)
// ============================================================================

pub fn render_downloads_workspace(ui: &mut Ui, app: &mut ZipCatApp, p: &Palette) {
    let ctx = ui.ctx().clone();
    let snap = app.dl.snapshot();

    if snap.active_downloads > 0
        || snap.seeding_torrents > 0
        || app.dl_ui.link_modal.probing
        || snap.mode.is_remote()
    {
        ctx.request_repaint_after(std::time::Duration::from_millis(120));
    }

    // Handle `Ctrl+V` quick-paste inside the Downloads workspace when no text field owns focus
    if !app.dl_ui.any_modal_open() && !ctx.egui_wants_keyboard_input() {
        let pasted_text = ctx.input(|i| {
            i.events.iter().find_map(|ev| match ev {
                egui::Event::Paste(s) if !s.trim().is_empty() => Some(s.clone()),
                _ => None,
            })
        });
        if let Some(clip) = pasted_text {
            app.handle_pasted_download_text(clip);
        }
    }

    // Render bottom qBittorrent-style 5-Tab Inspector Panel first if open and a task exists
    let focused_id = app
        .dl_ui
        .focused_id
        .filter(|id| snap.rows.iter().any(|r| r.id == *id))
        .or_else(|| snap.rows.first().map(|r| r.id));
    app.dl_ui.focused_id = focused_id;

    if app.dl_ui.inspector_open
        && let Some(fid) = focused_id
        && let Some(detail) = app.dl.inspector_detail(fid)
    {
        render_bottom_inspector_panel(ui, app, &snap, &detail, p);
    }

    egui::CentralPanel::default()
        .frame(
            egui::Frame::new()
                .fill(p.canvas_bg)
                .inner_margin(Margin::symmetric(12, 10)),
        )
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);

            // 1. Engine Mode Switcher & Live Mode Banner (Local Built-In Client vs. Remote qBittorrent Server)
            render_engine_mode_header(ui, app, &snap, p);

            // 2. Clean Non-Overlapping Action & Speed Throttling Bar (Magnet handler moved to Settings)
            render_downloads_control_bar(ui, app, &snap, p);

            // 3. VPN Warning Banner in Local Mode whenever torrents exist and VPN is Unprotected / Split-Tunnel
            let has_any_torrent = snap.rows.iter().any(|r| r.kind == DownloadKind::Torrent);
            if !snap.mode.is_remote()
                && !snap.vpn_status.is_protected()
                && (has_any_torrent || app.dl_ui.filter_tab == DownloadsFilterTab::Torrents)
            {
                render_inline_vpn_advisory_strip(ui, app, &snap, p);
            }

            // 4. Filter Tabs & Quick Search Bar
            render_filter_strip(ui, app, &snap, p);

            // 5. Main Downloads & Torrents Table
            render_downloads_table(ui, app, &snap, p);
        });
}

fn render_engine_mode_header(
    ui: &mut Ui,
    app: &mut ZipCatApp,
    snap: &ManagerSnapshot,
    p: &Palette,
) {
    let is_remote = snap.mode.is_remote();
    let mode_accent = if is_remote { BLUE } else { ACCENT };

    egui::Frame::new()
        .fill(p.window_bg)
        .stroke(Stroke::new(1.15_f32, mode_accent.gamma_multiply(0.65)))
        .corner_radius(theme::SURFACE_RADIUS)
        .inner_margin(Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;

                // Mode Switcher Segmented Buttons
                if theme::segmented_option(ui, !is_remote, "Local Built-In Client", p)
                    .on_hover_text(
                        "Use ZipCat's built-in Rust Multi-Chunk HTTP & BitTorrent engine on this PC",
                    )
                    .clicked()
                    && is_remote
                {
                    app.set_downloader_mode(DownloaderMode::LocalEngine);
                }

                if theme::segmented_option(ui, is_remote, "Remote qBittorrent Server", p)
                    .on_hover_text(
                        "Trigger, throttle, and manage torrents externally on a remote qBittorrent WebUI server",
                    )
                    .clicked()
                    && !is_remote
                {
                    app.set_downloader_mode(DownloaderMode::RemoteQbittorrent);
                }

                let (sep, _) = ui.allocate_exact_size(Vec2::new(1.0, 18.0), Sense::hover());
                ui.painter().rect_filled(sep, 0.0, p.border_surf);

                // Unmistakable Active Engine Indicator Pill
                if !is_remote {
                    theme::status_dot(ui, ACCENT);
                    ui.add(
                        egui::Label::new(
                            RichText::new("LOCAL ENGINE · Running on This PC")
                                .size(11.6)
                                .strong()
                                .color(p.accent_text),
                        )
                        .truncate(),
                    );
                } else {
                    let (dot_col, badge_txt) = match &snap.remote_conn {
                        QbtConnectionState::Connected {
                            endpoint,
                            app_version,
                            ..
                        } => (
                            GREEN,
                            format!("REMOTE SERVER · qBittorrent {app_version} @ {endpoint}"),
                        ),
                        QbtConnectionState::Connecting { endpoint } => {
                            (WARN, format!("REMOTE SERVER · Connecting to {endpoint}…"))
                        }
                        QbtConnectionState::Error { endpoint, message } => {
                            (BAD, format!("REMOTE SERVER · {endpoint} ({message})"))
                        }
                        QbtConnectionState::Disconnected => {
                            (WARN, "REMOTE SERVER · Not Connected".to_owned())
                        }
                    };
                    theme::status_dot(ui, dot_col);
                    ui.add(
                        egui::Label::new(
                            RichText::new(badge_txt)
                                .size(11.6)
                                .strong()
                                .color(dot_col),
                        )
                        .truncate(),
                    );
                }

                // Right-side status pills (strictly inside a single non-wrapping horizontal row)
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;

                    if is_remote {
                        let srv_lbl = if snap.remote_conn.is_connected() {
                            "Server Settings…"
                        } else {
                            "Connect Server…"
                        };
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(srv_lbl).size(11.6).strong().color(BLUE),
                                )
                                .fill(BLUE.gamma_multiply(0.14))
                                .stroke(Stroke::new(1.0_f32, BLUE.gamma_multiply(0.55)))
                                .corner_radius(theme::CONTROL_RADIUS),
                            )
                            .on_hover_text("Configure remote qBittorrent WebUI URL & credentials")
                            .clicked()
                        {
                            app.open_qbt_server_modal();
                        }

                        if snap.remote_conn.is_connected() {
                            let port_col = match snap.port_status {
                                PortListenStatus::OpenUpnp => GREEN,
                                PortListenStatus::Listening => WARN,
                                _ => p.text_weak,
                            };
                            let dht_txt = format!(
                                "Server DHT: {} · Port {}",
                                snap.dht_nodes, snap.listen_port
                            );
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(dht_txt)
                                            .size(11.4)
                                            .color(p.text_secondary),
                                    )
                                    .fill(p.ctrl_bg)
                                    .stroke(Stroke::new(1.0_f32, port_col.gamma_multiply(0.55)))
                                    .corner_radius(theme::CONTROL_RADIUS),
                                )
                                .on_hover_text(
                                    "Configure Remote qBittorrent Listen Port, UPnP, DHT/PEX/LSD & Speed Limits",
                                )
                                .clicked()
                            {
                                app.open_bt_network_settings_modal();
                            }
                        }
                    } else {
                        // Local Mode: Live VPN Shield Pill + Local DHT & Port Control Pill
                        let (vpn_col, vpn_prefix) = match snap.vpn_status.state {
                            VpnProtectionState::Protected => (GREEN, "🛡 "),
                            VpnProtectionState::SplitTunnel => (WARN, "⚠ "),
                            VpnProtectionState::Unprotected => (BAD, "⚠ "),
                        };
                        let ks_tag = if snap.vpn_killswitch || snap.bound_vpn_adapter.is_some() {
                            " · Lock"
                        } else {
                            ""
                        };
                        let vpn_label =
                            format!("{vpn_prefix}{}{ks_tag}", snap.vpn_status.toolbar_badge());
                        let vpn_btn = egui::Button::new(
                            RichText::new(&vpn_label)
                                .size(11.5)
                                .strong()
                                .color(vpn_col),
                        )
                        .fill(vpn_col.gamma_multiply(0.14))
                        .stroke(Stroke::new(1.0_f32, vpn_col.gamma_multiply(0.55)))
                        .corner_radius(theme::CONTROL_RADIUS);

                        if ui
                            .add(vpn_btn)
                            .on_hover_text(format!(
                                "{}\nClick to configure VPN Kill-Switch & Interface Binding",
                                snap.vpn_status.detail
                            ))
                            .clicked()
                        {
                            app.dl.refresh_vpn_now();
                            app.open_bt_network_settings_modal();
                        }

                        let port_col = match snap.port_status {
                            PortListenStatus::OpenUpnp => GREEN,
                            PortListenStatus::Listening => BLUE,
                            PortListenStatus::BindError => BAD,
                            PortListenStatus::Offline => p.text_weak,
                        };
                        let dht_txt = if snap.dht_enabled {
                            format!("DHT: {} · Port {}", snap.dht_nodes, snap.listen_port)
                        } else {
                            format!("DHT Off · Port {}", snap.listen_port)
                        };
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(dht_txt).size(11.4).color(p.text_secondary),
                                )
                                .fill(p.ctrl_bg)
                                .stroke(Stroke::new(1.0_f32, port_col.gamma_multiply(0.55)))
                                .corner_radius(theme::CONTROL_RADIUS),
                            )
                            .on_hover_text(
                                "Configure Local BitTorrent Listen Port, UPnP, DHT/PEX/LSD, and Speed Limits",
                            )
                            .clicked()
                        {
                            app.open_bt_network_settings_modal();
                        }
                    }
                });
            });
        });
}

fn render_downloads_control_bar(
    ui: &mut Ui,
    app: &mut ZipCatApp,
    snap: &ManagerSnapshot,
    p: &Palette,
) {
    let is_remote = snap.mode.is_remote();
    let remote_ready = !is_remote || snap.remote_conn.is_connected();

    theme::card_frame(p, Margin::symmetric(10, 7)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        // Pure left-to-right wrapped flow (no competing right-to-left sublayout) so controls never overlap!
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);

            if is_remote {
                if theme::primary_button(
                    ui,
                    remote_ready,
                    Some(icon::ADD),
                    "Send Magnet / URLs",
                )
                .on_hover_text(
                    "Send magnet:? links or .torrent URLs to download on your remote qBittorrent server",
                )
                .clicked()
                {
                    app.open_link_grabber_modal(None);
                }

                if theme::ghost_action_button(
                    ui,
                    remote_ready,
                    Some(icon::DOWNLOADS),
                    Some(BLUE),
                    "+ Upload .torrent",
                    p,
                )
                .on_hover_text(
                    "Upload a local .torrent file or magnet link directly to your remote qBittorrent server",
                )
                .clicked()
                {
                    app.open_add_torrent_modal(None);
                }
            } else {
                if theme::primary_button(ui, true, Some(icon::ADD), "Add URL / Links")
                    .on_hover_text(
                        "Multi-threaded chunked HTTP/HTTPS downloader & batch webpage link parser",
                    )
                    .clicked()
                {
                    app.open_link_grabber_modal(None);
                }

                if theme::ghost_action_button(
                    ui,
                    true,
                    Some(icon::DOWNLOADS),
                    Some(BLUE),
                    "+ Torrent / Magnet",
                    p,
                )
                .on_hover_text("Open a .torrent file or paste a magnet:? link locally")
                .clicked()
                {
                    app.open_add_torrent_modal(None);
                }
            }

            let (sep1, _) = ui.allocate_exact_size(Vec2::new(1.0, 20.0), Sense::hover());
            ui.painter().rect_filled(sep1, 0.0, p.border_surf);

            let has_rows = remote_ready && !snap.rows.is_empty();
            if ui
                .add_enabled(has_rows, egui::Button::new("Resume All"))
                .on_hover_text(if is_remote {
                    "Start / resume all torrents on remote qBittorrent server"
                } else {
                    "Start / resume all local downloads & torrents"
                })
                .clicked()
            {
                let has_paused_torrents = !is_remote
                    && snap.rows.iter().any(|r| {
                        r.kind == DownloadKind::Torrent
                            && matches!(
                                r.status,
                                DownloadStatus::Paused
                                    | DownloadStatus::WaitingForVpn
                                    | DownloadStatus::PausedVpnDrop
                            )
                    });
                if has_paused_torrents && !snap.vpn_status.is_protected() {
                    if let Some(first_t) = snap.rows.iter().find(|r| {
                        r.kind == DownloadKind::Torrent && !r.status.is_active()
                    }) {
                        app.dl_ui.vpn_advisory = Some(PendingVpnTorrentLaunch {
                            title: first_t.name.clone(),
                            action: PendingVpnAction::ResumeExisting(first_t.id),
                            enable_killswitch: app.prefs.dl_vpn_killswitch,
                        });
                    }
                } else {
                    app.dl.resume_all();
                }
            }

            if ui
                .add_enabled(has_rows, egui::Button::new("Pause All"))
                .clicked()
            {
                app.dl.pause_all();
            }

            let any_done = remote_ready
                && snap
                    .rows
                    .iter()
                    .any(|r| r.status == DownloadStatus::Completed);
            if ui
                .add_enabled(any_done, egui::Button::new("Clear Done"))
                .on_hover_text("Remove completed items from list (keeps downloaded files)")
                .clicked()
            {
                app.dl.clear_completed();
            }

            let (sep2, _) = ui.allocate_exact_size(Vec2::new(1.0, 20.0), Sense::hover());
            ui.painter().rect_filled(sep2, 0.0, p.border_surf);

            // Global Download & Upload Speed Throttling Presets (applies to Local or Remote server)
            render_speed_limit_combo(
                ui,
                "dl_global_down_combo",
                "⬇",
                snap.global_down_bps,
                snap.global_down_limit_kib,
                ACCENT,
                p,
                |new_kib| {
                    if !is_remote {
                        app.prefs.dl_global_down_kib = new_kib;
                        app.prefs.save();
                    }
                    app.dl.set_global_down_limit_kib(new_kib);
                },
            );

            render_speed_limit_combo(
                ui,
                "dl_global_up_combo",
                "⬆",
                snap.global_up_bps,
                snap.global_up_limit_kib,
                BLUE,
                p,
                |new_kib| {
                    if !is_remote {
                        app.prefs.dl_global_up_kib = new_kib;
                        app.prefs.save();
                    }
                    app.dl.set_global_up_limit_kib(new_kib);
                },
            );
        });
    });
}

#[allow(clippy::too_many_arguments)]
fn render_speed_limit_combo(
    ui: &mut Ui,
    id_salt: &str,
    arrow: &str,
    live_bps: u64,
    limit_kib: u64,
    tint: Color32,
    p: &Palette,
    mut on_change: impl FnMut(u64),
) {
    const PRESETS: &[(u64, &str)] = &[
        (0, "Unlimited"),
        (128, "128 KiB/s"),
        (256, "256 KiB/s"),
        (512, "512 KiB/s"),
        (1024, "1 MiB/s"),
        (2048, "2 MiB/s"),
        (5120, "5 MiB/s"),
        (10_240, "10 MiB/s"),
        (25_600, "25 MiB/s"),
        (51_200, "50 MiB/s"),
    ];

    let cap_str = if limit_kib == 0 {
        "∞".to_owned()
    } else if limit_kib >= 1024 && limit_kib.is_multiple_of(1024) {
        format!("{}M", limit_kib / 1024)
    } else {
        format!("{limit_kib}K")
    };
    let display = format!("{arrow} {}/s [{cap_str}]", format_bytes(live_bps));

    egui::ComboBox::from_id_salt(id_salt)
        .width(138.0)
        .selected_text(RichText::new(display).size(11.6).color(if live_bps > 0 {
            tint
        } else {
            p.text_secondary
        }))
        .show_ui(ui, |ui| {
            for &(kib, label) in PRESETS {
                if ui.selectable_label(limit_kib == kib, label).clicked() {
                    on_change(kib);
                }
            }
        });
}

fn render_inline_vpn_advisory_strip(
    ui: &mut Ui,
    app: &mut ZipCatApp,
    snap: &ManagerSnapshot,
    p: &Palette,
) {
    let col = if snap.vpn_status.state == VpnProtectionState::SplitTunnel {
        WARN
    } else {
        BAD
    };
    egui::Frame::new()
        .fill(col.gamma_multiply(0.12))
        .stroke(Stroke::new(1.0_f32, col.gamma_multiply(0.55)))
        .corner_radius(theme::SURFACE_RADIUS)
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("⚠ {}", snap.vpn_status.state.label()))
                        .size(12.2)
                        .strong()
                        .color(col),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(&snap.vpn_status.detail)
                            .size(11.8)
                            .color(p.text_secondary),
                    )
                    .truncate(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button("VPN Guard Settings…").clicked() {
                        app.open_bt_network_settings_modal();
                    }
                    if ui.small_button("Re-Check VPN").clicked() {
                        let rep = app.dl.refresh_vpn_now();
                        app.show_toast(rep.toolbar_badge());
                    }
                });
            });
        });
}

fn render_filter_strip(
    ui: &mut Ui,
    app: &mut ZipCatApp,
    snap: &ManagerSnapshot,
    p: &Palette,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for tab in DownloadsFilterTab::ALL {
            let count = snap.rows.iter().filter(|r| tab.matches(r)).count();
            let lbl = if tab == DownloadsFilterTab::All || count > 0 {
                format!("{} ({count})", tab.label())
            } else {
                tab.label().to_owned()
            };
            if theme::segmented_option(ui, app.dl_ui.filter_tab == tab, &lbl, p).clicked() {
                app.dl_ui.filter_tab = tab;
            }
        }

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if theme::pill_toggle_button(
                ui,
                app.dl_ui.inspector_open,
                icon::INSPECTOR,
                Some("Details"),
                p,
            )
            .on_hover_text("Toggle 5-Tab Transfer, Files, Trackers, Peers & Speed Inspector")
            .clicked()
            {
                app.dl_ui.inspector_open = !app.dl_ui.inspector_open;
            }

            let search_w = (ui.available_width() - 10.0).clamp(120.0, 220.0);
            ui.add_sized(
                [search_w, 26.0],
                egui::TextEdit::singleline(&mut app.dl_ui.search_query)
                    .hint_text("Filter downloads…"),
            );
        });
    });
}

fn render_downloads_table(
    ui: &mut Ui,
    app: &mut ZipCatApp,
    snap: &ManagerSnapshot,
    p: &Palette,
) {
    let q = app.dl_ui.search_query.trim().to_ascii_lowercase();
    let visible: Vec<&DownloadRowSnapshot> = snap
        .rows
        .iter()
        .filter(|r| {
            app.dl_ui.filter_tab.matches(r)
                && (q.is_empty()
                    || r.name.to_ascii_lowercase().contains(&q)
                    || r.source_label.to_ascii_lowercase().contains(&q))
        })
        .collect();

    let is_remote = snap.mode.is_remote();

    theme::card_frame(p, Margin::same(0)).show(ui, |ui| {
        let avail_w = ui.available_width().max(0.0);
        let avail_h = ui.available_height().max(0.0);
        ui.set_width(avail_w);
        ui.set_max_width(avail_w);
        ui.set_height(avail_h);
        ui.set_max_height(avail_h);

        if is_remote && !snap.remote_conn.is_connected() {
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), avail_h),
                Layout::top_down(Align::Center),
                |ui| {
                    ui.add_space((avail_h * 0.24).max(24.0));
                    ui.label(
                        RichText::new("Remote qBittorrent Server Mode")
                            .size(15.5)
                            .strong()
                            .color(BLUE),
                    );
                    ui.add_space(4.0);
                    let sub = match &snap.remote_conn {
                        QbtConnectionState::Connecting { endpoint } => {
                            format!("Connecting to {endpoint}…")
                        }
                        QbtConnectionState::Error { endpoint, message } => {
                            format!("Connection to {endpoint} failed: {message}")
                        }
                        _ => "Connect to your external qBittorrent WebUI server (NAS, seedbox, Docker, or LAN) to trigger and manage torrents remotely.".to_owned(),
                    };
                    ui.label(RichText::new(sub).size(12.3).color(p.text_weak));
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        let pad = ((ui.available_width() - 330.0) * 0.5).max(0.0);
                        ui.add_space(pad);
                        if theme::primary_button(
                            ui,
                            true,
                            Some(icon::GLOBE),
                            "Connect qBittorrent Server…",
                        )
                        .clicked()
                        {
                            app.open_qbt_server_modal();
                        }
                        if ui.button("Switch to Local Client").clicked() {
                            app.set_downloader_mode(DownloaderMode::LocalEngine);
                        }
                    });
                },
            );
            return;
        }

        if visible.is_empty() {
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), avail_h),
                Layout::top_down(Align::Center),
                |ui| {
                    ui.add_space((avail_h * 0.25).max(24.0));
                    ui.label(
                        RichText::new(if is_remote {
                            "No Torrents on Remote qBittorrent Server"
                        } else {
                            "No Downloads or Torrents in Local Queue"
                        })
                        .size(15.0)
                        .strong()
                        .color(p.text_primary),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(if is_remote {
                            "Send magnet:? links, URLs, or local .torrent files directly to your remote server."
                        } else {
                            "Paste URLs or magnet:? links (Ctrl+V), drop a .torrent file, or use the buttons below."
                        })
                        .size(12.3)
                        .color(p.text_weak),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        let pad = ((ui.available_width() - 330.0) * 0.5).max(0.0);
                        ui.add_space(pad);
                        if theme::primary_button(
                            ui,
                            true,
                            Some(icon::ADD),
                            if is_remote {
                                "Send Magnet / URLs to Server"
                            } else {
                                "Add Web URL / Parse Links"
                            },
                        )
                        .clicked()
                        {
                            app.open_link_grabber_modal(None);
                        }
                        if ui
                            .button(if is_remote {
                                "+ Upload .torrent to Server"
                            } else {
                                "+ Open .torrent / Magnet"
                            })
                            .clicked()
                        {
                            app.open_add_torrent_modal(None);
                        }
                    });
                },
            );
            return;
        }

        // Ctrl+A select all visible downloads
        if !ui.ctx().egui_wants_keyboard_input()
            && ui.ctx().input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::A))
        {
            app.dl_ui.selected_ids = visible.iter().map(|r| r.id).collect();
        }

        let visible_ids: Vec<DownloadId> = visible.iter().map(|r| r.id).collect();
        let mut pending_open_in_explorer: Option<PathBuf> = None;
        let mut pending_extract_archive: Option<PathBuf> = None;
        let mut pending_resume_vpn_prompt: Option<(DownloadId, String)> = None;
        let mut pending_remove: Vec<(DownloadId, bool)> = Vec::new();

        let dl_body_h = (avail_h - 30.0 - ui.spacing().item_spacing.y - 6.0).max(0.0);

        egui::ScrollArea::horizontal()
            .id_salt("downloads_table_hscroll")
            .show(ui, |ui| {
                let table_w = ui.available_width().max(760.0);
                ui.set_min_width(table_w);

                TableBuilder::new(ui)
                    .striped(false)
                    .auto_shrink([false, false])
                    .resizable(true)
                    .cell_layout(Layout::left_to_right(Align::Center))
                    .min_scrolled_height(dl_body_h)
                    .max_scroll_height(dl_body_h)
                    .sense(Sense::click())
                    .column(Column::initial(58.0).at_least(50.0)) // Type
                    .column(Column::remainder().at_least(180.0)) // Name
                    .column(Column::initial(88.0).at_least(72.0)) // Size
                    .column(Column::initial(145.0).at_least(110.0)) // Progress
                    .column(Column::initial(125.0).at_least(96.0)) // Status
                    .column(Column::initial(92.0).at_least(76.0)) // Down
                    .column(Column::initial(84.0).at_least(70.0)) // Up
                    .column(Column::initial(92.0).at_least(76.0)) // Chunks / Peers
                    .column(Column::initial(84.0).at_least(68.0)) // ETA / Ratio
                    .column(Column::initial(138.0).at_least(118.0)) // Actions
                    .header(30.0, |mut header| {
                        for title in [
                            "  Type",
                            "Name",
                            "Size",
                            "Progress",
                            "Status",
                            "Down",
                            "Up",
                            "Workers/Peers",
                            "ETA / Ratio",
                            "Actions",
                        ] {
                            header.col(|ui| {
                                ui.label(
                                    RichText::new(title)
                                        .size(11.5)
                                        .strong()
                                        .color(p.text_weak),
                                );
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(34.0, visible.len(), |mut row| {
                            let idx = row.index();
                            let item = visible[idx];
                            let is_sel = app.dl_ui.selected_ids.contains(&item.id)
                                || app.dl_ui.focused_id == Some(item.id);
                            row.set_selected(is_sel);

                            // Col 1: Type badge (`WEB` vs `BT` vs `QBT` remote)
                            row.col(|ui| {
                                ui.add_space(6.0);
                                let (tag, col) = if is_remote {
                                    ("QBT", GREEN)
                                } else {
                                    match item.kind {
                                        DownloadKind::WebHttp => ("WEB", ACCENT),
                                        DownloadKind::Torrent => ("BT", BLUE),
                                    }
                                };
                                egui::Frame::new()
                                    .fill(col.gamma_multiply(0.16))
                                    .corner_radius(CornerRadius::same(4))
                                    .inner_margin(Margin::symmetric(6, 2))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(tag).size(10.5).strong().color(col),
                                        );
                                    });
                            });

                            // Col 2: Name
                            row.col(|ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&item.name)
                                            .size(12.6)
                                            .strong()
                                            .color(p.text_primary),
                                    )
                                    .truncate(),
                                );
                            });

                            // Col 3: Size
                            row.col(|ui| {
                                let sz_txt = item
                                    .total_bytes
                                    .map(format_bytes)
                                    .unwrap_or_else(|| format_bytes(item.downloaded_bytes));
                                ui.label(RichText::new(sz_txt).size(11.8).color(p.text_secondary));
                            });

                            // Col 4: Progress Bar
                            row.col(|ui| {
                                let w = (ui.available_width() - 8.0).max(60.0);
                                let (bar_outer, _) =
                                    ui.allocate_exact_size(Vec2::new(w, 16.0), Sense::hover());
                                ui.painter().rect_filled(
                                    bar_outer,
                                    CornerRadius::same(4),
                                    p.extreme_bg,
                                );
                                let fill_col = match item.status {
                                    DownloadStatus::Completed => GREEN,
                                    DownloadStatus::Seeding => BLUE,
                                    DownloadStatus::Failed | DownloadStatus::PausedVpnDrop => BAD,
                                    DownloadStatus::WaitingForVpn | DownloadStatus::Paused => WARN,
                                    _ => ACCENT,
                                };
                                let fill_w = (bar_outer.width() * item.progress).clamp(0.0, w);
                                if fill_w > 0.5 {
                                    let fill_r = Rect::from_min_size(
                                        bar_outer.min,
                                        Vec2::new(fill_w, bar_outer.height()),
                                    );
                                    ui.painter().rect_filled(
                                        fill_r,
                                        CornerRadius::same(4),
                                        fill_col.gamma_multiply(0.82),
                                    );
                                }
                                ui.painter().text(
                                    bar_outer.center(),
                                    egui::Align2::CENTER_CENTER,
                                    format!("{:.1}%", item.progress * 100.0),
                                    FontId::proportional(10.8),
                                    p.text_primary,
                                );
                            });

                            // Col 5: Status
                            row.col(|ui| {
                                let st_col = match item.status {
                                    DownloadStatus::Completed => GREEN,
                                    DownloadStatus::Seeding => BLUE,
                                    DownloadStatus::Downloading => ACCENT,
                                    DownloadStatus::WaitingForVpn | DownloadStatus::Paused => WARN,
                                    DownloadStatus::PausedVpnDrop | DownloadStatus::Failed => BAD,
                                    _ => p.text_secondary,
                                };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(item.status.label())
                                            .size(11.6)
                                            .strong()
                                            .color(st_col),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(&item.status_detail);
                            });

                            // Col 6: Down Speed
                            row.col(|ui| {
                                let txt = if item.down_bps > 0 {
                                    format!("{}/s", format_bytes(item.down_bps))
                                } else {
                                    "—".into()
                                };
                                ui.label(
                                    RichText::new(txt).size(11.6).color(if item.down_bps > 0 {
                                        ACCENT
                                    } else {
                                        p.text_weak
                                    }),
                                );
                            });

                            // Col 7: Up Speed
                            row.col(|ui| {
                                let txt = if item.up_bps > 0 {
                                    format!("{}/s", format_bytes(item.up_bps))
                                } else {
                                    "—".into()
                                };
                                ui.label(
                                    RichText::new(txt).size(11.6).color(if item.up_bps > 0 {
                                        BLUE
                                    } else {
                                        p.text_weak
                                    }),
                                );
                            });

                            // Col 8: Chunks or Peers / Seeds
                            row.col(|ui| {
                                let txt = match item.kind {
                                    DownloadKind::WebHttp => {
                                        if item.supports_ranges {
                                            format!("{} chunks", item.chunk_or_worker_count.max(1))
                                        } else {
                                            "1 stream".into()
                                        }
                                    }
                                    DownloadKind::Torrent => {
                                        format!("{} peers ({} S)", item.peers_connected, item.seeds_known)
                                    }
                                };
                                ui.label(RichText::new(txt).size(11.5).color(p.text_secondary));
                            });

                            // Col 9: ETA or Share Ratio
                            row.col(|ui| {
                                let txt = if item.status == DownloadStatus::Seeding
                                    || (item.kind == DownloadKind::Torrent
                                        && item.status == DownloadStatus::Completed)
                                {
                                    format!("R {:.2}", item.share_ratio)
                                } else if let Some(sec) = item.eta_secs {
                                    format_eta(sec)
                                } else {
                                    "—".into()
                                };
                                ui.label(RichText::new(txt).size(11.5).color(p.text_weak));
                            });

                            // Col 10: Quick Row Actions
                            row.col(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                if item.status.is_active() {
                                    if ui
                                        .small_button("⏸")
                                        .on_hover_text("Pause")
                                        .clicked()
                                    {
                                        app.dl.pause_task(item.id);
                                    }
                                } else if item.status != DownloadStatus::Completed
                                    && ui
                                        .small_button("▶")
                                        .on_hover_text("Start / Resume")
                                        .clicked()
                                {
                                    if !is_remote
                                        && item.kind == DownloadKind::Torrent
                                        && !snap.vpn_status.is_protected()
                                    {
                                        pending_resume_vpn_prompt =
                                            Some((item.id, item.name.clone()));
                                    } else {
                                        app.dl.resume_task(item.id);
                                    }
                                }

                                if is_remote {
                                    if ui
                                        .small_button("📋")
                                        .on_hover_text(format!(
                                            "Copy remote server save path ({})",
                                            item.save_dir.display()
                                        ))
                                        .clicked()
                                    {
                                        ui.ctx().copy_text(item.save_dir.display().to_string());
                                        app.show_toast("Copied remote server save path");
                                    }
                                } else if let Some(ref out_p) = item.output_path
                                    && out_p.exists()
                                {
                                    let is_arch = ArchiveFormat::from_path(out_p).is_some()
                                        || zipcat_vc::is_veracrypt_extension(out_p);
                                    let open_lbl = if is_arch { "Open" } else { "Browse" };
                                    if ui
                                        .small_button(open_lbl)
                                        .on_hover_text("Open directly in ZipCat Explorer")
                                        .clicked()
                                    {
                                        pending_open_in_explorer = Some(out_p.clone());
                                    }
                                } else if ui
                                    .small_button("📁")
                                    .on_hover_text("Open destination folder in Windows Explorer")
                                    .clicked()
                                {
                                    reveal_in_explorer(&item.save_dir, false);
                                }

                                if ui
                                    .small_button("✕")
                                    .on_hover_text("Remove from list")
                                    .clicked()
                                {
                                    pending_remove.push((item.id, false));
                                }
                            });

                            let resp = row.response();
                            if resp.clicked() {
                                let mods = resp.ctx.input(|i| i.modifiers);
                                handle_row_selection(
                                    &mut app.dl_ui,
                                    &visible_ids,
                                    item.id,
                                    mods.command,
                                    mods.shift,
                                );
                            }
                            if resp.double_clicked()
                                && let Some(ref out_p) = item.output_path
                                && out_p.exists()
                            {
                                pending_open_in_explorer = Some(out_p.clone());
                            }

                            resp.context_menu(|ui| {
                                app.dl_ui.focused_id = Some(item.id);
                                if item.status.is_active() {
                                    if ui.button("Pause").clicked() {
                                        app.dl.pause_task(item.id);
                                        ui.close();
                                    }
                                } else if ui.button("Start / Resume").clicked() {
                                    if !is_remote
                                        && item.kind == DownloadKind::Torrent
                                        && !snap.vpn_status.is_protected()
                                    {
                                        pending_resume_vpn_prompt =
                                            Some((item.id, item.name.clone()));
                                    } else {
                                        app.dl.resume_task(item.id);
                                    }
                                    ui.close();
                                }

                                if is_remote {
                                    if ui.button("Copy Remote Save Path").clicked() {
                                        ui.ctx().copy_text(item.save_dir.display().to_string());
                                        ui.close();
                                    }
                                } else if let Some(ref out_p) = item.output_path
                                    && out_p.exists()
                                {
                                    if ui.button("Open in ZipCat Explorer").clicked() {
                                        pending_open_in_explorer = Some(out_p.clone());
                                        ui.close();
                                    }
                                    if ArchiveFormat::from_path(out_p).is_some()
                                        && ui.button("Extract Archive…").clicked()
                                    {
                                        pending_extract_archive = Some(out_p.clone());
                                        ui.close();
                                    }
                                    if ui.button("Show in Windows Explorer").clicked() {
                                        reveal_in_explorer(out_p, true);
                                        ui.close();
                                    }
                                } else if ui.button("Open Save Folder").clicked() {
                                    reveal_in_explorer(&item.save_dir, false);
                                    ui.close();
                                }

                                if item.kind == DownloadKind::Torrent {
                                    ui.separator();
                                    if ui.button("Force Tracker & DHT Re-announce").clicked() {
                                        app.dl.force_reannounce_torrent(item.id);
                                        ui.close();
                                    }
                                    if ui.button("Force SHA-1 Piece Recheck").clicked() {
                                        app.dl.force_recheck_torrent(item.id);
                                        ui.close();
                                    }
                                    if let Some(det) = app.dl.inspector_detail(item.id)
                                        && ui.button("Copy Magnet Link").clicked()
                                    {
                                        ui.ctx().copy_text(det.source_url_or_magnet);
                                        ui.close();
                                    }
                                }

                                ui.separator();
                                if ui.button("Remove from Queue").clicked() {
                                    pending_remove.push((item.id, false));
                                    ui.close();
                                }
                                if ui
                                    .button(
                                        RichText::new("Remove & Delete Downloaded Data")
                                            .color(BAD),
                                    )
                                    .clicked()
                                {
                                    pending_remove.push((item.id, true));
                                    ui.close();
                                }
                            });
                        });
                    });
            });

        if let Some((id, title)) = pending_resume_vpn_prompt {
            app.dl_ui.vpn_advisory = Some(PendingVpnTorrentLaunch {
                title,
                action: PendingVpnAction::ResumeExisting(id),
                enable_killswitch: app.prefs.dl_vpn_killswitch,
            });
        }
        for (id, del_disk) in pending_remove {
            app.dl.remove_task(id, del_disk);
            app.dl_ui.selected_ids.remove(&id);
        }
        if let Some(path) = pending_open_in_explorer {
            app.open_completed_download_in_explorer(path);
        }
        if let Some(arch) = pending_extract_archive {
            app.downloads_view_active = false;
            app.open_extract_dialog_for_archive(arch, None);
        }
    });
}

fn handle_row_selection(
    dl_ui: &mut DownloadsUiState,
    visible_ids: &[DownloadId],
    clicked_id: DownloadId,
    ctrl: bool,
    shift: bool,
) {
    dl_ui.focused_id = Some(clicked_id);
    if shift
        && let Some(anchor) = dl_ui.anchor_id
        && let (Some(a_pos), Some(b_pos)) = (
            visible_ids.iter().position(|&x| x == anchor),
            visible_ids.iter().position(|&x| x == clicked_id),
        )
    {
        if !ctrl {
            dl_ui.selected_ids.clear();
        }
        let lo = a_pos.min(b_pos);
        let hi = a_pos.max(b_pos);
        for &id in &visible_ids[lo..=hi] {
            dl_ui.selected_ids.insert(id);
        }
    } else if ctrl {
        if !dl_ui.selected_ids.remove(&clicked_id) {
            dl_ui.selected_ids.insert(clicked_id);
        }
        dl_ui.anchor_id = Some(clicked_id);
    } else {
        dl_ui.selected_ids.clear();
        dl_ui.selected_ids.insert(clicked_id);
        dl_ui.anchor_id = Some(clicked_id);
    }
}

// ============================================================================
// qBittorrent-Style 5-Tab Resizable Bottom Inspector Panel
// ============================================================================

fn render_bottom_inspector_panel(
    ui: &mut Ui,
    app: &mut ZipCatApp,
    snap: &ManagerSnapshot,
    detail: &DownloadInspectorDetail,
    p: &Palette,
) {
    let is_torrent = detail.kind == DownloadKind::Torrent;
    if !is_torrent
        && matches!(
            app.dl_ui.inspector_tab,
            DlInspectorTab::Files | DlInspectorTab::Trackers | DlInspectorTab::Peers
        )
    {
        app.dl_ui.inspector_tab = DlInspectorTab::General;
    }

    egui::Panel::bottom("downloads_bottom_inspector")
        .resizable(true)
        .default_size(225.0)
        .size_range(150.0..=380.0)
        .show_separator_line(false)
        .frame(
            egui::Frame::new()
                .fill(p.panel_bg)
                .inner_margin(Margin::symmetric(12, 8)),
        )
        .show(ui, |ui| {
            let r = ui.max_rect();
            ui.painter().line_segment(
                [Pos2::new(r.left() - 12.0, r.top() - 8.0), Pos2::new(r.right() + 12.0, r.top() - 8.0)],
                Stroke::new(1.0_f32, p.border_surf),
            );

            // Tab Header Bar
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                if theme::segmented_option(
                    ui,
                    app.dl_ui.inspector_tab == DlInspectorTab::General,
                    if is_torrent {
                        "General & Pieces"
                    } else {
                        "General & Chunk Map"
                    },
                    p,
                )
                .clicked()
                {
                    app.dl_ui.inspector_tab = DlInspectorTab::General;
                }

                if is_torrent {
                    let f_lbl = format!("Files ({})", detail.torrent_files.len());
                    if theme::segmented_option(
                        ui,
                        app.dl_ui.inspector_tab == DlInspectorTab::Files,
                        &f_lbl,
                        p,
                    )
                    .clicked()
                    {
                        app.dl_ui.inspector_tab = DlInspectorTab::Files;
                    }

                    let tr_lbl = format!("Trackers ({})", detail.torrent_trackers.len());
                    if theme::segmented_option(
                        ui,
                        app.dl_ui.inspector_tab == DlInspectorTab::Trackers,
                        &tr_lbl,
                        p,
                    )
                    .clicked()
                    {
                        app.dl_ui.inspector_tab = DlInspectorTab::Trackers;
                    }

                    let pr_lbl = format!("Peers ({})", detail.torrent_peers.len());
                    if theme::segmented_option(
                        ui,
                        app.dl_ui.inspector_tab == DlInspectorTab::Peers,
                        &pr_lbl,
                        p,
                    )
                    .clicked()
                    {
                        app.dl_ui.inspector_tab = DlInspectorTab::Peers;
                    }
                }

                if theme::segmented_option(
                    ui,
                    app.dl_ui.inspector_tab == DlInspectorTab::Speed,
                    "Speed Graph (60s)",
                    p,
                )
                .clicked()
                {
                    app.dl_ui.inspector_tab = DlInspectorTab::Speed;
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button("✕").on_hover_text("Hide Inspector").clicked() {
                        app.dl_ui.inspector_open = false;
                    }
                    ui.add(
                        egui::Label::new(
                            RichText::new(&detail.name)
                                .size(12.0)
                                .strong()
                                .color(p.text_secondary),
                        )
                        .truncate(),
                    );
                });
            });

            ui.add_space(4.0);

            egui::ScrollArea::vertical()
                .id_salt("dl_inspector_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| match app.dl_ui.inspector_tab {
                    DlInspectorTab::General => render_inspector_general(ui, app, detail, p),
                    DlInspectorTab::Files => render_inspector_files(ui, app, detail, p),
                    DlInspectorTab::Trackers => render_inspector_trackers(ui, app, detail, p),
                    DlInspectorTab::Peers => render_inspector_peers(ui, detail, p),
                    DlInspectorTab::Speed => render_inspector_speed_graph(ui, app, snap, detail, p),
                });
        });
}

fn render_inspector_general(
    ui: &mut Ui,
    app: &mut ZipCatApp,
    detail: &DownloadInspectorDetail,
    p: &Palette,
) {
    ui.spacing_mut().item_spacing.y = 6.0;

    // Visual Chunk Map (HTTP) OR Piece Availability Map (BitTorrent)
    if detail.kind == DownloadKind::WebHttp {
        draw_http_chunk_map(
            ui,
            &detail.http_segments,
            detail.total_bytes.unwrap_or(detail.downloaded_bytes),
            p,
        );
    } else {
        draw_torrent_piece_map(ui, &detail.torrent_pieces, p);
    }

    if let Some(ref err) = detail.error_message {
        ui.label(RichText::new(err).size(11.8).color(BAD));
    }

    ui.columns(2, |cols| {
        cols[0].spacing_mut().item_spacing.y = 4.0;
        theme::kv_row(&mut cols[0], "Status", &detail.status_text, Some(ACCENT), p);
        theme::kv_row(
            &mut cols[0],
            "Downloaded",
            &match detail.total_bytes {
                Some(tot) => format!("{} / {}", format_bytes(detail.downloaded_bytes), format_bytes(tot)),
                None => format_bytes(detail.downloaded_bytes),
            },
            None,
            p,
        );
        if detail.kind == DownloadKind::Torrent {
            theme::kv_row(
                &mut cols[0],
                "Uploaded / Ratio",
                &format!(
                    "{} (Ratio {:.2})",
                    format_bytes(detail.uploaded_bytes),
                    detail.share_ratio
                ),
                Some(BLUE),
                p,
            );
            theme::kv_row(
                &mut cols[0],
                "Wasted / Hashfails",
                &format!(
                    "{} ({} hashfails)",
                    format_bytes(detail.wasted_bytes),
                    detail.hash_fails
                ),
                None,
                p,
            );
        }
        theme::kv_row(
            &mut cols[0],
            "Save Path",
            &detail.save_path.display().to_string(),
            None,
            p,
        );

        cols[1].spacing_mut().item_spacing.y = 4.0;
        if let Some(ref ih) = detail.info_hash_hex {
            theme::kv_row(&mut cols[1], "Info-Hash (v1)", ih, None, p);
            if detail.is_private {
                theme::kv_row(
                    &mut cols[1],
                    "Privacy Flag",
                    "Private Tracker (DHT/PEX/LSD Disabled)",
                    Some(PURPLE),
                    p,
                );
            }
        } else {
            theme::kv_row(&mut cols[1], "Source URL", &detail.source_url_or_magnet, None, p);
        }

        // Per-Item Speed Limits & Sequential Toggle right inside General
        cols[1].horizontal(|ui| {
            ui.label(RichText::new("Task Down Cap:").size(11.8).color(p.text_weak));
            let mut cur_dn = detail.down_limit_kib;
            egui::ComboBox::from_id_salt(("task_dn_cap", detail.id))
                .width(105.0)
                .selected_text(if cur_dn == 0 {
                    "Unlimited".to_owned()
                } else {
                    format!("{cur_dn} KiB/s")
                })
                .show_ui(ui, |ui| {
                    for (kib, lbl) in [
                        (0, "Unlimited"),
                        (256, "256 KiB/s"),
                        (512, "512 KiB/s"),
                        (1024, "1 MiB/s"),
                        (5120, "5 MiB/s"),
                        (10_240, "10 MiB/s"),
                    ] {
                        if ui.selectable_value(&mut cur_dn, kib, lbl).changed() {
                            app.dl
                                .set_task_limits_kib(detail.id, cur_dn, detail.up_limit_kib);
                        }
                    }
                });

            if detail.kind == DownloadKind::Torrent {
                ui.label(RichText::new("Up:").size(11.8).color(p.text_weak));
                let mut cur_up = detail.up_limit_kib;
                egui::ComboBox::from_id_salt(("task_up_cap", detail.id))
                    .width(105.0)
                    .selected_text(if cur_up == 0 {
                        "Unlimited".to_owned()
                    } else {
                        format!("{cur_up} KiB/s")
                    })
                    .show_ui(ui, |ui| {
                        for (kib, lbl) in [
                            (0, "Unlimited"),
                            (128, "128 KiB/s"),
                            (512, "512 KiB/s"),
                            (1024, "1 MiB/s"),
                            (5120, "5 MiB/s"),
                        ] {
                            if ui.selectable_value(&mut cur_up, kib, lbl).changed() {
                                app.dl
                                    .set_task_limits_kib(detail.id, detail.down_limit_kib, cur_up);
                            }
                        }
                    });
            }
        });

        if detail.kind == DownloadKind::Torrent {
            cols[1].horizontal(|ui| {
                let mut seq = detail.sequential;
                if ui.checkbox(&mut seq, "Sequential Piece Order").changed() {
                    app.dl.set_torrent_sequential(detail.id, seq);
                }
                if ui.small_button("Copy Magnet").clicked() {
                    ui.ctx().copy_text(detail.source_url_or_magnet.clone());
                    app.show_toast("Copied magnet URI to clipboard");
                }
                if ui.small_button("Force Recheck").clicked() {
                    app.dl.force_recheck_torrent(detail.id);
                }
            });
        } else {
            cols[1].horizontal(|ui| {
                if ui.small_button("Copy Source URL").clicked() {
                    ui.ctx().copy_text(detail.source_url_or_magnet.clone());
                    app.show_toast("Copied URL to clipboard");
                }
            });
        }
    });
}

fn draw_http_chunk_map(
    ui: &mut Ui,
    segments: &[ChunkSegmentSnapshot],
    total_bytes: u64,
    p: &Palette,
) {
    let w = ui.available_width().max(120.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 18.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(4), p.extreme_bg);

    if total_bytes > 0 && !segments.is_empty() {
        for seg in segments {
            let x0 = rect.left() + (seg.start as f32 / total_bytes as f32) * rect.width();
            let x_cur = rect.left() + (seg.cursor.min(total_bytes) as f32 / total_bytes as f32) * rect.width();
            let x_end = rect.left()
                + ((seg.end_inclusive.saturating_add(1)).min(total_bytes) as f32 / total_bytes as f32)
                    * rect.width();

            if x_cur > x0 {
                let done_r = Rect::from_min_max(
                    Pos2::new(x0, rect.top() + 1.0),
                    Pos2::new(x_cur.min(rect.right()), rect.bottom() - 1.0),
                );
                let col = if seg.active { ACCENT } else { GREEN };
                ui.painter().rect_filled(done_r, CornerRadius::same(2), col);
            }
            // Segment divider tick
            if x_end < rect.right() - 1.5 {
                ui.painter().line_segment(
                    [Pos2::new(x_end, rect.top()), Pos2::new(x_end, rect.bottom())],
                    Stroke::new(1.0_f32, p.border_ctrl),
                );
            }
        }
    }

    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(4),
        Stroke::new(1.0_f32, p.border_surf),
        StrokeKind::Inside,
    );
}

fn draw_torrent_piece_map(ui: &mut Ui, pieces: &[PieceVisualState], p: &Palette) {
    let w = ui.available_width().max(120.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 18.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(4), p.extreme_bg);

    if !pieces.is_empty() {
        let cell_w = rect.width() / pieces.len() as f32;
        for (idx, &st) in pieces.iter().enumerate() {
            let col = match st {
                PieceVisualState::Verified => GREEN,
                PieceVisualState::InProgress => ACCENT,
                PieceVisualState::Skipped => p.ctrl_bg,
                PieceVisualState::Missing => Color32::TRANSPARENT,
            };
            if col != Color32::TRANSPARENT {
                let x0 = rect.left() + idx as f32 * cell_w;
                let x1 = (x0 + cell_w - 0.6).max(x0 + 0.5).min(rect.right());
                let r = Rect::from_min_max(
                    Pos2::new(x0, rect.top() + 1.0),
                    Pos2::new(x1, rect.bottom() - 1.0),
                );
                ui.painter().rect_filled(r, 0.0, col);
            }
        }
    }

    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(4),
        Stroke::new(1.0_f32, p.border_surf),
        StrokeKind::Inside,
    );
}

fn render_inspector_files(
    ui: &mut Ui,
    app: &mut ZipCatApp,
    detail: &DownloadInspectorDetail,
    p: &Palette,
) {
    if detail.torrent_files.is_empty() {
        ui.label(
            RichText::new("Waiting for magnet metadata (BEP-9 ut_metadata) from swarm peers…")
                .size(12.0)
                .color(p.text_weak),
        );
        return;
    }

    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::exact(36.0))
        .column(Column::remainder().at_least(200.0))
        .column(Column::initial(90.0))
        .column(Column::initial(90.0))
        .column(Column::initial(135.0))
        .header(24.0, |mut h| {
            for col in ["Get", "File Path", "Size", "Progress", "Priority"] {
                h.col(|ui| {
                    ui.label(RichText::new(col).size(11.2).strong().color(p.text_weak));
                });
            }
        })
        .body(|body| {
            body.rows(26.0, detail.torrent_files.len(), |mut row| {
                let f = &detail.torrent_files[row.index()];
                let mut wanted = f.priority.is_wanted();

                row.col(|ui| {
                    if ui.checkbox(&mut wanted, "").changed() {
                        let next_p = if wanted {
                            FilePriority::Normal
                        } else {
                            FilePriority::Skip
                        };
                        app.dl.set_torrent_file_priority(detail.id, f.index, next_p);
                    }
                });
                row.col(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(&f.display_path).size(11.8).color(if wanted {
                                p.text_primary
                            } else {
                                p.text_weak
                            }),
                        )
                        .truncate(),
                    );
                });
                row.col(|ui| {
                    ui.label(
                        RichText::new(format_bytes(f.size_bytes))
                            .size(11.5)
                            .color(p.text_secondary),
                    );
                });
                row.col(|ui| {
                    ui.label(
                        RichText::new(format!("{:.1}%", f.progress * 100.0))
                            .size(11.5)
                            .color(if f.progress >= 1.0 { GREEN } else { ACCENT }),
                    );
                });
                row.col(|ui| {
                    let mut cur_p = f.priority;
                    egui::ComboBox::from_id_salt(("bt_file_prio", detail.id, f.index))
                        .width(122.0)
                        .selected_text(cur_p.label())
                        .show_ui(ui, |ui| {
                            for opt in [
                                FilePriority::Skip,
                                FilePriority::Normal,
                                FilePriority::High,
                                FilePriority::Maximum,
                            ] {
                                if ui.selectable_value(&mut cur_p, opt, opt.label()).changed() {
                                    app.dl.set_torrent_file_priority(detail.id, f.index, cur_p);
                                }
                            }
                        });
                });
            });
        });
}

fn render_inspector_trackers(
    ui: &mut Ui,
    app: &mut ZipCatApp,
    detail: &DownloadInspectorDetail,
    p: &Palette,
) {
    ui.horizontal(|ui| {
        let input_w = (ui.available_width() - 230.0).max(150.0);
        ui.add_sized(
            [input_w, 24.0],
            egui::TextEdit::singleline(&mut app.dl_ui.new_tracker_input)
                .hint_text("Add tracker URL (udp://... or https://.../announce)"),
        );
        if ui.small_button("+ Add Tracker").clicked() {
            let u = app.dl_ui.new_tracker_input.trim().to_owned();
            if !u.is_empty() {
                app.dl.add_torrent_tracker(detail.id, u);
                app.dl_ui.new_tracker_input.clear();
            }
        }
        if ui.small_button("Force Re-announce").clicked() {
            app.dl.force_reannounce_torrent(detail.id);
        }
    });

    ui.add_space(4.0);

    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::exact(46.0))
        .column(Column::remainder().at_least(200.0))
        .column(Column::initial(92.0))
        .column(Column::initial(64.0))
        .column(Column::initial(64.0))
        .column(Column::initial(85.0))
        .header(24.0, |mut h| {
            for col in ["Tier", "Tracker URL", "Status", "Seeds", "Peers", "Next"] {
                h.col(|ui| {
                    ui.label(RichText::new(col).size(11.2).strong().color(p.text_weak));
                });
            }
        })
        .body(|body| {
            body.rows(24.0, detail.torrent_trackers.len(), |mut row| {
                let tr = &detail.torrent_trackers[row.index()];
                row.col(|ui| {
                    ui.label(RichText::new(format!("{}", tr.tier)).size(11.5));
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(RichText::new(&tr.url).size(11.6)).truncate())
                        .on_hover_text(&tr.message);
                });
                row.col(|ui| {
                    let col = if tr.status == "Working" {
                        GREEN
                    } else if tr.status == "Error" {
                        BAD
                    } else {
                        p.text_secondary
                    };
                    ui.label(RichText::new(&tr.status).size(11.5).color(col));
                });
                row.col(|ui| {
                    ui.label(RichText::new(format!("{}", tr.seeds)).size(11.5));
                });
                row.col(|ui| {
                    ui.label(RichText::new(format!("{}", tr.peers)).size(11.5));
                });
                row.col(|ui| {
                    ui.label(
                        RichText::new(format_eta(tr.next_announce_secs))
                            .size(11.4)
                            .color(p.text_weak),
                    );
                });
            });
        });
}

fn render_inspector_peers(ui: &mut Ui, detail: &DownloadInspectorDetail, p: &Palette) {
    if detail.torrent_peers.is_empty() {
        ui.label(
            RichText::new("No active peer connections yet.")
                .size(12.0)
                .color(p.text_weak),
        );
        return;
    }

    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::initial(150.0))
        .column(Column::initial(140.0))
        .column(Column::exact(54.0))
        .column(Column::exact(64.0))
        .column(Column::initial(92.0))
        .column(Column::initial(92.0))
        .column(Column::remainder().at_least(110.0))
        .header(24.0, |mut h| {
            for col in [
                "IP:Port",
                "Client",
                "Flags",
                "Have",
                "Down Speed",
                "Up Speed",
                "Transferred",
            ] {
                h.col(|ui| {
                    ui.label(RichText::new(col).size(11.2).strong().color(p.text_weak));
                });
            }
        })
        .body(|body| {
            body.rows(24.0, detail.torrent_peers.len(), |mut row| {
                let pr = &detail.torrent_peers[row.index()];
                row.col(|ui| {
                    ui.label(RichText::new(pr.addr.to_string()).size(11.5).monospace());
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(RichText::new(&pr.client).size(11.5)).truncate());
                });
                row.col(|ui| {
                    ui.label(RichText::new(&pr.flags).size(11.4).monospace());
                });
                row.col(|ui| {
                    ui.label(RichText::new(format!("{:.0}%", pr.progress * 100.0)).size(11.5));
                });
                row.col(|ui| {
                    let s = if pr.down_bps > 0 {
                        format!("{}/s", format_bytes(pr.down_bps))
                    } else {
                        "—".into()
                    };
                    ui.label(RichText::new(s).size(11.5).color(ACCENT));
                });
                row.col(|ui| {
                    let s = if pr.up_bps > 0 {
                        format!("{}/s", format_bytes(pr.up_bps))
                    } else {
                        "—".into()
                    };
                    ui.label(RichText::new(s).size(11.5).color(BLUE));
                });
                row.col(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "⬇ {} · ⬆ {}",
                            format_bytes(pr.downloaded_total),
                            format_bytes(pr.uploaded_total)
                        ))
                        .size(11.3)
                        .color(p.text_weak),
                    );
                });
            });
        });
}

fn render_inspector_speed_graph(
    ui: &mut Ui,
    app: &mut ZipCatApp,
    snap: &ManagerSnapshot,
    detail: &DownloadInspectorDetail,
    p: &Palette,
) {
    let (down_hist, up_hist) = if app.dl_ui.speed_graph_global {
        (&snap.global_down_history, &snap.global_up_history)
    } else {
        (&detail.down_history_60s, &detail.up_history_60s)
    };
    let peak = down_hist
        .iter()
        .chain(up_hist.iter())
        .copied()
        .max()
        .unwrap_or(0)
        .max(64 * 1024);

    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!("■ Download (Peak {}/s)", format_bytes(peak)))
                .size(11.5)
                .color(ACCENT),
        );
        ui.add_space(10.0);
        ui.label(RichText::new("■ Upload").size(11.5).color(BLUE));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.checkbox(&mut app.dl_ui.speed_graph_global, "Show Global Total");
        });
    });

    let avail = Vec2::new(ui.available_width().max(120.0), ui.available_height().max(85.0));
    let (rect, _) = ui.allocate_exact_size(avail, Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(6), p.extreme_bg);

    // Subtle horizontal grid lines
    for frac in [0.25_f32, 0.5, 0.75] {
        let y = rect.top() + rect.height() * frac;
        ui.painter().line_segment(
            [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
            Stroke::new(1.0_f32, p.border_surf.gamma_multiply(0.5)),
        );
    }

    draw_sparkline_series(ui.painter(), rect.shrink(3.0), up_hist, peak, BLUE);
    draw_sparkline_series(ui.painter(), rect.shrink(3.0), down_hist, peak, ACCENT);

    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(6),
        Stroke::new(1.0_f32, p.border_surf),
        StrokeKind::Inside,
    );
}

fn draw_sparkline_series(
    painter: &egui::Painter,
    rect: Rect,
    samples: &[u64],
    peak: u64,
    color: Color32,
) {
    if samples.len() < 2 || peak == 0 {
        return;
    }
    let step_x = rect.width() / (samples.len() - 1) as f32;
    let pts: Vec<Pos2> = samples
        .iter()
        .enumerate()
        .map(|(i, &val)| {
            let norm = (val as f32 / peak as f32).clamp(0.0, 1.0);
            Pos2::new(
                rect.left() + i as f32 * step_x,
                rect.bottom() - norm * rect.height(),
            )
        })
        .collect();
    painter.add(egui::Shape::line(pts, Stroke::new(1.75_f32, color)));
}

// ============================================================================
// Top-Priority Modals (Corner-Pinned Close Buttons & DPI-Responsive Sizing)
// ============================================================================

pub fn render_top_priority_downloads_modal(
    ctx: &egui::Context,
    app: &mut ZipCatApp,
    p: &Palette,
) -> bool {
    if app.dl_ui.vpn_advisory.is_some() {
        render_vpn_advisory_modal(ctx, app, p);
        return true;
    }
    if app.dl_ui.qbt_modal.open {
        render_qbt_server_modal(ctx, app, p);
        return true;
    }
    if app.dl_ui.net_settings_modal.open {
        render_bt_network_settings_modal(ctx, app, p);
        return true;
    }
    if app.dl_ui.torrent_modal.open {
        render_add_torrent_modal(ctx, app, p);
        return true;
    }
    if app.dl_ui.link_modal.open {
        render_link_grabber_modal(ctx, app, p);
        return true;
    }
    false
}

// 0. Remote qBittorrent WebUI Server Connection Modal
fn render_qbt_server_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let conn_state = app.dl.qbt.connection_state();

    if app.dl_ui.qbt_modal.awaiting_connect {
        match &conn_state {
            QbtConnectionState::Connected {
                endpoint,
                app_version,
                ..
            } => {
                app.dl_ui.qbt_modal.awaiting_connect = false;
                app.dl_ui.qbt_modal.open = false;
                app.show_toast(format!(
                    "Connected to qBittorrent {app_version} @ {endpoint}"
                ));
                return;
            }
            QbtConnectionState::Error { .. } | QbtConnectionState::Disconnected => {
                app.dl_ui.qbt_modal.awaiting_connect = false;
            }
            QbtConnectionState::Connecting { .. } => {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
            }
        }
    }

    let is_connecting = matches!(conn_state, QbtConnectionState::Connecting { .. });
    let modal_w = theme::modal_width(ctx, 500.0);
    let label_w = (modal_w * 0.28).clamp(110.0, 145.0);
    let field_w = (modal_w - label_w - 14.0).max(170.0);

    let mut do_connect = false;
    let mut do_disconnect = false;
    let mut do_forget = false;

    let modal = egui::Modal::new(Id::unique("qbt_remote_server_modal"))
        .frame(theme::modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 10.0;

            if theme::modal_header(
                ui,
                Some((icon::GLOBE, BLUE)),
                "Remote qBittorrent Server Control",
                p,
            ) {
                app.dl_ui.qbt_modal.awaiting_connect = false;
                app.dl_ui.qbt_modal.open = false;
            }

            let (st_col, st_txt) = match &conn_state {
                QbtConnectionState::Connected {
                    endpoint,
                    app_version,
                    api_version,
                } => (
                    GREEN,
                    format!("Connected: qBittorrent {app_version} (API {api_version}) @ {endpoint}"),
                ),
                QbtConnectionState::Connecting { endpoint } => {
                    (WARN, format!("Connecting over HTTP/HTTPS to {endpoint}…"))
                }
                QbtConnectionState::Error { endpoint, message } => {
                    (BAD, format!("{endpoint}: {message}"))
                }
                QbtConnectionState::Disconnected => (
                    p.text_weak,
                    "Enter your qBittorrent WebUI address (HTTP or HTTPS) and credentials below."
                        .to_owned(),
                ),
            };

            egui::Frame::new()
                .fill(p.faint_bg)
                .stroke(Stroke::new(1.0_f32, p.border_surf))
                .corner_radius(theme::CONTROL_RADIUS)
                .inner_margin(Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        if is_connecting {
                            ui.spinner();
                        }
                        ui.label(RichText::new(st_txt).size(11.8).color(st_col));
                    });
                    if let QbtConnectionState::Error { message, .. } = &conn_state {
                        let m_low = message.to_ascii_lowercase();
                        if !app.dl_ui.qbt_modal.accept_invalid_certs
                            && (m_low.contains("tls") || m_low.contains("certificate"))
                        {
                            ui.add_space(3.0);
                            ui.label(
                                RichText::new(
                                    "Tip: If your server uses a self-signed certificate, enable 'Allow self-signed HTTPS certificates' below.",
                                )
                                .size(11.2)
                                .color(WARN),
                            );
                        }
                    }
                });

            egui::Grid::new("qbt_server_form_grid")
                .num_columns(2)
                .spacing([10.0, 9.0])
                .min_col_width(label_w)
                .show(ui, |ui| {
                    ui.label(RichText::new("WebUI URL").size(12.2).color(p.text_secondary));
                    let url_resp = ui.add_sized(
                        [field_w, 28.0],
                        egui::TextEdit::singleline(&mut app.dl_ui.qbt_modal.base_url)
                            .hint_text("https://qbittorrent.example.com or http://192.168.1.50:8080"),
                    );
                    if url_resp.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                        && !is_connecting
                    {
                        do_connect = true;
                    }
                    ui.end_row();

                    ui.label(RichText::new("Username").size(12.2).color(p.text_secondary));
                    let user_resp = ui.add_sized(
                        [field_w, 28.0],
                        egui::TextEdit::singleline(&mut app.dl_ui.qbt_modal.username)
                            .hint_text("admin"),
                    );
                    if user_resp.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                        && !is_connecting
                    {
                        do_connect = true;
                    }
                    ui.end_row();

                    ui.label(RichText::new("Password").size(12.2).color(p.text_secondary));
                    ui.horizontal(|ui| {
                        let show_w = 56.0;
                        let pw_resp = ui.add_sized(
                            [(field_w - show_w - 6.0).max(100.0), 28.0],
                            egui::TextEdit::singleline(&mut app.dl_ui.qbt_modal.password)
                                .password(!app.dl_ui.qbt_modal.show_password)
                                .hint_text("WebUI password"),
                        );
                        if pw_resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && !is_connecting
                        {
                            do_connect = true;
                        }
                        let toggle_lbl = if app.dl_ui.qbt_modal.show_password {
                            "Hide"
                        } else {
                            "Show"
                        };
                        if ui
                            .add_sized([show_w, 28.0], egui::Button::new(toggle_lbl))
                            .clicked()
                        {
                            app.dl_ui.qbt_modal.show_password =
                                !app.dl_ui.qbt_modal.show_password;
                        }
                    });
                    ui.end_row();
                });

            ui.checkbox(
                &mut app.dl_ui.qbt_modal.accept_invalid_certs,
                "Allow self-signed HTTPS certificates (common on LAN / NAS WebUIs)",
            );
            ui.checkbox(
                &mut app.dl_ui.qbt_modal.remember_credentials,
                "Remember server credentials (encrypted locally with Windows DPAPI)",
            );

            if let Some(ref err) = app.dl_ui.qbt_modal.error {
                ui.label(RichText::new(err).size(11.8).color(BAD));
            }

            ui.separator();
            ui.horizontal(|ui| {
                if conn_state.is_connected() && ui.button("Disconnect").clicked() {
                    do_disconnect = true;
                }
                if ui.button("Forget Saved").clicked() {
                    do_forget = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let btn_lbl = if is_connecting {
                        "Connecting…"
                    } else {
                        "Connect & Switch to Remote"
                    };
                    if theme::primary_button(ui, !is_connecting, Some(icon::GLOBE), btn_lbl)
                        .clicked()
                    {
                        do_connect = true;
                    }
                    if ui.button("Cancel").clicked() {
                        app.dl_ui.qbt_modal.awaiting_connect = false;
                        app.dl_ui.qbt_modal.open = false;
                    }
                });
            });
        });

    if modal.should_close() && !is_connecting {
        app.dl_ui.qbt_modal.awaiting_connect = false;
        app.dl_ui.qbt_modal.open = false;
    }

    if do_connect {
        match app.dl_ui.qbt_modal.to_config() {
            Ok(cfg) => {
                app.dl_ui.qbt_modal.error = None;
                app.dl_ui.qbt_modal.base_url = cfg.base_url.clone();
                app.dl_ui.qbt_modal.awaiting_connect = true;
                app.prefs.dl_mode = DownloaderMode::RemoteQbittorrent;
                app.prefs.save();
                app.dl.connect_remote_qbittorrent(cfg);
                ctx.request_repaint_after(std::time::Duration::from_millis(60));
            }
            Err(e) => {
                app.dl_ui.qbt_modal.error = Some(e);
            }
        }
    } else if do_disconnect {
        app.dl_ui.qbt_modal.awaiting_connect = false;
        app.dl.disconnect_remote_qbittorrent(false);
    } else if do_forget {
        app.dl_ui.qbt_modal.awaiting_connect = false;
        app.dl.disconnect_remote_qbittorrent(true);
        app.dl_ui.qbt_modal.password.clear();
        app.dl_ui.qbt_modal.remember_credentials = false;
        app.show_toast("Cleared saved qBittorrent server profile");
    }
}

// 1. Pre-Torrent VPN Safety Advisory Modal
fn render_vpn_advisory_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let Some(mut adv) = app.dl_ui.vpn_advisory.clone() else {
        return;
    };
    let vpn = app.dl.current_vpn_status();
    let modal_w = theme::modal_width(ctx, 510.0);
    let mut close_modal = false;
    let mut choice: Option<u8> = None; // 1 = Queue & Wait VPN, 2 = Re-Check, 3 = Override Without VPN

    let modal = egui::Modal::new(Id::unique("vpn_safety_advisory_modal"))
        .frame(theme::modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 10.0;

            let warn_col = if vpn.state == VpnProtectionState::SplitTunnel {
                WARN
            } else {
                BAD
            };
            if theme::modal_header(
                ui,
                Some((icon::WARNING, warn_col)),
                "VPN Protection Advisory — BitTorrent Swarm",
                p,
            ) {
                close_modal = true;
            }

            egui::Frame::new()
                .fill(warn_col.gamma_multiply(0.12))
                .stroke(Stroke::new(1.0_f32, warn_col.gamma_multiply(0.55)))
                .corner_radius(theme::CONTROL_RADIUS)
                .inner_margin(Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!("Status: {}", vpn.state.label()))
                            .size(13.0)
                            .strong()
                            .color(warn_col),
                    );
                    ui.add_space(3.0);
                    ui.label(RichText::new(&vpn.detail).size(12.2).color(p.text_primary));
                });

            ui.label(
                RichText::new(format!(
                    "You are about to connect to BitTorrent peers for '{}'. We recommend connecting to a full-tunnel VPN before starting so swarm peers and trackers cannot log your real IP address.",
                    adv.title
                ))
                .size(12.2)
                .color(p.text_secondary),
            );

            ui.checkbox(
                &mut adv.enable_killswitch,
                "Enable VPN Kill-Switch (automatically pause torrents if VPN disconnects)",
            );

            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if theme::primary_button(ui, true, Some(icon::LOCK), "Queue & Wait for VPN")
                    .on_hover_text(
                        "Queues this torrent safely with zero network traffic and starts automatically as soon as your VPN connects",
                    )
                    .clicked()
                {
                    choice = Some(1);
                }

                if ui.button("Re-Check VPN Now").clicked() {
                    choice = Some(2);
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if theme::danger_button(ui, true, None, "Download Without VPN", p).clicked() {
                        choice = Some(3);
                    }
                });
            });
        });

    if modal.should_close() {
        close_modal = true;
    }

    if let Some(ch) = choice {
        app.prefs.dl_vpn_killswitch = adv.enable_killswitch;
        app.dl
            .set_vpn_killswitch(adv.enable_killswitch, app.prefs.dl_bound_vpn_adapter.clone());
        app.prefs.save();

        match ch {
            1 => {
                // Queue waiting for VPN
                match adv.action {
                    PendingVpnAction::LaunchNew {
                        mut opts,
                        down_kib,
                        up_kib,
                        post_action,
                    } => {
                        opts.wait_for_vpn = true;
                        let id = app.dl.enqueue_torrent(*opts, down_kib, up_kib, post_action);
                        app.dl_ui.focused_id = Some(id);
                        app.dl_ui.torrent_modal.open = false;
                        app.show_toast("Queued torrent — will auto-start as soon as VPN connects");
                    }
                    PendingVpnAction::ResumeExisting(_) => {
                        app.show_toast("Connect your VPN client — torrent will auto-start within 2s");
                    }
                }
                close_modal = true;
            }
            2 => {
                let fresh = app.dl.refresh_vpn_now();
                if fresh.is_protected() {
                    match adv.action {
                        PendingVpnAction::LaunchNew {
                            mut opts,
                            down_kib,
                            up_kib,
                            post_action,
                        } => {
                            opts.wait_for_vpn = false;
                            let id = app.dl.enqueue_torrent(*opts, down_kib, up_kib, post_action);
                            app.dl_ui.focused_id = Some(id);
                            app.dl_ui.torrent_modal.open = false;
                        }
                        PendingVpnAction::ResumeExisting(id) => {
                            app.dl.resume_task(id);
                        }
                    }
                    app.show_toast(format!("VPN verified ({}) — starting torrent!", fresh.toolbar_badge()));
                    close_modal = true;
                } else {
                    app.dl_ui.vpn_advisory = Some(adv);
                    app.show_toast("Still no active full-tunnel VPN route detected");
                }
            }
            3 => {
                // Explicit user override without VPN (disable killswitch if overriding without VPN!)
                if adv.enable_killswitch {
                    app.prefs.dl_vpn_killswitch = false;
                    app.dl.set_vpn_killswitch(false, None);
                    app.prefs.save();
                }
                match adv.action {
                    PendingVpnAction::LaunchNew {
                        mut opts,
                        down_kib,
                        up_kib,
                        post_action,
                    } => {
                        opts.wait_for_vpn = false;
                        let id = app.dl.enqueue_torrent(*opts, down_kib, up_kib, post_action);
                        app.dl_ui.focused_id = Some(id);
                        app.dl_ui.torrent_modal.open = false;
                    }
                    PendingVpnAction::ResumeExisting(id) => {
                        app.dl.resume_task(id);
                    }
                }
                close_modal = true;
            }
            _ => {}
        }
    } else if !close_modal {
        app.dl_ui.vpn_advisory = Some(adv);
    }

    if close_modal {
        app.dl_ui.vpn_advisory = None;
    }
}

// 2. Smart Link Grabber & Multi-Chunk HTTP Downloader Modal
fn render_link_grabber_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let modal_w = theme::modal_width(ctx, 640.0);
    let mut start_downloads = false;
    let mut trigger_parse_text = false;
    let mut trigger_scrape_page = false;

    let is_remote = app.dl.mode().is_remote();
    let modal_title = if is_remote {
        "Send Magnet / Torrent URLs to Remote qBittorrent"
    } else {
        "Multi-Threaded Web Downloader & Link Parser"
    };

    let modal = egui::Modal::new(Id::unique("dl_link_grabber_modal"))
        .frame(theme::modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 9.0;

            if theme::modal_header(
                ui,
                Some((icon::DOWNLOADS, if is_remote { BLUE } else { ACCENT })),
                modal_title,
                p,
            ) {
                app.dl_ui.link_modal.open = false;
            }

            egui::ScrollArea::vertical()
                .id_salt("link_grabber_body_scroll")
                .max_height(theme::modal_max_body_height(ctx, 165.0))
                .show(ui, |ui| {
                    ui.set_width(modal_w);
                    ui.spacing_mut().item_spacing.y = 8.0;

                    ui.label(
                        RichText::new(
                            "Paste direct download URL(s), multi-line links, magnet:? URIs, or a webpage URL to scrape for downloadable files:",
                        )
                        .size(11.8)
                        .color(p.text_secondary),
                    );

                    let resp = ui.add_sized(
                        [modal_w, 72.0],
                        egui::TextEdit::multiline(&mut app.dl_ui.link_modal.raw_text)
                            .hint_text("https://example.com/archive.7z\nhttps://releases.example.org/image.iso"),
                    );
                    if resp.changed() && !app.dl_ui.link_modal.probing {
                        app.dl_ui.link_modal.candidates =
                            parse_links_from_text(&app.dl_ui.link_modal.raw_text, None);
                    }

                    ui.horizontal_wrapped(|ui| {
                        let has_txt = !app.dl_ui.link_modal.raw_text.trim().is_empty();
                        if ui
                            .add_enabled(
                                has_txt && !app.dl_ui.link_modal.probing,
                                egui::Button::new("Probe Sizes & Range Support"),
                            )
                            .clicked()
                        {
                            trigger_parse_text = true;
                        }
                        if ui
                            .add_enabled(
                                has_txt && !app.dl_ui.link_modal.probing,
                                egui::Button::new("Scrape Webpage for Links"),
                            )
                            .on_hover_text("Downloads the HTML page and extracts all downloadable files & magnets")
                            .clicked()
                        {
                            trigger_scrape_page = true;
                        }
                        if app.dl_ui.link_modal.probing {
                            ui.spinner();
                            ui.label(RichText::new("Probing servers…").size(11.5).color(ACCENT));
                        }
                    });

                    if let Some(ref err) = app.dl_ui.link_modal.error {
                        ui.label(RichText::new(err).size(11.8).color(BAD));
                    }

                    // Parsed Links Preview Table (when >= 1 link parsed)
                    if !app.dl_ui.link_modal.candidates.is_empty() {
                        ui.horizontal_wrapped(|ui| {
                            for cat in [
                                LinkCategory::All,
                                LinkCategory::Archive,
                                LinkCategory::DiskOrVault,
                                LinkCategory::Installer,
                                LinkCategory::Media,
                                LinkCategory::Torrent,
                            ] {
                                if theme::segmented_option(
                                    ui,
                                    app.dl_ui.link_modal.category_filter == cat,
                                    cat.label(),
                                    p,
                                )
                                .clicked()
                                {
                                    app.dl_ui.link_modal.category_filter = cat;
                                }
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let cur_cat = app.dl_ui.link_modal.category_filter;
                                if ui.small_button("None").clicked() {
                                    for c in &mut app.dl_ui.link_modal.candidates {
                                        if cur_cat == LinkCategory::All || c.category == cur_cat {
                                            c.selected = false;
                                        }
                                    }
                                }
                                if ui.small_button("All").clicked() {
                                    for c in &mut app.dl_ui.link_modal.candidates {
                                        if cur_cat == LinkCategory::All || c.category == cur_cat {
                                            c.selected = true;
                                        }
                                    }
                                }
                            });
                        });

                        let cat_filter = app.dl_ui.link_modal.category_filter;
                        let indices: Vec<usize> = app
                            .dl_ui
                            .link_modal
                            .candidates
                            .iter()
                            .enumerate()
                            .filter(|(_, c)| cat_filter == LinkCategory::All || c.category == cat_filter)
                            .map(|(i, _)| i)
                            .collect();

                        egui::Frame::new()
                            .fill(p.faint_bg)
                            .stroke(Stroke::new(1.0_f32, p.border_surf))
                            .corner_radius(theme::CONTROL_RADIUS)
                            .inner_margin(Margin::same(6))
                            .show(ui, |ui| {
                                ui.set_width(modal_w - 14.0);
                                egui::ScrollArea::vertical()
                                    .id_salt("parsed_candidates_scroll")
                                    .max_height(150.0)
                                    .show(ui, |ui| {
                                        for idx in indices {
                                            let cand = &mut app.dl_ui.link_modal.candidates[idx];
                                            ui.horizontal(|ui| {
                                                ui.checkbox(&mut cand.selected, "");
                                                let badge = match cand.kind {
                                                    ParsedLinkKind::Magnet | ParsedLinkKind::TorrentUrl => {
                                                        ("BT", BLUE)
                                                    }
                                                    ParsedLinkKind::DirectHttp if cand.supports_ranges => {
                                                        ("⚡ CHUNKED", GREEN)
                                                    }
                                                    ParsedLinkKind::DirectHttp if cand.probed => {
                                                        ("1-STREAM", WARN)
                                                    }
                                                    ParsedLinkKind::DirectHttp => ("HTTP", p.text_weak),
                                                };
                                                ui.label(
                                                    RichText::new(badge.0)
                                                        .size(10.5)
                                                        .strong()
                                                        .color(badge.1),
                                                );
                                                let sz_lbl = cand
                                                    .size_bytes
                                                    .map(format_bytes)
                                                    .unwrap_or_else(|| "—".into());
                                                ui.label(
                                                    RichText::new(format!("({sz_lbl})"))
                                                        .size(11.3)
                                                        .color(p.text_weak),
                                                );
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(&cand.filename)
                                                            .size(12.0)
                                                            .color(p.text_primary),
                                                    )
                                                    .truncate(),
                                                )
                                                .on_hover_text(&cand.url);
                                            });
                                        }
                                    });
                            });
                    }

                    // Destination & Acceleration Options
                    let label_w = (modal_w * 0.24).clamp(105.0, 140.0);
                    let field_w = (modal_w - label_w - 14.0).max(180.0);

                    if is_remote {
                        let conn = app.dl.qbt.connection_state();
                        egui::Frame::new()
                            .fill(BLUE.gamma_multiply(0.10))
                            .stroke(Stroke::new(1.0_f32, BLUE.gamma_multiply(0.45)))
                            .corner_radius(theme::CONTROL_RADIUS)
                            .inner_margin(Margin::symmetric(10, 7))
                            .show(ui, |ui| {
                                ui.set_width(modal_w - 22.0);
                                ui.label(
                                    RichText::new(format!(
                                        "🌐 Destination: {} (uses the remote server's configured download directory)",
                                        conn.badge_text()
                                    ))
                                    .size(11.6)
                                    .color(BLUE),
                                );
                            });
                    }

                    egui::Grid::new("link_modal_opts_grid")
                        .num_columns(2)
                        .spacing([10.0, 8.0])
                        .min_col_width(label_w)
                        .show(ui, |ui| {
                            if !is_remote {
                                ui.label(RichText::new("Save Folder").size(12.2).color(p.text_secondary));
                                ui.horizontal(|ui| {
                                    let browse_w = 72.0;
                                    ui.add_sized(
                                        [(field_w - browse_w - 8.0).max(100.0), 26.0],
                                        egui::TextEdit::singleline(&mut app.dl_ui.link_modal.dest_dir),
                                    );
                                    if ui
                                        .add_sized([browse_w, 26.0], egui::Button::new("Browse…"))
                                        .clicked()
                                        && let Some(d) = rfd::FileDialog::new().pick_folder()
                                    {
                                        app.dl_ui.link_modal.dest_dir = d.display().to_string();
                                    }
                                });
                                ui.end_row();

                                ui.label(
                                    RichText::new("Parallel Chunks")
                                        .size(12.2)
                                        .color(p.text_secondary),
                                );
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::Slider::new(
                                            &mut app.dl_ui.link_modal.chunks_per_file,
                                            1..=MAX_HTTP_CHUNKS,
                                        )
                                        .suffix(" chunks"),
                                    );
                                    ui.label(
                                        RichText::new("(Dynamic work-stealing enabled)")
                                            .size(11.2)
                                            .color(p.text_weak),
                                    );
                                });
                                ui.end_row();
                            }

                            ui.label(
                                RichText::new("Speed Limit")
                                    .size(12.2)
                                    .color(p.text_secondary),
                            );
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [110.0, 26.0],
                                    egui::TextEdit::singleline(
                                        &mut app.dl_ui.link_modal.limit_kib_input,
                                    )
                                    .hint_text("0 = Unlimited"),
                                );
                                ui.label(RichText::new("KiB/s per task").size(11.5).color(p.text_weak));
                            });
                            ui.end_row();

                            if !is_remote {
                                if app.dl_ui.link_modal.candidates.len() <= 1 {
                                    ui.label(
                                        RichText::new("SHA-256 (Optional)")
                                            .size(12.2)
                                            .color(p.text_secondary),
                                    );
                                    ui.add_sized(
                                        [field_w, 26.0],
                                        egui::TextEdit::singleline(
                                            &mut app.dl_ui.link_modal.expected_sha256,
                                        )
                                        .hint_text("Optional 64-char hex SHA-256 to verify after download"),
                                    );
                                    ui.end_row();
                                }

                                ui.label(
                                    RichText::new("When Finished")
                                        .size(12.2)
                                        .color(p.text_secondary),
                                );
                                egui::ComboBox::from_id_salt("link_post_action_combo")
                                    .width(220.0)
                                    .selected_text(app.dl_ui.link_modal.post_action.label())
                                    .show_ui(ui, |ui| {
                                        for act in [
                                            PostDownloadAction::None,
                                            PostDownloadAction::OpenInExplorer,
                                            PostDownloadAction::AutoExtract,
                                        ] {
                                            ui.selectable_value(
                                                &mut app.dl_ui.link_modal.post_action,
                                                act,
                                                act.label(),
                                            );
                                        }
                                    });
                                ui.end_row();
                            }
                        });
                });

            ui.separator();
            ui.horizontal(|ui| {
                let sel_count = app
                    .dl_ui
                    .link_modal
                    .candidates
                    .iter()
                    .filter(|c| c.selected)
                    .count();
                ui.label(
                    RichText::new(format!("{sel_count} link(s) selected"))
                        .size(11.8)
                        .color(p.text_weak),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let btn_txt = if sel_count > 1 {
                        format!("Download {sel_count} Files")
                    } else {
                        "Start Download".to_owned()
                    };
                    if theme::primary_button(ui, sel_count > 0, Some(icon::DOWNLOADS), &btn_txt)
                        .clicked()
                    {
                        start_downloads = true;
                    }
                    if ui.button("Cancel").clicked() {
                        app.dl_ui.link_modal.open = false;
                    }
                });
            });
        });

    if modal.should_close() {
        app.dl_ui.link_modal.open = false;
    }

    if trigger_parse_text {
        app.dl_ui.link_modal.probing = true;
        app.dl_ui.link_modal.error = None;
        app.dl_ui.link_modal.probe_rx = Some(
            app.dl
                .spawn_parse_and_probe(app.dl_ui.link_modal.raw_text.clone(), false),
        );
    } else if trigger_scrape_page {
        let first_line = app
            .dl_ui
            .link_modal
            .raw_text
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim()
            .to_owned();
        app.dl_ui.link_modal.probing = true;
        app.dl_ui.link_modal.error = None;
        app.dl_ui.link_modal.probe_rx = Some(app.dl.spawn_parse_and_probe(first_line, true));
    }

    if start_downloads {
        app.submit_link_grabber_downloads();
    }
}

// 3. Add Torrent / Magnet Modal
fn render_add_torrent_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let is_remote = app.dl.mode().is_remote();
    let modal_w = theme::modal_width(ctx, 620.0);
    let vpn = app.dl.current_vpn_status();
    let mut submit_torrent = false;

    let modal = egui::Modal::new(Id::unique("dl_add_torrent_modal"))
        .frame(theme::modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 9.0;

            if theme::modal_header(
                ui,
                Some((icon::DOWNLOADS, BLUE)),
                if is_remote {
                    "Send Torrent / Magnet to Remote qBittorrent Server"
                } else {
                    "Add BitTorrent (.torrent or Magnet Link)"
                },
                p,
            ) {
                app.dl_ui.torrent_modal.open = false;
            }

            if is_remote {
                let conn = app.dl.qbt.connection_state();
                egui::Frame::new()
                    .fill(BLUE.gamma_multiply(0.12))
                    .stroke(Stroke::new(1.0_f32, BLUE.gamma_multiply(0.5)))
                    .corner_radius(theme::CONTROL_RADIUS)
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(format!("🌐 Target: {}", conn.badge_text()))
                                .size(12.0)
                                .strong()
                                .color(BLUE),
                        );
                    });
            } else {
                // Live VPN Status Banner inside Local Add Torrent modal
                let (v_col, v_icon) = match vpn.state {
                    VpnProtectionState::Protected => (GREEN, "🛡"),
                    VpnProtectionState::SplitTunnel => (WARN, "⚠"),
                    VpnProtectionState::Unprotected => (BAD, "⚠"),
                };
                egui::Frame::new()
                    .fill(v_col.gamma_multiply(0.12))
                    .stroke(Stroke::new(1.0_f32, v_col.gamma_multiply(0.5)))
                    .corner_radius(theme::CONTROL_RADIUS)
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("{v_icon} {}", vpn.toolbar_badge()))
                                    .size(12.0)
                                    .strong()
                                    .color(v_col),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&vpn.detail).size(11.4).color(p.text_secondary),
                                )
                                .truncate(),
                            );
                        });
                    });
            }

            egui::ScrollArea::vertical()
                .id_salt("add_torrent_modal_scroll")
                .max_height(theme::modal_max_body_height(ctx, 195.0))
                .show(ui, |ui| {
                    ui.set_width(modal_w);
                    ui.spacing_mut().item_spacing.y = 9.0;

                    ui.horizontal(|ui| {
                        let browse_w = 115.0;
                        let resp = ui.add_sized(
                            [(modal_w - browse_w - 8.0).max(150.0), 28.0],
                            egui::TextEdit::singleline(
                                &mut app.dl_ui.torrent_modal.magnet_or_path_input,
                            )
                            .hint_text("Paste magnet:?xt=urn:btih:... or path to .torrent file"),
                        );
                        if resp.changed() {
                            app.dl_ui.torrent_modal.parse_input_string();
                        }
                        if ui
                            .add_sized([browse_w, 28.0], egui::Button::new("Open .torrent…"))
                            .clicked()
                            && let Some(picked) = rfd::FileDialog::new()
                                .add_filter("BitTorrent File", &["torrent"])
                                .pick_file()
                        {
                            app.dl_ui.torrent_modal.load_torrent_file(&picked);
                        }
                    });

                    if let Some(ref err) = app.dl_ui.torrent_modal.error {
                        ui.label(RichText::new(err).size(11.8).color(BAD));
                    }

                    // Preview loaded `.torrent` file tree OR Magnet info
                    if let Some(ref meta) = app.dl_ui.torrent_modal.loaded_metainfo {
                        let info = &meta.info;
                        egui::Frame::new()
                            .fill(p.faint_bg)
                            .stroke(Stroke::new(1.0_f32, p.border_surf))
                            .corner_radius(theme::CONTROL_RADIUS)
                            .inner_margin(Margin::same(8))
                            .show(ui, |ui| {
                                ui.set_width(modal_w - 18.0);
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&info.name)
                                            .size(12.6)
                                            .strong()
                                            .color(p.text_primary),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "· {} · {} pieces ({} each)",
                                            format_bytes(info.total_length),
                                            info.num_pieces(),
                                            format_bytes(info.piece_length)
                                        ))
                                        .size(11.5)
                                        .color(p.text_weak),
                                    );
                                });
                                ui.add_space(4.0);
                                egui::ScrollArea::vertical()
                                    .id_salt("torrent_modal_files_scroll")
                                    .max_height(135.0)
                                    .show(ui, |ui| {
                                        for f in &info.files {
                                            if f.is_padding {
                                                continue;
                                            }
                                            let prio = app
                                                .dl_ui
                                                .torrent_modal
                                                .file_priorities
                                                .get_mut(f.index);
                                            if let Some(p_slot) = prio {
                                                ui.horizontal(|ui| {
                                                    let mut chk = p_slot.is_wanted();
                                                    if ui.checkbox(&mut chk, "").changed() {
                                                        *p_slot = if chk {
                                                            FilePriority::Normal
                                                        } else {
                                                            FilePriority::Skip
                                                        };
                                                    }
                                                    ui.label(
                                                        RichText::new(format!(
                                                            "({})",
                                                            format_bytes(f.length)
                                                        ))
                                                        .size(11.2)
                                                        .color(p.text_weak),
                                                    );
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(&f.display_path)
                                                                .size(11.8)
                                                                .color(p.text_primary),
                                                        )
                                                        .truncate(),
                                                    );
                                                });
                                            }
                                        }
                                    });
                            });
                    } else if let Some(ref mag) = app.dl_ui.torrent_modal.parsed_magnet {
                        egui::Frame::new()
                            .fill(p.faint_bg)
                            .stroke(Stroke::new(1.0_f32, p.border_surf))
                            .corner_radius(theme::CONTROL_RADIUS)
                            .inner_margin(Margin::same(8))
                            .show(ui, |ui| {
                                ui.set_width(modal_w - 18.0);
                                ui.label(
                                    RichText::new(format!(
                                        "Magnet: {}",
                                        mag.display_name.as_deref().unwrap_or("(Metadata resolves via DHT / BEP-9)")
                                    ))
                                    .size(12.4)
                                    .strong()
                                    .color(p.text_primary),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "Info-Hash: {} · {} tracker(s) + Mainline DHT",
                                        mag.info_hash.to_hex(),
                                        mag.trackers.len()
                                    ))
                                    .size(11.4)
                                    .color(p.text_weak),
                                );
                            });
                    }

                    let label_w = (modal_w * 0.24).clamp(105.0, 140.0);
                    let field_w = (modal_w - label_w - 14.0).max(180.0);

                    egui::Grid::new("torrent_modal_opts_grid")
                        .num_columns(2)
                        .spacing([10.0, 8.0])
                        .min_col_width(label_w)
                        .show(ui, |ui| {
                            if !is_remote {
                                ui.label(RichText::new("Save Folder").size(12.2).color(p.text_secondary));
                                ui.horizontal(|ui| {
                                    let bw = 72.0;
                                    ui.add_sized(
                                        [(field_w - bw - 8.0).max(100.0), 26.0],
                                        egui::TextEdit::singleline(&mut app.dl_ui.torrent_modal.save_dir),
                                    );
                                    if ui
                                        .add_sized([bw, 26.0], egui::Button::new("Browse…"))
                                        .clicked()
                                        && let Some(d) = rfd::FileDialog::new().pick_folder()
                                    {
                                        app.dl_ui.torrent_modal.save_dir = d.display().to_string();
                                    }
                                });
                                ui.end_row();
                            }

                            ui.label(
                                RichText::new("Speed Limits")
                                    .size(12.2)
                                    .color(p.text_secondary),
                            );
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("⬇").size(11.8).color(ACCENT));
                                ui.add_sized(
                                    [86.0, 26.0],
                                    egui::TextEdit::singleline(
                                        &mut app.dl_ui.torrent_modal.down_limit_kib,
                                    )
                                    .hint_text("∞ KiB/s"),
                                );
                                ui.add_space(6.0);
                                ui.label(RichText::new("⬆").size(11.8).color(BLUE));
                                ui.add_sized(
                                    [86.0, 26.0],
                                    egui::TextEdit::singleline(
                                        &mut app.dl_ui.torrent_modal.up_limit_kib,
                                    )
                                    .hint_text("∞ KiB/s"),
                                );
                                ui.label(RichText::new("KiB/s").size(11.4).color(p.text_weak));
                            });
                            ui.end_row();

                            ui.label(
                                RichText::new("Seed Ratio Cap")
                                    .size(12.2)
                                    .color(p.text_secondary),
                            );
                            egui::ComboBox::from_id_salt("torrent_seed_ratio_combo")
                                .width(220.0)
                                .selected_text(match app.dl_ui.torrent_modal.seed_ratio_choice {
                                    1 => "0.0 (Stop Seeding on Finish)",
                                    2 => "2.0 Share Ratio",
                                    3 => "Unlimited Seeding",
                                    _ => "1.0 Share Ratio (Default)",
                                })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut app.dl_ui.torrent_modal.seed_ratio_choice,
                                        0,
                                        "1.0 Share Ratio (Default)",
                                    );
                                    ui.selectable_value(
                                        &mut app.dl_ui.torrent_modal.seed_ratio_choice,
                                        1,
                                        "0.0 (Stop Seeding on Finish)",
                                    );
                                    ui.selectable_value(
                                        &mut app.dl_ui.torrent_modal.seed_ratio_choice,
                                        2,
                                        "2.0 Share Ratio",
                                    );
                                    ui.selectable_value(
                                        &mut app.dl_ui.torrent_modal.seed_ratio_choice,
                                        3,
                                        "Unlimited Seeding",
                                    );
                                });
                            ui.end_row();

                            ui.label(RichText::new("Options").size(12.2).color(p.text_secondary));
                            ui.horizontal_wrapped(|ui| {
                                ui.checkbox(
                                    &mut app.dl_ui.torrent_modal.sequential,
                                    "Sequential Download",
                                );
                                ui.checkbox(
                                    &mut app.dl_ui.torrent_modal.start_paused,
                                    "Add Paused",
                                );
                            });
                            ui.end_row();

                            if !is_remote {
                                ui.label(
                                    RichText::new("When Finished")
                                        .size(12.2)
                                        .color(p.text_secondary),
                                );
                                egui::ComboBox::from_id_salt("torrent_post_action_combo")
                                    .width(220.0)
                                    .selected_text(app.dl_ui.torrent_modal.post_action.label())
                                    .show_ui(ui, |ui| {
                                        for act in [
                                            PostDownloadAction::None,
                                            PostDownloadAction::OpenInExplorer,
                                            PostDownloadAction::AutoExtract,
                                        ] {
                                            ui.selectable_value(
                                                &mut app.dl_ui.torrent_modal.post_action,
                                                act,
                                                act.label(),
                                            );
                                        }
                                    });
                                ui.end_row();
                            }
                        });
                });

            let ready = app.dl_ui.torrent_modal.loaded_metainfo.is_some()
                || app.dl_ui.torrent_modal.parsed_magnet.is_some();

            ui.separator();
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if theme::primary_button(ui, ready, Some(icon::DOWNLOADS), "Add Torrent")
                        .clicked()
                    {
                        submit_torrent = true;
                    }
                    if ui.button("Cancel").clicked() {
                        app.dl_ui.torrent_modal.open = false;
                    }
                });
            });
        });

    if modal.should_close() {
        app.dl_ui.torrent_modal.open = false;
    }

    if submit_torrent {
        app.submit_add_torrent_modal();
    }
}

// 4. BitTorrent Network, Speed, Port Control & VPN Guard Settings Modal
fn render_bt_network_settings_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let modal_w = theme::modal_width(ctx, 540.0);
    let snap = app.dl.snapshot();
    let mut apply_and_close = false;

    let modal = egui::Modal::new(Id::unique("bt_network_settings_modal"))
        .frame(theme::modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 10.0;

            if theme::modal_header(
                ui,
                Some((icon::SETTINGS, ACCENT)),
                "Download, BitTorrent & VPN Guard Settings",
                p,
            ) {
                app.dl_ui.net_settings_modal.open = false;
            }

            egui::ScrollArea::vertical()
                .id_salt("bt_net_settings_scroll")
                .max_height(theme::modal_max_body_height(ctx, 165.0))
                .show(ui, |ui| {
                    ui.set_width(modal_w);
                    ui.spacing_mut().item_spacing.y = 10.0;

                    // Section A: VPN Guard & Interface Binding
                    egui::Frame::new()
                        .fill(p.faint_bg)
                        .stroke(Stroke::new(1.0_f32, p.border_surf))
                        .corner_radius(theme::CONTROL_RADIUS)
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(modal_w - 22.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("VPN Routing & Kill-Switch")
                                        .size(12.8)
                                        .strong()
                                        .color(p.text_primary),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("Refresh").clicked() {
                                        app.dl.refresh_vpn_now();
                                    }
                                    let vcol = match snap.vpn_status.state {
                                        VpnProtectionState::Protected => GREEN,
                                        VpnProtectionState::SplitTunnel => WARN,
                                        VpnProtectionState::Unprotected => BAD,
                                    };
                                    ui.label(
                                        RichText::new(snap.vpn_status.toolbar_badge())
                                            .size(11.6)
                                            .strong()
                                            .color(vcol),
                                    );
                                });
                            });
                            ui.label(
                                RichText::new(&snap.vpn_status.detail)
                                    .size(11.5)
                                    .color(p.text_weak),
                            );
                            ui.add_space(4.0);
                            ui.checkbox(
                                &mut app.dl_ui.net_settings_modal.vpn_killswitch,
                                "VPN Kill-Switch (Auto-pause all torrents immediately if VPN disconnects)",
                            );

                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Bind Torrents to Adapter:")
                                        .size(12.0)
                                        .color(p.text_secondary),
                                );
                                let cur_lbl = if app
                                    .dl_ui
                                    .net_settings_modal
                                    .selected_vpn_adapter
                                    .is_empty()
                                {
                                    "Any Network Interface (Default)".to_owned()
                                } else {
                                    app.dl_ui.net_settings_modal.selected_vpn_adapter.clone()
                                };
                                egui::ComboBox::from_id_salt("vpn_bind_adapter_combo")
                                    .width(240.0)
                                    .selected_text(cur_lbl)
                                    .show_ui(ui, |ui| {
                                        ui.selectable_value(
                                            &mut app.dl_ui.net_settings_modal.selected_vpn_adapter,
                                            String::new(),
                                            "Any Network Interface (Default)",
                                        );
                                        for vif in &snap.vpn_status.vpn_interfaces {
                                            let status_tag = if vif.is_up { "Connected" } else { "Down" };
                                            let disp = format!("{} ({status_tag})", vif.friendly_name);
                                            ui.selectable_value(
                                                &mut app.dl_ui.net_settings_modal.selected_vpn_adapter,
                                                vif.friendly_name.clone(),
                                                disp,
                                            );
                                        }
                                    });
                            });
                        });

                    // Section B: Incoming Port Control & UPnP
                    egui::Frame::new()
                        .fill(p.faint_bg)
                        .stroke(Stroke::new(1.0_f32, p.border_surf))
                        .corner_radius(theme::CONTROL_RADIUS)
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(modal_w - 22.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("BitTorrent Port Control & Peer Discovery")
                                        .size(12.8)
                                        .strong()
                                        .color(p.text_primary),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(
                                            snap.port_status.badge_text(snap.listen_port),
                                        )
                                        .size(11.5)
                                        .color(BLUE),
                                    );
                                });
                            });
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Listening TCP/UDP Port:")
                                        .size(12.0)
                                        .color(p.text_secondary),
                                );
                                ui.add_sized(
                                    [84.0, 26.0],
                                    egui::TextEdit::singleline(
                                        &mut app.dl_ui.net_settings_modal.port_input,
                                    ),
                                );
                                if ui.button("Randomize").clicked() {
                                    let p_num = app.dl.randomize_listen_port();
                                    app.dl_ui.net_settings_modal.port_input = p_num.to_string();
                                }
                            });
                            ui.checkbox(
                                &mut app.dl_ui.net_settings_modal.upnp_enabled,
                                "Use UPnP / IGD port forwarding from my router",
                            );
                            ui.horizontal_wrapped(|ui| {
                                ui.checkbox(
                                    &mut app.dl_ui.net_settings_modal.dht_enabled,
                                    "Enable DHT (Trackerless Swarm)",
                                );
                                ui.checkbox(
                                    &mut app.dl_ui.net_settings_modal.pex_enabled,
                                    "Enable PEX",
                                );
                                ui.checkbox(
                                    &mut app.dl_ui.net_settings_modal.lsd_enabled,
                                    "Enable Local Peer Discovery",
                                );
                            });
                        });

                    // Section C: Custom Global Speed Throttling & Default HTTP Chunks
                    egui::Frame::new()
                        .fill(p.faint_bg)
                        .stroke(Stroke::new(1.0_f32, p.border_surf))
                        .corner_radius(theme::CONTROL_RADIUS)
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(modal_w - 22.0);
                            ui.label(
                                RichText::new("Speed Throttling & HTTP Multi-Chunk Defaults")
                                    .size(12.8)
                                    .strong()
                                    .color(p.text_primary),
                            );
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Global Download Limit:").size(12.0));
                                ui.add_sized(
                                    [88.0, 26.0],
                                    egui::TextEdit::singleline(
                                        &mut app.dl_ui.net_settings_modal.global_down_kib_input,
                                    ),
                                );
                                ui.label(RichText::new("KiB/s (0 = Unlimited)").size(11.4).color(p.text_weak));
                            });
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Global Upload Limit:     ").size(12.0));
                                ui.add_sized(
                                    [88.0, 26.0],
                                    egui::TextEdit::singleline(
                                        &mut app.dl_ui.net_settings_modal.global_up_kib_input,
                                    ),
                                );
                                ui.label(RichText::new("KiB/s (0 = Unlimited)").size(11.4).color(p.text_weak));
                            });
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Default HTTP Chunks:").size(12.0));
                                ui.add(
                                    egui::Slider::new(
                                        &mut app.dl_ui.net_settings_modal.default_http_chunks,
                                        1..=MAX_HTTP_CHUNKS,
                                    )
                                    .suffix(" chunks"),
                                );
                            });
                        });
                });

            ui.separator();
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if theme::primary_button(ui, true, Some(icon::CHECK), "Save & Apply")
                        .clicked()
                    {
                        apply_and_close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        app.dl_ui.net_settings_modal.open = false;
                    }
                });
            });
        });

    if modal.should_close() {
        app.dl_ui.net_settings_modal.open = false;
    }

    if apply_and_close {
        app.apply_bt_network_settings_modal();
    }
}

pub fn enqueue_http_from_candidate(
    app: &mut ZipCatApp,
    cand: &ParsedLinkCandidate,
    dest_dir: PathBuf,
    chunks: usize,
    limit_kib: u64,
    expected_sha256: Option<String>,
    post_action: PostDownloadAction,
) -> DownloadId {
    let mut cfg = HttpDownloadConfig::new(cand.url.clone(), dest_dir);
    cfg.max_chunks = chunks.clamp(1, MAX_HTTP_CHUNKS);
    if !cand.filename.is_empty() && cand.filename != "download.bin" {
        cfg.override_filename = Some(cand.filename.clone());
    }
    cfg.expected_sha256 = expected_sha256.filter(|s| !s.trim().is_empty());
    cfg.preserve_motw = app.prefs.preserve_motw;
    app.dl.enqueue_http_download(cfg, limit_kib, post_action)
}

fn format_eta(secs: u64) -> String {
    if secs == 0 {
        return "0s".into();
    }
    if secs >= 86_400 {
        format!("{}d {}h", secs / 86_400, (secs % 86_400) / 3600)
    } else if secs >= 3600 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}
