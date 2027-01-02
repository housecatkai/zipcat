//! `zipcat-dl` — Pure-Rust Multi-Threaded Chunked HTTP/HTTPS Downloader, Smart Link Parser,
//! and qBittorrent-Class BitTorrent + Mainline DHT Engine with Win32 VPN Guard.

pub mod bencode;
pub mod dht;
pub mod error;
pub mod http_chunk;
pub mod http_client;
pub mod link_parser;
pub mod manager;
pub mod metainfo;
pub mod peer_wire;
pub mod port_control;
pub mod qbittorrent;
pub mod swarm;
pub mod throttle;
pub mod tracker;

pub use dht::DhtService;
pub use error::{DlError, DlResult};
pub use http_chunk::{
    ChunkSegmentSnapshot, DEFAULT_HTTP_CHUNKS, HttpDownloadConfig, HttpLiveProgress,
    MAX_HTTP_CHUNKS, run_http_download,
};
pub use link_parser::{
    LinkCategory, ParsedLinkCandidate, ParsedLinkKind, parse_links_from_text, probe_links_parallel,
    scrape_webpage_links,
};
pub use manager::{
    CompletedActionEvent, DownloadEngineSettings, DownloadId, DownloadInspectorDetail,
    DownloadKind, DownloadManager, DownloadRowSnapshot, DownloadStatus, ManagerSnapshot,
    PostDownloadAction,
};
pub use metainfo::{
    FilePriority, InfoHash, MagnetUri, TorrentFileEntry, TorrentInfo, TorrentMetainfo,
};
pub use port_control::{DEFAULT_BT_LISTEN_PORT, PortController, PortListenStatus};
pub use qbittorrent::{
    DownloaderMode, QbtAddTorrentPayload, QbtConnectionState, QbtRemoteController, QbtServerConfig,
    clear_saved_qbt_profile, load_qbt_profile_dpapi, normalize_qbt_base_url,
    save_qbt_profile_dpapi,
};
pub use swarm::{
    PeerSnapshot, PieceVisualState, TorrentFileSnapshot, TorrentLaunchOptions, TorrentPhase,
    TorrentSession, TorrentSource,
};
pub use throttle::{HierarchicalThrottle, SpeedLimiter, SpeedMeter};
pub use tracker::TrackerStatusSnapshot;
