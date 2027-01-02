//! Application state, privacy-clean persistent preferences (zero file/archive/remote history),
//! multi-tab 7-Zip & Windows-Explorer-style Dual-Pane panes (`Local`, `Archive`, `Remote`, `RemoteArchive`),
//! encrypted DPAPI / Master-Passphrase credential vault, same-server instant Copy/Move,
//! and background multi-threaded job + network transfer dispatch.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zipcat_core::archive::{
    CreateOptions, ExtractOptions, add_paths_to_archive, collect_drag_descriptors,
    create_archive_with_progress, delete_entries, extract_archive_with_options, list_archive,
    num_threads, read_entry_preview, reencrypt_archive, test_archive_with_progress,
};
use zipcat_core::crypto::{EncryptOptions, FileHashes, Passphrase, hash_file};
use zipcat_core::fs_nav::{
    LocalItem, PinnedFolder, default_start_dir, format_bytes, list_drives, list_local_dir,
    read_local_preview, user_pinned_folders,
};
use zipcat_core::jobs::ProgressTracker;
use zipcat_core::updater::{
    UpdateEvent, launch_dedicated_updater, spawn_auto_update,
};
use zipcat_core::vfs::{ArchiveTree, VirtualItem, normalize_archive_path};
use zipcat_core::{ArchiveFormat, ArchiveSummary, CompressionLevel, OverwriteMode, ZipCatError};
use zipcat_net::{
    AuthConfig, CredentialVault, DEFAULT_CONCURRENT_TRANSFERS, HostKeyChallenge, NetError,
    NetManager, NetUiEvent, ProtocolKind, RemoteEntry, SecretText, SessionId, SiteProfile,
    TransferConflictPolicy, TransferRequest, join_remote_path, normalize_remote_path,
    parent_remote_path, parse_remote_uri,
};
use zipcat_dl::{
    DEFAULT_BT_LISTEN_PORT, DEFAULT_HTTP_CHUNKS, DownloadEngineSettings, DownloadManager,
    DownloaderMode, MagnetUri, ParsedLinkKind, PostDownloadAction, QbtAddTorrentPayload,
    TorrentLaunchOptions, TorrentSource, parse_links_from_text,
};
use zipcat_vc::{
    CreateContainerOptions, VcEntry, VcManager, VcMountId, VcMountOptions, VcMountSummary,
    create_veracrypt_container, is_veracrypt_extension,
};

use crate::downloads_ui::{
    DownloadsUiState, PendingVpnAction, PendingVpnTorrentLaunch, default_downloads_folder,
    enqueue_http_from_candidate,
};
use crate::theme::AppTheme;
use crate::vc_modals_ui::{VcMkdirModalState, VcModalState, VcModalTab};

const PREFS_SCHEMA_VERSION: u32 = 6;

/// User UI preferences persisted in `%LOCALAPPDATA%\ZipCat\preferences.json`.
///
/// Deliberately stores **zero** file paths, recent archives, remote hostnames, URLs, or download history.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UserPreferences {
    pub schema_version: u32,
    pub theme: AppTheme,
    pub default_threads: usize,
    pub concurrent_transfers: usize,
    pub transfer_conflict_policy: TransferConflictPolicy,
    pub transfer_drawer_expanded: bool,
    pub show_transfer_drawer: bool,
    pub preserve_motw: bool,
    pub sidebar_collapsed: bool,
    pub show_inspector: bool,
    pub dual_pane: bool,
    pub dismissed_default_app_prompt: bool,
    pub close_to_tray: bool,
    pub dl_mode: DownloaderMode,
    pub dl_http_chunks: usize,
    pub dl_global_down_kib: u64,
    pub dl_global_up_kib: u64,
    pub dl_listen_port: u16,
    pub dl_upnp: bool,
    pub dl_dht: bool,
    pub dl_pex: bool,
    pub dl_lsd: bool,
    pub dl_vpn_killswitch: bool,
    pub dl_bound_vpn_adapter: Option<String>,
}

impl Default for UserPreferences {
    fn default() -> Self {
        Self {
            schema_version: PREFS_SCHEMA_VERSION,
            theme: AppTheme::Dark,
            default_threads: num_threads(),
            concurrent_transfers: DEFAULT_CONCURRENT_TRANSFERS,
            transfer_conflict_policy: TransferConflictPolicy::Overwrite,
            transfer_drawer_expanded: true,
            show_transfer_drawer: false,
            preserve_motw: true,
            sidebar_collapsed: true,
            show_inspector: false,
            dual_pane: false,
            dismissed_default_app_prompt: false,
            close_to_tray: true,
            dl_mode: DownloaderMode::LocalEngine,
            dl_http_chunks: DEFAULT_HTTP_CHUNKS,
            dl_global_down_kib: 0,
            dl_global_up_kib: 0,
            dl_listen_port: DEFAULT_BT_LISTEN_PORT,
            dl_upnp: true,
            dl_dht: true,
            dl_pex: true,
            dl_lsd: true,
            dl_vpn_killswitch: false,
            dl_bound_vpn_adapter: None,
        }
    }
}

impl UserPreferences {
    fn config_path() -> Option<PathBuf> {
        let base = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("APPDATA"))
            .map(PathBuf::from)?;
        let dir = base.join("ZipCat");
        let _ = fs::create_dir_all(&dir);
        Some(dir.join("preferences.json"))
    }

    pub fn load() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        let Some(mut loaded): Option<Self> = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
        else {
            return Self::default();
        };

        if loaded.schema_version < 2 {
            loaded.sidebar_collapsed = true;
            loaded.show_inspector = false;
        }
        if loaded.schema_version < 4 {
            loaded.concurrent_transfers = DEFAULT_CONCURRENT_TRANSFERS;
        }
        if loaded.schema_version < 6 {
            loaded.close_to_tray = true;
        }
        loaded.concurrent_transfers = loaded.concurrent_transfers.clamp(1, 8);
        loaded.dl_http_chunks = loaded.dl_http_chunks.clamp(1, 32);
        if loaded.dl_listen_port < 1024 {
            loaded.dl_listen_port = DEFAULT_BT_LISTEN_PORT;
        }
        if loaded.schema_version < PREFS_SCHEMA_VERSION {
            loaded.schema_version = PREFS_SCHEMA_VERSION;
            loaded.save();
        }
        loaded
    }

    pub fn save(&self) {
        if let Some(path) = Self::config_path()
            && let Ok(json) = serde_json::to_string_pretty(self)
        {
            let _ = fs::write(path, json);
        }
    }
}

/// Command-line launch request (normal startup, background tray startup, Explorer context menu, or `magnet:` / URL / `.torrent` handoff).
#[derive(Debug, Clone)]
pub enum LaunchRequest {
    Normal(Option<PathBuf>),
    Background,
    ShellAction { verb: String, paths: Vec<PathBuf> },
    DownloadTarget(String),
}

/// JSON-serialized single-instance IPC payload for Explorer context-menu actions (`--shell-action`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellActionIpcPayload {
    pub verb: String,
    pub paths: Vec<PathBuf>,
}

/// Convert a CLI `LaunchRequest` into a single-line Named Pipe IPC command so an already-running
/// ZipCat instance (even hidden in the System Tray) handles it directly without spawning a second tray icon.
pub fn encode_launch_request_for_ipc(launch: &LaunchRequest) -> Option<String> {
    match launch {
        LaunchRequest::Normal(None) => Some("__SHOW__".to_owned()),
        LaunchRequest::Normal(Some(path)) => Some(format!("__OPEN_PATH__:{}", path.display())),
        LaunchRequest::DownloadTarget(payload) => Some(payload.clone()),
        LaunchRequest::ShellAction { verb, paths } => serde_json::to_string(&ShellActionIpcPayload {
            verb: verb.clone(),
            paths: paths.clone(),
        })
        .ok()
        .map(|json| format!("__SHELL_ACTION__:{json}")),
        LaunchRequest::Background => None,
    }
}

pub fn parse_launch_args() -> LaunchRequest {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return LaunchRequest::Normal(None);
    }

    let mut verb: Option<String> = None;
    let mut listfile: Option<PathBuf> = None;
    let mut direct_paths: Vec<PathBuf> = Vec::new();
    let mut background = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--background" | "--minimized" => {
                background = true;
            }
            "--shell-action" => {
                if let Some(v) = args.get(i + 1) {
                    verb = Some(v.clone());
                    i += 2;
                    continue;
                }
            }
            "--listfile" => {
                if let Some(lf) = args.get(i + 1) {
                    listfile = Some(PathBuf::from(lf));
                    i += 2;
                    continue;
                }
            }
            other => {
                direct_paths.push(PathBuf::from(other));
            }
        }
        i += 1;
    }

    if let Some(lf_path) = listfile {
        if let Ok(contents) = fs::read_to_string(&lf_path) {
            for line in contents.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    direct_paths.push(PathBuf::from(trimmed));
                }
            }
        }
        // Immediately delete the temporary handoff file so zero file history remains on disk
        let _ = fs::remove_file(&lf_path);
    }

    if let Some(v) = verb {
        LaunchRequest::ShellAction {
            verb: v,
            paths: direct_paths,
        }
    } else if let Some(first) = direct_paths.into_iter().next() {
        let raw = first.to_string_lossy().into_owned();
        if zipcat_sys::is_download_ipc_argument(&raw) {
            LaunchRequest::DownloadTarget(raw)
        } else {
            LaunchRequest::Normal(Some(first))
        }
    } else if background {
        LaunchRequest::Background
    } else {
        LaunchRequest::Normal(None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortCol {
    Name,
    Size,
    Packed,
    Ratio,
    Modified,
}

/// Where an Explorer pane is currently navigated:
/// - `Local`: Real directory on disk
/// - `Archive`: Inside a local `.7z` / `.zip` / `.tar.*` archive
/// - `Remote`: Live SFTP / SSH / FTPS / FTP network directory
/// - `RemoteArchive`: Browsing inside a remote `.zip` over SFTP via sparse Central-Directory range reads
#[derive(Clone)]
pub enum PaneLocation {
    Local {
        dir: PathBuf,
        items: Vec<LocalItem>,
        error: Option<String>,
    },
    Archive {
        archive_path: PathBuf,
        summary: ArchiveSummary,
        tree: ArchiveTree,
        subpath: String,
        passphrase: Option<Passphrase>,
    },
    Remote {
        session_id: SessionId,
        site: SiteProfile,
        remote_dir: String,
        items: Vec<RemoteEntry>,
        loading: bool,
        error: Option<String>,
    },
    RemoteArchive {
        session_id: SessionId,
        site: SiteProfile,
        parent_remote_dir: String,
        remote_zip_path: String,
        remote_zip_size: u64,
        summary: ArchiveSummary,
        tree: ArchiveTree,
        subpath: String,
        passphrase: Option<Passphrase>,
    },
    VeraCrypt {
        mount_id: VcMountId,
        summary: VcMountSummary,
        vc_dir: String,
        items: Vec<VcEntry>,
        error: Option<String>,
    },
}

#[derive(Clone)]
pub enum HistoryEntry {
    Local(PathBuf),
    Archive {
        archive_path: PathBuf,
        subpath: String,
        passphrase: Option<Passphrase>,
    },
    Remote {
        session_id: SessionId,
        site: SiteProfile,
        remote_dir: String,
    },
    VeraCrypt {
        mount_id: VcMountId,
        vc_dir: String,
    },
}

/// One navigable 7-Zip + Windows-File-Explorer-style File, Archive & Network pane.
pub struct ExplorerPane {
    pub location: PaneLocation,
    pub checked: BTreeSet<String>,
    pub focused: Option<String>,
    pub sort_col: SortCol,
    pub sort_asc: bool,
    pub editing_address: bool,
    pub focus_address_next_frame: bool,
    pub address_input: String,
    pub back_stack: Vec<HistoryEntry>,
    pub forward_stack: Vec<HistoryEntry>,
}

impl ExplorerPane {
    pub fn new_at_dir(dir: PathBuf) -> Self {
        let (items, error) = match list_local_dir(&dir) {
            Ok(list) => (list, None),
            Err(e) => (Vec::new(), Some(e.to_string())),
        };
        let focused = items.first().map(|i| i.name.clone());
        let address_input = dir.display().to_string();
        Self {
            location: PaneLocation::Local { dir, items, error },
            checked: BTreeSet::new(),
            focused,
            sort_col: SortCol::Name,
            sort_asc: true,
            editing_address: false,
            focus_address_next_frame: false,
            address_input,
            back_stack: Vec::new(),
            forward_stack: Vec::new(),
        }
    }

    pub fn display_address(&self) -> String {
        match &self.location {
            PaneLocation::Local { dir, .. } => dir.display().to_string(),
            PaneLocation::Archive {
                archive_path,
                subpath,
                ..
            } => {
                if subpath.is_empty() {
                    archive_path.display().to_string()
                } else {
                    format!("{}\\{}", archive_path.display(), subpath.replace('/', "\\"))
                }
            }
            PaneLocation::Remote {
                site, remote_dir, ..
            } => site.format_uri(remote_dir),
            PaneLocation::RemoteArchive {
                site,
                remote_zip_path,
                subpath,
                ..
            } => {
                let base = site.format_uri(remote_zip_path);
                if subpath.is_empty() {
                    base
                } else {
                    format!("{base}::/{subpath}")
                }
            }
            PaneLocation::VeraCrypt {
                summary, vc_dir, ..
            } => {
                if let Some(d) = summary.drive_letter {
                    if vc_dir.is_empty() {
                        format!("{d}:\\")
                    } else {
                        format!("{d}:\\{}", vc_dir.replace('/', "\\"))
                    }
                } else if vc_dir.is_empty() {
                    format!("vc://{}", summary.container_name)
                } else {
                    format!("vc://{}/{vc_dir}", summary.container_name)
                }
            }
        }
    }

    pub fn begin_address_edit(&mut self) {
        self.address_input = self.display_address();
        self.editing_address = true;
        self.focus_address_next_frame = true;
    }

    pub fn current_history_entry(&self) -> HistoryEntry {
        match &self.location {
            PaneLocation::Local { dir, .. } => HistoryEntry::Local(dir.clone()),
            PaneLocation::Archive {
                archive_path,
                subpath,
                passphrase,
                ..
            } => HistoryEntry::Archive {
                archive_path: archive_path.clone(),
                subpath: subpath.clone(),
                passphrase: passphrase.clone(),
            },
            PaneLocation::Remote {
                session_id,
                site,
                remote_dir,
                ..
            } => HistoryEntry::Remote {
                session_id: *session_id,
                site: site.clone(),
                remote_dir: remote_dir.clone(),
            },
            PaneLocation::RemoteArchive {
                session_id,
                site,
                parent_remote_dir,
                ..
            } => HistoryEntry::Remote {
                session_id: *session_id,
                site: site.clone(),
                remote_dir: parent_remote_dir.clone(),
            },
            PaneLocation::VeraCrypt {
                mount_id, vc_dir, ..
            } => HistoryEntry::VeraCrypt {
                mount_id: *mount_id,
                vc_dir: vc_dir.clone(),
            },
        }
    }

    pub fn push_history(&mut self) {
        let cur = self.current_history_entry();
        self.back_stack.push(cur);
        if self.back_stack.len() > 64 {
            self.back_stack.remove(0);
        }
        self.forward_stack.clear();
    }

    pub fn tab_title(&self) -> String {
        match &self.location {
            PaneLocation::Local { dir, .. } => dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| dir.display().to_string()),
            PaneLocation::Archive { archive_path, .. } => archive_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Archive".to_owned()),
            PaneLocation::Remote {
                site, remote_dir, ..
            } => {
                let tail = remote_dir
                    .rsplit('/')
                    .find(|s| !s.is_empty())
                    .unwrap_or("/");
                format!("{} ({tail})", site.display_title())
            }
            PaneLocation::RemoteArchive {
                remote_zip_path, ..
            } => remote_zip_path
                .rsplit('/')
                .next()
                .unwrap_or("Remote ZIP")
                .to_owned(),
            PaneLocation::VeraCrypt {
                summary, vc_dir, ..
            } => {
                let prefix = summary
                    .drive_letter
                    .map(|d| format!("[{d}:] "))
                    .unwrap_or_default();
                if vc_dir.is_empty() {
                    format!("{prefix}{}", summary.container_name)
                } else {
                    let leaf = vc_dir.rsplit('/').next().unwrap_or(vc_dir);
                    format!("{prefix}{leaf}")
                }
            }
        }
    }

    pub fn is_veracrypt(&self) -> bool {
        matches!(&self.location, PaneLocation::VeraCrypt { .. })
    }

    pub fn vc_mount_id(&self) -> Option<VcMountId> {
        match &self.location {
            PaneLocation::VeraCrypt { mount_id, .. } => Some(*mount_id),
            _ => None,
        }
    }

    pub fn is_encrypted_archive(&self) -> bool {
        matches!(
            &self.location,
            PaneLocation::Archive { summary, .. } | PaneLocation::RemoteArchive { summary, .. }
            if summary.encrypted
        )
    }

    pub fn is_in_archive(&self) -> bool {
        matches!(
            &self.location,
            PaneLocation::Archive { .. } | PaneLocation::RemoteArchive { .. }
        )
    }

    pub fn is_remote(&self) -> bool {
        matches!(
            &self.location,
            PaneLocation::Remote { .. } | PaneLocation::RemoteArchive { .. }
        )
    }

    pub fn is_unencrypted_remote(&self) -> bool {
        match &self.location {
            PaneLocation::Remote { site, .. } | PaneLocation::RemoteArchive { site, .. } => {
                !site.protocol.is_encrypted()
            }
            _ => false,
        }
    }

    pub fn remote_session_id(&self) -> Option<SessionId> {
        match &self.location {
            PaneLocation::Remote { session_id, .. }
            | PaneLocation::RemoteArchive { session_id, .. } => Some(*session_id),
            _ => None,
        }
    }

    pub fn base_local_dir(&self) -> PathBuf {
        match &self.location {
            PaneLocation::Local { dir, .. } => dir.clone(),
            PaneLocation::Archive { archive_path, .. } => archive_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(default_start_dir),
            PaneLocation::VeraCrypt { summary, .. } => summary
                .source_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty() && p.exists())
                .map(Path::to_path_buf)
                .unwrap_or_else(default_start_dir),
            PaneLocation::Remote { .. } | PaneLocation::RemoteArchive { .. } => default_start_dir(),
        }
    }

    pub fn open_vc_loaded(
        &mut self,
        summary: VcMountSummary,
        vc_dir: String,
        items: Vec<VcEntry>,
        error: Option<String>,
        record_history: bool,
    ) {
        if record_history {
            self.push_history();
        }
        let clean = vc_dir.trim_matches(['/', '\\']).to_owned();
        self.focused = items.first().map(|i| i.name.clone());
        self.checked.clear();
        self.editing_address = false;
        self.location = PaneLocation::VeraCrypt {
            mount_id: summary.id,
            summary,
            vc_dir: clean,
            items,
            error,
        };
        self.address_input = self.display_address();
    }

    pub fn selected_vc_entries(&self) -> Vec<VcEntry> {
        let PaneLocation::VeraCrypt { items, .. } = &self.location else {
            return Vec::new();
        };
        if !self.checked.is_empty() {
            items
                .iter()
                .filter(|i| self.checked.contains(&i.name))
                .cloned()
                .collect()
        } else if let Some(foc) = &self.focused {
            items
                .iter()
                .find(|i| &i.name == foc)
                .cloned()
                .into_iter()
                .collect()
        } else {
            Vec::new()
        }
    }

    pub fn navigate_local(&mut self, dir: PathBuf, record_history: bool) {
        if record_history {
            self.push_history();
        }
        let (items, error) = match list_local_dir(&dir) {
            Ok(list) => (list, None),
            Err(e) => (Vec::new(), Some(e.to_string())),
        };
        self.focused = items.first().map(|i| i.name.clone());
        self.checked.clear();
        self.editing_address = false;
        self.address_input = dir.display().to_string();
        self.location = PaneLocation::Local { dir, items, error };
    }

    pub fn open_archive_loaded(
        &mut self,
        archive_path: PathBuf,
        summary: ArchiveSummary,
        subpath: String,
        passphrase: Option<Passphrase>,
        record_history: bool,
    ) {
        if record_history {
            self.push_history();
        }
        let tree = ArchiveTree::from_summary(&summary);
        let clean_sub = if tree.has_dir(&subpath) {
            normalize_archive_path(&subpath)
        } else {
            String::new()
        };
        let focused = tree.list_dir(&clean_sub).first().map(|i| i.name.clone());
        self.checked.clear();
        self.focused = focused;
        self.editing_address = false;
        self.location = PaneLocation::Archive {
            archive_path,
            summary,
            tree,
            subpath: clean_sub,
            passphrase,
        };
        self.address_input = self.display_address();
    }

    pub fn open_remote_loaded(
        &mut self,
        session_id: SessionId,
        site: SiteProfile,
        remote_dir: String,
        items: Vec<RemoteEntry>,
        record_history: bool,
    ) {
        if record_history {
            self.push_history();
        }
        let clean_dir = normalize_remote_path(&remote_dir);
        let focused = items.first().map(|i| i.name.clone());
        self.checked.clear();
        self.focused = focused;
        self.editing_address = false;
        self.location = PaneLocation::Remote {
            session_id,
            site,
            remote_dir: clean_dir,
            items,
            loading: false,
            error: None,
        };
        self.address_input = self.display_address();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_remote_zip_loaded(
        &mut self,
        session_id: SessionId,
        site: SiteProfile,
        parent_remote_dir: String,
        remote_zip_path: String,
        remote_zip_size: u64,
        summary: ArchiveSummary,
        record_history: bool,
    ) {
        if record_history {
            self.push_history();
        }
        let tree = ArchiveTree::from_summary(&summary);
        let focused = tree.list_dir("").first().map(|i| i.name.clone());
        self.checked.clear();
        self.focused = focused;
        self.editing_address = false;
        self.location = PaneLocation::RemoteArchive {
            session_id,
            site,
            parent_remote_dir,
            remote_zip_path,
            remote_zip_size,
            summary,
            tree,
            subpath: String::new(),
            passphrase: None,
        };
        self.address_input = self.display_address();
    }

    pub fn set_archive_subpath(&mut self, new_subpath: String, record_history: bool) {
        if record_history {
            self.push_history();
        }
        match &mut self.location {
            PaneLocation::Archive {
                tree, subpath, ..
            }
            | PaneLocation::RemoteArchive {
                tree, subpath, ..
            } => {
                let clean = normalize_archive_path(&new_subpath);
                *subpath = clean.clone();
                self.checked.clear();
                self.focused = tree.list_dir(&clean).first().map(|i| i.name.clone());
                self.editing_address = false;
                self.address_input = self.display_address();
            }
            _ => {}
        }
    }

    pub fn selected_local_paths(&self) -> Vec<PathBuf> {
        let PaneLocation::Local { items, .. } = &self.location else {
            return Vec::new();
        };
        if !self.checked.is_empty() {
            items
                .iter()
                .filter(|i| self.checked.contains(&i.name))
                .map(|i| i.path.clone())
                .collect()
        } else if let Some(foc) = &self.focused {
            items
                .iter()
                .find(|i| &i.name == foc)
                .map(|i| vec![i.path.clone()])
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    pub fn selected_archive_paths(&self) -> Vec<String> {
        let (PaneLocation::Archive { tree, subpath, .. }
        | PaneLocation::RemoteArchive { tree, subpath, .. }) = &self.location
        else {
            return Vec::new();
        };
        let list = tree.list_dir(subpath);
        if !self.checked.is_empty() {
            list.iter()
                .filter(|i| self.checked.contains(&i.name))
                .map(|i| i.full_path.clone())
                .collect()
        } else if let Some(foc) = &self.focused {
            list.iter()
                .find(|i| &i.name == foc)
                .map(|i| vec![i.full_path.clone()])
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    pub fn selected_remote_entries(&self) -> Vec<RemoteEntry> {
        let PaneLocation::Remote { items, .. } = &self.location else {
            return Vec::new();
        };
        if !self.checked.is_empty() {
            items
                .iter()
                .filter(|i| self.checked.contains(&i.name))
                .cloned()
                .collect()
        } else if let Some(foc) = &self.focused {
            items
                .iter()
                .find(|i| &i.name == foc)
                .cloned()
                .into_iter()
                .collect()
        } else {
            Vec::new()
        }
    }

    pub fn target_archive_for_action(&self) -> Option<(PathBuf, Option<Passphrase>)> {
        match &self.location {
            PaneLocation::Archive {
                archive_path,
                passphrase,
                ..
            } => Some((archive_path.clone(), passphrase.clone())),
            PaneLocation::Local { items, .. } => {
                let candidates = self.selected_local_paths();
                if candidates.len() == 1 && ArchiveFormat::from_path(&candidates[0]).is_some() {
                    return Some((candidates[0].clone(), None));
                }
                if let Some(foc) = &self.focused
                    && let Some(item) = items.iter().find(|i| &i.name == foc)
                    && item.archive_format.is_some()
                {
                    return Some((item.path.clone(), None));
                }
                None
            }
            PaneLocation::Remote { .. }
            | PaneLocation::RemoteArchive { .. }
            | PaneLocation::VeraCrypt { .. } => None,
        }
    }
}

// ============================================================================
// Inspector Cache (Non-blocking Quick Preview & Checksums for Local/Archive/Remote)
// ============================================================================

#[derive(Clone, PartialEq, Eq)]
pub enum InspectKey {
    None,
    Local(PathBuf),
    ArchiveEntry {
        archive: PathBuf,
        full_path: String,
    },
    RemoteEntry {
        session_id: SessionId,
        full_path: String,
    },
    RemoteZipEntry {
        session_id: SessionId,
        remote_zip: String,
        full_path: String,
    },
    VeraCryptEntry {
        mount_id: VcMountId,
        full_path: String,
    },
}

pub struct InspectorData {
    pub key: InspectKey,
    pub name: String,
    pub display_path: String,
    pub unpacked_label: String,
    pub packed_label: String,
    pub ratio_label: String,
    pub method_label: String,
    pub filenames_label: String,
    pub filenames_encrypted: bool,
    pub badge_label: String,
    pub badge_encrypted: bool,
    pub preview_text: String,
    pub crc_label: String,
    pub sha_label: String,
    pub blake_label: String,
    hash_rx: Option<Receiver<Result<FileHashes, String>>>,
    preview_rx: Option<Receiver<String>>,
}

impl Default for InspectorData {
    fn default() -> Self {
        Self {
            key: InspectKey::None,
            name: "—".into(),
            display_path: "—".into(),
            unpacked_label: "—".into(),
            packed_label: "—".into(),
            ratio_label: "—".into(),
            method_label: "—".into(),
            filenames_label: "—".into(),
            filenames_encrypted: false,
            badge_label: "Ready".into(),
            badge_encrypted: false,
            preview_text: "Select any local file, archive entry, or remote item to preview."
                .into(),
            crc_label: "CRC32: —".into(),
            sha_label: "SHA256: —".into(),
            blake_label: "BLAKE3: —".into(),
            hash_rx: None,
            preview_rx: None,
        }
    }
}

impl InspectorData {
    pub fn poll(&mut self) -> bool {
        let mut changed = false;
        if let Some(rx) = &self.preview_rx
            && let Ok(txt) = rx.try_recv()
        {
            self.preview_text = txt;
            self.preview_rx = None;
            changed = true;
        }
        if let Some(rx) = &self.hash_rx
            && let Ok(res) = rx.try_recv()
        {
            match res {
                Ok(h) => {
                    self.crc_label = format!("CRC32: {:08X}", h.crc32);
                    self.sha_label = format!("SHA256: {}", h.sha256);
                    self.blake_label = format!("BLAKE3: {}", h.blake3);
                }
                Err(e) => {
                    self.sha_label = format!("Hash unavailable: {e}");
                }
            }
            self.hash_rx = None;
            changed = true;
        }
        changed
    }

    pub fn update_from_pane(&mut self, pane: &ExplorerPane, net: &NetManager, vc: &VcManager) {
        match &pane.location {
            PaneLocation::Local { items, .. } => {
                let Some(foc) = &pane.focused else {
                    if self.key != InspectKey::None {
                        *self = Self::default();
                    }
                    return;
                };
                let Some(item) = items.iter().find(|i| &i.name == foc) else {
                    return;
                };
                let new_key = InspectKey::Local(item.path.clone());
                if self.key == new_key {
                    return;
                }
                self.key = new_key;
                self.name = item.name.clone();
                self.display_path = item.path.display().to_string();
                self.unpacked_label = if item.is_dir {
                    "Directory".into()
                } else {
                    format_bytes(item.size)
                };
                self.packed_label = if let Some(fmt) = item.archive_format {
                    fmt.short_badge().to_owned()
                } else {
                    "—".into()
                };
                self.ratio_label = item.modified.clone();
                self.method_label = if item.is_dir {
                    "Folder".into()
                } else if let Some(fmt) = item.archive_format {
                    fmt.display_name().into()
                } else {
                    "Local File".into()
                };
                self.filenames_label = if item.readonly {
                    "Read-only".into()
                } else {
                    "Local Disk".into()
                };
                self.filenames_encrypted = false;
                self.badge_label = if item.archive_format.is_some() {
                    "Archive".into()
                } else if item.is_dir {
                    "Folder".into()
                } else {
                    "File".into()
                };
                self.badge_encrypted = false;

                let p_prev = item.path.clone();
                let (ptx, prx) = mpsc::channel();
                std::thread::spawn(move || {
                    let text = read_local_preview(&p_prev, 8 * 1024)
                        .unwrap_or_else(|e| format!("Preview unavailable: {e}"));
                    let _ = ptx.send(text);
                });
                self.preview_text = "Loading preview…".into();
                self.preview_rx = Some(prx);

                if !item.is_dir && item.size <= 512 * 1024 * 1024 {
                    let p_hash = item.path.clone();
                    let (htx, hrx) = mpsc::channel();
                    std::thread::spawn(move || {
                        let res = hash_file(&p_hash).map_err(|e| e.to_string());
                        let _ = htx.send(res);
                    });
                    self.crc_label = "CRC32: computing…".into();
                    self.sha_label = "SHA256: computing…".into();
                    self.blake_label = "BLAKE3: computing…".into();
                    self.hash_rx = Some(hrx);
                } else {
                    self.crc_label = "CRC32: —".into();
                    self.sha_label = "SHA256: —".into();
                    self.blake_label = "BLAKE3: —".into();
                    self.hash_rx = None;
                }
            }
            PaneLocation::Archive {
                archive_path,
                summary,
                tree,
                subpath,
                passphrase,
            } => {
                let list = tree.list_dir(subpath);
                let Some(item): Option<&VirtualItem> = pane
                    .focused
                    .as_ref()
                    .and_then(|f| list.iter().find(|i| &i.name == f))
                    .or_else(|| list.first())
                else {
                    return;
                };
                let new_key = InspectKey::ArchiveEntry {
                    archive: archive_path.clone(),
                    full_path: item.full_path.clone(),
                };
                if self.key == new_key {
                    return;
                }
                self.key = new_key;
                self.name = item.name.clone();
                self.display_path = format!("/{}", item.full_path);
                self.unpacked_label = format_bytes(item.size);
                self.packed_label = format_bytes(item.packed_size);
                self.ratio_label = format!("{:.1}%", item.ratio_percent());
                self.method_label = item.method.clone();
                self.filenames_encrypted = summary.headers_encrypted;
                self.filenames_label = if summary.headers_encrypted {
                    "Encrypted (7z)".into()
                } else {
                    "Visible".into()
                };
                self.badge_encrypted = item.encrypted;
                self.badge_label = if item.encrypted {
                    "AES-256".into()
                } else {
                    "Plain".into()
                };

                self.crc_label = match item.crc32 {
                    Some(crc) => format!("CRC32: {crc:08X}"),
                    None => "CRC32: —".into(),
                };
                self.sha_label = format!("Archive: {}", summary.format.display_name());
                self.blake_label = if item.is_dir {
                    format!("{} files in folder", item.child_files)
                } else {
                    "Zero-extract stream".into()
                };
                self.hash_rx = None;

                if item.is_dir {
                    self.preview_text = format!(
                        "Folder inside {} · {} files · {}",
                        archive_path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        item.child_files,
                        format_bytes(item.size)
                    );
                    self.preview_rx = None;
                } else {
                    let arch = archive_path.clone();
                    let entry_p = item.full_path.clone();
                    let pw = passphrase.clone();
                    let (ptx, prx) = mpsc::channel();
                    std::thread::spawn(move || {
                        let txt = read_entry_preview(&arch, &entry_p, pw.as_ref(), 8 * 1024)
                            .unwrap_or_else(|e| format!("Preview unavailable: {e}"));
                        let _ = ptx.send(txt);
                    });
                    self.preview_text = "Streaming preview…".into();
                    self.preview_rx = Some(prx);
                }
            }
            PaneLocation::Remote {
                session_id,
                site,
                items,
                ..
            } => {
                let Some(foc) = &pane.focused else {
                    return;
                };
                let Some(item) = items.iter().find(|i| &i.name == foc) else {
                    return;
                };
                let new_key = InspectKey::RemoteEntry {
                    session_id: *session_id,
                    full_path: item.full_path.clone(),
                };
                if self.key == new_key {
                    return;
                }
                self.key = new_key;
                self.name = item.name.clone();
                self.display_path = site.format_uri(&item.full_path);
                self.unpacked_label = if item.is_dir {
                    "Remote Folder".into()
                } else {
                    format_bytes(item.size)
                };
                self.packed_label = item.format_permissions();
                self.ratio_label = item.modified.clone();
                self.method_label = site.protocol.short_badge().to_owned();
                self.filenames_encrypted = site.protocol.is_encrypted();
                self.filenames_label = if site.protocol.is_encrypted() {
                    "Encrypted Transport".into()
                } else {
                    "⚠ Unencrypted FTP".into()
                };
                self.badge_encrypted = site.protocol.is_encrypted();
                self.badge_label = if site.protocol.is_encrypted() {
                    site.protocol.scheme().to_ascii_uppercase()
                } else {
                    "UNENCRYPTED".into()
                };
                self.crc_label = format!("Host: {}:{}", site.host, site.port);
                self.sha_label = format!("Permissions: {}", item.format_permissions());
                self.blake_label = if item.is_dir {
                    "Remote Directory".into()
                } else {
                    "8 KiB live stream preview".into()
                };
                self.hash_rx = None;

                if item.is_dir {
                    self.preview_text = format!(
                        "Remote directory on {} ({})",
                        site.display_title(),
                        item.full_path
                    );
                    self.preview_rx = None;
                } else {
                    self.preview_text = "Streaming 8 KiB preview from server…".into();
                    self.preview_rx = net.spawn_remote_preview(
                        *session_id,
                        item.full_path.clone(),
                        item.size,
                        8 * 1024,
                    );
                }
            }
            PaneLocation::RemoteArchive {
                session_id,
                site,
                remote_zip_path,
                remote_zip_size,
                tree,
                subpath,
                passphrase,
                ..
            } => {
                let list = tree.list_dir(subpath);
                let Some(item) = pane
                    .focused
                    .as_ref()
                    .and_then(|f| list.iter().find(|i| &i.name == f))
                    .or_else(|| list.first())
                else {
                    return;
                };
                let new_key = InspectKey::RemoteZipEntry {
                    session_id: *session_id,
                    remote_zip: remote_zip_path.clone(),
                    full_path: item.full_path.clone(),
                };
                if self.key == new_key {
                    return;
                }
                self.key = new_key;
                self.name = item.name.clone();
                self.display_path = format!("{}::/{}", site.format_uri(remote_zip_path), item.full_path);
                self.unpacked_label = format_bytes(item.size);
                self.packed_label = format_bytes(item.packed_size);
                self.ratio_label = format!("{:.1}%", item.ratio_percent());
                self.method_label = format!("Remote ZIP · {}", item.method);
                self.filenames_encrypted = site.protocol.is_encrypted();
                self.filenames_label = "Sparse Range Read".into();
                self.badge_encrypted = item.encrypted;
                self.badge_label = if item.encrypted { "AES-256" } else { "Remote ZIP" }.into();
                self.crc_label = item
                    .crc32
                    .map(|c| format!("CRC32: {c:08X}"))
                    .unwrap_or_else(|| "CRC32: —".into());
                self.sha_label = "Central Directory Range Stream".into();
                self.blake_label = format!("Archive Size: {}", format_bytes(*remote_zip_size));
                self.hash_rx = None;

                if item.is_dir {
                    self.preview_text = format!(
                        "Virtual folder inside remote ZIP ({} files)",
                        item.child_files
                    );
                    self.preview_rx = None;
                } else {
                    self.preview_text = "Streaming entry range from remote ZIP…".into();
                    self.preview_rx = net.spawn_remote_zip_entry_preview(
                        *session_id,
                        remote_zip_path.clone(),
                        *remote_zip_size,
                        item.full_path.clone(),
                        passphrase.clone(),
                        8 * 1024,
                    );
                }
            }
            PaneLocation::VeraCrypt {
                mount_id,
                summary,
                items,
                ..
            } => {
                let Some(foc) = &pane.focused else {
                    return;
                };
                let Some(item) = items.iter().find(|i| &i.name == foc) else {
                    return;
                };
                let new_key = InspectKey::VeraCryptEntry {
                    mount_id: *mount_id,
                    full_path: item.full_path.clone(),
                };
                if self.key == new_key {
                    return;
                }
                self.key = new_key;
                self.name = item.name.clone();
                self.display_path = if let Some(d) = summary.drive_letter {
                    format!("{d}:\\{}", item.full_path.replace('/', "\\"))
                } else {
                    format!("vc://{}/{}", summary.container_name, item.full_path)
                };
                self.unpacked_label = if item.is_dir {
                    "Encrypted Folder".into()
                } else {
                    format_bytes(item.size)
                };
                self.packed_label = format!(
                    "{} · {}",
                    summary.filesystem.short_badge(),
                    summary.kdf.short_badge()
                );
                self.ratio_label = item.modified.clone();
                self.method_label = format!("XTS · {}", summary.cipher.short_badge());
                self.filenames_encrypted = true;
                self.filenames_label = if let Some(d) = summary.drive_letter {
                    format!("Mounted Drive {d}:\\")
                } else {
                    "Zero-Trace In-App Vault".into()
                };
                self.badge_encrypted = true;
                self.badge_label = summary.cipher.short_badge().to_owned();
                self.crc_label = format!(
                    "Volume: {} ({} free)",
                    format_bytes(summary.total_bytes),
                    format_bytes(summary.free_bytes)
                );
                self.sha_label = format!("Header KDF: {}", summary.kdf.short_badge());
                self.blake_label = if summary.is_hidden_volume {
                    "Hidden Plausible-Deniability Volume".into()
                } else if summary.hidden_volume_protected {
                    "Outer Volume (Hidden Guard Active)".into()
                } else {
                    format!("Container: {}", summary.container_name)
                };
                self.hash_rx = None;

                if item.is_dir {
                    self.preview_text = format!(
                        "Encrypted directory inside {} ({})",
                        summary.container_name, item.full_path
                    );
                    self.preview_rx = None;
                } else if let Some(vol) = vc.get_volume(*mount_id) {
                    let vc_path = item.full_path.clone();
                    let (ptx, prx) = mpsc::channel();
                    std::thread::spawn(move || {
                        let txt = match vol.read_preview_bytes(&vc_path, 8 * 1024) {
                            Ok(bytes) => {
                                if bytes.contains(&0) {
                                    format!(
                                        "[Binary encrypted file — {} bytes previewed in RAM]",
                                        bytes.len()
                                    )
                                } else {
                                    String::from_utf8_lossy(&bytes).into_owned()
                                }
                            }
                            Err(e) => format!("Preview unavailable: {e}"),
                        };
                        let _ = ptx.send(txt);
                    });
                    self.preview_text = "Decrypting 8 KiB preview in RAM…".into();
                    self.preview_rx = Some(prx);
                }
            }
        }
    }
}

// ============================================================================
// Background Multi-Threaded Jobs & Modals
// ============================================================================

pub enum JobCompletion {
    Created {
        archive_path: PathBuf,
        count: usize,
    },
    Extracted {
        dest_dir: PathBuf,
        count: usize,
        open_after: bool,
    },
    Tested {
        count: usize,
    },
    Modified {
        message: String,
    },
    Reencrypted {
        archive_path: PathBuf,
        passphrase: Option<Passphrase>,
        count: usize,
    },
    VcContainerCreated {
        target_path: PathBuf,
    },
    VcMounted {
        summary: VcMountSummary,
        target_secondary_pane: bool,
    },
}

pub struct RunningJob {
    pub title: String,
    pub tracker: Arc<ProgressTracker>,
    pub rx: Receiver<Result<JobCompletion, ZipCatError>>,
}

pub struct CompressModalState {
    pub open: bool,
    pub inputs: Vec<PathBuf>,
    pub dest_dir: PathBuf,
    pub archive_name: String,
    pub format: ArchiveFormat,
    pub level_idx: usize,
    pub threads: usize,
    pub split_choice: usize,
    pub password: String,
    pub show_password: bool,
    pub encrypt_filenames: bool,
    pub focus_password: bool,
}

impl Default for CompressModalState {
    fn default() -> Self {
        Self {
            open: false,
            inputs: Vec::new(),
            dest_dir: default_start_dir(),
            archive_name: "archive.7z".into(),
            format: ArchiveFormat::SevenZip,
            level_idx: 3,
            threads: num_threads(),
            split_choice: 0,
            password: String::new(),
            show_password: false,
            encrypt_filenames: true,
            focus_password: false,
        }
    }
}

pub struct ExtractModalState {
    pub open: bool,
    pub archive_path: PathBuf,
    pub dest_dir: String,
    pub overwrite: OverwriteMode,
    pub password: String,
    pub selected_only: bool,
    pub selected_paths: Vec<String>,
    pub open_folder_after: bool,
    pub preserve_motw: bool,
}

impl Default for ExtractModalState {
    fn default() -> Self {
        Self {
            open: false,
            archive_path: PathBuf::new(),
            dest_dir: String::new(),
            overwrite: OverwriteMode::Overwrite,
            password: String::new(),
            selected_only: false,
            selected_paths: Vec::new(),
            open_folder_after: true,
            preserve_motw: true,
        }
    }
}

pub struct EncryptModalState {
    pub open: bool,
    pub source_archive: Option<PathBuf>,
    pub current_passphrase: Option<Passphrase>,
    pub use_7z_format: bool,
    pub new_password: String,
    pub confirm_password: String,
    pub encrypt_filenames: bool,
    pub error: Option<String>,
}

impl Default for EncryptModalState {
    fn default() -> Self {
        Self {
            open: false,
            source_archive: None,
            current_passphrase: None,
            use_7z_format: true,
            new_password: String::new(),
            confirm_password: String::new(),
            encrypt_filenames: true,
            error: None,
        }
    }
}

#[derive(Clone)]
pub enum UnlockFollowUp {
    BrowseArchive { pane_is_secondary: bool },
    OpenExtractModal,
    QuickExtractTo { dest_dir: PathBuf },
    RunTest,
}

pub struct UnlockModalState {
    pub archive_path: PathBuf,
    pub password: String,
    pub error: Option<String>,
    pub follow_up: UnlockFollowUp,
    pub focus_input: bool,
}

/// Site Manager & Quick-Connect Modal state (FTP / FTPS / SFTP / SSH).
#[derive(Default)]
pub struct SiteManagerModalState {
    pub open: bool,
    pub selected_site_id: Option<String>,
    pub draft: SiteProfile,
    pub password_input: String,
    pub key_file_input: String,
    pub inline_key_input: String,
    pub auth_choice: usize,
    pub show_secret: bool,
    pub ssh_agent_available: bool,
    pub focus_host_on_open: bool,
    pub error: Option<String>,
}

impl SiteManagerModalState {
    pub fn load_site(&mut self, site: &SiteProfile) {
        self.selected_site_id = Some(site.id.clone());
        self.draft = site.clone();
        self.password_input = site.secret.expose().to_owned();
        self.inline_key_input = site.inline_private_key.expose().to_owned();
        match &site.auth {
            AuthConfig::Password => {
                self.auth_choice = 0;
                self.key_file_input.clear();
            }
            AuthConfig::SshAgent => {
                self.auth_choice = 1;
                self.key_file_input.clear();
            }
            AuthConfig::PrivateKeyFile { key_path } => {
                self.auth_choice = 2;
                self.key_file_input = key_path.display().to_string();
            }
            AuthConfig::PrivateKeyInline => {
                self.auth_choice = 3;
                self.key_file_input.clear();
            }
            AuthConfig::Anonymous => {
                self.auth_choice = 4;
                self.key_file_input.clear();
            }
        }
        self.error = None;
    }

    pub fn build_profile(&self) -> Result<SiteProfile, String> {
        let raw_host = self.draft.host.trim();
        if raw_host.is_empty() {
            return Err("Enter a server hostname or IP address.".into());
        }
        let auth = match self.auth_choice {
            1 => AuthConfig::SshAgent,
            2 => {
                let p = self.key_file_input.trim();
                if p.is_empty() {
                    return Err("Select an SSH private key file.".into());
                }
                AuthConfig::PrivateKeyFile {
                    key_path: PathBuf::from(p),
                }
            }
            3 => {
                if self.inline_key_input.trim().is_empty() {
                    return Err("Paste an OpenSSH / PEM private key.".into());
                }
                AuthConfig::PrivateKeyInline
            }
            4 => AuthConfig::Anonymous,
            _ => AuthConfig::Password,
        };

        let mut profile = self.draft.clone();
        // Seamlessly accept full remote URIs (`sftp://user@host:2222/dir`, `ftps://...`, `ftp://...`)
        // pasted directly into the Host field.
        if let Some(uri) = parse_remote_uri(raw_host) {
            profile.protocol = uri.protocol;
            profile.host = uri.host;
            profile.port = uri.port;
            if profile.username.trim().is_empty()
                && let Some(u) = uri.username
            {
                profile.username = u;
            }
            if (profile.default_remote_dir.trim().is_empty()
                || profile.default_remote_dir.trim() == "/")
                && uri.path != "/"
            {
                profile.default_remote_dir = uri.path;
            }
        } else {
            profile.host = raw_host.to_owned();
        }
        profile.username = profile.username.trim().to_owned();
        profile.auth = auth;
        profile.secret = SecretText::new(self.password_input.clone());
        profile.inline_private_key = SecretText::new(self.inline_key_input.clone());
        if profile.default_remote_dir.trim().is_empty() {
            profile.default_remote_dir = "/".to_owned();
        }
        Ok(profile)
    }
}

/// SSH Host-Key TOFU / MITM verification prompt.
pub struct HostKeyPromptState {
    pub challenge: HostKeyChallenge,
    pub pending_site: SiteProfile,
    pub explicit_dir: Option<String>,
    pub target_secondary_pane: bool,
    pub connect_both_panes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultModalMode {
    Unlock,
    EnableMasterPassphrase,
}

pub struct VaultPassphraseModalState {
    pub open: bool,
    pub mode: VaultModalMode,
    pub passphrase: String,
    pub confirm: String,
    pub error: Option<String>,
}

impl Default for VaultPassphraseModalState {
    fn default() -> Self {
        Self {
            open: false,
            mode: VaultModalMode::Unlock,
            passphrase: String::new(),
            confirm: String::new(),
            error: None,
        }
    }
}

pub struct RemoteMkdirModalState {
    pub session_id: SessionId,
    pub parent_dir: String,
    pub folder_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransferFilterTab {
    #[default]
    All,
    Active,
    Queued,
    Completed,
    Failed,
}

pub struct Toast {
    pub message: String,
    pub expires_at: Instant,
}

/// Active in-app Dual-Pane drag state (always executes a **Copy** on drop onto the opposite pane,
/// and seamlessly hands off to Win32 OLE outbound drag if dragged outside the ZipCat window).
#[derive(Debug, Clone)]
pub struct InternalPaneDrag {
    pub source_is_secondary: bool,
    pub dragged_name: String,
    pub label: String,
}

// ============================================================================
// Root Application State
// ============================================================================

pub struct ZipCatApp {
    pub prefs: UserPreferences,
    pub hwnd: isize,
    pub hwnd_subclassed: bool,
    pub shell_registered: bool,
    pub is_default_handler: bool,
    pub tabs: Vec<ExplorerPane>,
    pub active_tab: usize,
    pub secondary_pane: ExplorerPane,
    pub secondary_focused: bool,

    pub drives: Vec<PathBuf>,
    pub pinned: Vec<PinnedFolder>,

    pub filter: String,
    pub inspector: InspectorData,

    pub net: NetManager,
    pub vault: CredentialVault,
    pub site_modal: SiteManagerModalState,
    pub host_key_modal: Option<HostKeyPromptState>,
    pub vault_modal: VaultPassphraseModalState,
    pub remote_mkdir_modal: Option<RemoteMkdirModalState>,
    pub transfer_filter: TransferFilterTab,
    pub pending_both_panes_connect: bool,
    last_transfer_gen: u64,

    pub vc: Arc<VcManager>,
    pub vc_modal: VcModalState,
    pub vc_mkdir_modal: Option<VcMkdirModalState>,

    pub dl: DownloadManager,
    pub dl_ui: DownloadsUiState,
    pub downloads_view_active: bool,
    pub ipc_rx: Receiver<String>,
    pub tray: zipcat_sys::SystemTrayController,
    pub tray_rx: Receiver<zipcat_sys::TrayEvent>,
    pub hidden_to_tray: bool,

    pub compress_modal: CompressModalState,
    pub extract_modal: ExtractModalState,
    pub encrypt_modal: EncryptModalState,
    pub unlock_modal: Option<UnlockModalState>,
    pub settings_open: bool,

    pub job: Option<RunningJob>,
    pub toast: Option<Toast>,

    pub pending_outbound_drag: Option<zipcat_sys::OutboundDragSource>,
    pub internal_drag: Option<InternalPaneDrag>,
    pub suppress_self_drop_until: Option<Instant>,

    pub update_rx: Option<Receiver<UpdateEvent>>,
    pub update_banner: Option<String>,
    pub manual_update_requested: bool,
    pub next_auto_update_check: Instant,
    pub ipc_main_hwnd: Arc<std::sync::atomic::AtomicIsize>,
    pub ipc_quit_flag: Arc<std::sync::atomic::AtomicBool>,
    pub single_instance_guard: Option<zipcat_sys::SingleInstanceGuard>,
}

impl ZipCatApp {
    pub fn new(
        launch: LaunchRequest,
        single_instance_guard: zipcat_sys::SingleInstanceGuard,
        ipc_rx: Receiver<String>,
        ipc_main_hwnd: Arc<std::sync::atomic::AtomicIsize>,
        ipc_quit_flag: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        // Sweep any leftover ephemeral drag-out staging folders from prior sessions
        zipcat_sys::cleanup_stale_drag_temp_dirs();
        // Ensure Windows 11 modern context menu Sparse MSIX and `magnet:` / `.torrent` associations
        // are registered and re-registered automatically on every install and version update.
        zipcat_sys::ensure_win11_sparse_package_synced(env!("CARGO_PKG_VERSION"));
        zipcat_sys::ensure_magnet_handler_synced(env!("CARGO_PKG_VERSION"));
        let prefs = UserPreferences::load();
        let start_dir = default_start_dir();
        let secondary_dir = user_pinned_folders()
            .into_iter()
            .find(|p| p.path != start_dir)
            .map(|p| p.path)
            .unwrap_or_else(|| start_dir.clone());

        let net = NetManager::new();
        net.transfers.set_max_workers(prefs.concurrent_transfers);
        let vault = CredentialVault::load_default();

        let dl = DownloadManager::new(DownloadEngineSettings {
            default_http_chunks: prefs.dl_http_chunks,
            global_down_limit_kib: prefs.dl_global_down_kib,
            global_up_limit_kib: prefs.dl_global_up_kib,
            listen_port: prefs.dl_listen_port,
            upnp_enabled: prefs.dl_upnp,
            dht_enabled: prefs.dl_dht,
            pex_enabled: prefs.dl_pex,
            lsd_enabled: prefs.dl_lsd,
            vpn_killswitch: prefs.dl_vpn_killswitch,
            bound_vpn_adapter: prefs.dl_bound_vpn_adapter.clone(),
            default_seed_ratio: Some(1.0),
        });
        dl.set_mode(prefs.dl_mode);
        let mut dl_ui = DownloadsUiState::default();
        dl_ui.link_modal.chunks_per_file = prefs.dl_http_chunks;

        let (tray, tray_rx) = zipcat_sys::SystemTrayController::spawn(
            crate::logo::rgba(32),
            prefs.close_to_tray,
            &format!("ZipCat v{} — Background Ready", env!("CARGO_PKG_VERSION")),
        );

        let start_hidden = matches!(launch, LaunchRequest::Background);

        let mut app = Self {
            prefs,
            hwnd: 0,
            hwnd_subclassed: false,
            shell_registered: zipcat_sys::is_shell_extension_registered(),
            is_default_handler: zipcat_sys::is_default_archive_handler(),
            tabs: vec![ExplorerPane::new_at_dir(start_dir)],
            active_tab: 0,
            secondary_pane: ExplorerPane::new_at_dir(secondary_dir),
            secondary_focused: false,
            drives: list_drives(),
            pinned: user_pinned_folders(),
            filter: String::new(),
            inspector: InspectorData::default(),
            net,
            vault,
            site_modal: SiteManagerModalState::default(),
            host_key_modal: None,
            vault_modal: VaultPassphraseModalState::default(),
            remote_mkdir_modal: None,
            transfer_filter: TransferFilterTab::All,
            pending_both_panes_connect: false,
            last_transfer_gen: 0,
            vc: Arc::new(VcManager::new()),
            vc_modal: VcModalState::default(),
            vc_mkdir_modal: None,
            dl,
            dl_ui,
            downloads_view_active: false,
            ipc_rx,
            tray,
            tray_rx,
            hidden_to_tray: start_hidden,
            compress_modal: CompressModalState::default(),
            extract_modal: ExtractModalState::default(),
            encrypt_modal: EncryptModalState::default(),
            unlock_modal: None,
            settings_open: false,
            job: None,
            toast: None,
            pending_outbound_drag: None,
            internal_drag: None,
            suppress_self_drop_until: None,
            update_rx: Some(spawn_auto_update(env!("CARGO_PKG_VERSION"))),
            update_banner: None,
            manual_update_requested: false,
            next_auto_update_check: Instant::now() + Duration::from_secs(4 * 3600),
            ipc_main_hwnd,
            ipc_quit_flag,
            single_instance_guard: Some(single_instance_guard),
        };

        match launch {
            LaunchRequest::Normal(Some(path)) => {
                app.open_initial_path(path);
            }
            LaunchRequest::Normal(None) | LaunchRequest::Background => {}
            LaunchRequest::ShellAction { verb, paths } => {
                app.handle_shell_invocation(&verb, paths);
            }
            LaunchRequest::DownloadTarget(raw) => {
                app.handle_incoming_download_arg(raw);
            }
        }
        if app.prefs.show_inspector {
            app.sync_inspector();
        }
        app
    }

    pub fn open_site_manager(&mut self) {
        self.site_modal.ssh_agent_available = zipcat_sys::is_openssh_agent_available();
        let locked = self.vault.is_locked();
        if locked {
            self.vault_modal = VaultPassphraseModalState {
                open: true,
                mode: VaultModalMode::Unlock,
                passphrase: String::new(),
                confirm: String::new(),
                error: None,
            };
        }
        if self.site_modal.draft.host.is_empty()
            && let Some(first) = self.vault.sites().first().cloned()
        {
            self.site_modal.load_site(&first);
        }
        self.site_modal.focus_host_on_open = !locked;
        self.site_modal.open = true;
    }

    pub fn active_tab_index(&self) -> usize {
        self.active_tab.min(self.tabs.len().saturating_sub(1))
    }

    pub fn connect_site(
        &mut self,
        site: SiteProfile,
        explicit_dir: Option<String>,
        target_secondary_pane: bool,
        both_panes: bool,
    ) {
        self.pending_both_panes_connect = both_panes;
        if both_panes && !self.prefs.dual_pane {
            self.prefs.dual_pane = true;
            self.prefs.save();
        }
        let dir_preview = explicit_dir
            .clone()
            .unwrap_or_else(|| site.default_remote_dir.clone());
        let pane = if target_secondary_pane {
            &mut self.secondary_pane
        } else {
            &mut self.tabs[self.active_tab]
        };
        pane.location = PaneLocation::Remote {
            session_id: 0,
            site: site.clone(),
            remote_dir: normalize_remote_path(&dir_preview),
            items: Vec::new(),
            loading: true,
            error: None,
        };
        pane.address_input = pane.display_address();
        self.net
            .connect_async(site, explicit_dir, target_secondary_pane);
    }

    /// Navigate a remote pane to a new directory asynchronously.
    pub fn navigate_remote_dir(
        &mut self,
        session_id: SessionId,
        remote_dir: String,
        pane_is_secondary: bool,
        record_history: bool,
    ) {
        let clean = normalize_remote_path(&remote_dir);
        let pane = if pane_is_secondary {
            &mut self.secondary_pane
        } else {
            &mut self.tabs[self.active_tab]
        };
        if record_history {
            pane.push_history();
        }
        match &mut pane.location {
            PaneLocation::Remote {
                remote_dir: cur_dir,
                loading,
                error,
                ..
            } => {
                *cur_dir = clean.clone();
                *loading = true;
                *error = None;
            }
            PaneLocation::RemoteArchive { site, .. } => {
                let site_c = site.clone();
                pane.location = PaneLocation::Remote {
                    session_id,
                    site: site_c,
                    remote_dir: clean.clone(),
                    items: Vec::new(),
                    loading: true,
                    error: None,
                };
            }
            _ => {}
        }
        pane.checked.clear();
        pane.editing_address = false;
        pane.address_input = pane.display_address();
        self.net.list_dir_async(session_id, clean, pane_is_secondary);
    }

    /// One-click mount of the **same** connected remote server into the opposite Dual-Pane view
    /// so users can browse two remote folders side-by-side and run instant server-side Copy/Move!
    pub fn clone_remote_to_other_pane(&mut self, from_secondary: bool) {
        let src_pane = if from_secondary {
            &self.secondary_pane
        } else {
            &self.tabs[self.active_tab]
        };
        let (session_id, site, remote_dir, items) = match &src_pane.location {
            PaneLocation::Remote {
                session_id,
                site,
                remote_dir,
                items,
                ..
            } => (*session_id, site.clone(), remote_dir.clone(), items.clone()),
            PaneLocation::RemoteArchive {
                session_id,
                site,
                parent_remote_dir,
                ..
            } => (
                *session_id,
                site.clone(),
                parent_remote_dir.clone(),
                Vec::new(),
            ),
            _ => return,
        };

        if !self.prefs.dual_pane {
            self.prefs.dual_pane = true;
            self.prefs.save();
        }

        let target_is_sec = !from_secondary;
        let dst_pane = if target_is_sec {
            &mut self.secondary_pane
        } else {
            &mut self.tabs[self.active_tab]
        };
        dst_pane.open_remote_loaded(session_id, site.clone(), remote_dir.clone(), items, true);
        self.net
            .list_dir_async(session_id, remote_dir, target_is_sec);
        self.show_toast(format!(
            "Opened {} in both panes — Copy & Move now execute instantaneously server-side",
            site.display_title()
        ));
    }

    /// Returns `true` when Dual-Pane mode is active and both Left and Right panes are connected
    /// to the **exact same remote server** (enabling instant server-side Copy/Move!).
    pub fn both_panes_on_same_server(&self) -> bool {
        if !self.prefs.dual_pane {
            return false;
        }
        let (Some(a), Some(b)) = (
            self.secondary_pane.remote_session_id(),
            self.tabs[self.active_tab].remote_session_id(),
        ) else {
            return false;
        };
        a > 0 && b > 0 && self.net.are_same_server(a, b)
    }

    /// Navigate via the Windows-Explorer-style Address Bar (`C:\...`, `%APPDATA%`,
    /// `D:\backup.7z\inner`, `/var/log`, `sftp://user@host:22/path`, `ftps://...`, `ftp://...`).
    pub fn navigate_from_address_bar(&mut self, raw_input: String, pane_is_secondary: bool) {
        let trimmed = raw_input.trim();
        if trimmed.is_empty() {
            return;
        }

        // 1. Remote URI (`sftp://`, `ssh://`, `ftps://`, `ftpsi://`, `ftp://`)
        if let Some(uri) = parse_remote_uri(trimmed) {
            // Check if current or opposite pane already holds an active session for this host
            for existing_id in [
                self.tabs[self.active_tab].remote_session_id(),
                self.secondary_pane.remote_session_id(),
            ]
            .into_iter()
            .flatten()
            {
                if let Some(conn) = self.net.get_connection(existing_id) {
                    let s = conn.site();
                    if s.protocol == uri.protocol
                        && s.host.eq_ignore_ascii_case(&uri.host)
                        && s.port == uri.port
                        && uri
                            .username
                            .as_deref()
                            .is_none_or(|u| s.username.eq_ignore_ascii_case(u))
                    {
                        let pane = if pane_is_secondary {
                            &mut self.secondary_pane
                        } else {
                            &mut self.tabs[self.active_tab]
                        };
                        pane.open_remote_loaded(
                            existing_id,
                            s.clone(),
                            uri.path.clone(),
                            Vec::new(),
                            true,
                        );
                        self.navigate_remote_dir(existing_id, uri.path, pane_is_secondary, false);
                        return;
                    }
                }
            }

            // Check encrypted Vault for a matching saved profile
            if let Some(saved) = self.vault.find_matching_site(
                uri.protocol,
                &uri.host,
                uri.port,
                uri.username.as_deref(),
            ) {
                self.connect_site(saved, Some(uri.path), pane_is_secondary, false);
                return;
            }

            // Anonymous FTP shortcut (`ftp://mirror.org/pub` with no username) -> connect directly!
            if uri.protocol == ProtocolKind::Ftp && uri.username.is_none() {
                let anon = SiteProfile {
                    label: uri.host.clone(),
                    protocol: ProtocolKind::Ftp,
                    host: uri.host,
                    port: uri.port,
                    username: "anonymous".into(),
                    auth: AuthConfig::Anonymous,
                    default_remote_dir: uri.path.clone(),
                    ..Default::default()
                };
                self.connect_site(anon, Some(uri.path), pane_is_secondary, false);
                return;
            }

            // Otherwise open Quick-Connect pre-populated with this exact URI
            let draft = SiteProfile {
                label: uri.host.clone(),
                protocol: uri.protocol,
                host: uri.host,
                port: uri.port,
                username: uri.username.unwrap_or_default(),
                default_remote_dir: uri.path,
                ..Default::default()
            };
            self.site_modal.load_site(&draft);
            self.site_modal.selected_site_id = None;
            self.site_modal.ssh_agent_available = zipcat_sys::is_openssh_agent_available();
            self.site_modal.focus_host_on_open = true;
            self.site_modal.open = true;
            return;
        }

        // 2. POSIX remote path (`/var/backups`) typed while inside a Remote pane
        let cur_remote_sess = if pane_is_secondary {
            self.secondary_pane.remote_session_id()
        } else {
            self.tabs[self.active_tab].remote_session_id()
        };
        if let Some(sess_id) = cur_remote_sess
            && trimmed.starts_with('/')
        {
            self.navigate_remote_dir(sess_id, trimmed.to_owned(), pane_is_secondary, true);
            return;
        }

        // 2b. `vc://container/subpath` or `/subpath` typed inside a mounted VeraCrypt pane
        let cur_vc_id = if pane_is_secondary {
            self.secondary_pane.vc_mount_id()
        } else {
            self.tabs[self.active_tab].vc_mount_id()
        };
        if let Some(rest) = trimmed.strip_prefix("vc://") {
            let (vol_name, sub) = match rest.split_once('/') {
                Some((v, s)) => (v, s),
                None => (rest, ""),
            };
            if let Some(found) = self
                .vc
                .list_mounts()
                .into_iter()
                .find(|m| m.container_name.eq_ignore_ascii_case(vol_name))
            {
                self.navigate_vc_dir(found.id, sub.to_owned(), pane_is_secondary, true);
                return;
            }
        } else if let Some(mid) = cur_vc_id
            && trimmed.starts_with('/')
        {
            self.navigate_vc_dir(mid, trimmed.to_owned(), pane_is_secondary, true);
            return;
        }

        // 3. Expand Windows `%ENV%` / `~` and resolve local folder, archive, or `archive.7z\subpath`
        let expanded = expand_windows_env_path(trimmed);
        let candidate = PathBuf::from(&expanded);
        if candidate.is_dir() {
            let pane = if pane_is_secondary {
                &mut self.secondary_pane
            } else {
                &mut self.tabs[self.active_tab]
            };
            pane.navigate_local(candidate, true);
            self.sync_inspector();
            return;
        }
        if candidate.is_file() {
            if ArchiveFormat::from_path(&candidate).is_some() {
                self.try_enter_archive(candidate, None, pane_is_secondary);
            } else if is_veracrypt_extension(&candidate) {
                self.open_vc_manager(VcModalTab::Mount, Some(candidate), pane_is_secondary);
            } else if let Some(parent) = candidate.parent() {
                let focus_name = candidate
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned());
                let pane = if pane_is_secondary {
                    &mut self.secondary_pane
                } else {
                    &mut self.tabs[self.active_tab]
                };
                pane.navigate_local(parent.to_path_buf(), true);
                pane.focused = focus_name;
                self.sync_inspector();
            }
            return;
        }

        // Check if an ancestor of `candidate` is an archive file (`C:\data\release.7z\bin\app`)
        let mut probe = candidate.as_path();
        while let Some(parent) = probe.parent() {
            if parent.is_file() && ArchiveFormat::from_path(parent).is_some() {
                let sub = candidate
                    .strip_prefix(parent)
                    .map(|r| r.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                if let Ok(summary) = list_archive(parent, None) {
                    let pane = if pane_is_secondary {
                        &mut self.secondary_pane
                    } else {
                        &mut self.tabs[self.active_tab]
                    };
                    pane.open_archive_loaded(parent.to_path_buf(), summary, sub, None, true);
                    self.sync_inspector();
                    return;
                }
            }
            probe = parent;
        }

        self.show_toast(format!("Path not found: {trimmed}"));
    }

    pub fn navigate_pane_up(&mut self, pane_is_secondary: bool) {
        let action = {
            let pane = if pane_is_secondary {
                &self.secondary_pane
            } else {
                &self.tabs[self.active_tab]
            };
            match &pane.location {
                PaneLocation::Remote {
                    session_id,
                    remote_dir,
                    ..
                } => parent_remote_path(remote_dir).map(|p| (*session_id, p)),
                PaneLocation::RemoteArchive {
                    session_id,
                    parent_remote_dir,
                    subpath,
                    ..
                } => {
                    if subpath.is_empty() {
                        Some((*session_id, parent_remote_dir.clone()))
                    } else {
                        None
                    }
                }
                _ => None,
            }
        };

        if let Some((sess_id, parent_remote)) = action {
            self.navigate_remote_dir(sess_id, parent_remote, pane_is_secondary, true);
            return;
        }

        let pane = if pane_is_secondary {
            &mut self.secondary_pane
        } else {
            &mut self.tabs[self.active_tab]
        };
        match &pane.location {
            PaneLocation::Archive {
                archive_path,
                subpath,
                ..
            } => {
                if !subpath.is_empty() {
                    let parent_sub = subpath
                        .rsplit_once('/')
                        .map(|(p, _)| p.to_owned())
                        .unwrap_or_default();
                    pane.set_archive_subpath(parent_sub, true);
                } else if let Some(parent_dir) = archive_path.parent().map(Path::to_path_buf) {
                    let arch_name = archive_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned());
                    pane.navigate_local(parent_dir, true);
                    pane.focused = arch_name;
                }
            }
            PaneLocation::RemoteArchive { subpath, .. } if !subpath.is_empty() => {
                let parent_sub = subpath
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_owned())
                    .unwrap_or_default();
                pane.set_archive_subpath(parent_sub, true);
            }
            PaneLocation::Local { dir, .. } => {
                if let Some(parent) = dir.parent().map(Path::to_path_buf) {
                    let prev_name = dir.file_name().map(|n| n.to_string_lossy().into_owned());
                    pane.navigate_local(parent, true);
                    pane.focused = prev_name;
                }
            }
            PaneLocation::VeraCrypt {
                mount_id,
                summary,
                vc_dir,
                ..
            } => {
                let mid = *mount_id;
                if !vc_dir.is_empty() {
                    let parent_vc = vc_dir
                        .rsplit_once('/')
                        .map(|(p, _)| p.to_owned())
                        .unwrap_or_default();
                    self.navigate_vc_dir(mid, parent_vc, pane_is_secondary, true);
                    return;
                } else if let Some(parent_dir) = summary
                    .source_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty() && p.exists())
                    .map(Path::to_path_buf)
                {
                    let cname = summary.container_name.clone();
                    pane.navigate_local(parent_dir, true);
                    pane.focused = Some(cname);
                }
            }
            _ => {}
        }
        self.sync_inspector();
    }

    pub fn refresh_pane(&mut self, pane_is_secondary: bool) {
        let remote_target = {
            let pane = if pane_is_secondary {
                &self.secondary_pane
            } else {
                &self.tabs[self.active_tab]
            };
            match &pane.location {
                PaneLocation::Remote {
                    session_id,
                    remote_dir,
                    ..
                } => Some((*session_id, remote_dir.clone())),
                _ => None,
            }
        };

        if let Some((sess_id, r_dir)) = remote_target {
            if sess_id > 0 {
                self.navigate_remote_dir(sess_id, r_dir, pane_is_secondary, false);
            }
            return;
        }

        let pane = if pane_is_secondary {
            &mut self.secondary_pane
        } else {
            &mut self.tabs[self.active_tab]
        };
        match &pane.location {
            PaneLocation::Local { dir, .. } => {
                let d = dir.clone();
                let prev_focus = pane.focused.clone();
                pane.navigate_local(d, false);
                if prev_focus.is_some() {
                    pane.focused = prev_focus;
                }
            }
            PaneLocation::Archive {
                archive_path,
                subpath,
                passphrase,
                ..
            } => {
                let p = archive_path.clone();
                let sub = subpath.clone();
                let pw = passphrase.clone();
                if let Ok(summary) = list_archive(&p, pw.as_ref()) {
                    pane.open_archive_loaded(p, summary, sub, pw, false);
                }
            }
            PaneLocation::VeraCrypt {
                mount_id, vc_dir, ..
            } => {
                let mid = *mount_id;
                let dir_c = vc_dir.clone();
                if let Some(vol) = self.vc.get_volume(mid) {
                    let prev_foc = pane.focused.clone();
                    let sum = vol.summary();
                    match vol.list_entries(&dir_c) {
                        Ok(items) => pane.open_vc_loaded(sum, dir_c, items, None, false),
                        Err(e) => {
                            pane.open_vc_loaded(sum, dir_c, Vec::new(), Some(e.to_string()), false)
                        }
                    }
                    if prev_foc.is_some() {
                        pane.focused = prev_foc;
                    }
                } else {
                    pane.navigate_local(default_start_dir(), false);
                }
            }
            _ => {}
        }
        // Keep drive list fresh in case a WinFsp drive letter was mounted or dismounted
        self.drives = list_drives();
    }

    /// Execute Dual-Pane transfer from `from_secondary` pane to the opposite pane.
    /// Automatically detects **same-server remote pairs** to send instant server-side
    /// Copy/Move signals without downloading or uploading locally!
    pub fn execute_dual_pane_transfer(&mut self, from_secondary: bool, is_move: bool) {
        if !self.prefs.dual_pane {
            self.show_toast("Enable Dual Pane mode to transfer between panes");
            return;
        }

        let (src_pane, dst_pane) = if from_secondary {
            (&self.secondary_pane, &self.tabs[self.active_tab])
        } else {
            (&self.tabs[self.active_tab], &self.secondary_pane)
        };

        match (&src_pane.location, &dst_pane.location) {
            // 1. Remote -> Remote (Same Server => Instant Server-Side Signal; Different => Zero-Disk RAM Relay)
            (
                PaneLocation::Remote {
                    session_id: src_sess,
                    ..
                },
                PaneLocation::Remote {
                    session_id: dst_sess,
                    remote_dir: dst_dir,
                    ..
                },
            ) => {
                let entries = src_pane.selected_remote_entries();
                if entries.is_empty() {
                    self.show_toast("Select one or more remote items to transfer");
                    return;
                }
                let dst_dir = dst_dir.clone();
                let s_id = *src_sess;
                let d_id = *dst_sess;
                if self.net.are_same_server(s_id, d_id) {
                    self.net
                        .execute_server_side_transfer(s_id, entries, dst_dir, is_move);
                } else {
                    let (Some(src_conn), Some(dst_conn)) = (
                        self.net.get_connection(s_id),
                        self.net.get_connection(d_id),
                    ) else {
                        return;
                    };
                    self.prefs.show_transfer_drawer = true;
                    self.net.transfers.enqueue(TransferRequest::RemoteRelay {
                        src_conn,
                        dst_conn,
                        entries,
                        remote_dest_dir: dst_dir,
                    });
                }
            }
            // 2. Local -> Remote (Multi-threaded Upload)
            (
                PaneLocation::Local { .. },
                PaneLocation::Remote {
                    session_id,
                    remote_dir,
                    ..
                },
            ) => {
                let local_paths = src_pane.selected_local_paths();
                if local_paths.is_empty() {
                    self.show_toast("Select local files or folders to upload");
                    return;
                }
                let Some(conn) = self.net.get_connection(*session_id) else {
                    return;
                };
                self.prefs.show_transfer_drawer = true;
                self.net.transfers.enqueue(TransferRequest::Upload {
                    conn,
                    local_paths,
                    remote_dest_dir: remote_dir.clone(),
                    conflict: self.prefs.transfer_conflict_policy,
                });
            }
            // 3. Remote -> Local (Multi-threaded Download + Segmented Large Files + .zcpart Resume)
            (
                PaneLocation::Remote { session_id, .. },
                PaneLocation::Local { dir: local_dir, .. },
            ) => {
                let entries = src_pane.selected_remote_entries();
                if entries.is_empty() {
                    self.show_toast("Select remote files or folders to download");
                    return;
                }
                let Some(conn) = self.net.get_connection(*session_id) else {
                    return;
                };
                self.prefs.show_transfer_drawer = true;
                self.net.transfers.enqueue(TransferRequest::Download {
                    conn,
                    entries,
                    local_dest_dir: local_dir.clone(),
                    conflict: self.prefs.transfer_conflict_policy,
                    preserve_motw: self.prefs.preserve_motw,
                });
            }
            // 4. Local Archive -> Remote (Zero-Temp-Disk Decrypted Stream Upload!)
            (
                PaneLocation::Archive {
                    archive_path,
                    passphrase,
                    ..
                },
                PaneLocation::Remote {
                    session_id,
                    remote_dir,
                    ..
                },
            ) => {
                let Some(dst_conn) = self.net.get_connection(*session_id) else {
                    return;
                };
                let sel = src_pane.selected_archive_paths();
                let selected_entries = if sel.is_empty() { None } else { Some(sel) };
                self.prefs.show_transfer_drawer = true;
                self.net.transfers.enqueue(TransferRequest::ArchiveToRemote {
                    archive_path: archive_path.clone(),
                    passphrase: passphrase.clone(),
                    selected_entries,
                    dst_conn,
                    remote_dest_dir: remote_dir.clone(),
                });
                self.show_toast("Streaming archive entries directly to remote server…");
            }
            // 5. Remote -> Local Folder as New Compressed Archive (or into open Archive)
            (
                PaneLocation::Remote { session_id, .. },
                PaneLocation::Archive {
                    archive_path,
                    summary,
                    passphrase,
                    ..
                },
            ) => {
                let entries = src_pane.selected_remote_entries();
                if entries.is_empty() {
                    self.show_toast("Select remote items to pack into archive");
                    return;
                }
                let Some(src_conn) = self.net.get_connection(*session_id) else {
                    return;
                };
                let create_opts = CreateOptions {
                    format: summary.format,
                    level: CompressionLevel::Normal,
                    threads: self.prefs.default_threads,
                    encryption: EncryptOptions {
                        passphrase: passphrase.clone(),
                        encrypt_filenames: summary.headers_encrypted,
                    },
                    split_volume_bytes: None,
                };
                self.prefs.show_transfer_drawer = true;
                self.net.transfers.enqueue(TransferRequest::RemoteToArchive {
                    src_conn,
                    entries,
                    dest_archive_path: archive_path.clone(),
                    create_opts,
                });
            }
            // 6. Local -> Archive
            (
                PaneLocation::Local { .. },
                PaneLocation::Archive {
                    archive_path,
                    subpath,
                    passphrase,
                    ..
                },
            ) => {
                let paths = src_pane.selected_local_paths();
                let arch = archive_path.clone();
                let sub = subpath.clone();
                let pw = passphrase.clone();
                self.transfer_local_into_archive(paths, arch, sub, pw);
            }
            // 7. Archive -> Local (Quick Extract Selected into Other Pane's Local Folder)
            (
                PaneLocation::Archive {
                    archive_path,
                    passphrase,
                    ..
                },
                PaneLocation::Local { dir: dest_dir, .. },
            ) => {
                let arch = archive_path.clone();
                let pw = passphrase.clone();
                let dest = dest_dir.clone();
                self.quick_extract_archive(arch, dest, pw);
            }
            // 8. Local -> Local Copy / Move
            (PaneLocation::Local { .. }, PaneLocation::Local { dir: dst_dir, .. }) => {
                let paths = src_pane.selected_local_paths();
                if paths.is_empty() {
                    self.show_toast("Select local items to transfer");
                    return;
                }
                let dst_dir = dst_dir.clone();
                let mut count = 0usize;
                for p in paths {
                    if let Some(name) = p.file_name() {
                        let tgt = dst_dir.join(name);
                        if p == tgt {
                            continue;
                        }
                        let ok = if is_move {
                            fs::rename(&p, &tgt).is_ok()
                        } else if p.is_file() {
                            fs::copy(&p, &tgt).is_ok()
                        } else {
                            copy_local_dir_recursive(&p, &tgt).is_ok()
                        };
                        if ok {
                            count += 1;
                        }
                    }
                }
                self.refresh_pane(false);
                self.refresh_pane(true);
                self.show_toast(format!(
                    "{} {count} local item(s)",
                    if is_move { "Moved" } else { "Copied" }
                ));
            }
            // 9. Local -> VeraCrypt Vault (Encrypt & Import into Mounted Container)
            (
                PaneLocation::Local { .. },
                PaneLocation::VeraCrypt {
                    mount_id, vc_dir, ..
                },
            ) => {
                let paths = src_pane.selected_local_paths();
                let mid = *mount_id;
                let dst = vc_dir.clone();
                self.transfer_local_into_vc(paths, mid, dst, is_move);
            }
            // 10. VeraCrypt Vault -> Local (Decrypt & Extract to Local Folder)
            (
                PaneLocation::VeraCrypt { mount_id, .. },
                PaneLocation::Local { dir: dst_dir, .. },
            ) => {
                let entries = src_pane.selected_vc_entries();
                let mid = *mount_id;
                let dst = dst_dir.clone();
                self.extract_vc_entries_to_local(entries, mid, dst, is_move);
            }
            // 11. VeraCrypt Vault -> VeraCrypt Vault (Vault-to-Vault Encrypted Stream!)
            (
                PaneLocation::VeraCrypt {
                    mount_id: src_mid, ..
                },
                PaneLocation::VeraCrypt {
                    mount_id: dst_mid,
                    vc_dir: dst_vc_dir,
                    ..
                },
            ) => {
                let entries = src_pane.selected_vc_entries();
                let s_id = *src_mid;
                let d_id = *dst_mid;
                let d_dir = dst_vc_dir.clone();
                self.transfer_vc_to_vc(entries, s_id, d_id, d_dir, is_move);
            }
            // 12. Archive -> VeraCrypt Vault
            (
                PaneLocation::Archive {
                    archive_path,
                    subpath,
                    passphrase,
                    ..
                },
                PaneLocation::VeraCrypt {
                    mount_id,
                    vc_dir: dst_vc_dir,
                    ..
                },
            ) => {
                let sel = src_pane.selected_archive_paths();
                let arch = archive_path.clone();
                let sub = subpath.clone();
                let pw = passphrase.clone();
                let mid = *mount_id;
                let dst_vc = dst_vc_dir.clone();
                self.transfer_archive_into_vc(arch, sub, sel, pw, mid, dst_vc);
            }
            _ => {}
        }
    }

    fn open_initial_path(&mut self, path: PathBuf) {
        if path.is_dir() {
            self.tabs[0].navigate_local(path, false);
        } else if path.is_file() {
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("torrent"))
            {
                self.handle_incoming_download_arg(path.display().to_string());
            } else if ArchiveFormat::from_path(&path).is_some() {
                self.try_enter_archive(path, None, false);
            } else if is_veracrypt_extension(&path) {
                if let Some(parent) = path.parent() {
                    self.tabs[0].navigate_local(parent.to_path_buf(), false);
                    if let Some(name) = path.file_name() {
                        self.tabs[0].focused = Some(name.to_string_lossy().into_owned());
                    }
                }
                self.open_vc_manager(VcModalTab::Mount, Some(path), false);
            } else if let Some(parent) = path.parent() {
                self.tabs[0].navigate_local(parent.to_path_buf(), false);
                if let Some(name) = path.file_name() {
                    self.tabs[0].focused = Some(name.to_string_lossy().into_owned());
                }
            }
        }
    }

    fn handle_shell_invocation(&mut self, verb: &str, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        let context_dir = if paths.len() == 1 && paths[0].is_dir() && verb == "open" {
            paths[0].clone()
        } else {
            paths[0]
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(default_start_dir)
        };
        self.tabs[0].navigate_local(context_dir.clone(), false);

        match verb {
            "open" => {
                self.open_initial_path(paths[0].clone());
            }
            "extract-here" => {
                let arch = paths[0].clone();
                let dest = arch
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or(context_dir);
                self.quick_extract_archive(arch, dest, None);
            }
            "extract-sub" => {
                let arch = paths[0].clone();
                let stem = clean_archive_stem(&arch);
                let dest = arch
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or(context_dir)
                    .join(stem);
                self.quick_extract_archive(arch, dest, None);
            }
            "extract-dialog" => {
                let arch = paths[0].clone();
                if let Some(name) = arch.file_name() {
                    self.tabs[0].focused = Some(name.to_string_lossy().into_owned());
                }
                self.open_extract_dialog_for_archive(arch, None);
            }
            "encrypt-dialog" => {
                let arch = paths[0].clone();
                self.encrypt_modal = EncryptModalState {
                    open: true,
                    source_archive: Some(arch),
                    current_passphrase: None,
                    use_7z_format: true,
                    new_password: String::new(),
                    confirm_password: String::new(),
                    encrypt_filenames: true,
                    error: None,
                };
            }
            "test" => {
                let arch = paths[0].clone();
                if let Err(ZipCatError::Encryption(_)) = list_archive(&arch, None) {
                    self.unlock_modal = Some(UnlockModalState {
                        archive_path: arch,
                        password: String::new(),
                        error: None,
                        follow_up: UnlockFollowUp::RunTest,
                        focus_input: true,
                    });
                } else {
                    self.spawn_test_job(arch, None);
                }
            }
            "quick-7z" => {
                self.quick_compress_paths(paths, ArchiveFormat::SevenZip);
            }
            "quick-zip" => {
                self.quick_compress_paths(paths, ArchiveFormat::Zip);
            }
            "compress-dialog" | "compress-encrypt-dialog" => {
                let focus_enc = verb == "compress-encrypt-dialog";
                let is_bg_dir =
                    paths.len() == 1 && paths[0].is_dir() && paths[0] == context_dir;
                let inputs = if is_bg_dir { Vec::new() } else { paths };
                let base_dir = if is_bg_dir {
                    context_dir.clone()
                } else {
                    inputs
                        .first()
                        .and_then(|p| p.parent().map(Path::to_path_buf))
                        .unwrap_or(context_dir)
                };
                let stem = suggested_stem_for_inputs(&inputs, &base_dir);
                self.compress_modal = CompressModalState {
                    open: true,
                    inputs,
                    dest_dir: base_dir,
                    archive_name: format!("{stem}.7z"),
                    format: ArchiveFormat::SevenZip,
                    level_idx: 3,
                    threads: self.prefs.default_threads,
                    split_choice: 0,
                    password: String::new(),
                    show_password: false,
                    encrypt_filenames: true,
                    focus_password: focus_enc,
                };
            }
            _ => {}
        }
    }

    pub fn quick_extract_archive(
        &mut self,
        archive_path: PathBuf,
        dest_dir: PathBuf,
        passphrase: Option<Passphrase>,
    ) {
        if passphrase.is_none() {
            match list_archive(&archive_path, None) {
                Err(ZipCatError::Encryption(_)) => {
                    self.unlock_modal = Some(UnlockModalState {
                        archive_path,
                        password: String::new(),
                        error: None,
                        follow_up: UnlockFollowUp::QuickExtractTo { dest_dir },
                        focus_input: true,
                    });
                    return;
                }
                Ok(summary) if summary.encrypted => {
                    self.unlock_modal = Some(UnlockModalState {
                        archive_path,
                        password: String::new(),
                        error: None,
                        follow_up: UnlockFollowUp::QuickExtractTo { dest_dir },
                        focus_input: true,
                    });
                    return;
                }
                _ => {}
            }
        }

        let opts = ExtractOptions {
            overwrite: OverwriteMode::Overwrite,
            preserve_motw: self.prefs.preserve_motw,
            selected_paths: None,
            strip_prefix: None,
        };
        let threads = self.prefs.default_threads;
        let tracker = ProgressTracker::new();
        let t_clone = Arc::clone(&tracker);
        let (tx, rx) = mpsc::channel();
        let dest_clone = dest_dir.clone();

        std::thread::spawn(move || {
            let res = extract_archive_with_options(
                &archive_path,
                &dest_clone,
                passphrase.as_ref(),
                &opts,
                Some(&t_clone),
            )
            .map(|count| JobCompletion::Extracted {
                dest_dir: dest_clone,
                count,
                open_after: false,
            });
            let _ = tx.send(res);
        });

        self.job = Some(RunningJob {
            title: format!("Extracting to {} ({threads} threads)…", dest_dir.display()),
            tracker,
            rx,
        });
    }

    fn quick_compress_paths(&mut self, inputs: Vec<PathBuf>, format: ArchiveFormat) {
        if inputs.is_empty() {
            return;
        }
        let dest_dir = inputs[0]
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(default_start_dir);
        let stem = suggested_stem_for_inputs(&inputs, &dest_dir);
        let file_name = format!("{stem}.{}", format.extension());
        let out_path = dest_dir.join(&file_name);
        let threads = self.prefs.default_threads;
        let opts = CreateOptions {
            format,
            level: CompressionLevel::Normal,
            threads,
            encryption: EncryptOptions::default(),
            split_volume_bytes: None,
        };

        let tracker = ProgressTracker::new();
        let t_clone = Arc::clone(&tracker);
        let (tx, rx) = mpsc::channel();
        let out_done = out_path.clone();

        std::thread::spawn(move || {
            let res =
                create_archive_with_progress(&out_path, &inputs, &opts, Some(&t_clone)).map(
                    |count| JobCompletion::Created {
                        archive_path: out_done,
                        count,
                    },
                );
            let _ = tx.send(res);
        });

        self.job = Some(RunningJob {
            title: format!("Compressing {file_name} ({threads} threads)…"),
            tracker,
            rx,
        });
    }

    pub fn apply_default_archive_handler(&mut self) {
        let Ok(exe_path) = std::env::current_exe() else {
            self.show_toast("Unable to resolve current executable path");
            return;
        };
        match zipcat_sys::set_default_archive_handler(&exe_path) {
            Ok(res) => {
                self.dl_ui.magnet_registered = zipcat_sys::is_magnet_handler_registered();
                self.is_default_handler = zipcat_sys::is_default_archive_handler();
                self.prefs.dismissed_default_app_prompt = true;
                self.prefs.save();
                if !res.locked_extensions.is_empty() {
                    let locked_list = res.locked_extensions.join(", ");
                    self.show_toast(format!(
                        "Applied ZipCat defaults — select ZipCat in Windows Settings for Windows-locked types ({locked_list})"
                    ));
                } else {
                    self.is_default_handler = true;
                    self.show_toast(
                        "ZipCat is now your default app for all supported archives, encrypted containers & magnet links",
                    );
                }
            }
            Err(e) => {
                self.show_toast(format!("Failed to set default handler: {e}"));
            }
        }
    }

    pub fn open_system_default_apps_settings(&mut self) {
        if let Ok(exe_path) = std::env::current_exe() {
            // Ensure Capabilities & RegisteredApplications are up to date before opening Windows Settings.
            let _ = zipcat_sys::register_magnet_handler_silent(&exe_path);
        }
        if zipcat_sys::open_windows_default_apps_for_zipcat() {
            self.show_toast("Opened Windows Settings → Default apps → ZipCat");
        } else {
            self.show_toast("Could not launch Windows Default Apps settings");
        }
    }

    pub fn dismiss_default_app_prompt(&mut self) {
        self.prefs.dismissed_default_app_prompt = true;
        self.prefs.save();
    }

    pub fn toggle_shell_extension(&mut self, enable: bool) {
        let Ok(exe_path) = std::env::current_exe() else {
            self.show_toast("Unable to resolve current executable path");
            return;
        };
        let dll_path = exe_path.with_file_name("zipcat_shell.dll");

        let res = if enable {
            zipcat_sys::register_shell_extension(&dll_path, &exe_path)
        } else {
            zipcat_sys::unregister_shell_extension()
        };

        match res {
            Ok(()) => {
                self.shell_registered = zipcat_sys::is_shell_extension_registered();
                self.show_toast(if enable {
                    "Enabled ZipCat in Windows Explorer context menu"
                } else {
                    "Removed ZipCat from Windows Explorer context menu"
                });
            }
            Err(e) => {
                self.shell_registered = zipcat_sys::is_shell_extension_registered();
                self.show_toast(format!("Explorer integration failed: {e}"));
            }
        }
    }

    pub fn active_pane(&self) -> &ExplorerPane {
        if self.prefs.dual_pane && self.secondary_focused {
            &self.secondary_pane
        } else {
            &self.tabs[self.active_tab_index()]
        }
    }

    pub fn active_pane_mut(&mut self) -> &mut ExplorerPane {
        if self.prefs.dual_pane && self.secondary_focused {
            &mut self.secondary_pane
        } else {
            let idx = self.active_tab_index();
            &mut self.tabs[idx]
        }
    }

    pub fn sync_inspector(&mut self) {
        if !self.prefs.show_inspector {
            return;
        }
        let pane_is_sec = self.prefs.dual_pane && self.secondary_focused;
        if pane_is_sec {
            self.inspector
                .update_from_pane(&self.secondary_pane, &self.net, &self.vc);
        } else {
            let idx = self.active_tab_index();
            self.inspector
                .update_from_pane(&self.tabs[idx], &self.net, &self.vc);
        }
    }

    pub fn show_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some(Toast {
            message: msg.into(),
            expires_at: Instant::now() + Duration::from_millis(3000),
        });
    }

    pub fn add_new_tab(&mut self) {
        let dir = self.tabs[self.active_tab].base_local_dir();
        self.tabs.push(ExplorerPane::new_at_dir(dir));
        self.active_tab = self.tabs.len() - 1;
        self.secondary_focused = false;
        self.sync_inspector();
    }

    pub fn close_tab(&mut self, idx: usize) {
        if idx >= self.tabs.len() {
            return;
        }
        if self.tabs.len() == 1 {
            if let PaneLocation::Archive { archive_path, .. } = &self.tabs[0].location
                && let Some(parent) = archive_path.parent().map(Path::to_path_buf)
            {
                let arch_name = archive_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned());
                self.tabs[0].navigate_local(parent, true);
                self.tabs[0].focused = arch_name;
                self.sync_inspector();
            } else if self.tabs[0].is_remote() || self.tabs[0].is_veracrypt() {
                let back_dir = self.tabs[0].base_local_dir();
                self.tabs[0].navigate_local(back_dir, true);
                self.sync_inspector();
            }
            return;
        }
        self.tabs.remove(idx);
        if idx < self.active_tab {
            self.active_tab -= 1;
        } else if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        }
        self.sync_inspector();
    }

    pub fn disconnect_pane_remote(&mut self, pane_is_secondary: bool) {
        if self.prefs.dual_pane {
            // In Dual-Pane mode, clicking Disconnect on either pane disconnects remote sessions
            // across both panes and returns the user cleanly to Single-Pane mode on local disk.
            let active_idx = self.active_tab_index();
            let mut sids = Vec::new();
            if let Some(s1) = self.tabs[active_idx].remote_session_id()
                && s1 > 0
            {
                sids.push(s1);
            }
            if let Some(s2) = self.secondary_pane.remote_session_id()
                && s2 > 0
                && !sids.contains(&s2)
            {
                sids.push(s2);
            }

            // Preserve whichever local folder the user already had open in either pane (if any).
            let primary_local = match &self.tabs[active_idx].location {
                PaneLocation::Local { dir, .. } => Some(dir.clone()),
                _ => None,
            };
            let secondary_local = match &self.secondary_pane.location {
                PaneLocation::Local { dir, .. } => Some(dir.clone()),
                _ => None,
            };

            if self.tabs[active_idx].is_remote() {
                let target_local = secondary_local
                    .unwrap_or_else(|| self.tabs[active_idx].base_local_dir());
                self.tabs[active_idx].navigate_local(target_local, true);
            }
            if self.secondary_pane.is_remote() {
                let sec_local = primary_local
                    .unwrap_or_else(|| self.secondary_pane.base_local_dir());
                self.secondary_pane.navigate_local(sec_local, true);
            }

            // Also return any background tabs referencing the disconnected session(s) to local disk.
            for tab in &mut self.tabs {
                if let Some(tsid) = tab.remote_session_id()
                    && sids.contains(&tsid)
                {
                    let back_local = tab.base_local_dir();
                    tab.navigate_local(back_local, true);
                }
            }

            for sid in sids {
                self.net.disconnect_session(sid);
            }

            self.prefs.dual_pane = false;
            self.secondary_focused = false;
            self.internal_drag = None;
            self.prefs.save();
            self.sync_inspector();
            self.show_toast("Disconnected from remote server — returned to local single-pane mode");
            return;
        }

        let active_idx = self.active_tab_index();
        let sess_id = if pane_is_secondary {
            self.secondary_pane.remote_session_id()
        } else {
            self.tabs[active_idx].remote_session_id()
        };

        let pane = if pane_is_secondary {
            &mut self.secondary_pane
        } else {
            &mut self.tabs[active_idx]
        };
        let fallback_local = pane.base_local_dir();
        pane.navigate_local(fallback_local, true);

        if let Some(sid) = sess_id
            && sid > 0
        {
            for tab in &mut self.tabs {
                if tab.remote_session_id() == Some(sid) {
                    let back_local = tab.base_local_dir();
                    tab.navigate_local(back_local, true);
                }
            }
            self.net.disconnect_session(sid);
        }
        self.sync_inspector();
        self.show_toast("Disconnected from remote server");
    }

    pub fn try_enter_archive(
        &mut self,
        archive_path: PathBuf,
        passphrase: Option<Passphrase>,
        pane_is_secondary: bool,
    ) {
        match list_archive(&archive_path, passphrase.as_ref()) {
            Ok(summary) => {
                let pane = if pane_is_secondary {
                    &mut self.secondary_pane
                } else {
                    &mut self.tabs[self.active_tab]
                };
                pane.open_archive_loaded(
                    archive_path,
                    summary,
                    String::new(),
                    passphrase,
                    true,
                );
                self.sync_inspector();
            }
            Err(ZipCatError::Encryption(_)) => {
                self.unlock_modal = Some(UnlockModalState {
                    archive_path,
                    password: String::new(),
                    error: passphrase.map(|_| "Incorrect passphrase. Please try again.".into()),
                    follow_up: UnlockFollowUp::BrowseArchive { pane_is_secondary },
                    focus_input: true,
                });
            }
            Err(err) => {
                self.show_toast(format!("Cannot open archive: {err}"));
            }
        }
    }

    pub fn open_compress_dialog_for_selection(&mut self, focus_encrypt: bool) {
        // If active pane is Remote, pack selected remote items into a local archive!
        if let PaneLocation::Remote { session_id, .. } = &self.active_pane().location {
            let entries = self.active_pane().selected_remote_entries();
            if entries.is_empty() {
                self.show_toast("Select remote files or folders to compress");
                return;
            }
            let sid = *session_id;
            let dest_base = if self.prefs.dual_pane {
                if self.secondary_focused {
                    self.tabs[self.active_tab].base_local_dir()
                } else {
                    self.secondary_pane.base_local_dir()
                }
            } else {
                default_start_dir()
            };
            let default_name = format!("{}.7z", entries[0].name);
            if let Some(target_arch) = rfd::FileDialog::new()
                .set_title("Compress Remote Items to Local Archive")
                .set_directory(&dest_base)
                .set_file_name(&default_name)
                .add_filter("Archives", &["7z", "zip", "tar.zst", "tar.gz", "tar"])
                .save_file()
                && let Some(src_conn) = self.net.get_connection(sid)
            {
                let fmt = ArchiveFormat::from_path(&target_arch).unwrap_or(ArchiveFormat::SevenZip);
                let opts = CreateOptions {
                    format: fmt,
                    level: CompressionLevel::Normal,
                    threads: self.prefs.default_threads,
                    encryption: EncryptOptions::default(),
                    split_volume_bytes: None,
                };
                self.prefs.show_transfer_drawer = true;
                self.net.transfers.enqueue(TransferRequest::RemoteToArchive {
                    src_conn,
                    entries,
                    dest_archive_path: target_arch,
                    create_opts: opts,
                });
                self.show_toast("Downloading & compressing remote items…");
            }
            return;
        }

        let inputs = self.active_pane().selected_local_paths();
        let base_dir = self.active_pane().base_local_dir();
        let stem = suggested_stem_for_inputs(&inputs, &base_dir);

        self.compress_modal = CompressModalState {
            open: true,
            inputs,
            dest_dir: base_dir,
            archive_name: format!("{stem}.7z"),
            format: ArchiveFormat::SevenZip,
            level_idx: 3,
            threads: self.prefs.default_threads,
            split_choice: 0,
            password: String::new(),
            show_password: false,
            encrypt_filenames: true,
            focus_password: focus_encrypt,
        };
    }

    pub fn open_extract_dialog(&mut self) {
        let Some((archive_path, pw)) = self.active_pane().target_archive_for_action() else {
            self.show_toast("Select or open an archive to extract");
            return;
        };
        self.open_extract_dialog_for_archive(archive_path, pw);
    }

    pub fn open_extract_dialog_for_archive(
        &mut self,
        archive_path: PathBuf,
        pw: Option<Passphrase>,
    ) {
        if pw.is_none()
            && let Err(ZipCatError::Encryption(_)) = list_archive(&archive_path, None)
        {
            self.unlock_modal = Some(UnlockModalState {
                archive_path,
                password: String::new(),
                error: None,
                follow_up: UnlockFollowUp::OpenExtractModal,
                focus_input: true,
            });
            return;
        }

        let selected_paths =
            if self.active_pane().is_in_archive() && !self.active_pane().checked.is_empty() {
                self.active_pane().selected_archive_paths()
            } else {
                Vec::new()
            };

        let clean_stem = clean_archive_stem(&archive_path);
        let parent = archive_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(default_start_dir);
        let default_dest = parent.join(clean_stem);

        self.extract_modal = ExtractModalState {
            open: true,
            archive_path,
            dest_dir: default_dest.display().to_string(),
            overwrite: OverwriteMode::Overwrite,
            password: pw.map(|p| p.as_str().to_owned()).unwrap_or_default(),
            selected_only: !selected_paths.is_empty(),
            selected_paths,
            open_folder_after: true,
            preserve_motw: self.prefs.preserve_motw,
        };
    }

    pub fn open_encrypt_dialog(&mut self) {
        if let Some((arch_path, pw)) = self.active_pane().target_archive_for_action() {
            self.encrypt_modal = EncryptModalState {
                open: true,
                source_archive: Some(arch_path),
                current_passphrase: pw,
                use_7z_format: true,
                new_password: String::new(),
                confirm_password: String::new(),
                encrypt_filenames: true,
                error: None,
            };
        } else {
            self.open_compress_dialog_for_selection(true);
        }
    }

    pub fn start_test_integrity(&mut self) {
        let Some((arch_path, pw)) = self.active_pane().target_archive_for_action() else {
            self.show_toast("Select or open an archive to test");
            return;
        };
        if pw.is_none()
            && let Err(ZipCatError::Encryption(_)) = list_archive(&arch_path, None)
        {
            self.unlock_modal = Some(UnlockModalState {
                archive_path: arch_path,
                password: String::new(),
                error: None,
                follow_up: UnlockFollowUp::RunTest,
                focus_input: true,
            });
            return;
        }
        self.spawn_test_job(arch_path, pw);
    }

    pub fn spawn_test_job(&mut self, arch_path: PathBuf, pw: Option<Passphrase>) {
        if self.job.is_some() {
            self.show_toast("Another operation is already running");
            return;
        }
        let name = arch_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archive".into());
        let tracker = ProgressTracker::new();
        let t_clone = Arc::clone(&tracker);
        let (tx, rx) = mpsc::channel();
        let threads = self.prefs.default_threads;

        std::thread::spawn(move || {
            let res = test_archive_with_progress(&arch_path, pw.as_ref(), Some(&t_clone))
                .map(|count| JobCompletion::Tested { count });
            let _ = tx.send(res);
        });

        self.job = Some(RunningJob {
            title: format!("Testing {name} integrity ({threads} threads)…"),
            tracker,
            rx,
        });
    }

    pub fn spawn_compress_job(&mut self) {
        if self.job.is_some() {
            self.show_toast("Another operation is already running");
            return;
        }
        let mut inputs = self.compress_modal.inputs.clone();
        if inputs.is_empty()
            && let Some(picked) = rfd::FileDialog::new()
                .set_title("Select files to compress")
                .pick_files()
        {
            inputs = picked;
        }
        if inputs.is_empty() {
            self.show_toast("Select at least one file or folder to compress");
            return;
        }

        let out_path =
            Path::new(&self.compress_modal.dest_dir).join(&self.compress_modal.archive_name);
        let level = CompressionLevel::ALL
            .get(self.compress_modal.level_idx)
            .copied()
            .unwrap_or(CompressionLevel::Normal);
        let split_volume_bytes = match self.compress_modal.split_choice {
            1 => Some(100 * 1024 * 1024),
            2 => Some(700 * 1024 * 1024),
            3 => Some(4092 * 1024 * 1024),
            _ => None,
        };
        let passphrase = (!self.compress_modal.password.is_empty())
            .then(|| Passphrase::new(self.compress_modal.password.clone()));
        let opts = CreateOptions {
            format: self.compress_modal.format,
            level,
            threads: self.compress_modal.threads.max(1),
            encryption: EncryptOptions {
                passphrase,
                encrypt_filenames: self.compress_modal.encrypt_filenames,
            },
            split_volume_bytes,
        };

        let title = format!(
            "Compressing {} ({} threads)…",
            self.compress_modal.archive_name, opts.threads
        );
        self.compress_modal.open = false;

        let tracker = ProgressTracker::new();
        let t_clone = Arc::clone(&tracker);
        let (tx, rx) = mpsc::channel();
        let out_for_done = if split_volume_bytes.is_some() {
            PathBuf::from(format!("{}.001", out_path.display()))
        } else {
            out_path.clone()
        };

        std::thread::spawn(move || {
            let res =
                create_archive_with_progress(&out_path, &inputs, &opts, Some(&t_clone)).map(
                    |count| JobCompletion::Created {
                        archive_path: out_for_done,
                        count,
                    },
                );
            let _ = tx.send(res);
        });

        self.job = Some(RunningJob { title, tracker, rx });
    }

    pub fn spawn_extract_job(&mut self) {
        if self.job.is_some() {
            self.show_toast("Another operation is already running");
            return;
        }
        let arch = self.extract_modal.archive_path.clone();
        let dest = PathBuf::from(self.extract_modal.dest_dir.trim());
        let pw = (!self.extract_modal.password.is_empty())
            .then(|| Passphrase::new(self.extract_modal.password.clone()));
        let selected_paths = if self.extract_modal.selected_only
            && !self.extract_modal.selected_paths.is_empty()
        {
            Some(self.extract_modal.selected_paths.clone())
        } else {
            None
        };
        let opts = ExtractOptions {
            overwrite: self.extract_modal.overwrite,
            preserve_motw: self.extract_modal.preserve_motw,
            selected_paths,
            strip_prefix: None,
        };
        let open_after = self.extract_modal.open_folder_after;
        let threads = self.prefs.default_threads;
        self.extract_modal.open = false;

        let tracker = ProgressTracker::new();
        let t_clone = Arc::clone(&tracker);
        let (tx, rx) = mpsc::channel();
        let dest_clone = dest.clone();

        std::thread::spawn(move || {
            let res = extract_archive_with_options(
                &arch,
                &dest_clone,
                pw.as_ref(),
                &opts,
                Some(&t_clone),
            )
            .map(|count| JobCompletion::Extracted {
                dest_dir: dest_clone,
                count,
                open_after,
            });
            let _ = tx.send(res);
        });

        self.job = Some(RunningJob {
            title: format!("Extracting to {} ({threads} threads)…", dest.display()),
            tracker,
            rx,
        });
    }

    pub fn spawn_reencrypt_job(&mut self) {
        let Some(src_arch) = self.encrypt_modal.source_archive.clone() else {
            return;
        };
        if self.encrypt_modal.new_password.is_empty() {
            self.encrypt_modal.error = Some("Enter a passphrase to encrypt this archive.".into());
            return;
        }
        if self.encrypt_modal.new_password != self.encrypt_modal.confirm_password {
            self.encrypt_modal.error = Some("Passphrases do not match.".into());
            return;
        }
        let target_format =
            if self.encrypt_modal.use_7z_format || self.encrypt_modal.encrypt_filenames {
                ArchiveFormat::SevenZip
            } else {
                ArchiveFormat::Zip
            };
        let target_path = if ArchiveFormat::from_path(&src_arch) == Some(target_format) {
            src_arch.clone()
        } else {
            src_arch.with_extension(target_format.extension())
        };

        let cur_pw = self.encrypt_modal.current_passphrase.clone();
        let new_pw = Passphrase::new(self.encrypt_modal.new_password.clone());
        let new_pw_for_done = new_pw.clone();
        let enc_names =
            self.encrypt_modal.encrypt_filenames && target_format.supports_filename_encryption();
        let threads = self.prefs.default_threads;
        let opts = CreateOptions {
            format: target_format,
            level: CompressionLevel::High,
            threads,
            encryption: EncryptOptions {
                passphrase: Some(new_pw),
                encrypt_filenames: enc_names,
            },
            split_volume_bytes: None,
        };
        self.encrypt_modal.open = false;

        let tracker = ProgressTracker::new();
        let t_clone = Arc::clone(&tracker);
        let (tx, rx) = mpsc::channel();
        let tgt_clone = target_path.clone();

        std::thread::spawn(move || {
            let res =
                reencrypt_archive(&src_arch, &tgt_clone, cur_pw.as_ref(), &opts, Some(&t_clone))
                    .map(|count| JobCompletion::Reencrypted {
                        archive_path: tgt_clone,
                        passphrase: Some(new_pw_for_done),
                        count,
                    });
            let _ = tx.send(res);
        });

        self.job = Some(RunningJob {
            title: format!(
                "Encrypting archive with AES-256{} ({threads} threads)…",
                if enc_names { " + Header Lock" } else { "" }
            ),
            tracker,
            rx,
        });
    }

    pub fn delete_selected_in_active_pane(&mut self) {
        if self.job.is_some() {
            self.show_toast("Another operation is already running");
            return;
        }
        match &self.active_pane().location {
            PaneLocation::Remote { session_id, .. } => {
                let entries = self.active_pane().selected_remote_entries();
                if entries.is_empty() {
                    self.show_toast("Select one or more remote items to delete");
                    return;
                }
                self.net.delete_entries_async(*session_id, entries);
            }
            PaneLocation::RemoteArchive { .. } => {
                self.show_toast("Remote ZIP range view is read-only — download to edit");
            }
            PaneLocation::Archive {
                archive_path,
                passphrase,
                ..
            } => {
                let targets = self.active_pane().selected_archive_paths();
                if targets.is_empty() {
                    self.show_toast("Select one or more archive entries to delete");
                    return;
                }
                let arch = archive_path.clone();
                let pw = passphrase.clone();
                let tracker = ProgressTracker::new();
                let t_clone = Arc::clone(&tracker);
                let (tx, rx) = mpsc::channel();

                std::thread::spawn(move || {
                    let res =
                        delete_entries(&arch, &targets, pw.as_ref(), Some(&t_clone)).map(|n| {
                            JobCompletion::Modified {
                                message: format!("Removed {n} item(s) from archive"),
                            }
                        });
                    let _ = tx.send(res);
                });

                self.job = Some(RunningJob {
                    title: "Updating archive…".into(),
                    tracker,
                    rx,
                });
            }
            PaneLocation::Local { .. } => {
                let targets = self.active_pane().selected_local_paths();
                if targets.is_empty() {
                    self.show_toast("Select one or more files to delete");
                    return;
                }
                let mut deleted = 0usize;
                for p in targets {
                    let res = if p.is_dir() {
                        fs::remove_dir_all(&p)
                    } else {
                        fs::remove_file(&p)
                    };
                    if res.is_ok() {
                        deleted += 1;
                    }
                }
                let is_sec = self.prefs.dual_pane && self.secondary_focused;
                self.refresh_pane(is_sec);
                self.sync_inspector();
                self.show_toast(format!("Deleted {deleted} local item(s)"));
            }
            PaneLocation::VeraCrypt { mount_id, .. } => {
                let entries = self.active_pane().selected_vc_entries();
                if entries.is_empty() {
                    self.show_toast("Select one or more encrypted vault items to delete");
                    return;
                }
                let Some(vol) = self.vc.get_volume(*mount_id) else {
                    return;
                };
                if vol.is_read_only_mount() {
                    self.show_toast("Volume is mounted read-only");
                    return;
                }
                let mut deleted = 0usize;
                let mut last_err = None;
                for e in entries {
                    match vol.delete_recursive(&e.full_path) {
                        Ok(()) => deleted += 1,
                        Err(err) => last_err = Some(err.to_string()),
                    }
                }
                self.refresh_pane(false);
                if self.prefs.dual_pane {
                    self.refresh_pane(true);
                }
                self.sync_inspector();
                if let Some(err) = last_err
                    && deleted == 0
                {
                    self.show_toast(format!("Delete failed: {err}"));
                } else {
                    self.show_toast(format!("Deleted {deleted} item(s) from encrypted vault"));
                }
            }
        }
    }

    pub fn transfer_local_into_archive(
        &mut self,
        inputs: Vec<PathBuf>,
        archive_path: PathBuf,
        subpath: String,
        passphrase: Option<Passphrase>,
    ) {
        if inputs.is_empty() {
            self.show_toast("Select local files to add into the archive");
            return;
        }
        if self.job.is_some() {
            self.show_toast("Another operation is already running");
            return;
        }
        let tracker = ProgressTracker::new();
        let t_clone = Arc::clone(&tracker);
        let (tx, rx) = mpsc::channel();
        let threads = self.prefs.default_threads;

        std::thread::spawn(move || {
            let res = add_paths_to_archive(
                &archive_path,
                &inputs,
                &subpath,
                passphrase.as_ref(),
                Some(&t_clone),
            )
            .map(|n| JobCompletion::Modified {
                message: format!("Added {n} file(s) into archive"),
            });
            let _ = tx.send(res);
        });

        self.job = Some(RunningJob {
            title: format!("Adding files into archive ({threads} threads)…"),
            tracker,
            rx,
        });
    }

    /// Start either an in-app Dual-Pane Copy drag (when Dual-Pane mode is active) or an
    /// immediate Win32 OLE outbound drag to Windows Explorer (when in Single-Pane mode).
    pub fn begin_pane_drag(&mut self, pane_is_secondary: bool, dragged_name: String) {
        if self.pending_outbound_drag.is_some() || self.internal_drag.is_some() {
            return;
        }
        if !self.prefs.dual_pane {
            self.prepare_outbound_drag(pane_is_secondary, &dragged_name);
            return;
        }
        let tab_idx = self.active_tab_index();
        let pane = if pane_is_secondary {
            &self.secondary_pane
        } else {
            &self.tabs[tab_idx]
        };
        let item_count = if pane.checked.contains(&dragged_name) {
            pane.checked.len()
        } else {
            1
        };
        let label = if item_count == 1 {
            format!("Copy \"{}\"", dragged_name)
        } else {
            format!("Copy {} items", item_count)
        };
        self.internal_drag = Some(InternalPaneDrag {
            source_is_secondary: pane_is_secondary,
            dragged_name,
            label,
        });
    }

    /// Complete an in-app Dual-Pane drag by **copying** (`is_move = false`) the dragged item(s)
    /// into the opposite pane without ever modifying or deleting the source files.
    pub fn finish_dual_pane_drop_copy(&mut self, drag: InternalPaneDrag) {
        let tab_idx = self.active_tab_index();
        let src_pane = if drag.source_is_secondary {
            &mut self.secondary_pane
        } else {
            &mut self.tabs[tab_idx]
        };
        if !src_pane.checked.contains(&drag.dragged_name) {
            src_pane.checked.clear();
            src_pane.focused = Some(drag.dragged_name);
        }
        self.secondary_focused = drag.source_is_secondary;
        self.execute_dual_pane_transfer(drag.source_is_secondary, false);
    }

    /// Select all items in the currently focused Explorer pane (`Ctrl+A`).
    pub fn select_all_in_active_pane(&mut self) {
        let pane = self.active_pane_mut();
        pane.checked.clear();
        match &pane.location {
            PaneLocation::Local { items, .. } => {
                for i in items {
                    pane.checked.insert(i.name.clone());
                }
            }
            PaneLocation::Archive { tree, subpath, .. }
            | PaneLocation::RemoteArchive { tree, subpath, .. } => {
                for i in tree.list_dir(subpath) {
                    pane.checked.insert(i.name.clone());
                }
            }
            PaneLocation::Remote { items, .. } => {
                for i in items {
                    pane.checked.insert(i.name.clone());
                }
            }
            PaneLocation::VeraCrypt { items, .. } => {
                for i in items {
                    pane.checked.insert(i.name.clone());
                }
            }
        }
        self.sync_inspector();
    }

    /// Prepare an outbound OLE drag payload from a Local, Archive, or Remote pane so the user
    /// can drag directly into Windows Explorer or external applications.
    pub fn prepare_outbound_drag(&mut self, pane_is_secondary: bool, dragged_name: &str) {
        if self.pending_outbound_drag.is_some() {
            return;
        }
        let tab_idx = self.active_tab_index();
        let pane = if pane_is_secondary {
            &self.secondary_pane
        } else {
            &self.tabs[tab_idx]
        };

        match &pane.location {
            PaneLocation::Local { items, .. } => {
                let paths = if pane.checked.contains(dragged_name) {
                    pane.selected_local_paths()
                } else {
                    items
                        .iter()
                        .find(|i| i.name == dragged_name)
                        .map(|i| vec![i.path.clone()])
                        .unwrap_or_default()
                };
                if !paths.is_empty() {
                    self.pending_outbound_drag = Some(zipcat_sys::OutboundDragSource::LocalPaths(paths));
                }
            }
            PaneLocation::Archive {
                archive_path,
                summary,
                tree,
                subpath,
                passphrase,
            } => {
                let list = tree.list_dir(subpath);
                let (selected_paths, top_level_names): (Vec<String>, Vec<String>) =
                    if pane.checked.contains(dragged_name) {
                        let matched: Vec<_> = list
                            .iter()
                            .filter(|i| pane.checked.contains(&i.name))
                            .collect();
                        (
                            matched.iter().map(|i| i.full_path.clone()).collect(),
                            matched.iter().map(|i| i.name.clone()).collect(),
                        )
                    } else if let Some(item) = list.iter().find(|i| i.name == dragged_name) {
                        (vec![item.full_path.clone()], vec![item.name.clone()])
                    } else {
                        (Vec::new(), Vec::new())
                    };
                if selected_paths.is_empty() {
                    return;
                }

                let raw_descs = collect_drag_descriptors(summary, &selected_paths, subpath);
                if raw_descs.is_empty() {
                    return;
                }
                let descriptors: Vec<zipcat_sys::VirtualDragItem> = raw_descs
                    .into_iter()
                    .map(|(relative_path, is_dir, size)| zipcat_sys::VirtualDragItem {
                        relative_path,
                        is_dir,
                        size,
                    })
                    .collect();

                let arch = archive_path.clone();
                let pw = passphrase.clone();
                let sel = selected_paths;
                let strip = (!subpath.is_empty()).then(|| subpath.clone());
                let preserve_motw = self.prefs.preserve_motw;

                let materializer: zipcat_sys::drag_out::DragMaterializer = Arc::new(move || {
                    let staging = zipcat_sys::create_ephemeral_drag_dir()
                        .map_err(|e| format!("Failed to create drag staging dir: {e}"))?;
                    let opts = ExtractOptions {
                        overwrite: OverwriteMode::Overwrite,
                        preserve_motw,
                        selected_paths: Some(sel.clone()),
                        strip_prefix: strip.clone(),
                    };
                    extract_archive_with_options(&arch, &staging, pw.as_ref(), &opts, None)
                        .map_err(|e| e.to_string())?;
                    Ok(staging)
                });

                self.pending_outbound_drag = Some(zipcat_sys::OutboundDragSource::VirtualItems {
                    descriptors,
                    top_level_names,
                    materializer,
                });
            }
            PaneLocation::Remote {
                session_id, items, ..
            } => {
                let Some(conn) = self.net.get_connection(*session_id) else {
                    return;
                };
                let entries: Vec<RemoteEntry> = if pane.checked.contains(dragged_name) {
                    pane.selected_remote_entries()
                } else {
                    items
                        .iter()
                        .find(|i| i.name == dragged_name)
                        .cloned()
                        .into_iter()
                        .collect()
                };
                if entries.is_empty() {
                    return;
                }
                let descriptors: Vec<zipcat_sys::VirtualDragItem> = entries
                    .iter()
                    .map(|e| zipcat_sys::VirtualDragItem {
                        relative_path: e.name.clone(),
                        is_dir: e.is_dir,
                        size: e.size,
                    })
                    .collect();
                let top_level_names: Vec<String> =
                    entries.iter().map(|e| e.name.clone()).collect();
                let transfers = Arc::clone(&self.net.transfers);
                let preserve_motw = self.prefs.preserve_motw;

                let materializer: zipcat_sys::drag_out::DragMaterializer = Arc::new(move || {
                    let staging = zipcat_sys::create_ephemeral_drag_dir()
                        .map_err(|e| format!("Failed to create drag staging dir: {e}"))?;
                    transfers.enqueue(TransferRequest::Download {
                        conn: Arc::clone(&conn),
                        entries: entries.clone(),
                        local_dest_dir: staging.clone(),
                        conflict: TransferConflictPolicy::Overwrite,
                        preserve_motw,
                    });
                    // Wait for the multi-threaded transfer queue to finish staging the dropped files
                    for _ in 0..3600 {
                        std::thread::sleep(Duration::from_millis(50));
                        let snap = transfers.snapshot();
                        if snap.active_count == 0 && snap.queued_count == 0 {
                            break;
                        }
                    }
                    Ok(staging)
                });

                self.pending_outbound_drag = Some(zipcat_sys::OutboundDragSource::VirtualItems {
                    descriptors,
                    top_level_names,
                    materializer,
                });
            }
            PaneLocation::RemoteArchive { .. } => {}
            PaneLocation::VeraCrypt {
                mount_id,
                summary,
                items,
                ..
            } => {
                let entries: Vec<VcEntry> = if pane.checked.contains(dragged_name) {
                    pane.selected_vc_entries()
                } else {
                    items
                        .iter()
                        .find(|i| i.name == dragged_name)
                        .cloned()
                        .into_iter()
                        .collect()
                };
                if entries.is_empty() {
                    return;
                }

                // Fast zero-staging path: when mounted to a real WinFsp Windows drive letter (`Z:\`),
                // hand Windows Explorer direct `CF_HDROP` paths on `Z:\` so zero temp disk is touched!
                if let Some(drive_letter) = summary.drive_letter {
                    let direct_paths: Vec<PathBuf> = entries
                        .iter()
                        .map(|e| {
                            PathBuf::from(format!(
                                "{drive_letter}:\\{}",
                                e.full_path.replace('/', "\\")
                            ))
                        })
                        .collect();
                    self.pending_outbound_drag =
                        Some(zipcat_sys::OutboundDragSource::LocalPaths(direct_paths));
                    return;
                }

                // Zero-Driver In-App Vault mode: stream lazily via `VirtualItems` only when dropped!
                let Some(vol) = self.vc.get_volume(*mount_id) else {
                    return;
                };
                let descriptors: Vec<zipcat_sys::VirtualDragItem> = entries
                    .iter()
                    .map(|e| zipcat_sys::VirtualDragItem {
                        relative_path: e.name.clone(),
                        is_dir: e.is_dir,
                        size: e.size,
                    })
                    .collect();
                let top_level_names: Vec<String> =
                    entries.iter().map(|e| e.name.clone()).collect();

                let materializer: zipcat_sys::drag_out::DragMaterializer = Arc::new(move || {
                    let staging = zipcat_sys::create_ephemeral_drag_dir()
                        .map_err(|e| format!("Failed to create drag staging dir: {e}"))?;
                    for ent in &entries {
                        let dst = staging.join(&ent.name);
                        vol.extract_file_to_exact_path(&ent.full_path, &dst)
                            .map_err(|e| e.to_string())?;
                    }
                    Ok(staging)
                });

                self.pending_outbound_drag = Some(zipcat_sys::OutboundDragSource::VirtualItems {
                    descriptors,
                    top_level_names,
                    materializer,
                });
            }
        }
    }

    /// Execute any queued outbound OLE drag operation after the current `egui` frame completes.
    pub fn run_pending_outbound_drag(&mut self, ctx: &eframe::egui::Context) {
        let Some(source) = self.pending_outbound_drag.take() else {
            return;
        };
        let is_virtual = matches!(source, zipcat_sys::OutboundDragSource::VirtualItems { .. });
        self.suppress_self_drop_until = Some(Instant::now() + Duration::from_secs(2));
        let outcome = zipcat_sys::start_outbound_drag(self.hwnd, source);
        self.suppress_self_drop_until = Some(Instant::now() + Duration::from_millis(500));

        // Clear any residual egui dragged/focused widget state after the modal OLE loop
        ctx.stop_dragging();

        match outcome {
            zipcat_sys::DragOutcome::Moved => {
                self.refresh_pane(false);
                if self.prefs.dual_pane {
                    self.refresh_pane(true);
                }
                self.sync_inspector();
            }
            zipcat_sys::DragOutcome::Copied if is_virtual => {
                self.show_toast("Extracted dragged item(s) to target location");
            }
            _ => {}
        }
        ctx.request_repaint();
    }

    pub fn trigger_manual_update_check(&mut self) {
        if self.update_rx.is_some() {
            self.show_toast("Update check already in progress…");
            return;
        }
        self.manual_update_requested = true;
        self.next_auto_update_check = Instant::now() + Duration::from_secs(4 * 3600);
        self.update_rx = Some(spawn_auto_update(env!("CARGO_PKG_VERSION")));
        self.show_toast("Checking GitHub Releases for updates…");
    }

    /// Exit ZipCat completely (bypassing `close_to_tray` background persistence, removing the
    /// System Tray icon, and dismounting active vaults) so `zipcat-updater.exe` / `msiexec.exe`
    /// can replace all binaries cleanly with zero locked files.
    pub fn request_clean_exit_for_update(&mut self, ctx: &eframe::egui::Context) {
        self.ipc_quit_flag
            .store(true, std::sync::atomic::Ordering::Release);
        self.tray.mark_quit_requested();
        self.tray.shutdown();
        self.vc.dismount_all();
        if let Some(mut guard) = self.single_instance_guard.take() {
            guard.release();
        }
        ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Close);
    }

    pub fn poll_background_tasks(&mut self, ctx: &eframe::egui::Context) {
        // 0a. Poll Windows System Tray icon & menu events
        while let Ok(tev) = self.tray_rx.try_recv() {
            match tev {
                zipcat_sys::TrayEvent::ShowMainWindow => {
                    self.restore_from_system_tray(ctx);
                }
                zipcat_sys::TrayEvent::OpenDownloads => {
                    self.downloads_view_active = true;
                    self.restore_from_system_tray(ctx);
                }
                zipcat_sys::TrayEvent::ResumeAllDownloads => {
                    self.dl.resume_all_local();
                }
                zipcat_sys::TrayEvent::PauseAllDownloads => {
                    self.dl.pause_all_local();
                }
                zipcat_sys::TrayEvent::DismountAllVaults => {
                    self.emergency_dismount_all_vc();
                }
                zipcat_sys::TrayEvent::QuitApp => {
                    self.tray.mark_quit_requested();
                    ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Close);
                }
            }
            ctx.request_repaint();
        }

        // 0b. Poll single-instance Named Pipe IPC for Explorer context-menu actions, `magnet:?` links, URLs, `.torrent` files, tray wakeup, or updater shutdown
        while let Ok(payload) = self.ipc_rx.try_recv() {
            if payload == "__QUIT_FOR_UPDATE__" {
                self.request_clean_exit_for_update(ctx);
                return;
            }
            self.restore_from_system_tray(ctx);
            if payload == "__SHOW__" {
                // Already restored single running window to foreground
            } else if let Some(shell_json) = payload.strip_prefix("__SHELL_ACTION__:") {
                if let Ok(act) = serde_json::from_str::<ShellActionIpcPayload>(shell_json) {
                    self.downloads_view_active = false;
                    self.handle_shell_invocation(&act.verb, act.paths);
                    if self.prefs.show_inspector {
                        self.sync_inspector();
                    }
                }
            } else if let Some(open_p) = payload.strip_prefix("__OPEN_PATH__:") {
                self.downloads_view_active = false;
                self.open_initial_path(PathBuf::from(open_p));
            } else {
                self.handle_incoming_download_arg(payload);
            }
            ctx.request_repaint();
        }

        // 0c. Keep System Tray hover tooltip updated with live download speeds
        if self.prefs.close_to_tray {
            let (act, seed, dn_bps, up_bps) = self.dl.local_background_summary();
            let tip = if act > 0 || seed > 0 {
                format!(
                    "ZipCat — {act} downloading, {seed} seeding (⬇ {}/s · ⬆ {}/s)",
                    format_bytes(dn_bps),
                    format_bytes(up_bps)
                )
            } else {
                format!("ZipCat v{} — Running in System Tray", env!("CARGO_PKG_VERSION"))
            };
            self.tray.update_tooltip(&tip);
        }

        // 0d. Surface any remote qBittorrent action feedback toast
        if let Some(qbt_msg) = self.dl.qbt.take_action_notice() {
            self.show_toast(qbt_msg);
            ctx.request_repaint();
        }

        // Poll async batch link parser / webpage scraper results
        if let Some(ref rx) = self.dl_ui.link_modal.probe_rx
            && let Ok(res) = rx.try_recv()
        {
            self.dl_ui.link_modal.probing = false;
            self.dl_ui.link_modal.probe_rx = None;
            match res {
                Ok(cands) => {
                    if cands.is_empty() {
                        self.dl_ui.link_modal.error =
                            Some("No downloadable HTTP/HTTPS links or magnet URIs found.".into());
                    } else {
                        self.dl_ui.link_modal.candidates = cands;
                        self.dl_ui.link_modal.error = None;
                    }
                }
                Err(e) => {
                    self.dl_ui.link_modal.error = Some(e);
                }
            }
            ctx.request_repaint();
        }

        // Poll async remote `.torrent` URL fetch
        if let Some(ref rx) = self.dl_ui.torrent_modal.remote_torrent_rx
            && let Ok(res) = rx.try_recv()
        {
            self.dl_ui.torrent_modal.remote_torrent_rx = None;
            match res {
                Ok(meta) => {
                    self.dl_ui.torrent_modal.file_priorities = meta
                        .info
                        .files
                        .iter()
                        .map(|f| {
                            if f.is_padding {
                                zipcat_dl::FilePriority::Skip
                            } else {
                                zipcat_dl::FilePriority::Normal
                            }
                        })
                        .collect();
                    self.dl_ui.torrent_modal.loaded_metainfo = Some(meta);
                    self.dl_ui.torrent_modal.parsed_magnet = None;
                    self.dl_ui.torrent_modal.error = None;
                    self.dl_ui.torrent_modal.open = true;
                }
                Err(e) => {
                    self.show_toast(format!("Failed to load remote .torrent: {e}"));
                }
            }
            ctx.request_repaint();
        }

        // Drain completed download post-actions (`Open in ZipCat Explorer` or `Auto-Extract Archive`)
        for done in self.dl.drain_completed_actions() {
            match done.action {
                PostDownloadAction::None => {}
                PostDownloadAction::OpenInExplorer => {
                    self.open_completed_download_in_explorer(done.output_path);
                }
                PostDownloadAction::AutoExtract => {
                    if ArchiveFormat::from_path(&done.output_path).is_some() {
                        let stem = clean_archive_stem(&done.output_path);
                        let dest = done
                            .output_path
                            .parent()
                            .map(Path::to_path_buf)
                            .unwrap_or_else(default_downloads_folder)
                            .join(stem);
                        self.quick_extract_archive(done.output_path, dest, None);
                    } else {
                        self.open_completed_download_in_explorer(done.output_path);
                    }
                }
            }
            ctx.request_repaint();
        }
        if self.vault.check_idle_lock() {
            self.show_toast("Credential vault auto-locked after idle timeout");
            ctx.request_repaint();
        }

        if self.prefs.show_inspector && self.inspector.poll() {
            ctx.request_repaint();
        }

        // Poll asynchronous network session events
        for ev in self.net.drain_events() {
            match ev {
                NetUiEvent::Connected {
                    session_id,
                    target_secondary_pane,
                    site,
                    remote_dir,
                    items,
                } => {
                    let both = std::mem::take(&mut self.pending_both_panes_connect);
                    let pane = if target_secondary_pane {
                        &mut self.secondary_pane
                    } else {
                        &mut self.tabs[self.active_tab]
                    };
                    pane.open_remote_loaded(
                        session_id,
                        site.clone(),
                        remote_dir.clone(),
                        items.clone(),
                        false,
                    );
                    if both {
                        let other_pane = if target_secondary_pane {
                            &mut self.tabs[self.active_tab]
                        } else {
                            &mut self.secondary_pane
                        };
                        other_pane.open_remote_loaded(
                            session_id,
                            site.clone(),
                            remote_dir,
                            items,
                            false,
                        );
                    }
                    self.site_modal.open = false;
                    self.sync_inspector();
                    let enc_note = if site.protocol.is_encrypted() {
                        site.protocol.short_badge()
                    } else {
                        "⚠ UNENCRYPTED FTP"
                    };
                    self.show_toast(format!(
                        "Connected to {} ({enc_note})",
                        site.display_title()
                    ));
                    ctx.request_repaint();
                }
                NetUiEvent::ConnectFailed {
                    target_secondary_pane,
                    site,
                    error,
                } => {
                    let both = std::mem::take(&mut self.pending_both_panes_connect);
                    if let NetError::HostKeyUntrusted {
                        host,
                        port,
                        algorithm,
                        fingerprint,
                        previous_fingerprint,
                    } = error
                    {
                        let explicit_dir = Some(site.default_remote_dir.clone());
                        self.host_key_modal = Some(HostKeyPromptState {
                            challenge: HostKeyChallenge {
                                host,
                                port,
                                algorithm,
                                fingerprint_sha256: fingerprint,
                                previous_fingerprint,
                            },
                            pending_site: site,
                            explicit_dir,
                            target_secondary_pane,
                            connect_both_panes: both,
                        });
                    } else {
                        let msg = error.to_string();
                        let pane = if target_secondary_pane {
                            &mut self.secondary_pane
                        } else {
                            &mut self.tabs[self.active_tab]
                        };
                        if let PaneLocation::Remote {
                            loading,
                            error: err_slot,
                            ..
                        } = &mut pane.location
                        {
                            *loading = false;
                            *err_slot = Some(msg.clone());
                        }
                        self.site_modal.error = Some(msg.clone());
                        self.show_toast(format!("Connection failed: {msg}"));
                    }
                    ctx.request_repaint();
                }
                NetUiEvent::DirListed {
                    session_id,
                    target_secondary_pane,
                    remote_dir,
                    result,
                } => {
                    let pane = if target_secondary_pane {
                        &mut self.secondary_pane
                    } else {
                        &mut self.tabs[self.active_tab]
                    };
                    if let PaneLocation::Remote {
                        session_id: cur_sid,
                        remote_dir: cur_dir,
                        items,
                        loading,
                        error,
                        ..
                    } = &mut pane.location
                        && (*cur_sid == session_id || *cur_sid == 0)
                    {
                        *cur_sid = session_id;
                        *cur_dir = remote_dir;
                        *loading = false;
                        match result {
                            Ok(list) => {
                                pane.focused = list.first().map(|i| i.name.clone());
                                *items = list;
                                *error = None;
                            }
                            Err(e) => {
                                *error = Some(e.to_string());
                            }
                        }
                        pane.address_input = pane.display_address();
                    }
                    self.sync_inspector();
                    ctx.request_repaint();
                }
                NetUiEvent::RemoteZipOpened {
                    session_id,
                    target_secondary_pane,
                    remote_zip_path,
                    remote_zip_size,
                    result,
                } => {
                    match result {
                        Ok(summary) => {
                            let pane = if target_secondary_pane {
                                &mut self.secondary_pane
                            } else {
                                &mut self.tabs[self.active_tab]
                            };
                            let (site, parent_dir) = match &pane.location {
                                PaneLocation::Remote {
                                    site, remote_dir, ..
                                } => (site.clone(), remote_dir.clone()),
                                PaneLocation::RemoteArchive {
                                    site,
                                    parent_remote_dir,
                                    ..
                                } => (site.clone(), parent_remote_dir.clone()),
                                _ => (SiteProfile::default(), "/".into()),
                            };
                            pane.open_remote_zip_loaded(
                                session_id,
                                site,
                                parent_dir,
                                remote_zip_path,
                                remote_zip_size,
                                summary,
                                true,
                            );
                            self.sync_inspector();
                            self.show_toast(
                                "Opened remote ZIP via sparse Central-Directory range stream",
                            );
                        }
                        Err(e) => {
                            self.show_toast(format!("Failed to stream remote ZIP: {e}"));
                        }
                    }
                    ctx.request_repaint();
                }
                NetUiEvent::OperationDone {
                    message,
                    refresh_panes,
                } => {
                    if refresh_panes {
                        self.refresh_pane(false);
                        if self.prefs.dual_pane {
                            self.refresh_pane(true);
                        }
                    }
                    self.show_toast(message);
                    ctx.request_repaint();
                }
                NetUiEvent::OperationFailed { error } => {
                    self.show_toast(error);
                    ctx.request_repaint();
                }
            }
        }

        // Keep Transfer Manager live at 30-60 FPS while active and auto-refresh panes on item completions
        let t_snap = self.net.transfers.snapshot();
        if t_snap.active_count > 0 || (t_snap.queued_count > 0 && !t_snap.paused) {
            ctx.request_repaint_after(Duration::from_millis(40));
        }
        let cur_gen = self.net.transfers.completion_generation();
        if cur_gen != self.last_transfer_gen {
            self.last_transfer_gen = cur_gen;
            if t_snap.active_count == 0 && t_snap.queued_count == 0 {
                self.refresh_pane(false);
                if self.prefs.dual_pane {
                    self.refresh_pane(true);
                }
            }
            ctx.request_repaint();
        }

        if let Some(toast) = &self.toast
            && Instant::now() >= toast.expires_at
        {
            self.toast = None;
            ctx.request_repaint();
        }

        // Periodic automatic background update check (every 4 hours while running / in System Tray)
        if self.update_rx.is_none() && Instant::now() >= self.next_auto_update_check {
            self.next_auto_update_check = Instant::now() + Duration::from_secs(4 * 3600);
            self.manual_update_requested = false;
            self.update_rx = Some(spawn_auto_update(env!("CARGO_PKG_VERSION")));
        }

        if let Some(rx) = &self.update_rx {
            ctx.request_repaint_after(Duration::from_millis(250));
            let mut done = false;
            let mut ready_pkg = None;
            let mut up_to_date = false;
            let mut fail_err = None;
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    UpdateEvent::Checking => {}
                    UpdateEvent::UpToDate => {
                        up_to_date = true;
                        done = true;
                    }
                    UpdateEvent::Failed(err) => {
                        fail_err = Some(err);
                        done = true;
                    }
                    UpdateEvent::Downloading { version } => {
                        self.update_banner = Some(format!("Downloading ZipCat {version}…"));
                        ctx.request_repaint();
                    }
                    UpdateEvent::ReadyToInstall(pkg) => {
                        ready_pkg = Some(pkg);
                        done = true;
                    }
                    UpdateEvent::Installing { version } => {
                        self.update_banner = Some(format!("Installing ZipCat {version}…"));
                        done = true;
                    }
                }
            }
            if done {
                let was_manual = self.manual_update_requested;
                self.manual_update_requested = false;
                self.update_rx = None;

                if let Some(pkg) = ready_pkg {
                    let ver = pkg.version_tag.clone();
                    self.update_banner = Some(format!("Installing ZipCat {ver}…"));
                    match launch_dedicated_updater(&pkg, self.hidden_to_tray) {
                        Ok(()) => {
                            self.request_clean_exit_for_update(ctx);
                            return;
                        }
                        Err(e) => {
                            self.update_banner = None;
                            if was_manual {
                                self.show_toast(format!("Update cancelled or failed: {e}"));
                            }
                        }
                    }
                } else if up_to_date && was_manual {
                    self.show_toast(format!(
                        "ZipCat v{} is already up to date",
                        env!("CARGO_PKG_VERSION")
                    ));
                } else if let Some(err) = fail_err
                    && was_manual
                {
                    self.show_toast(format!("Update check failed: {err}"));
                }
            }
        }

        let finished_job = if let Some(job) = &self.job {
            ctx.request_repaint_after(Duration::from_millis(33));
            job.rx.try_recv().ok()
        } else {
            None
        };

        if let Some(outcome) = finished_job {
            self.job = None;
            match outcome {
                Ok(JobCompletion::Created {
                    archive_path,
                    count,
                }) => {
                    self.refresh_pane(false);
                    if self.prefs.dual_pane {
                        self.refresh_pane(true);
                    }
                    self.sync_inspector();
                    let name = archive_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "archive".into());
                    self.show_toast(format!("Created {name} ({count} files)"));
                }
                Ok(JobCompletion::Extracted {
                    dest_dir,
                    count,
                    open_after,
                }) => {
                    self.refresh_pane(false);
                    if self.prefs.dual_pane {
                        self.refresh_pane(true);
                    }
                    self.sync_inspector();
                    self.show_toast(format!(
                        "Extracted {count} file(s) to {}",
                        dest_dir.display()
                    ));
                    if open_after {
                        reveal_in_explorer(&dest_dir, false);
                    }
                }
                Ok(JobCompletion::Tested { count }) => {
                    self.show_toast(format!(
                        "Integrity OK — verified {count} file(s) with zero errors"
                    ));
                }
                Ok(JobCompletion::Modified { message }) => {
                    self.refresh_pane(false);
                    if self.prefs.dual_pane {
                        self.refresh_pane(true);
                    }
                    self.sync_inspector();
                    self.show_toast(message);
                }
                Ok(JobCompletion::Reencrypted {
                    archive_path,
                    passphrase,
                    count,
                }) => {
                    let is_sec = self.prefs.dual_pane && self.secondary_focused;
                    self.try_enter_archive(archive_path, passphrase, is_sec);
                    self.show_toast(format!("Encrypted {count} file(s) with AES-256"));
                }
                Ok(JobCompletion::VcContainerCreated { target_path }) => {
                    self.refresh_pane(false);
                    if self.prefs.dual_pane {
                        self.refresh_pane(true);
                    }
                    self.sync_inspector();
                    let name = target_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "container.hc".into());
                    let is_sec = self.prefs.dual_pane && self.secondary_focused;
                    self.open_vc_manager(VcModalTab::Mount, Some(target_path), is_sec);
                    self.show_toast(format!(
                        "Created encrypted container {name} — enter password to mount"
                    ));
                }
                Ok(JobCompletion::VcMounted {
                    summary,
                    target_secondary_pane,
                }) => {
                    self.drives = list_drives();
                    self.open_mounted_vc_in_pane(summary.id, target_secondary_pane);
                    let mode_lbl = summary
                        .drive_letter
                        .map(|d| format!("on {d}:\\ + In-App"))
                        .unwrap_or_else(|| "in Zero-Trace Vault Mode".into());
                    self.show_toast(format!(
                        "Mounted {} {mode_lbl} ({} · {} · {})",
                        summary.container_name,
                        summary.cipher.short_badge(),
                        summary.kdf.short_badge(),
                        summary.filesystem.short_badge()
                    ));
                }
                Err(ZipCatError::Cancelled) => {
                    self.show_toast("Operation cancelled");
                }
                Err(ZipCatError::Encryption(msg)) => {
                    self.show_toast(format!("Passphrase error: {msg}"));
                }
                Err(err) => {
                    self.show_toast(format!("Operation failed: {err}"));
                }
            }
        }

        let _ = join_remote_path;
    }

    // ========================================================================
    // VeraCrypt Encrypted Containers & Drives Lifecycle + Dual-Pane Transfers
    // ========================================================================

    pub fn open_vc_manager(
        &mut self,
        tab: VcModalTab,
        prefill_container: Option<PathBuf>,
        target_secondary_pane: bool,
    ) {
        self.vc_modal.refresh_system_probes();
        self.vc_modal.tab = tab;
        self.vc_modal.target_secondary_pane = target_secondary_pane;
        self.vc_modal.error = None;
        self.vc_modal.info_msg = None;

        if let Some(path) = prefill_container {
            let s = path.display().to_string();
            self.vc_modal.use_partition = false;
            self.vc_modal.target_path_input = s.clone();
            self.vc_modal.header_volume_path = s;
            self.vc_modal.focus_password_on_open = tab == VcModalTab::Mount;
        } else if self.vc_modal.target_path_input.is_empty() {
            let base = self.active_pane().base_local_dir();
            self.vc_modal.create_target_path = base.join("vault.hc").display().to_string();
        }
        self.vc_modal.open = true;
    }

    pub fn open_mounted_vc_in_pane(&mut self, mount_id: VcMountId, pane_is_secondary: bool) {
        let Some(vol) = self.vc.get_volume(mount_id) else {
            return;
        };
        let summary = vol.summary();
        let (items, err) = match vol.list_entries("") {
            Ok(list) => (list, None),
            Err(e) => (Vec::new(), Some(e.to_string())),
        };
        let idx = self.active_tab_index();
        let pane = if pane_is_secondary {
            &mut self.secondary_pane
        } else {
            &mut self.tabs[idx]
        };
        pane.open_vc_loaded(summary, String::new(), items, err, true);
        self.sync_inspector();
    }

    pub fn navigate_vc_dir(
        &mut self,
        mount_id: VcMountId,
        vc_dir: String,
        pane_is_secondary: bool,
        record_history: bool,
    ) {
        let Some(vol) = self.vc.get_volume(mount_id) else {
            return;
        };
        let clean = vc_dir.trim_matches(['/', '\\']).to_owned();
        let summary = vol.summary();
        let (items, err) = match vol.list_entries(&clean) {
            Ok(list) => (list, None),
            Err(e) => (Vec::new(), Some(e.to_string())),
        };
        let idx = self.active_tab_index();
        let pane = if pane_is_secondary {
            &mut self.secondary_pane
        } else {
            &mut self.tabs[idx]
        };
        pane.open_vc_loaded(summary, clean, items, err, record_history);
        self.sync_inspector();
    }

    pub fn clone_vc_to_other_pane(&mut self, from_secondary: bool) {
        let idx = self.active_tab_index();
        let src_pane = if from_secondary {
            &self.secondary_pane
        } else {
            &self.tabs[idx]
        };
        let PaneLocation::VeraCrypt {
            mount_id, vc_dir, ..
        } = &src_pane.location
        else {
            return;
        };
        let mid = *mount_id;
        let dir_c = vc_dir.clone();
        if !self.prefs.dual_pane {
            self.prefs.dual_pane = true;
            self.prefs.save();
        }
        self.navigate_vc_dir(mid, dir_c, !from_secondary, true);
        self.show_toast("Opened mounted encrypted vault in both Dual-Pane views");
    }

    pub fn dismount_vc_volume(&mut self, mount_id: VcMountId) {
        // Return any tab/pane viewing this volume back to its parent local directory first
        for tab in &mut self.tabs {
            if tab.vc_mount_id() == Some(mount_id) {
                let back_dir = tab.base_local_dir();
                tab.navigate_local(back_dir, false);
            }
        }
        if self.secondary_pane.vc_mount_id() == Some(mount_id) {
            let back_dir = self.secondary_pane.base_local_dir();
            self.secondary_pane.navigate_local(back_dir, false);
        }

        if self.vc.dismount(mount_id) {
            self.drives = list_drives();
            self.sync_inspector();
            self.show_toast("Dismounted encrypted volume and zeroized master keys");
        }
    }

    pub fn emergency_dismount_all_vc(&mut self) {
        for tab in &mut self.tabs {
            if tab.is_veracrypt() {
                let back_dir = tab.base_local_dir();
                tab.navigate_local(back_dir, false);
            }
        }
        if self.secondary_pane.is_veracrypt() {
            let back_dir = self.secondary_pane.base_local_dir();
            self.secondary_pane.navigate_local(back_dir, false);
        }
        let count = self.vc.dismount_all();
        self.drives = list_drives();
        self.sync_inspector();
        if count > 0 {
            self.show_toast(format!(
                "Emergency Dismount complete — closed {count} volume(s) and zeroized all master keys"
            ));
        } else {
            self.show_toast("No encrypted volumes are currently mounted");
        }
    }

    pub fn spawn_vc_mount_job(&mut self, opts: VcMountOptions, target_secondary_pane: bool) {
        if self.job.is_some() {
            self.show_toast("Another operation is already running");
            return;
        }
        let name = opts
            .target_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| opts.target_path.display().to_string());
        let vc = Arc::clone(&self.vc);
        let tracker = ProgressTracker::new();
        tracker.set_phase("Deriving Argon2id / PBKDF2 header keys…");
        tracker.set_current_item(name.clone());
        let (tx, rx) = mpsc::channel();

        std::thread::spawn(move || {
            let res = vc
                .mount(&opts)
                .map(|summary| JobCompletion::VcMounted {
                    summary,
                    target_secondary_pane,
                })
                .map_err(|e| ZipCatError::Encryption(e.to_string()));
            let _ = tx.send(res);
        });

        self.job = Some(RunningJob {
            title: format!("Unlocking encrypted volume {name}…"),
            tracker,
            rx,
        });
    }

    pub fn spawn_vc_create_job(&mut self, opts: CreateContainerOptions) {
        if self.job.is_some() {
            self.show_toast("Another operation is already running");
            return;
        }
        let target_path = opts.target_path.clone();
        let name = target_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "vault.hc".into());
        let badge = opts.cipher.short_badge();
        let tracker = ProgressTracker::new();
        let t_clone = Arc::clone(&tracker);
        let (tx, rx) = mpsc::channel();

        std::thread::spawn(move || {
            let res = create_veracrypt_container(&opts, Some(&t_clone))
                .map(|()| JobCompletion::VcContainerCreated { target_path })
                .map_err(|e| match e {
                    zipcat_vc::VcError::Cancelled => ZipCatError::Cancelled,
                    other => ZipCatError::Codec(other.to_string()),
                });
            let _ = tx.send(res);
        });

        self.job = Some(RunningJob {
            title: format!("Creating encrypted container {name} ({badge})…"),
            tracker,
            rx,
        });
    }

    pub fn transfer_local_into_vc(
        &mut self,
        local_paths: Vec<PathBuf>,
        mount_id: VcMountId,
        dest_vc_dir: String,
        delete_source_after: bool,
    ) {
        if local_paths.is_empty() {
            self.show_toast("Select local files or folders to import into vault");
            return;
        }
        if self.job.is_some() {
            self.show_toast("Another operation is already running");
            return;
        }
        let Some(vol) = self.vc.get_volume(mount_id) else {
            return;
        };
        if vol.is_read_only_mount() {
            self.show_toast("Target encrypted volume is mounted read-only");
            return;
        }

        let tracker = ProgressTracker::new();
        let t_clone = Arc::clone(&tracker);
        let (tx, rx) = mpsc::channel();

        std::thread::spawn(move || {
            let res: Result<JobCompletion, ZipCatError> = (|| {
                let total_bytes: u64 = local_paths.iter().map(|p| sum_local_bytes(p)).sum();
                t_clone.set_totals(local_paths.len() as u64, total_bytes);
                t_clone.set_phase("Encrypting into volume container…");
                let mut count = 0usize;
                for src in &local_paths {
                    vol.import_local_path(src, &dest_vc_dir, Some(&t_clone))
                        .map_err(|e| match e {
                            zipcat_vc::VcError::Cancelled => ZipCatError::Cancelled,
                            other => ZipCatError::Codec(other.to_string()),
                        })?;
                    if delete_source_after {
                        if src.is_dir() {
                            let _ = fs::remove_dir_all(src);
                        } else {
                            let _ = fs::remove_file(src);
                        }
                    }
                    count += 1;
                }
                Ok(JobCompletion::Modified {
                    message: format!(
                        "{} {count} item(s) into encrypted vault",
                        if delete_source_after {
                            "Moved"
                        } else {
                            "Encrypted"
                        }
                    ),
                })
            })();
            let _ = tx.send(res);
        });

        self.job = Some(RunningJob {
            title: "Encrypting files into volume…".into(),
            tracker,
            rx,
        });
    }

    pub fn extract_vc_entries_to_local(
        &mut self,
        entries: Vec<VcEntry>,
        mount_id: VcMountId,
        local_dest_dir: PathBuf,
        delete_from_vc_after: bool,
    ) {
        if entries.is_empty() {
            self.show_toast("Select vault files or folders to extract");
            return;
        }
        if self.job.is_some() {
            self.show_toast("Another operation is already running");
            return;
        }
        let Some(vol) = self.vc.get_volume(mount_id) else {
            return;
        };

        let tracker = ProgressTracker::new();
        let t_clone = Arc::clone(&tracker);
        let (tx, rx) = mpsc::channel();

        std::thread::spawn(move || {
            let res: Result<JobCompletion, ZipCatError> = (|| {
                let total_bytes: u64 = entries.iter().map(|e| e.size).sum();
                t_clone.set_totals(entries.len() as u64, total_bytes);
                t_clone.set_phase("Decrypting from encrypted container…");
                let mut count = 0usize;
                for ent in &entries {
                    vol.extract_to_local_dir(&ent.full_path, &local_dest_dir, Some(&t_clone))
                        .map_err(|e| match e {
                            zipcat_vc::VcError::Cancelled => ZipCatError::Cancelled,
                            other => ZipCatError::Codec(other.to_string()),
                        })?;
                    if delete_from_vc_after && !vol.is_read_only_mount() {
                        let _ = vol.delete_recursive(&ent.full_path);
                    }
                    count += 1;
                }
                Ok(JobCompletion::Modified {
                    message: format!(
                        "{} {count} item(s) to {}",
                        if delete_from_vc_after {
                            "Moved"
                        } else {
                            "Decrypted"
                        },
                        local_dest_dir.display()
                    ),
                })
            })();
            let _ = tx.send(res);
        });

        self.job = Some(RunningJob {
            title: "Decrypting files from encrypted volume…".into(),
            tracker,
            rx,
        });
    }

    fn transfer_vc_to_vc(
        &mut self,
        entries: Vec<VcEntry>,
        src_mount_id: VcMountId,
        dst_mount_id: VcMountId,
        dst_vc_dir: String,
        is_move: bool,
    ) {
        if entries.is_empty() {
            self.show_toast("Select vault items to copy");
            return;
        }
        let (Some(src_vol), Some(dst_vol)) = (
            self.vc.get_volume(src_mount_id),
            self.vc.get_volume(dst_mount_id),
        ) else {
            return;
        };
        if dst_vol.is_read_only_mount() {
            self.show_toast("Destination encrypted volume is read-only");
            return;
        }

        // Same mounted volume + Move => instant in-filesystem rename!
        if src_mount_id == dst_mount_id && is_move {
            let mut moved = 0usize;
            for ent in &entries {
                let target = if dst_vc_dir.is_empty() {
                    ent.name.clone()
                } else {
                    format!("{}/{name}", dst_vc_dir.trim_matches('/'), name = ent.name)
                };
                if src_vol.rename_entry(&ent.full_path, &target).is_ok() {
                    moved += 1;
                }
            }
            self.refresh_pane(false);
            self.refresh_pane(true);
            self.show_toast(format!("Moved {moved} item(s) inside encrypted vault"));
            return;
        }

        if self.job.is_some() {
            self.show_toast("Another operation is already running");
            return;
        }
        let tracker = ProgressTracker::new();
        let t_clone = Arc::clone(&tracker);
        let (tx, rx) = mpsc::channel();

        std::thread::spawn(move || {
            let res: Result<JobCompletion, ZipCatError> = (|| {
                let staging = zipcat_sys::create_ephemeral_drag_dir()
                    .map_err(|e| ZipCatError::Io(std::io::Error::other(e.to_string())))?;
                t_clone.set_totals(entries.len() as u64, entries.iter().map(|e| e.size).sum());
                t_clone.set_phase("Relaying between encrypted volumes…");
                let mut count = 0usize;
                for ent in &entries {
                    let local_tmp = match src_vol.extract_to_local_dir(
                        &ent.full_path,
                        &staging,
                        Some(&t_clone),
                    ) {
                        Ok(p) => p,
                        Err(e) => {
                            let _ = fs::remove_dir_all(&staging);
                            return Err(ZipCatError::Codec(e.to_string()));
                        }
                    };
                    if let Err(e) = dst_vol.import_local_path(&local_tmp, &dst_vc_dir, None) {
                        let _ = fs::remove_dir_all(&staging);
                        return Err(ZipCatError::Codec(e.to_string()));
                    }
                    let _ = if local_tmp.is_dir() {
                        fs::remove_dir_all(&local_tmp)
                    } else {
                        fs::remove_file(&local_tmp)
                    };
                    if is_move && !src_vol.is_read_only_mount() {
                        let _ = src_vol.delete_recursive(&ent.full_path);
                    }
                    count += 1;
                }
                let _ = fs::remove_dir_all(&staging);
                Ok(JobCompletion::Modified {
                    message: format!("Transferred {count} item(s) between encrypted vaults"),
                })
            })();
            let _ = tx.send(res);
        });

        self.job = Some(RunningJob {
            title: "Transferring between encrypted volumes…".into(),
            tracker,
            rx,
        });
    }

    fn transfer_archive_into_vc(
        &mut self,
        archive_path: PathBuf,
        subpath: String,
        selected_paths: Vec<String>,
        passphrase: Option<Passphrase>,
        dst_mount_id: VcMountId,
        dst_vc_dir: String,
    ) {
        if self.job.is_some() {
            self.show_toast("Another operation is already running");
            return;
        }
        let Some(dst_vol) = self.vc.get_volume(dst_mount_id) else {
            return;
        };
        if dst_vol.is_read_only_mount() {
            self.show_toast("Destination encrypted volume is read-only");
            return;
        }

        let tracker = ProgressTracker::new();
        let t_clone = Arc::clone(&tracker);
        let (tx, rx) = mpsc::channel();

        std::thread::spawn(move || {
            let res: Result<JobCompletion, ZipCatError> = (|| {
                let staging = zipcat_sys::create_ephemeral_drag_dir()
                    .map_err(|e| ZipCatError::Io(std::io::Error::other(e.to_string())))?;
                let opts = ExtractOptions {
                    overwrite: OverwriteMode::Overwrite,
                    preserve_motw: false,
                    selected_paths: (!selected_paths.is_empty()).then_some(selected_paths),
                    strip_prefix: (!subpath.is_empty()).then_some(subpath),
                };
                let count = match extract_archive_with_options(
                    &archive_path,
                    &staging,
                    passphrase.as_ref(),
                    &opts,
                    Some(&t_clone),
                ) {
                    Ok(n) => n,
                    Err(e) => {
                        let _ = fs::remove_dir_all(&staging);
                        return Err(e);
                    }
                };
                t_clone.set_phase("Encrypting extracted entries into vault…");
                if let Ok(rd) = fs::read_dir(&staging) {
                    for ent in rd.flatten() {
                        if let Err(e) = dst_vol.import_local_path(&ent.path(), &dst_vc_dir, None) {
                            let _ = fs::remove_dir_all(&staging);
                            return Err(ZipCatError::Codec(e.to_string()));
                        }
                    }
                }
                let _ = fs::remove_dir_all(&staging);
                Ok(JobCompletion::Modified {
                    message: format!("Unpacked {count} archive entry/entries into encrypted vault"),
                })
            })();
            let _ = tx.send(res);
        });

        self.job = Some(RunningJob {
            title: "Unpacking archive into encrypted volume…".into(),
            tracker,
            rx,
        });
    }

    // ========================================================================
    // Downloads, Link Parser, BitTorrent, Remote qBittorrent & System Tray
    // ========================================================================

    pub fn hide_to_system_tray(&mut self, ctx: &eframe::egui::Context) {
        self.hidden_to_tray = true;
        if self.hwnd != 0 {
            zipcat_sys::hide_window_to_tray(self.hwnd);
        } else {
            ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Visible(false));
        }
    }

    pub fn restore_from_system_tray(&mut self, ctx: &eframe::egui::Context) {
        self.hidden_to_tray = false;
        if self.hwnd != 0 {
            zipcat_sys::restore_window_from_tray(self.hwnd);
        }
        ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Focus);
    }

    pub fn set_downloader_mode(&mut self, mode: DownloaderMode) {
        self.prefs.dl_mode = mode;
        self.prefs.save();
        self.dl.set_mode(mode);
        self.dl_ui.selected_ids.clear();
        self.dl_ui.focused_id = None;
        if mode.is_remote() && self.dl.qbt.current_config().is_none() {
            self.open_qbt_server_modal();
        }
    }

    pub fn open_qbt_server_modal(&mut self) {
        if let Some(cfg) = self.dl.qbt.current_config() {
            self.dl_ui.qbt_modal.load_from(&cfg);
        }
        self.dl_ui.qbt_modal.error = None;
        self.dl_ui.qbt_modal.open = true;
    }

    pub fn open_link_grabber_modal(&mut self, prefill: Option<String>) {
        self.downloads_view_active = true;
        self.dl_ui.link_modal.chunks_per_file = self.prefs.dl_http_chunks;
        self.dl_ui.link_modal.error = None;
        if let Some(txt) = prefill {
            self.dl_ui.link_modal.raw_text = txt;
            self.dl_ui.link_modal.candidates =
                parse_links_from_text(&self.dl_ui.link_modal.raw_text, None);
        }
        self.dl_ui.link_modal.open = true;
    }

    pub fn open_add_torrent_modal(&mut self, prefill: Option<String>) {
        self.downloads_view_active = true;
        self.dl.refresh_vpn_now();
        self.dl_ui.torrent_modal.error = None;
        if let Some(input) = prefill {
            self.dl_ui.torrent_modal.magnet_or_path_input = input;
            self.dl_ui.torrent_modal.parse_input_string();
        }
        self.dl_ui.torrent_modal.open = true;
    }

    pub fn open_bt_network_settings_modal(&mut self) {
        let snap = self.dl.snapshot();
        let m = &mut self.dl_ui.net_settings_modal;
        m.port_input = snap.listen_port.to_string();
        m.upnp_enabled = snap.upnp_enabled;
        m.dht_enabled = snap.dht_enabled;
        m.pex_enabled = snap.pex_enabled;
        m.lsd_enabled = snap.lsd_enabled;
        m.global_down_kib_input = snap.global_down_limit_kib.to_string();
        m.global_up_kib_input = snap.global_up_limit_kib.to_string();
        m.default_http_chunks = self.prefs.dl_http_chunks;
        m.vpn_killswitch = snap.vpn_killswitch;
        m.selected_vpn_adapter = snap.bound_vpn_adapter.unwrap_or_default();
        m.open = true;
    }

    pub fn apply_bt_network_settings_modal(&mut self) {
        let m = &self.dl_ui.net_settings_modal;
        let port = m
            .port_input
            .trim()
            .parse::<u16>()
            .unwrap_or(DEFAULT_BT_LISTEN_PORT)
            .max(1024);
        let dn_kib = m.global_down_kib_input.trim().parse::<u64>().unwrap_or(0);
        let up_kib = m.global_up_kib_input.trim().parse::<u64>().unwrap_or(0);

        if self.dl.mode().is_remote() {
            self.dl.qbt.set_remote_preferences(
                port,
                m.upnp_enabled,
                m.dht_enabled,
                m.pex_enabled,
                m.lsd_enabled,
            );
            self.dl.set_global_down_limit_kib(dn_kib);
            self.dl.set_global_up_limit_kib(up_kib);
            self.dl_ui.net_settings_modal.open = false;
            return;
        }

        let adapter_opt = (!m.selected_vpn_adapter.trim().is_empty())
            .then(|| m.selected_vpn_adapter.trim().to_owned());

        self.prefs.dl_listen_port = port;
        self.prefs.dl_upnp = m.upnp_enabled;
        self.prefs.dl_dht = m.dht_enabled;
        self.prefs.dl_pex = m.pex_enabled;
        self.prefs.dl_lsd = m.lsd_enabled;
        self.prefs.dl_global_down_kib = dn_kib;
        self.prefs.dl_global_up_kib = up_kib;
        self.prefs.dl_http_chunks = m.default_http_chunks;
        self.prefs.dl_vpn_killswitch = m.vpn_killswitch;
        self.prefs.dl_bound_vpn_adapter = adapter_opt.clone();
        self.prefs.save();

        self.dl.set_listen_port_and_upnp(port, m.upnp_enabled);
        self.dl
            .set_dht_pex_lsd(m.dht_enabled, m.pex_enabled, m.lsd_enabled);
        self.dl.set_global_down_limit_kib(dn_kib);
        self.dl.set_global_up_limit_kib(up_kib);
        self.dl.set_vpn_killswitch(m.vpn_killswitch, adapter_opt);

        self.dl_ui.net_settings_modal.open = false;
        self.show_toast("Saved Local Download, BitTorrent & VPN Guard settings");
    }

    pub fn toggle_magnet_handler(&mut self, enable: bool) {
        let Ok(exe_path) = std::env::current_exe() else {
            self.show_toast("Unable to resolve current executable path");
            return;
        };
        if enable {
            match zipcat_sys::register_magnet_handler(&exe_path) {
                Ok(res) => {
                    self.dl_ui.magnet_registered = true;
                    if res.opened_system_default_apps {
                        self.show_toast(
                            "Registered ZipCat for magnet: & .torrent — confirm in Windows Default Apps",
                        );
                    } else {
                        self.show_toast(
                            "ZipCat is now your default handler for magnet: links & .torrent files",
                        );
                    }
                }
                Err(e) => {
                    self.show_toast(format!("Magnet registration failed: {e}"));
                }
            }
        } else {
            match zipcat_sys::unregister_magnet_handler() {
                Ok(()) => {
                    self.dl_ui.magnet_registered = zipcat_sys::is_magnet_handler_registered();
                    self.show_toast("Removed ZipCat magnet: & .torrent association");
                }
                Err(e) => {
                    self.show_toast(format!("Failed to unregister magnet handler: {e}"));
                }
            }
        }
    }

    pub fn handle_incoming_download_arg(&mut self, raw: String) {
        let trimmed = raw.trim().trim_matches('"').to_owned();
        if trimmed.is_empty() {
            return;
        }
        self.downloads_view_active = true;
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("magnet:?") || lower.ends_with(".torrent") {
            if lower.starts_with("http://") || lower.starts_with("https://") {
                self.dl_ui.torrent_modal.remote_torrent_rx =
                    Some(self.dl.spawn_fetch_remote_torrent(trimmed));
                self.show_toast("Fetching remote .torrent file…");
            } else {
                self.open_add_torrent_modal(Some(trimmed));
            }
        } else if lower.starts_with("http://") || lower.starts_with("https://") {
            self.open_link_grabber_modal(Some(trimmed));
        }
    }

    pub fn handle_pasted_download_text(&mut self, clip: String) {
        let cands = parse_links_from_text(&clip, None);
        if cands.is_empty() {
            return;
        }
        if cands.len() == 1 && cands[0].kind == ParsedLinkKind::Magnet {
            self.open_add_torrent_modal(Some(cands[0].url.clone()));
        } else {
            self.open_link_grabber_modal(Some(clip));
        }
    }

    pub fn submit_link_grabber_downloads(&mut self) {
        let dest_dir = {
            let trimmed = self.dl_ui.link_modal.dest_dir.trim();
            if trimmed.is_empty() {
                default_downloads_folder()
            } else {
                PathBuf::from(expand_windows_env_path(trimmed))
            }
        };
        let chunks = self.dl_ui.link_modal.chunks_per_file;
        self.prefs.dl_http_chunks = chunks;
        self.prefs.save();

        let limit_kib = self
            .dl_ui
            .link_modal
            .limit_kib_input
            .trim()
            .parse::<u64>()
            .unwrap_or(0);
        let post_action = self.dl_ui.link_modal.post_action;
        let selected: Vec<_> = self
            .dl_ui
            .link_modal
            .candidates
            .iter()
            .filter(|c| c.selected)
            .cloned()
            .collect();
        if selected.is_empty() {
            return;
        }

        if self.dl.mode().is_remote() {
            let urls: Vec<String> = selected.iter().map(|c| c.url.clone()).collect();
            self.dl.add_remote_qbittorrent(QbtAddTorrentPayload {
                urls,
                torrent_file: None,
                save_path: None,
                paused: false,
                sequential: false,
                ratio_limit: None,
                down_limit_kib: limit_kib,
                up_limit_kib: 0,
            });
            self.dl_ui.link_modal.open = false;
            self.dl_ui.link_modal.raw_text.clear();
            self.dl_ui.link_modal.candidates.clear();
            return;
        }

        let single_sha = (selected.len() == 1)
            .then(|| self.dl_ui.link_modal.expected_sha256.trim().to_owned())
            .filter(|s| !s.is_empty());

        let mut last_id = None;
        let mut first_magnet: Option<String> = None;

        for cand in &selected {
            match cand.kind {
                ParsedLinkKind::DirectHttp => {
                    let id = enqueue_http_from_candidate(
                        self,
                        cand,
                        dest_dir.clone(),
                        chunks,
                        limit_kib,
                        single_sha.clone(),
                        post_action,
                    );
                    last_id = Some(id);
                }
                ParsedLinkKind::Magnet => {
                    if first_magnet.is_none() {
                        first_magnet = Some(cand.url.clone());
                    } else if let Ok(mag) = MagnetUri::parse(&cand.url) {
                        let vpn = self.dl.current_vpn_status();
                        let opts = TorrentLaunchOptions {
                            source: TorrentSource::Magnet(mag),
                            save_dir: dest_dir.clone(),
                            sequential: false,
                            initial_priorities: None,
                            seed_ratio_limit: Some(1.0),
                            start_paused: false,
                            wait_for_vpn: !vpn.is_protected(),
                            dht_enabled: self.prefs.dl_dht,
                            pex_enabled: self.prefs.dl_pex,
                            lsd_enabled: self.prefs.dl_lsd,
                            preserve_motw: self.prefs.preserve_motw,
                            initial_peers: Vec::new(),
                        };
                        let id = self.dl.enqueue_torrent(opts, limit_kib, 0, post_action);
                        last_id = Some(id);
                    }
                }
                ParsedLinkKind::TorrentUrl => {
                    self.dl_ui.torrent_modal.remote_torrent_rx =
                        Some(self.dl.spawn_fetch_remote_torrent(cand.url.clone()));
                }
            }
        }

        if let Some(id) = last_id {
            self.dl_ui.focused_id = Some(id);
        }
        self.dl_ui.link_modal.open = false;
        self.dl_ui.link_modal.raw_text.clear();
        self.dl_ui.link_modal.candidates.clear();
        self.dl_ui.link_modal.expected_sha256.clear();

        if let Some(mag_url) = first_magnet {
            self.open_add_torrent_modal(Some(mag_url));
        }
    }

    pub fn submit_add_torrent_modal(&mut self) {
        let down_kib = self
            .dl_ui
            .torrent_modal
            .down_limit_kib
            .trim()
            .parse::<u64>()
            .unwrap_or(0);
        let up_kib = self
            .dl_ui
            .torrent_modal
            .up_limit_kib
            .trim()
            .parse::<u64>()
            .unwrap_or(0);

        // Remote qBittorrent Mode: upload `.torrent` file or magnet URI directly to the remote server!
        if self.dl.mode().is_remote() {
            let mut urls = Vec::new();
            let mut torrent_file = None;
            if let Some(ref raw_f) = self.dl_ui.torrent_modal.raw_torrent_file {
                torrent_file = Some(raw_f.clone());
            } else if let Some(ref mag) = self.dl_ui.torrent_modal.parsed_magnet {
                urls.push(mag.to_uri_string());
            } else if let Some(ref meta) = self.dl_ui.torrent_modal.loaded_metainfo {
                urls.push(meta.to_magnet_uri());
            } else {
                self.dl_ui.torrent_modal.error =
                    Some("Select a .torrent file or paste a magnet:? link.".into());
                return;
            }

            self.dl.add_remote_qbittorrent(QbtAddTorrentPayload {
                urls,
                torrent_file,
                save_path: None,
                paused: self.dl_ui.torrent_modal.start_paused,
                sequential: self.dl_ui.torrent_modal.sequential,
                ratio_limit: self.dl_ui.torrent_modal.selected_seed_ratio(),
                down_limit_kib: down_kib,
                up_limit_kib: up_kib,
            });
            self.dl_ui.torrent_modal.open = false;
            self.dl_ui.torrent_modal.magnet_or_path_input.clear();
            self.dl_ui.torrent_modal.loaded_metainfo = None;
            self.dl_ui.torrent_modal.raw_torrent_file = None;
            self.dl_ui.torrent_modal.parsed_magnet = None;
            return;
        }

        let save_dir = {
            let t = self.dl_ui.torrent_modal.save_dir.trim();
            if t.is_empty() {
                default_downloads_folder()
            } else {
                PathBuf::from(expand_windows_env_path(t))
            }
        };

        let (source, init_prios) = if let Some(ref meta) = self.dl_ui.torrent_modal.loaded_metainfo {
            (
                TorrentSource::Metainfo(Box::new(meta.clone())),
                Some(self.dl_ui.torrent_modal.file_priorities.clone()),
            )
        } else if let Some(ref mag) = self.dl_ui.torrent_modal.parsed_magnet {
            (TorrentSource::Magnet(mag.clone()), None)
        } else {
            self.dl_ui.torrent_modal.error =
                Some("Select a valid .torrent file or paste a magnet:? link.".into());
            return;
        };

        let title = source.initial_name();
        let post_action = self.dl_ui.torrent_modal.post_action;

        let opts = TorrentLaunchOptions {
            source,
            save_dir,
            sequential: self.dl_ui.torrent_modal.sequential,
            initial_priorities: init_prios,
            seed_ratio_limit: self.dl_ui.torrent_modal.selected_seed_ratio(),
            start_paused: self.dl_ui.torrent_modal.start_paused,
            wait_for_vpn: false,
            dht_enabled: self.prefs.dl_dht,
            pex_enabled: self.prefs.dl_pex,
            lsd_enabled: self.prefs.dl_lsd,
            preserve_motw: self.prefs.preserve_motw,
            initial_peers: Vec::new(),
        };

        let vpn = self.dl.refresh_vpn_now();
        if !opts.start_paused && !vpn.is_protected() {
            self.dl_ui.vpn_advisory = Some(PendingVpnTorrentLaunch {
                title,
                action: PendingVpnAction::LaunchNew {
                    opts: Box::new(opts),
                    down_kib,
                    up_kib,
                    post_action,
                },
                enable_killswitch: self.prefs.dl_vpn_killswitch,
            });
            return;
        }

        let id = self.dl.enqueue_torrent(opts, down_kib, up_kib, post_action);
        self.dl_ui.focused_id = Some(id);
        self.dl_ui.torrent_modal.open = false;
        self.dl_ui.torrent_modal.magnet_or_path_input.clear();
        self.dl_ui.torrent_modal.loaded_metainfo = None;
        self.dl_ui.torrent_modal.parsed_magnet = None;
    }

    pub fn open_completed_download_in_explorer(&mut self, output_path: PathBuf) {
        self.downloads_view_active = false;
        let is_sec = self.prefs.dual_pane && self.secondary_focused;
        if output_path.is_dir() {
            self.active_pane_mut().navigate_local(output_path, true);
            self.sync_inspector();
        } else if ArchiveFormat::from_path(&output_path).is_some() {
            self.try_enter_archive(output_path, None, is_sec);
        } else if is_veracrypt_extension(&output_path) {
            self.open_vc_manager(VcModalTab::Mount, Some(output_path), is_sec);
        } else if let Some(parent) = output_path.parent() {
            let fname = output_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned());
            let pane = self.active_pane_mut();
            pane.navigate_local(parent.to_path_buf(), true);
            pane.focused = fname;
            self.sync_inspector();
        }
    }
}

fn sum_local_bytes(path: &Path) -> u64 {
    if path.is_file() {
        fs::metadata(path).map(|m| m.len()).unwrap_or(0)
    } else if let Ok(rd) = fs::read_dir(path) {
        rd.flatten().map(|e| sum_local_bytes(&e.path())).sum()
    } else {
        0
    }
}

fn expand_windows_env_path(input: &str) -> String {
    if let Some(rest) = input.strip_prefix('~')
        && let Some(home) = std::env::var_os("USERPROFILE")
    {
        return format!("{}{rest}", PathBuf::from(home).display());
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            let mut var_name = String::new();
            let mut closed = false;
            for next in chars.by_ref() {
                if next == '%' {
                    closed = true;
                    break;
                }
                var_name.push(next);
            }
            if closed
                && !var_name.is_empty()
                && let Ok(val) = std::env::var(&var_name)
            {
                out.push_str(&val);
            } else {
                out.push('%');
                out.push_str(&var_name);
                if closed {
                    out.push('%');
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn copy_local_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_local_dir_recursive(&p, &target)?;
        } else {
            fs::copy(&p, &target)?;
        }
    }
    Ok(())
}

fn clean_archive_stem(archive_path: &Path) -> String {
    let raw = archive_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "extracted".into());
    let s = raw
        .trim_end_matches(".001")
        .trim_end_matches(".tar.zst")
        .trim_end_matches(".tar.gz")
        .trim_end_matches(".tzst")
        .trim_end_matches(".tgz")
        .trim_end_matches(".7z")
        .trim_end_matches(".zip")
        .trim_end_matches(".tar");
    if s.is_empty() {
        "extracted".into()
    } else {
        s.to_owned()
    }
}

fn suggested_stem_for_inputs(inputs: &[PathBuf], fallback_dir: &Path) -> String {
    if inputs.len() == 1 {
        if inputs[0].is_dir() {
            inputs[0]
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "archive".into())
        } else {
            inputs[0]
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "archive".into())
        }
    } else {
        fallback_dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archive".into())
    }
}

pub fn reveal_in_explorer(path: &Path, select_item: bool) {
    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new("explorer.exe");
        if select_item {
            cmd.arg(format!("/select,{}", path.display()));
        } else {
            cmd.arg(path);
        }
        let _ = cmd.spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = (path, select_item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_all_launch_requests_for_single_instance_ipc() {
        assert_eq!(
            encode_launch_request_for_ipc(&LaunchRequest::Normal(None)).as_deref(),
            Some("__SHOW__")
        );
        assert_eq!(
            encode_launch_request_for_ipc(&LaunchRequest::Background),
            None
        );

        let shell_req = LaunchRequest::ShellAction {
            verb: "extract-here".to_owned(),
            paths: vec![
                PathBuf::from(r"C:\Downloads\project backup.7z"),
                PathBuf::from(r"C:\Downloads\part 2.zip"),
            ],
        };
        let encoded = encode_launch_request_for_ipc(&shell_req).expect("shell action IPC string");
        assert!(
            !encoded.contains('\n') && !encoded.contains('\r'),
            "IPC payload must fit on a single newline-delimited frame"
        );
        let json = encoded
            .strip_prefix("__SHELL_ACTION__:")
            .expect("shell action prefix");
        let parsed: ShellActionIpcPayload =
            serde_json::from_str(json).expect("deserialize shell action IPC");
        assert_eq!(parsed.verb, "extract-here");
        assert_eq!(parsed.paths.len(), 2);
        assert_eq!(parsed.paths[0], PathBuf::from(r"C:\Downloads\project backup.7z"));
    }
}
