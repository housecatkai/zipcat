//! Application state, persistent preferences, multi-tab 7-Zip explorer panes,
//! asynchronous preview/checksum caching, and background multi-threaded job dispatch.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zipcat_core::archive::{
    CreateOptions, ExtractOptions, add_paths_to_archive, create_archive_with_progress,
    delete_entries, extract_archive_with_options, list_archive, num_threads, read_entry_preview,
    reencrypt_archive, test_archive_with_progress,
};
use zipcat_core::crypto::{EncryptOptions, FileHashes, Passphrase, hash_file};
use zipcat_core::fs_nav::{
    LocalItem, PinnedFolder, default_start_dir, format_bytes, list_drives, list_local_dir,
    read_local_preview, user_pinned_folders,
};
use zipcat_core::jobs::ProgressTracker;
use zipcat_core::updater::{
    UpdateEvent, check_for_update, detect_install_mode, download_and_verify, launch_installer,
    spawn_auto_update,
};
use zipcat_core::vfs::{ArchiveTree, VirtualItem, normalize_archive_path};
use zipcat_core::{
    ArchiveFormat, ArchiveSummary, CompressionLevel, OverwriteMode, ZipCatError,
};

use crate::theme::AppTheme;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentArchive {
    pub path: PathBuf,
    pub encrypted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPreferences {
    pub theme: AppTheme,
    pub show_grid_lines: bool,
    pub default_threads: usize,
    pub preserve_motw: bool,
    pub sidebar_collapsed: bool,
    pub show_inspector: bool,
    pub dual_pane: bool,
    pub recent_archives: Vec<RecentArchive>,
}

impl Default for UserPreferences {
    fn default() -> Self {
        Self {
            theme: AppTheme::Dark,
            show_grid_lines: false,
            default_threads: num_threads(),
            preserve_motw: true,
            sidebar_collapsed: false,
            show_inspector: true,
            dual_pane: false,
            recent_archives: Vec::new(),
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
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        if let Some(path) = Self::config_path()
            && let Ok(json) = serde_json::to_string_pretty(self)
        {
            let _ = fs::write(path, json);
        }
    }

    pub fn record_recent(&mut self, path: PathBuf, encrypted: bool) {
        self.recent_archives.retain(|r| r.path != path);
        self.recent_archives.insert(0, RecentArchive { path, encrypted });
        self.recent_archives.truncate(8);
        self.save();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortCol {
    Name,
    Size,
    Packed,
    Ratio,
}

/// Where an Explorer pane is currently navigated: either a real directory on disk
/// or directly inside an opened archive (at `subpath`).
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
}

/// Snapshot address for Back / Forward navigation history.
#[derive(Clone)]
pub enum HistoryEntry {
    Local(PathBuf),
    Archive {
        archive_path: PathBuf,
        subpath: String,
        passphrase: Option<Passphrase>,
    },
}

/// One navigable 7-Zip-style File & Archive Explorer pane.
pub struct ExplorerPane {
    pub location: PaneLocation,
    pub checked: BTreeSet<String>,
    pub focused: Option<String>,
    pub sort_col: SortCol,
    pub sort_asc: bool,
    pub editing_address: bool,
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
            address_input,
            back_stack: Vec::new(),
            forward_stack: Vec::new(),
        }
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
        }
    }

    fn push_history(&mut self) {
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
        }
    }

    pub fn is_encrypted_archive(&self) -> bool {
        matches!(
            &self.location,
            PaneLocation::Archive { summary, .. } if summary.encrypted
        )
    }

    pub fn is_in_archive(&self) -> bool {
        matches!(&self.location, PaneLocation::Archive { .. })
    }

    pub fn base_local_dir(&self) -> PathBuf {
        match &self.location {
            PaneLocation::Local { dir, .. } => dir.clone(),
            PaneLocation::Archive { archive_path, .. } => archive_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(default_start_dir),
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
        self.address_input = if clean_sub.is_empty() {
            archive_path.display().to_string()
        } else {
            format!("{}\\{}", archive_path.display(), clean_sub.replace('/', "\\"))
        };
        self.location = PaneLocation::Archive {
            archive_path,
            summary,
            tree,
            subpath: clean_sub,
            passphrase,
        };
    }

    pub fn set_archive_subpath(&mut self, new_subpath: String, record_history: bool) {
        if record_history {
            self.push_history();
        }
        if let PaneLocation::Archive {
            archive_path,
            tree,
            subpath,
            ..
        } = &mut self.location
        {
            let clean = normalize_archive_path(&new_subpath);
            *subpath = clean.clone();
            self.checked.clear();
            self.focused = tree.list_dir(&clean).first().map(|i| i.name.clone());
            self.editing_address = false;
            self.address_input = if clean.is_empty() {
                archive_path.display().to_string()
            } else {
                format!("{}\\{}", archive_path.display(), clean.replace('/', "\\"))
            };
        }
    }

    /// Climb up one directory level — stepping out of an archive root directly into
    /// its parent Windows directory just like 7-Zip!
    pub fn navigate_up(&mut self) -> bool {
        match &self.location {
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
                    self.set_archive_subpath(parent_sub, true);
                    true
                } else if let Some(parent_dir) = archive_path.parent().map(Path::to_path_buf) {
                    let arch_name = archive_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned());
                    self.navigate_local(parent_dir, true);
                    if let Some(name) = arch_name {
                        self.focused = Some(name);
                    }
                    true
                } else {
                    false
                }
            }
            PaneLocation::Local { dir, .. } => {
                if let Some(parent) = dir.parent().map(Path::to_path_buf) {
                    let prev_name = dir.file_name().map(|n| n.to_string_lossy().into_owned());
                    self.navigate_local(parent, true);
                    if let Some(name) = prev_name {
                        self.focused = Some(name);
                    }
                    true
                } else {
                    false
                }
            }
        }
    }

    pub fn refresh(&mut self) {
        match &self.location {
            PaneLocation::Local { dir, .. } => {
                let d = dir.clone();
                let prev_focus = self.focused.clone();
                self.navigate_local(d, false);
                if prev_focus.is_some() {
                    self.focused = prev_focus;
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
                    self.open_archive_loaded(p, summary, sub, pw, false);
                }
            }
        }
    }

    /// Return the selected local `PathBuf`s (checked rows, or focused row if none checked).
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

    /// Return the selected virtual archive paths (checked rows, or focused row if none checked).
    pub fn selected_archive_paths(&self) -> Vec<String> {
        let PaneLocation::Archive { tree, subpath, .. } = &self.location else {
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

    /// If viewing an archive, returns its path; otherwise if a single archive file is selected
    /// in the local explorer, returns that archive file's path!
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
        }
    }
}

// ============================================================================
// Inspector Cache (Non-blocking Quick Preview & Checksums)
// ============================================================================

#[derive(Clone, PartialEq, Eq)]
pub enum InspectKey {
    None,
    Local(PathBuf),
    ArchiveEntry {
        archive: PathBuf,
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
            preview_text: "Select any file or archive entry to preview it without extracting."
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

    pub fn update_from_pane(&mut self, pane: &ExplorerPane) {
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

                // Spawn non-blocking preview + hash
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
        encrypted: bool,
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
    pub level_idx: usize, // 0..=4 -> Store..Ultra
    pub threads: usize,
    pub split_choice: usize, // 0 = Single, 1 = 100 MiB, 2 = 700 MiB, 3 = 4 GiB
    pub password: String,
    pub show_password: bool,
    pub encrypt_filenames: bool,
}

impl Default for CompressModalState {
    fn default() -> Self {
        Self {
            open: false,
            inputs: Vec::new(),
            dest_dir: default_start_dir(),
            archive_name: "archive.7z".into(),
            format: ArchiveFormat::SevenZip,
            level_idx: 3, // High
            threads: num_threads(),
            split_choice: 0,
            password: String::new(),
            show_password: false,
            encrypt_filenames: true,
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
    RunTest,
}

pub struct UnlockModalState {
    pub archive_path: PathBuf,
    pub password: String,
    pub error: Option<String>,
    pub follow_up: UnlockFollowUp,
    pub focus_input: bool,
}

pub struct Toast {
    pub message: String,
    pub expires_at: Instant,
}

// ============================================================================
// Root Application State
// ============================================================================

pub struct ZipCatApp {
    pub prefs: UserPreferences,
    pub tabs: Vec<ExplorerPane>,
    pub active_tab: usize,
    /// Secondary local/archive pane used when `Dual Pane` mode is toggled on.
    pub secondary_pane: ExplorerPane,
    pub secondary_focused: bool,

    pub drives: Vec<PathBuf>,
    pub pinned: Vec<PinnedFolder>,

    pub filter: String,
    pub inspector: InspectorData,

    pub compress_modal: CompressModalState,
    pub extract_modal: ExtractModalState,
    pub encrypt_modal: EncryptModalState,
    pub unlock_modal: Option<UnlockModalState>,
    pub settings_open: bool,

    pub job: Option<RunningJob>,
    pub toast: Option<Toast>,

    pub update_rx: Option<Receiver<UpdateEvent>>,
    pub update_banner: Option<String>,
}

impl ZipCatApp {
    pub fn new(initial_path: Option<PathBuf>) -> Self {
        let prefs = UserPreferences::load();
        let start_dir = default_start_dir();
        let secondary_dir = user_pinned_folders()
            .into_iter()
            .find(|p| p.path != start_dir)
            .map(|p| p.path)
            .unwrap_or_else(|| start_dir.clone());

        let mut app = Self {
            prefs,
            tabs: vec![ExplorerPane::new_at_dir(start_dir)],
            active_tab: 0,
            secondary_pane: ExplorerPane::new_at_dir(secondary_dir),
            secondary_focused: false,
            drives: list_drives(),
            pinned: user_pinned_folders(),
            filter: String::new(),
            inspector: InspectorData::default(),
            compress_modal: CompressModalState::default(),
            extract_modal: ExtractModalState::default(),
            encrypt_modal: EncryptModalState::default(),
            unlock_modal: None,
            settings_open: false,
            job: None,
            toast: None,
            update_rx: Some(spawn_auto_update(env!("CARGO_PKG_VERSION"))),
            update_banner: None,
        };

        if let Some(path) = initial_path {
            if path.is_dir() {
                app.tabs[0].navigate_local(path, false);
            } else if path.is_file() {
                if ArchiveFormat::from_path(&path).is_some() {
                    app.try_enter_archive(path, None, false);
                } else if let Some(parent) = path.parent() {
                    app.tabs[0].navigate_local(parent.to_path_buf(), false);
                }
            }
        }
        app.sync_inspector();
        app
    }

    pub fn active_pane(&self) -> &ExplorerPane {
        if self.prefs.dual_pane && self.secondary_focused {
            &self.secondary_pane
        } else {
            &self.tabs[self.active_tab]
        }
    }

    pub fn active_pane_mut(&mut self) -> &mut ExplorerPane {
        if self.prefs.dual_pane && self.secondary_focused {
            &mut self.secondary_pane
        } else {
            &mut self.tabs[self.active_tab]
        }
    }

    pub fn sync_inspector(&mut self) {
        let pane_is_sec = self.prefs.dual_pane && self.secondary_focused;
        if pane_is_sec {
            self.inspector.update_from_pane(&self.secondary_pane);
        } else {
            self.inspector.update_from_pane(&self.tabs[self.active_tab]);
        }
    }

    pub fn show_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some(Toast {
            message: msg.into(),
            expires_at: Instant::now() + Duration::from_millis(2600),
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
        if self.tabs.len() <= 1 {
            return;
        }
        self.tabs.remove(idx);
        if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        }
        self.sync_inspector();
    }

    /// Attempt to open `archive_path` inside the target pane; if encrypted headers require
    /// a passphrase, open the Unlock modal seamlessly.
    pub fn try_enter_archive(
        &mut self,
        archive_path: PathBuf,
        passphrase: Option<Passphrase>,
        pane_is_secondary: bool,
    ) {
        match list_archive(&archive_path, passphrase.as_ref()) {
            Ok(summary) => {
                let enc = summary.encrypted;
                let pane = if pane_is_secondary {
                    &mut self.secondary_pane
                } else {
                    &mut self.tabs[self.active_tab]
                };
                pane.open_archive_loaded(
                    archive_path.clone(),
                    summary,
                    String::new(),
                    passphrase,
                    true,
                );
                self.prefs.record_recent(archive_path, enc);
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
        let inputs = self.active_pane().selected_local_paths();
        let base_dir = self.active_pane().base_local_dir();
        let stem = if inputs.len() == 1 {
            inputs[0]
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "archive".into())
        } else {
            base_dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "archive".into())
        };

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
        };
        if focus_encrypt {
            self.compress_modal.encrypt_filenames = true;
        }
    }

    pub fn open_extract_dialog(&mut self) {
        let Some((archive_path, pw)) = self.active_pane().target_archive_for_action() else {
            self.show_toast("Select or open an archive to extract");
            return;
        };

        // If the archive has encrypted headers and isn't unlocked yet, prompt first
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

        let selected_paths = if self.active_pane().is_in_archive() && !self.active_pane().checked.is_empty() {
            self.active_pane().selected_archive_paths()
        } else {
            Vec::new()
        };

        let stem = archive_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "extracted".into());
        let clean_stem = stem
            .trim_end_matches(".001")
            .trim_end_matches(".tar.zst")
            .trim_end_matches(".tar.gz")
            .trim_end_matches(".tzst")
            .trim_end_matches(".tgz")
            .trim_end_matches(".7z")
            .trim_end_matches(".zip")
            .trim_end_matches(".tar");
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
            // No archive open/selected -> open Compress dialog focused on creating an encrypted archive!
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

        let out_path = Path::new(&self.compress_modal.dest_dir).join(&self.compress_modal.archive_name);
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
        let encrypted = !self.compress_modal.password.is_empty();
        let passphrase = encrypted.then(|| Passphrase::new(self.compress_modal.password.clone()));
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
            let res = create_archive_with_progress(&out_path, &inputs, &opts, Some(&t_clone)).map(
                |count| JobCompletion::Created {
                    archive_path: out_for_done,
                    count,
                    encrypted,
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
        };
        let open_after = self.extract_modal.open_folder_after;
        let threads = self.prefs.default_threads;
        self.extract_modal.open = false;

        let tracker = ProgressTracker::new();
        let t_clone = Arc::clone(&tracker);
        let (tx, rx) = mpsc::channel();
        let dest_clone = dest.clone();

        std::thread::spawn(move || {
            let res =
                extract_archive_with_options(&arch, &dest_clone, pw.as_ref(), &opts, Some(&t_clone))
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
        let target_format = if self.encrypt_modal.use_7z_format || self.encrypt_modal.encrypt_filenames {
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
        let enc_names = self.encrypt_modal.encrypt_filenames && target_format.supports_filename_encryption();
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
            let res = reencrypt_archive(&src_arch, &tgt_clone, cur_pw.as_ref(), &opts, Some(&t_clone))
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
                    let res = delete_entries(&arch, &targets, pw.as_ref(), Some(&t_clone)).map(|n| {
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
                self.active_pane_mut().refresh();
                self.sync_inspector();
                self.show_toast(format!("Deleted {deleted} local item(s)"));
            }
        }
    }

    /// Dual-Pane transfer: add selected local files from one pane directly into the other pane's archive!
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
            let res =
                add_paths_to_archive(&archive_path, &inputs, &subpath, passphrase.as_ref(), Some(&t_clone))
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

    pub fn trigger_manual_update_check(&mut self) {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(UpdateEvent::Checking);
            let mode = detect_install_mode();
            match check_for_update(env!("CARGO_PKG_VERSION"), mode) {
                Ok(None) => {
                    let _ = tx.send(UpdateEvent::UpToDate);
                }
                Ok(Some(rel)) => {
                    let v = rel.tag.clone();
                    let _ = tx.send(UpdateEvent::Downloading { version: v.clone() });
                    if let Ok(pkg) = download_and_verify(&rel)
                        && launch_installer(&pkg, rel.mode).is_ok()
                    {
                        let _ = tx.send(UpdateEvent::Installing { version: v });
                    }
                }
                Err(e) => {
                    let _ = tx.send(UpdateEvent::Failed(e.to_string()));
                }
            }
        });
        self.update_rx = Some(rx);
        self.show_toast("Checking GitHub Releases for updates…");
    }

    pub fn poll_background_tasks(&mut self, ctx: &eframe::egui::Context) {
        if self.inspector.poll() {
            ctx.request_repaint();
        }

        if let Some(toast) = &self.toast
            && Instant::now() >= toast.expires_at
        {
            self.toast = None;
            ctx.request_repaint();
        }

        if let Some(rx) = &self.update_rx {
            let mut done = false;
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    UpdateEvent::Checking => {}
                    UpdateEvent::UpToDate | UpdateEvent::Failed(_) => {
                        done = true;
                    }
                    UpdateEvent::Downloading { version } => {
                        self.update_banner = Some(format!("Downloading ZipCat {version}…"));
                        ctx.request_repaint();
                    }
                    UpdateEvent::Installing { version } => {
                        self.update_banner = Some(format!("Installing ZipCat {version}…"));
                        done = true;
                        ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Close);
                    }
                }
            }
            if done {
                self.update_rx = None;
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
                    encrypted,
                }) => {
                    self.prefs.record_recent(archive_path.clone(), encrypted);
                    self.tabs[self.active_tab].refresh();
                    self.secondary_pane.refresh();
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
                    self.tabs[self.active_tab].refresh();
                    self.secondary_pane.refresh();
                    self.sync_inspector();
                    self.show_toast(format!("Extracted {count} file(s) to {}", dest_dir.display()));
                    if open_after {
                        reveal_in_explorer(&dest_dir, false);
                    }
                }
                Ok(JobCompletion::Tested { count }) => {
                    self.show_toast(format!("Integrity OK — verified {count} file(s) with zero errors"));
                }
                Ok(JobCompletion::Modified { message }) => {
                    self.tabs[self.active_tab].refresh();
                    self.secondary_pane.refresh();
                    self.sync_inspector();
                    self.show_toast(message);
                }
                Ok(JobCompletion::Reencrypted {
                    archive_path,
                    passphrase,
                    count,
                }) => {
                    self.prefs.record_recent(archive_path.clone(), true);
                    let is_sec = self.prefs.dual_pane && self.secondary_focused;
                    self.try_enter_archive(archive_path, passphrase, is_sec);
                    self.show_toast(format!("Encrypted {count} file(s) with AES-256"));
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
