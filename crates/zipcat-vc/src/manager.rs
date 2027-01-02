//! Multi-volume VeraCrypt Mount Manager (`VcManager`) bridging:
//! 1. **Zero-Driver In-App Vault Mounting** (direct `FAT32`/`exFAT`/`NTFS` navigation, dual-pane
//!    transfers, quick preview, and outbound Windows Explorer OLE drag-and-drop), AND
//! 2. **Real Windows Drive-Letter Mounting (`V:`..`Z:`)** via dynamically loaded WinFsp (`winfsp-x64.dll`).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use zipcat_core::jobs::ProgressTracker;
use zipcat_sys::{
    MountedWinFspDrive, VfsErr, VfsStat, VirtualDriveCallbacks, mount_winfsp_drive,
    query_file_or_partition_len,
};

use crate::exfat::filetime_to_iso_string;
use crate::header::decrypt_volume_header;
use crate::types::{
    VC_BACKUP_HEADERS_TOTAL, VC_HEADER_SIZE, VC_HIDDEN_HEADER_OFFSET, VcCipherSuite,
    VcCredentials, VcEntry, VcError, VcFilesystemKind, VcKdf, VcResult,
};
use crate::volume_io::{
    EncryptedSectorStream, VcFsBackend, unlock_volume_headers_from_file,
};

pub type VcMountId = u64;

/// Options for mounting an existing VeraCrypt `.hc` / `.tc` container or raw Windows partition.
#[derive(Clone, Default)]
pub struct VcMountOptions {
    pub target_path: PathBuf,
    pub credentials: VcCredentials,
    /// Optional Hidden Volume credentials used ONLY when mounting the **Outer** volume with
    /// **Hidden Volume Protection** enabled (blocks any outer filesystem write overlapping the
    /// hidden volume's sectors!).
    pub protect_hidden_credentials: Option<VcCredentials>,
    pub read_only: bool,
    pub use_backup_header: bool,
    /// Optional Windows drive letter (`'D'`..=`'Z'`). When `Some(letter)` and WinFsp is installed,
    /// the decrypted volume is simultaneously exposed as `<letter>:\` in Windows Explorer!
    /// When `None`, the volume mounts in Zero-Trace In-App Vault Mode only.
    pub drive_letter: Option<char>,
}

/// Read-only snapshot of an active mounted VeraCrypt volume for UI badges, modals, and CLI output.
#[derive(Debug, Clone)]
pub struct VcMountSummary {
    pub id: VcMountId,
    pub source_path: PathBuf,
    pub container_name: String,
    pub volume_label: String,
    pub cipher: VcCipherSuite,
    pub kdf: VcKdf,
    pub filesystem: VcFilesystemKind,
    pub is_hidden_volume: bool,
    pub hidden_volume_protected: bool,
    pub is_legacy_truecrypt: bool,
    pub read_only: bool,
    pub drive_letter: Option<char>,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

fn vfs_err_to_vc(err: VfsErr) -> VcError {
    match err {
        VfsErr::NotFound => VcError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Path not found inside encrypted volume",
        )),
        VfsErr::AlreadyExists => VcError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "Destination already exists inside encrypted volume",
        )),
        VfsErr::AccessDenied => VcError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Access denied inside encrypted volume",
        )),
        VfsErr::NotADirectory => VcError::InvalidParameter("Target is not a directory".into()),
        VfsErr::IsADirectory => VcError::InvalidParameter("Target is a directory".into()),
        VfsErr::DirNotEmpty => VcError::InvalidParameter("Directory is not empty".into()),
        VfsErr::DiskFull => VcError::Io(std::io::Error::other(
            "Encrypted volume has insufficient free space",
        )),
        VfsErr::ReadOnly => VcError::ReadOnly,
        VfsErr::IoError => VcError::Io(std::io::Error::other("Encrypted volume I/O error")),
    }
}

/// Thread-safe handle to a single mounted VeraCrypt volume.
/// Implements `zipcat_sys::VirtualDriveCallbacks` so WinFsp and ZipCat's Dual-Pane UI share the
/// exact same mutex-synchronized decrypted filesystem state!
pub struct MountedVcVolume {
    id: VcMountId,
    source_path: PathBuf,
    container_name: String,
    cipher: VcCipherSuite,
    kdf: VcKdf,
    filesystem: VcFilesystemKind,
    is_hidden_volume: bool,
    hidden_volume_protected: bool,
    is_legacy_truecrypt: bool,
    read_only: bool,
    drive_letter: Mutex<Option<char>>,
    fs: Mutex<VcFsBackend>,
}

impl MountedVcVolume {
    pub fn summary(&self) -> VcMountSummary {
        let (total_bytes, free_bytes, volume_label) = self
            .fs
            .lock()
            .map(|mut g| g.volume_info())
            .unwrap_or((0, 0, String::from("Encrypted Vault")));
        let drive_letter = self.drive_letter.lock().ok().and_then(|g| *g);
        VcMountSummary {
            id: self.id,
            source_path: self.source_path.clone(),
            container_name: self.container_name.clone(),
            volume_label,
            cipher: self.cipher,
            kdf: self.kdf,
            filesystem: self.filesystem,
            is_hidden_volume: self.is_hidden_volume,
            hidden_volume_protected: self.hidden_volume_protected,
            is_legacy_truecrypt: self.is_legacy_truecrypt,
            read_only: self.read_only,
            drive_letter,
            total_bytes,
            free_bytes,
        }
    }

    pub fn is_read_only_mount(&self) -> bool {
        self.read_only
    }

    pub fn drive_letter(&self) -> Option<char> {
        self.drive_letter.lock().ok().and_then(|g| *g)
    }

    /// List entries inside `vc_dir` (e.g. `""` or `"docs/2027"`), sorted directories-first.
    pub fn list_entries(&self, vc_dir: &str) -> VcResult<Vec<VcEntry>> {
        let prefix = vc_dir.trim_matches(['/', '\\']);
        let raw = {
            let mut guard = self
                .fs
                .lock()
                .map_err(|_| VcError::Filesystem("Filesystem mutex poisoned".into()))?;
            guard.list_dir(prefix).map_err(vfs_err_to_vc)?
        };
        let mut items: Vec<VcEntry> = raw
            .into_iter()
            .map(|(name, st)| {
                let full_path = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}/{name}")
                };
                VcEntry {
                    name,
                    full_path,
                    is_dir: st.is_dir,
                    size: st.size,
                    modified: filetime_to_iso_string(st.modified_filetime),
                    readonly: st.readonly || self.read_only,
                }
            })
            .collect();
        items.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });
        Ok(items)
    }

    /// Read up to `max_bytes` from `vc_path` into RAM for Quick Preview.
    pub fn read_preview_bytes(&self, vc_path: &str, max_bytes: usize) -> VcResult<Vec<u8>> {
        let mut guard = self
            .fs
            .lock()
            .map_err(|_| VcError::Filesystem("Filesystem mutex poisoned".into()))?;
        let st = guard.stat(vc_path).map_err(vfs_err_to_vc)?;
        if st.is_dir {
            return Err(VcError::InvalidParameter("Cannot preview a directory".into()));
        }
        let cap = (st.size as usize).min(max_bytes);
        let mut buf = vec![0u8; cap];
        let n = guard.read_at(vc_path, 0, &mut buf).map_err(vfs_err_to_vc)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Create a directory (and any missing parents) inside the mounted VeraCrypt volume.
    pub fn mkdir_all(&self, vc_dir: &str) -> VcResult<()> {
        if self.read_only {
            return Err(VcError::ReadOnly);
        }
        let mut guard = self
            .fs
            .lock()
            .map_err(|_| VcError::Filesystem("Filesystem mutex poisoned".into()))?;
        let mut acc = String::new();
        for seg in vc_dir
            .split(['/', '\\'])
            .filter(|s| !s.is_empty() && *s != ".")
        {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            match guard.stat(&acc) {
                Ok(st) if st.is_dir => {}
                Ok(_) => return Err(VcError::InvalidParameter(format!("'{acc}' is a file"))),
                Err(VfsErr::NotFound) => {
                    guard.create(&acc, true).map_err(vfs_err_to_vc)?;
                }
                Err(e) => return Err(vfs_err_to_vc(e)),
            }
        }
        guard.flush();
        Ok(())
    }

    /// Write an entire byte slice into `vc_path` (creating or overwriting the file).
    pub fn write_bytes(&self, vc_path: &str, bytes: &[u8]) -> VcResult<()> {
        if self.read_only {
            return Err(VcError::ReadOnly);
        }
        if let Some((parent, _)) = vc_path.trim_matches(['/', '\\']).rsplit_once('/') {
            self.mkdir_all(parent)?;
        }
        let mut guard = self
            .fs
            .lock()
            .map_err(|_| VcError::Filesystem("Filesystem mutex poisoned".into()))?;
        match guard.stat(vc_path) {
            Ok(st) if st.is_dir => {
                return Err(VcError::InvalidParameter("Destination is a directory".into()));
            }
            Ok(_) => {
                guard.truncate(vc_path, 0).map_err(vfs_err_to_vc)?;
            }
            Err(VfsErr::NotFound) => {
                guard.create(vc_path, false).map_err(vfs_err_to_vc)?;
            }
            Err(e) => return Err(vfs_err_to_vc(e)),
        }
        if !bytes.is_empty() {
            guard
                .write_at(vc_path, 0, bytes, false, false)
                .map_err(vfs_err_to_vc)?;
        }
        guard.flush();
        Ok(())
    }

    /// Stream a `Read` source directly into `vc_path` in `256 KiB` chunks without touching temp disk!
    pub fn write_from_reader<R: Read>(
        &self,
        vc_path: &str,
        reader: &mut R,
        progress: Option<&ProgressTracker>,
    ) -> VcResult<u64> {
        if self.read_only {
            return Err(VcError::ReadOnly);
        }
        if let Some((parent, _)) = vc_path.trim_matches(['/', '\\']).rsplit_once('/') {
            self.mkdir_all(parent)?;
        }
        {
            let mut guard = self
                .fs
                .lock()
                .map_err(|_| VcError::Filesystem("Filesystem mutex poisoned".into()))?;
            match guard.stat(vc_path) {
                Ok(st) if st.is_dir => {
                    return Err(VcError::InvalidParameter("Destination is a directory".into()));
                }
                Ok(_) => {
                    guard.truncate(vc_path, 0).map_err(vfs_err_to_vc)?;
                }
                Err(VfsErr::NotFound) => {
                    guard.create(vc_path, false).map_err(vfs_err_to_vc)?;
                }
                Err(e) => return Err(vfs_err_to_vc(e)),
            }
        }

        let mut buf = vec![0u8; 256 * 1024];
        let mut offset = 0u64;
        loop {
            if progress.is_some_and(|p| p.is_cancelled()) {
                return Err(VcError::Cancelled);
            }
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            {
                let mut guard = self
                    .fs
                    .lock()
                    .map_err(|_| VcError::Filesystem("Filesystem mutex poisoned".into()))?;
                guard
                    .write_at(vc_path, offset, &buf[..n], false, false)
                    .map_err(vfs_err_to_vc)?;
            }
            offset += n as u64;
            if let Some(p) = progress {
                p.add_bytes(n as u64);
            }
        }
        if let Ok(mut guard) = self.fs.lock() {
            guard.flush();
        }
        Ok(offset)
    }

    /// Import a local file or directory tree recursively into `dest_vc_dir`.
    pub fn import_local_path(
        &self,
        local_src: &Path,
        dest_vc_dir: &str,
        progress: Option<&ProgressTracker>,
    ) -> VcResult<u64> {
        if self.read_only {
            return Err(VcError::ReadOnly);
        }
        let name = local_src
            .file_name()
            .ok_or_else(|| VcError::InvalidParameter("Source path has no filename".into()))?
            .to_string_lossy();
        let prefix = dest_vc_dir.trim_matches(['/', '\\']);
        let target_vc = if prefix.is_empty() {
            name.into_owned()
        } else {
            format!("{prefix}/{name}")
        };

        if local_src.is_dir() {
            self.mkdir_all(&target_vc)?;
            let mut total = 0u64;
            for entry in std::fs::read_dir(local_src)? {
                let entry = entry?;
                total += self.import_local_path(&entry.path(), &target_vc, progress)?;
            }
            Ok(total)
        } else {
            if let Some(p) = progress {
                p.set_current_item(target_vc.clone());
            }
            let mut f = File::open(local_src)?;
            let written = self.write_from_reader(&target_vc, &mut f, progress)?;
            if let Some(p) = progress {
                p.inc_items();
            }
            Ok(written)
        }
    }

    /// Extract a file or directory tree recursively from `vc_path` out to `local_dest_dir`.
    pub fn extract_to_local_dir(
        &self,
        vc_path: &str,
        local_dest_dir: &Path,
        progress: Option<&ProgressTracker>,
    ) -> VcResult<PathBuf> {
        let clean = vc_path.trim_matches(['/', '\\']);
        let leaf = clean.rsplit('/').next().unwrap_or(clean);
        if leaf.is_empty() || leaf == ".." {
            return Err(VcError::InvalidParameter("Invalid volume entry path".into()));
        }
        std::fs::create_dir_all(local_dest_dir)?;
        let out_path = local_dest_dir.join(leaf);

        let st = {
            let mut guard = self
                .fs
                .lock()
                .map_err(|_| VcError::Filesystem("Filesystem mutex poisoned".into()))?;
            guard.stat(clean).map_err(vfs_err_to_vc)?
        };

        if st.is_dir {
            std::fs::create_dir_all(&out_path)?;
            for child in self.list_entries(clean)? {
                self.extract_to_local_dir(&child.full_path, &out_path, progress)?;
            }
        } else {
            if let Some(p) = progress {
                p.set_current_item(clean.to_owned());
            }
            let mut out_file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&out_path)?;
            let mut buf = vec![0u8; 256 * 1024];
            let mut offset = 0u64;
            while offset < st.size {
                if progress.is_some_and(|p| p.is_cancelled()) {
                    return Err(VcError::Cancelled);
                }
                let n = {
                    let mut guard = self
                        .fs
                        .lock()
                        .map_err(|_| VcError::Filesystem("Filesystem mutex poisoned".into()))?;
                    guard
                        .read_at(clean, offset, &mut buf)
                        .map_err(vfs_err_to_vc)?
                };
                if n == 0 {
                    break;
                }
                out_file.write_all(&buf[..n])?;
                offset += n as u64;
                if let Some(p) = progress {
                    p.add_bytes(n as u64);
                }
            }
            out_file.flush()?;
            if let Some(p) = progress {
                p.inc_items();
            }
        }

        Ok(out_path)
    }

    /// Extract a single file from `vc_path` directly to an exact local `target_file_path`
    /// (used by lazy Outbound OLE Drag-and-Drop `VirtualDragItem` producers!).
    pub fn extract_file_to_exact_path(&self, vc_path: &str, target_file_path: &Path) -> VcResult<()> {
        let clean = vc_path.trim_matches(['/', '\\']);
        let st = {
            let mut guard = self
                .fs
                .lock()
                .map_err(|_| VcError::Filesystem("Filesystem mutex poisoned".into()))?;
            guard.stat(clean).map_err(vfs_err_to_vc)?
        };
        if st.is_dir {
            std::fs::create_dir_all(target_file_path)?;
            for child in self.list_entries(clean)? {
                let sub_dst = target_file_path.join(&child.name);
                self.extract_file_to_exact_path(&child.full_path, &sub_dst)?;
            }
            return Ok(());
        }

        if let Some(parent) = target_file_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(target_file_path)?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut offset = 0u64;
        while offset < st.size {
            let n = {
                let mut guard = self
                    .fs
                    .lock()
                    .map_err(|_| VcError::Filesystem("Filesystem mutex poisoned".into()))?;
                guard
                    .read_at(clean, offset, &mut buf)
                    .map_err(vfs_err_to_vc)?
            };
            if n == 0 {
                break;
            }
            out_file.write_all(&buf[..n])?;
            offset += n as u64;
        }
        out_file.flush()?;
        Ok(())
    }

    /// Recursively delete a file or directory inside the mounted VeraCrypt volume.
    pub fn delete_recursive(&self, vc_path: &str) -> VcResult<()> {
        if self.read_only {
            return Err(VcError::ReadOnly);
        }
        let clean = vc_path.trim_matches(['/', '\\']);
        let st = {
            let mut guard = self
                .fs
                .lock()
                .map_err(|_| VcError::Filesystem("Filesystem mutex poisoned".into()))?;
            guard.stat(clean).map_err(vfs_err_to_vc)?
        };
        if st.is_dir {
            for child in self.list_entries(clean)? {
                self.delete_recursive(&child.full_path)?;
            }
        }
        let mut guard = self
            .fs
            .lock()
            .map_err(|_| VcError::Filesystem("Filesystem mutex poisoned".into()))?;
        guard.remove(clean, st.is_dir).map_err(vfs_err_to_vc)?;
        guard.flush();
        Ok(())
    }

    pub fn rename_entry(&self, old_vc_path: &str, new_vc_path: &str) -> VcResult<()> {
        if self.read_only {
            return Err(VcError::ReadOnly);
        }
        let mut guard = self
            .fs
            .lock()
            .map_err(|_| VcError::Filesystem("Filesystem mutex poisoned".into()))?;
        guard
            .rename(old_vc_path, new_vc_path, true)
            .map_err(vfs_err_to_vc)?;
        guard.flush();
        Ok(())
    }
}

impl VirtualDriveCallbacks for MountedVcVolume {
    fn volume_info(&self) -> (u64, u64, String) {
        self.fs
            .lock()
            .map(|mut g| g.volume_info())
            .unwrap_or((0, 0, String::from("Encrypted Vault")))
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn stat(&self, path: &str) -> Result<VfsStat, VfsErr> {
        self.fs
            .lock()
            .map_err(|_| VfsErr::IoError)?
            .stat(path)
    }

    fn list_dir(&self, dir_path: &str) -> Result<Vec<(String, VfsStat)>, VfsErr> {
        self.fs
            .lock()
            .map_err(|_| VfsErr::IoError)?
            .list_dir(dir_path)
    }

    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsErr> {
        self.fs
            .lock()
            .map_err(|_| VfsErr::IoError)?
            .read_at(path, offset, buf)
    }

    fn write_at(
        &self,
        path: &str,
        offset: u64,
        data: &[u8],
        write_to_eof: bool,
        constrained: bool,
    ) -> Result<(usize, VfsStat), VfsErr> {
        if self.read_only {
            return Err(VfsErr::ReadOnly);
        }
        self.fs
            .lock()
            .map_err(|_| VfsErr::IoError)?
            .write_at(path, offset, data, write_to_eof, constrained)
    }

    fn create(&self, path: &str, is_dir: bool) -> Result<VfsStat, VfsErr> {
        if self.read_only {
            return Err(VfsErr::ReadOnly);
        }
        self.fs
            .lock()
            .map_err(|_| VfsErr::IoError)?
            .create(path, is_dir)
    }

    fn truncate(&self, path: &str, new_size: u64) -> Result<VfsStat, VfsErr> {
        if self.read_only {
            return Err(VfsErr::ReadOnly);
        }
        self.fs
            .lock()
            .map_err(|_| VfsErr::IoError)?
            .truncate(path, new_size)
    }

    fn remove(&self, path: &str, is_dir: bool) -> Result<(), VfsErr> {
        if self.read_only {
            return Err(VfsErr::ReadOnly);
        }
        self.fs
            .lock()
            .map_err(|_| VfsErr::IoError)?
            .remove(path, is_dir)
    }

    fn rename(
        &self,
        old_path: &str,
        new_path: &str,
        replace_if_exists: bool,
    ) -> Result<(), VfsErr> {
        if self.read_only {
            return Err(VfsErr::ReadOnly);
        }
        self.fs
            .lock()
            .map_err(|_| VfsErr::IoError)?
            .rename(old_path, new_path, replace_if_exists)
    }

    fn flush_volume(&self) {
        if let Ok(mut g) = self.fs.lock() {
            g.flush();
        }
    }
}

struct ActiveMountSlot {
    volume: Arc<MountedVcVolume>,
    winfsp_drive: Option<MountedWinFspDrive>,
}

/// Process-wide VeraCrypt Volume Manager (keeps zero history on disk; dismounts and zeroizes
/// all active master keys on `dismount_all` or process exit).
pub struct VcManager {
    next_id: AtomicU64,
    mounts: Mutex<HashMap<VcMountId, ActiveMountSlot>>,
}

impl Default for VcManager {
    fn default() -> Self {
        Self::new()
    }
}

impl VcManager {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            mounts: Mutex::new(HashMap::new()),
        }
    }

    /// Authenticate, unlock, and mount a VeraCrypt container file or raw partition.
    pub fn mount(&self, opts: &VcMountOptions) -> VcResult<VcMountSummary> {
        let mut file = if opts.read_only || opts.credentials.truecrypt_legacy {
            File::open(&opts.target_path)?
        } else {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .open(&opts.target_path)
            {
                Ok(f) => f,
                Err(_) => File::open(&opts.target_path)?,
            }
        };

        let total_file_len = query_file_or_partition_len(&mut file)?;
        let header = unlock_volume_headers_from_file(
            &mut file,
            total_file_len,
            &opts.credentials,
            opts.use_backup_header,
        )?;

        // Optional Hidden Volume Protection when mounting an Outer volume read-write:
        // unlock the Hidden Header slot (`64 KiB` or `len - 64 KiB`) and lock `[hid_start .. total_len)`
        // against writes!
        let mut protected_range = None;
        if let Some(hid_creds) = &opts.protect_hidden_credentials
            && !header.is_hidden_volume
        {
            let hid_off = if opts.use_backup_header {
                total_file_len - (VC_HEADER_SIZE as u64)
            } else {
                VC_HIDDEN_HEADER_OFFSET
            };
            let mut hid_buf = [0u8; 512];
            file.seek(SeekFrom::Start(hid_off))?;
            file.read_exact(&mut hid_buf)?;
            let hid_hdr = decrypt_volume_header(&hid_buf, hid_creds, true, None)?;
            // Protect both the hidden volume's encrypted data area AND the backup headers!
            protected_range = Some((
                hid_hdr.encrypted_area_start.min(total_file_len - VC_BACKUP_HEADERS_TOTAL),
                total_file_len,
            ));
        }

        let effective_ro_initial = opts.read_only || header.is_legacy_truecrypt;
        let stream =
            EncryptedSectorStream::new(file, &header, effective_ro_initial, protected_range)?;
        let backend = VcFsBackend::open_auto(stream)?;
        let fs_kind = backend.kind();
        let effective_ro = effective_ro_initial || backend.is_inherently_read_only();

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let container_name = opts
            .target_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| opts.target_path.display().to_string());

        let volume = Arc::new(MountedVcVolume {
            id,
            source_path: opts.target_path.clone(),
            container_name,
            cipher: header.cipher,
            kdf: header.kdf,
            filesystem: fs_kind,
            is_hidden_volume: header.is_hidden_volume,
            hidden_volume_protected: protected_range.is_some(),
            is_legacy_truecrypt: header.is_legacy_truecrypt,
            read_only: effective_ro,
            drive_letter: Mutex::new(None),
            fs: Mutex::new(backend),
        });

        // Optional real Windows Drive Letter mount via WinFsp (`winfsp-x64.dll`)
        let winfsp_drive = if let Some(letter) = opts.drive_letter {
            let fs_name = fs_kind.short_badge();
            let callbacks: Arc<dyn VirtualDriveCallbacks> = volume.clone();
            let handle = mount_winfsp_drive(letter, fs_name, effective_ro, callbacks)
                .map_err(VcError::DriveMount)?;
            if let Ok(mut g) = volume.drive_letter.lock() {
                *g = Some(handle.drive_letter());
            }
            Some(handle)
        } else {
            None
        };

        let summary = volume.summary();
        if let Ok(mut map) = self.mounts.lock() {
            map.insert(
                id,
                ActiveMountSlot {
                    volume,
                    winfsp_drive,
                },
            );
        }
        Ok(summary)
    }

    pub fn list_mounts(&self) -> Vec<VcMountSummary> {
        let Ok(map) = self.mounts.lock() else {
            return Vec::new();
        };
        let mut list: Vec<VcMountSummary> = map.values().map(|s| s.volume.summary()).collect();
        list.sort_by_key(|s| s.id);
        list
    }

    pub fn get_volume(&self, id: VcMountId) -> Option<Arc<MountedVcVolume>> {
        self.mounts
            .lock()
            .ok()
            .and_then(|map| map.get(&id).map(|s| s.volume.clone()))
    }

    pub fn dismount(&self, id: VcMountId) -> bool {
        let removed = self.mounts.lock().ok().and_then(|mut map| map.remove(&id));
        if let Some(mut slot) = removed {
            // Stop WinFsp dispatcher first so Windows closes any active handles cleanly
            drop(slot.winfsp_drive.take());
            slot.volume.flush_volume();
            true
        } else {
            false
        }
    }

    /// Emergency Dismount All (`Ctrl+Shift+D` / app shutdown): unmounts all WinFsp drive letters,
    /// flushes inner filesystems, zeroizes all master keys, and unlocks `VirtualLock` pages.
    pub fn dismount_all(&self) -> usize {
        let drained: Vec<ActiveMountSlot> = self
            .mounts
            .lock()
            .map(|mut map| map.drain().map(|(_, v)| v).collect())
            .unwrap_or_default();
        let count = drained.len();
        for mut slot in drained {
            drop(slot.winfsp_drive.take());
            slot.volume.flush_volume();
        }
        count
    }
}

impl Drop for VcManager {
    fn drop(&mut self) {
        self.dismount_all();
    }
}
