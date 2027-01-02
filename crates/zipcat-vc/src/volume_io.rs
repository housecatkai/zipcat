//! VeraCrypt XTS-encrypted `512`-byte block device (`EncryptedSectorStream`),
//! unified inner filesystem driver (`FAT12/16/32`, `exFAT`, and `NTFS`),
//! Hidden Volume Protection write guard, container creation (Standard & Outer+Hidden),
//! and Volume Header Re-Keying / `.vhb` Backup & Restore.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ntfs::NtfsReadSeek;
use rand::RngCore;
use zeroize::Zeroize;
use zipcat_core::jobs::ProgressTracker;
use zipcat_sys::{VfsErr, VfsStat, lock_secret_memory, unlock_secret_memory};

use crate::ciphers::VcXtsEngine;
use crate::exfat::{ExFatVolume, days_from_civil, format_exfat_volume};
use crate::header::{
    DecryptedVolumeHeader, NewHeaderParams, decrypt_volume_header, encode_volume_header,
    unlock_dual_header_slots,
};
use crate::keyfile::apply_keyfiles;
use crate::types::{
    VC_BACKUP_HEADERS_TOTAL, VC_DATA_UNIT_BYTES, VC_DEFAULT_DATA_OFFSET, VC_HEADER_SIZE,
    VC_HIDDEN_HEADER_OFFSET, VcCipherSuite, VcCredentials, VcError, VcFilesystemKind, VcKdf,
    VcResult,
};

const CACHE_LINE_BYTES: usize = 4096; // 8 x 512B XTS data units per cache line
const CACHE_SLOTS: usize = 64; // 256 KiB decrypted block cache per open volume

struct CacheSlot {
    aligned_logical_off: u64,
    valid_len: usize,
    generation: u64,
    data: [u8; CACHE_LINE_BYTES],
}

/// Page-locked master key guard (`VirtualLock` on Windows + `Zeroize` on drop) so active
/// VeraCrypt master keys are never swapped out to `pagefile.sys`.
struct LockedMasterKey {
    bytes: Box<[u8; 256]>,
    locked: bool,
}

impl LockedMasterKey {
    fn new(src: &[u8; 256]) -> Self {
        let bytes = Box::new(*src);
        let locked = lock_secret_memory(&bytes[..]);
        Self { bytes, locked }
    }
}

impl Drop for LockedMasterKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if self.locked {
            unlock_secret_memory(&self.bytes[..]);
        }
    }
}

/// Seekable `Read + Write + Seek` block stream translating logical inner-filesystem offsets
/// `[0 .. encrypted_area_length)` into physical container/partition offsets
/// `encrypted_area_start + offset` encrypted with `512`-byte XTS data unit numbers
/// `physical_byte_offset / 512`.
pub struct EncryptedSectorStream {
    file: File,
    engine: Arc<VcXtsEngine>,
    _locked_key: LockedMasterKey,
    encrypted_area_start: u64,
    encrypted_area_length: u64,
    logical_pos: u64,
    read_only: bool,
    /// Optional physical byte range `[start, end)` belonging to a protected Hidden Volume.
    /// Any write overlapping this range fails immediately with `PermissionDenied`.
    protected_hidden_phys_range: Option<(u64, u64)>,
    cache: Vec<CacheSlot>,
    tick: u64,
}

impl EncryptedSectorStream {
    pub fn new(
        file: File,
        header: &DecryptedVolumeHeader,
        read_only: bool,
        protected_hidden_phys_range: Option<(u64, u64)>,
    ) -> VcResult<Self> {
        if !header
            .encrypted_area_start
            .is_multiple_of(VC_DATA_UNIT_BYTES as u64)
            || !header
                .encrypted_area_length
                .is_multiple_of(VC_DATA_UNIT_BYTES as u64)
        {
            return Err(VcError::CorruptHeader(
                "Encrypted area bounds are not 512-byte sector aligned".into(),
            ));
        }

        let engine = Arc::new(header.build_data_engine()?);
        let locked_key = LockedMasterKey::new(&header.master_key_data);

        Ok(Self {
            file,
            engine,
            _locked_key: locked_key,
            encrypted_area_start: header.encrypted_area_start,
            encrypted_area_length: header.encrypted_area_length,
            logical_pos: 0,
            read_only,
            protected_hidden_phys_range,
            cache: Vec::with_capacity(CACHE_SLOTS),
            tick: 0,
        })
    }

    pub fn encrypted_area_length(&self) -> u64 {
        self.encrypted_area_length
    }

    pub fn invalidate_cache(&mut self) {
        for slot in &mut self.cache {
            slot.data.zeroize();
        }
        self.cache.clear();
    }

    fn read_decrypted_line(&mut self, aligned_logical: u64) -> std::io::Result<usize> {
        self.tick = self.tick.wrapping_add(1);
        if let Some(idx) = self
            .cache
            .iter()
            .position(|s| s.aligned_logical_off == aligned_logical)
        {
            self.cache[idx].generation = self.tick;
            return Ok(idx);
        }

        if aligned_logical >= self.encrypted_area_length {
            return Err(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "Logical sector offset past end of encrypted volume",
            ));
        }

        let avail = ((self.encrypted_area_length - aligned_logical) as usize)
            .min(CACHE_LINE_BYTES);
        let valid_len = (avail / VC_DATA_UNIT_BYTES) * VC_DATA_UNIT_BYTES;
        let phys_off = self.encrypted_area_start + aligned_logical;
        let start_unit_no = phys_off / (VC_DATA_UNIT_BYTES as u64);

        let mut buf = [0u8; CACHE_LINE_BYTES];
        self.file.seek(SeekFrom::Start(phys_off))?;
        self.file.read_exact(&mut buf[..valid_len])?;
        self.engine
            .decrypt_data_units(start_unit_no, &mut buf[..valid_len]);

        let slot = CacheSlot {
            aligned_logical_off: aligned_logical,
            valid_len,
            generation: self.tick,
            data: buf,
        };

        if self.cache.len() < CACHE_SLOTS {
            self.cache.push(slot);
            Ok(self.cache.len() - 1)
        } else {
            let victim = self
                .cache
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.generation)
                .map(|(i, _)| i)
                .unwrap_or(0);
            self.cache[victim].data.zeroize();
            self.cache[victim] = slot;
            Ok(victim)
        }
    }

    fn check_write_allowed(&self, phys_start: u64, phys_end: u64) -> std::io::Result<()> {
        if self.read_only {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "Volume is mounted read-only",
            ));
        }
        if let Some((prot_start, prot_end)) = self.protected_hidden_phys_range
            && phys_start < prot_end
            && phys_end > prot_start
        {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "Write blocked by Hidden Volume Protection",
            ));
        }
        Ok(())
    }

    fn update_cache_on_write(&mut self, write_logical_start: u64, plain: &[u8]) {
        let write_end = write_logical_start + plain.len() as u64;
        self.tick = self.tick.wrapping_add(1);
        for slot in &mut self.cache {
            let slot_start = slot.aligned_logical_off;
            let slot_end = slot_start + slot.valid_len as u64;
            if write_logical_start < slot_end && write_end > slot_start {
                let ov_start = write_logical_start.max(slot_start);
                let ov_end = write_end.min(slot_end);
                let len = (ov_end - ov_start) as usize;
                let dst_off = (ov_start - slot_start) as usize;
                let src_off = (ov_start - write_logical_start) as usize;
                slot.data[dst_off..dst_off + len]
                    .copy_from_slice(&plain[src_off..src_off + len]);
                slot.generation = self.tick;
            }
        }
    }
}

impl Drop for EncryptedSectorStream {
    fn drop(&mut self) {
        self.invalidate_cache();
    }
}

impl Seek for EncryptedSectorStream {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let next: i128 = match pos {
            SeekFrom::Start(s) => i128::from(s),
            SeekFrom::Current(rel) => i128::from(self.logical_pos) + i128::from(rel),
            SeekFrom::End(rel) => i128::from(self.encrypted_area_length) + i128::from(rel),
        };
        if next < 0 || next > i128::from(self.encrypted_area_length) {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "Seek out of encrypted volume bounds",
            ));
        }
        self.logical_pos = next as u64;
        Ok(self.logical_pos)
    }
}

impl Read for EncryptedSectorStream {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() || self.logical_pos >= self.encrypted_area_length {
            return Ok(0);
        }
        let max_read = ((self.encrypted_area_length - self.logical_pos) as usize).min(out.len());

        // Fast path for large multi-sector reads (>= 16 KiB aligned to 512 bytes):
        // bypass the 4 KiB metadata cache and decrypt in parallel across CPU cores!
        if max_read >= 16 * 1024
            && self.logical_pos.is_multiple_of(VC_DATA_UNIT_BYTES as u64)
            && max_read.is_multiple_of(VC_DATA_UNIT_BYTES)
        {
            let phys_off = self.encrypted_area_start + self.logical_pos;
            let start_unit = phys_off / (VC_DATA_UNIT_BYTES as u64);
            self.file.seek(SeekFrom::Start(phys_off))?;
            self.file.read_exact(&mut out[..max_read])?;
            self.engine
                .decrypt_data_units(start_unit, &mut out[..max_read]);
            self.logical_pos += max_read as u64;
            return Ok(max_read);
        }

        let mut total = 0usize;
        while total < max_read {
            let cur = self.logical_pos;
            let line_base = (cur / CACHE_LINE_BYTES as u64) * CACHE_LINE_BYTES as u64;
            let in_line = (cur - line_base) as usize;
            let slot_idx = self.read_decrypted_line(line_base)?;
            let slot_valid = self.cache[slot_idx].valid_len;
            if in_line >= slot_valid {
                break;
            }
            let take = (slot_valid - in_line).min(max_read - total);
            out[total..total + take]
                .copy_from_slice(&self.cache[slot_idx].data[in_line..in_line + take]);
            self.logical_pos += take as u64;
            total += take;
        }
        Ok(total)
    }
}

impl Write for EncryptedSectorStream {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.logical_pos >= self.encrypted_area_length {
            return Err(std::io::Error::new(
                ErrorKind::WriteZero,
                "Encrypted volume is full",
            ));
        }
        let to_write = ((self.encrypted_area_length - self.logical_pos) as usize).min(data.len());
        let write_start = self.logical_pos;
        let write_end = write_start + to_write as u64;

        let unit = VC_DATA_UNIT_BYTES as u64;
        let aligned_start = (write_start / unit) * unit;
        let aligned_end = write_end.div_ceil(unit) * unit;

        let phys_start = self.encrypted_area_start + aligned_start;
        let phys_end = self.encrypted_area_start + aligned_end;
        self.check_write_allowed(phys_start, phys_end)?;

        let span_len = (aligned_end - aligned_start) as usize;
        let mut plain_buf = vec![0u8; span_len];

        // Read-modify-write head 512B sector if `write_start` is unaligned
        if write_start != aligned_start {
            let mut head = [0u8; VC_DATA_UNIT_BYTES];
            self.file.seek(SeekFrom::Start(phys_start))?;
            self.file.read_exact(&mut head)?;
            self.engine
                .decrypt_single_unit(phys_start / unit, &mut head);
            plain_buf[..VC_DATA_UNIT_BYTES].copy_from_slice(&head);
        }
        // Read-modify-write tail 512B sector if `write_end` is unaligned (and distinct from head when span == 512)
        if write_end != aligned_end && (aligned_end - aligned_start > unit || write_start == aligned_start) {
            let tail_phys = phys_end - unit;
            let mut tail = [0u8; VC_DATA_UNIT_BYTES];
            self.file.seek(SeekFrom::Start(tail_phys))?;
            self.file.read_exact(&mut tail)?;
            self.engine
                .decrypt_single_unit(tail_phys / unit, &mut tail);
            plain_buf[span_len - VC_DATA_UNIT_BYTES..].copy_from_slice(&tail);
        }

        let head_off = (write_start - aligned_start) as usize;
        plain_buf[head_off..head_off + to_write].copy_from_slice(&data[..to_write]);

        // Keep cache coherent with plaintext before encrypting in-place
        self.update_cache_on_write(aligned_start, &plain_buf);

        let mut cipher_buf = plain_buf;
        self.engine
            .encrypt_data_units(phys_start / unit, &mut cipher_buf);
        self.file.seek(SeekFrom::Start(phys_start))?;
        self.file.write_all(&cipher_buf)?;

        self.logical_pos += to_write as u64;
        Ok(to_write)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.sync_data()
    }
}

// ============================================================================
// Unified Inner Filesystem Driver: FAT12/16/32 + exFAT + NTFS
// ============================================================================

type FatFsInstance = fatfs::FileSystem<EncryptedSectorStream>;

/// Sound `Send` wrapper around `fatfs::FileSystem<EncryptedSectorStream>` constructed exclusively
/// with `fatfs::FsOptions::new()`, whose `'static` trait references point solely to `fatfs`'s
/// `Sync` statics (`LOSSY_OEM_CP_CONVERTER` and `DEFAULT_TIME_PROVIDER`).
pub struct SendFatFs(FatFsInstance);

// SAFETY: `EncryptedSectorStream` is `Send`, all `RefCell`/`Cell` fields inside `fatfs::FileSystem`
// are owned exclusively by this instance (never aliased across threads because `VcFsBackend` is
// accessed solely behind `&mut self` inside `Mutex<VcFsBackend>`), and `SendFatFs` is only ever
// constructed with `FsOptions::new()` whose `'static` trait pointers reference `Sync` unit statics.
unsafe impl Send for SendFatFs {}

pub struct NtfsMounted {
    ntfs: ntfs::Ntfs,
    stream: EncryptedSectorStream,
}

pub enum VcFsBackend {
    Fat(SendFatFs),
    ExFat(ExFatVolume<EncryptedSectorStream>),
    Ntfs(NtfsMounted),
}

fn fat_err_to_vfs(err: std::io::Error) -> VfsErr {
    match err.kind() {
        ErrorKind::NotFound => VfsErr::NotFound,
        ErrorKind::AlreadyExists => VfsErr::AlreadyExists,
        ErrorKind::PermissionDenied => VfsErr::ReadOnly,
        ErrorKind::WriteZero => VfsErr::DiskFull,
        ErrorKind::InvalidInput => VfsErr::AccessDenied,
        _ => {
            let msg = err.to_string().to_ascii_lowercase();
            if msg.contains("not empty") {
                VfsErr::DirNotEmpty
            } else if msg.contains("space") {
                VfsErr::DiskFull
            } else {
                VfsErr::IoError
            }
        }
    }
}

fn fat_dt_to_filetime(dt: fatfs::DateTime) -> u64 {
    let days = days_from_civil(
        i32::from(dt.date.year),
        u32::from(dt.date.month).clamp(1, 12),
        u32::from(dt.date.day).clamp(1, 31),
    );
    let unix_secs = days * 86_400
        + i64::from(dt.time.hour) * 3600
        + i64::from(dt.time.min) * 60
        + i64::from(dt.time.sec);
    if unix_secs <= 0 {
        0
    } else {
        (unix_secs as u64 + 11_644_473_600) * 10_000_000
    }
}

fn normalize_rel_path(path: &str) -> String {
    path.split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

impl VcFsBackend {
    /// Automatically inspect sector `0` of the decrypted volume stream and mount `exFAT`, `NTFS`,
    /// or `FAT12/16/32`.
    pub fn open_auto(mut stream: EncryptedSectorStream) -> VcResult<Self> {
        stream.seek(SeekFrom::Start(0))?;
        let mut boot = [0u8; 512];
        stream.read_exact(&mut boot)?;
        stream.seek(SeekFrom::Start(0))?;

        if &boot[3..11] == b"EXFAT   " {
            let exfat = ExFatVolume::open(stream)?;
            return Ok(Self::ExFat(exfat));
        }

        if &boot[3..11] == b"NTFS    " {
            let ntfs = ntfs::Ntfs::new(&mut stream).map_err(|e| {
                VcError::Filesystem(format!("Failed to parse NTFS volume: {e}"))
            })?;
            return Ok(Self::Ntfs(NtfsMounted { ntfs, stream }));
        }

        // Try FAT12 / FAT16 / FAT32
        let fat = fatfs::FileSystem::new(stream, fatfs::FsOptions::new()).map_err(|e| {
            VcError::Filesystem(format!(
                "Unrecognized inner filesystem (expected FAT32, exFAT, or NTFS): {e}"
            ))
        })?;
        Ok(Self::Fat(SendFatFs(fat)))
    }

    pub fn kind(&self) -> VcFilesystemKind {
        match self {
            Self::Fat(_) => VcFilesystemKind::Fat32,
            Self::ExFat(_) => VcFilesystemKind::ExFat,
            Self::Ntfs(_) => VcFilesystemKind::Ntfs,
        }
    }

    pub fn is_inherently_read_only(&self) -> bool {
        matches!(self, Self::Ntfs(_))
    }

    pub fn volume_info(&mut self) -> (u64, u64, String) {
        match self {
            Self::Fat(SendFatFs(fs)) => {
                let label = {
                    let raw = fs.volume_label();
                    let trimmed = raw.trim();
                    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("NO NAME") {
                        String::from("Encrypted Vault")
                    } else {
                        trimmed.to_owned()
                    }
                };
                if let Ok(st) = fs.stats() {
                    let cs = u64::from(st.cluster_size());
                    let total = u64::from(st.total_clusters()) * cs;
                    let free = u64::from(st.free_clusters()) * cs;
                    (total, free, label)
                } else {
                    (0, 0, label)
                }
            }
            Self::ExFat(ex) => ex.volume_info(),
            Self::Ntfs(m) => {
                let total = m.ntfs.size();
                let label = m
                    .ntfs
                    .volume_name(&mut m.stream)
                    .and_then(Result::ok)
                    .and_then(|vn| vn.name().to_string().ok())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| String::from("NTFS Vault"));
                (total, 0, label)
            }
        }
    }

    pub fn stat(&mut self, path: &str) -> Result<VfsStat, VfsErr> {
        let rel = normalize_rel_path(path);
        match self {
            Self::Fat(SendFatFs(fs)) => fat_stat_inner(fs, &rel),
            Self::ExFat(ex) => ex.stat(&rel),
            Self::Ntfs(m) => ntfs_stat(m, &rel),
        }
    }

    pub fn list_dir(&mut self, dir_path: &str) -> Result<Vec<(String, VfsStat)>, VfsErr> {
        let rel = normalize_rel_path(dir_path);
        match self {
            Self::Fat(SendFatFs(fs)) => {
                let root = fs.root_dir();
                let dir = if rel.is_empty() {
                    root
                } else {
                    root.open_dir(&rel).map_err(fat_err_to_vfs)?
                };
                let mut out = Vec::new();
                for item in dir.iter() {
                    let entry = item.map_err(fat_err_to_vfs)?;
                    let name = entry.file_name();
                    if name == "." || name == ".." {
                        continue;
                    }
                    out.push((
                        name,
                        VfsStat {
                            is_dir: entry.is_dir(),
                            size: if entry.is_dir() { 0 } else { entry.len() },
                            readonly: entry
                                .attributes()
                                .contains(fatfs::FileAttributes::READ_ONLY),
                            modified_filetime: fat_dt_to_filetime(entry.modified()),
                        },
                    ));
                }
                Ok(out)
            }
            Self::ExFat(ex) => ex.list_dir(&rel),
            Self::Ntfs(m) => ntfs_list_dir(m, &rel),
        }
    }

    pub fn read_at(&mut self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsErr> {
        let rel = normalize_rel_path(path);
        if rel.is_empty() {
            return Err(VfsErr::IsADirectory);
        }
        match self {
            Self::Fat(SendFatFs(fs)) => {
                let root = fs.root_dir();
                let mut file = root.open_file(&rel).map_err(fat_err_to_vfs)?;
                let len = file.seek(SeekFrom::End(0)).map_err(fat_err_to_vfs)?;
                if offset >= len || buf.is_empty() {
                    return Ok(0);
                }
                file.seek(SeekFrom::Start(offset)).map_err(fat_err_to_vfs)?;
                let target = buf.len().min((len - offset) as usize);
                let mut total = 0usize;
                while total < target {
                    let n = file
                        .read(&mut buf[total..target])
                        .map_err(fat_err_to_vfs)?;
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                Ok(total)
            }
            Self::ExFat(ex) => ex.read_at(&rel, offset, buf),
            Self::Ntfs(m) => ntfs_read_at(m, &rel, offset, buf),
        }
    }

    pub fn create(&mut self, path: &str, is_dir: bool) -> Result<VfsStat, VfsErr> {
        let rel = normalize_rel_path(path);
        if rel.is_empty() {
            return Err(VfsErr::AlreadyExists);
        }
        match self {
            Self::Fat(SendFatFs(fs)) => {
                if fat_stat_inner(fs, &rel).is_ok() {
                    return Err(VfsErr::AlreadyExists);
                }
                {
                    let root = fs.root_dir();
                    if is_dir {
                        root.create_dir(&rel).map_err(fat_err_to_vfs)?;
                    } else {
                        let mut f = root.create_file(&rel).map_err(fat_err_to_vfs)?;
                        f.flush().map_err(fat_err_to_vfs)?;
                    }
                }
                fat_stat_inner(fs, &rel)
            }
            Self::ExFat(ex) => ex.create(&rel, is_dir),
            Self::Ntfs(_) => Err(VfsErr::ReadOnly),
        }
    }

    pub fn truncate(&mut self, path: &str, new_size: u64) -> Result<VfsStat, VfsErr> {
        let rel = normalize_rel_path(path);
        if rel.is_empty() {
            return Err(VfsErr::IsADirectory);
        }
        match self {
            Self::Fat(SendFatFs(fs)) => {
                {
                    let root = fs.root_dir();
                    let mut file = root.open_file(&rel).map_err(fat_err_to_vfs)?;
                    let cur_len = file.seek(SeekFrom::End(0)).map_err(fat_err_to_vfs)?;
                    if new_size < cur_len {
                        file.seek(SeekFrom::Start(new_size))
                            .map_err(fat_err_to_vfs)?;
                        file.truncate().map_err(fat_err_to_vfs)?;
                    } else if new_size > cur_len {
                        let zeros = [0u8; 8192];
                        let mut rem = new_size - cur_len;
                        while rem > 0 {
                            let step = (rem as usize).min(zeros.len());
                            file.write_all(&zeros[..step]).map_err(fat_err_to_vfs)?;
                            rem -= step as u64;
                        }
                    }
                    file.flush().map_err(fat_err_to_vfs)?;
                }
                fat_stat_inner(fs, &rel)
            }
            Self::ExFat(ex) => ex.truncate(&rel, new_size),
            Self::Ntfs(_) => Err(VfsErr::ReadOnly),
        }
    }

    pub fn write_at(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        write_to_eof: bool,
        constrained: bool,
    ) -> Result<(usize, VfsStat), VfsErr> {
        let rel = normalize_rel_path(path);
        if rel.is_empty() {
            return Err(VfsErr::IsADirectory);
        }
        match self {
            Self::Fat(SendFatFs(fs)) => {
                let written = {
                    let root = fs.root_dir();
                    let mut file = root.open_file(&rel).map_err(fat_err_to_vfs)?;
                    let cur_len = file.seek(SeekFrom::End(0)).map_err(fat_err_to_vfs)?;
                    let target_off = if write_to_eof { cur_len } else { offset };
                    if constrained && target_off >= cur_len {
                        0
                    } else {
                        let actual_len = if constrained {
                            data.len().min((cur_len - target_off) as usize)
                        } else {
                            data.len()
                        };
                        if actual_len > 0 {
                            if target_off > cur_len {
                                let zeros = [0u8; 8192];
                                let mut gap = target_off - cur_len;
                                while gap > 0 {
                                    let step = (gap as usize).min(zeros.len());
                                    file.write_all(&zeros[..step]).map_err(fat_err_to_vfs)?;
                                    gap -= step as u64;
                                }
                            } else {
                                file.seek(SeekFrom::Start(target_off))
                                    .map_err(fat_err_to_vfs)?;
                            }
                            file.write_all(&data[..actual_len])
                                .map_err(fat_err_to_vfs)?;
                            file.flush().map_err(fat_err_to_vfs)?;
                        }
                        actual_len
                    }
                };
                let st = fat_stat_inner(fs, &rel)?;
                Ok((written, st))
            }
            Self::ExFat(ex) => ex.write_at(&rel, offset, data, write_to_eof, constrained),
            Self::Ntfs(_) => Err(VfsErr::ReadOnly),
        }
    }

    pub fn remove(&mut self, path: &str, expect_dir: bool) -> Result<(), VfsErr> {
        let rel = normalize_rel_path(path);
        if rel.is_empty() {
            return Err(VfsErr::AccessDenied);
        }
        match self {
            Self::Fat(SendFatFs(fs)) => {
                let st = fat_stat_inner(fs, &rel)?;
                if expect_dir && !st.is_dir {
                    return Err(VfsErr::NotADirectory);
                }
                let root = fs.root_dir();
                root.remove(&rel).map_err(fat_err_to_vfs)
            }
            Self::ExFat(ex) => ex.remove(&rel, expect_dir),
            Self::Ntfs(_) => Err(VfsErr::ReadOnly),
        }
    }

    pub fn rename(
        &mut self,
        old_path: &str,
        new_path: &str,
        replace_if_exists: bool,
    ) -> Result<(), VfsErr> {
        let old_rel = normalize_rel_path(old_path);
        let new_rel = normalize_rel_path(new_path);
        if old_rel.is_empty() || new_rel.is_empty() {
            return Err(VfsErr::AccessDenied);
        }
        if old_rel.eq_ignore_ascii_case(&new_rel) {
            return Ok(());
        }
        match self {
            Self::Fat(SendFatFs(fs)) => {
                if let Ok(dst_st) = fat_stat_inner(fs, &new_rel) {
                    if !replace_if_exists || dst_st.is_dir {
                        return Err(VfsErr::AlreadyExists);
                    }
                    fs.root_dir().remove(&new_rel).map_err(fat_err_to_vfs)?;
                }
                let root = fs.root_dir();
                root.rename(&old_rel, &root, &new_rel)
                    .map_err(fat_err_to_vfs)
            }
            Self::ExFat(ex) => ex.rename(&old_rel, &new_rel, replace_if_exists),
            Self::Ntfs(_) => Err(VfsErr::ReadOnly),
        }
    }

    pub fn flush(&mut self) {
        match self {
            Self::Fat(_) => {}
            Self::ExFat(ex) => {
                let _ = ex.flush();
            }
            Self::Ntfs(_) => {}
        }
    }
}

fn fat_stat_inner(fs: &FatFsInstance, rel: &str) -> Result<VfsStat, VfsErr> {
    if rel.is_empty() {
        return Ok(VfsStat {
            is_dir: true,
            size: 0,
            readonly: false,
            modified_filetime: 0,
        });
    }
    let (parent_rel, leaf) = match rel.rsplit_once('/') {
        Some((p, l)) => (p, l),
        None => ("", rel),
    };
    let root = fs.root_dir();
    let dir = if parent_rel.is_empty() {
        root
    } else {
        root.open_dir(parent_rel).map_err(fat_err_to_vfs)?
    };
    for item in dir.iter() {
        let entry = item.map_err(fat_err_to_vfs)?;
        let name = entry.file_name();
        if name.eq_ignore_ascii_case(leaf) {
            return Ok(VfsStat {
                is_dir: entry.is_dir(),
                size: if entry.is_dir() { 0 } else { entry.len() },
                readonly: entry
                    .attributes()
                    .contains(fatfs::FileAttributes::READ_ONLY),
                modified_filetime: fat_dt_to_filetime(entry.modified()),
            });
        }
    }
    Err(VfsErr::NotFound)
}

// ============================================================================
// Pure-Rust NTFS Read/Browse Helpers (`ntfs 0.4`)
// ============================================================================

fn ntfs_resolve_file<'n>(
    ntfs: &'n ntfs::Ntfs,
    stream: &mut EncryptedSectorStream,
    rel_path: &str,
) -> Result<ntfs::NtfsFile<'n>, VfsErr> {
    let mut cur = ntfs.root_directory(stream).map_err(|_| VfsErr::IoError)?;
    if rel_path.is_empty() {
        return Ok(cur);
    }

    for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
        if !cur.is_directory() {
            return Err(VfsErr::NotADirectory);
        }
        let idx = cur.directory_index(stream).map_err(|_| VfsErr::IoError)?;
        let mut entries = idx.entries();
        let mut matched_ref = None;
        while let Some(item) = entries.next(stream) {
            let entry = item.map_err(|_| VfsErr::IoError)?;
            if let Some(Ok(fname)) = entry.key() {
                let name_str = fname.name().to_string_lossy();
                if name_str.eq_ignore_ascii_case(seg) {
                    matched_ref = Some(entry.file_reference());
                    if fname.namespace() != ntfs::structured_values::NtfsFileNamespace::Dos {
                        break;
                    }
                }
            }
        }
        let fref = matched_ref.ok_or(VfsErr::NotFound)?;
        cur = fref.to_file(ntfs, stream).map_err(|_| VfsErr::IoError)?;
    }

    Ok(cur)
}

fn ntfs_file_stat(
    stream: &mut EncryptedSectorStream,
    file: &ntfs::NtfsFile<'_>,
) -> VfsStat {
    let is_dir = file.is_directory();
    let modified_filetime = file
        .info()
        .map(|info| info.modification_time().nt_timestamp())
        .unwrap_or(0);
    let size = if is_dir {
        0
    } else if let Some(Ok(item)) = file.data(stream, "")
        && let Ok(attr) = item.to_attribute()
    {
        attr.value_length()
    } else {
        0
    };
    VfsStat {
        is_dir,
        size,
        readonly: true,
        modified_filetime,
    }
}

fn ntfs_stat(m: &mut NtfsMounted, rel_path: &str) -> Result<VfsStat, VfsErr> {
    if rel_path.is_empty() {
        return Ok(VfsStat {
            is_dir: true,
            size: 0,
            readonly: true,
            modified_filetime: 0,
        });
    }
    let cur = ntfs_resolve_file(&m.ntfs, &mut m.stream, rel_path)?;
    Ok(ntfs_file_stat(&mut m.stream, &cur))
}

fn ntfs_list_dir(m: &mut NtfsMounted, rel_path: &str) -> Result<Vec<(String, VfsStat)>, VfsErr> {
    let is_root = rel_path.is_empty();
    let dir_file = ntfs_resolve_file(&m.ntfs, &mut m.stream, rel_path)?;

    if !dir_file.is_directory() {
        return Err(VfsErr::NotADirectory);
    }

    let mut raw_refs = Vec::new();
    {
        let idx = dir_file
            .directory_index(&mut m.stream)
            .map_err(|_| VfsErr::IoError)?;
        let mut entries = idx.entries();
        while let Some(item) = entries.next(&mut m.stream) {
            let entry = item.map_err(|_| VfsErr::IoError)?;
            if let Some(Ok(fname)) = entry.key() {
                if fname.namespace() == ntfs::structured_values::NtfsFileNamespace::Dos {
                    continue;
                }
                let name = fname.name().to_string_lossy();
                if name == "." || name == ".." {
                    continue;
                }
                if is_root
                    && (name.starts_with('$')
                        || name.eq_ignore_ascii_case("System Volume Information"))
                {
                    continue;
                }
                raw_refs.push((name, entry.file_reference()));
            }
        }
    }

    let mut out = Vec::with_capacity(raw_refs.len());
    for (name, fref) in raw_refs {
        if let Ok(child) = fref.to_file(&m.ntfs, &mut m.stream) {
            let st = ntfs_file_stat(&mut m.stream, &child);
            out.push((name, st));
        }
    }
    Ok(out)
}

fn ntfs_read_at(
    m: &mut NtfsMounted,
    rel_path: &str,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize, VfsErr> {
    let file = ntfs_resolve_file(&m.ntfs, &mut m.stream, rel_path)?;
    if file.is_directory() {
        return Err(VfsErr::IsADirectory);
    }
    let data_item = file
        .data(&mut m.stream, "")
        .ok_or(VfsErr::NotFound)?
        .map_err(|_| VfsErr::IoError)?;
    let data_attr = data_item.to_attribute().map_err(|_| VfsErr::IoError)?;
    let total_len = data_attr.value_length();
    if offset >= total_len || buf.is_empty() {
        return Ok(0);
    }
    let mut val = data_attr.value(&mut m.stream).map_err(|_| VfsErr::IoError)?;
    val.seek(&mut m.stream, SeekFrom::Start(offset))
        .map_err(|_| VfsErr::IoError)?;
    let target = buf.len().min((total_len - offset) as usize);
    let mut done = 0usize;
    while done < target {
        let n = val
            .read(&mut m.stream, &mut buf[done..target])
            .map_err(|_| VfsErr::IoError)?;
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

// ============================================================================
// Container Creation (Standard & Outer+Hidden), Re-Keying, and Header Backup
// ============================================================================

/// Optional Hidden Volume specification for creating a dual-header plausible-deniability container.
#[derive(Clone)]
pub struct HiddenVolumeCreateSpec {
    pub size_bytes: u64,
    pub cipher: VcCipherSuite,
    pub kdf: VcKdf,
    pub password: String,
    pub keyfiles: Vec<PathBuf>,
    pub pim: Option<u32>,
    pub filesystem: VcFilesystemKind,
    pub volume_label: String,
}

impl Drop for HiddenVolumeCreateSpec {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// Parameters for creating a brand-new VeraCrypt `.hc` container file.
#[derive(Clone)]
pub struct CreateContainerOptions {
    pub target_path: PathBuf,
    pub total_size_bytes: u64,
    pub cipher: VcCipherSuite,
    pub kdf: VcKdf,
    pub password: String,
    pub keyfiles: Vec<PathBuf>,
    pub pim: Option<u32>,
    pub filesystem: VcFilesystemKind,
    pub volume_label: String,
    /// When `false` (recommended for maximum plausible deniability, and mandatory when `hidden` is `Some`),
    /// the entire container data region is wiped with multi-threaded XTS-encrypted randomness so free space
    /// is cryptographically indistinguishable from ciphertext!
    pub quick_format: bool,
    pub hidden: Option<HiddenVolumeCreateSpec>,
}

impl Drop for CreateContainerOptions {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

fn build_fat11_label(label: &str) -> [u8; 11] {
    let mut out = [b' '; 11];
    for (i, ch) in label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == ' ' || *c == '_' || *c == '-')
        .take(11)
        .enumerate()
    {
        out[i] = ch.to_ascii_uppercase() as u8;
    }
    if out.iter().all(|&b| b == b' ') {
        out.copy_from_slice(b"ZIPCATVAULT");
    }
    out
}

fn format_inner_stream(
    stream: &mut EncryptedSectorStream,
    fs_kind: VcFilesystemKind,
    volume_label: &str,
) -> VcResult<()> {
    let data_bytes = stream.encrypted_area_length();
    match fs_kind {
        VcFilesystemKind::Fat32 => {
            let lbl = build_fat11_label(volume_label);
            let opts = fatfs::FormatVolumeOptions::new().volume_label(lbl);
            fatfs::format_volume(&mut *stream, opts).map_err(|e| {
                VcError::Filesystem(format!("FAT volume format failed: {e}"))
            })?;
            stream.flush()?;
            Ok(())
        }
        VcFilesystemKind::ExFat => format_exfat_volume(stream, data_bytes, volume_label),
        VcFilesystemKind::Ntfs => Err(VcError::InvalidParameter(
            "Pure-Rust container creation supports FAT32 and exFAT formatting (existing NTFS volumes are supported for mounting)".into(),
        )),
    }
}

/// Create and format a new VeraCrypt `1.26+` `.hc` encrypted file container (Standard or Outer + Hidden).
pub fn create_veracrypt_container(
    opts: &CreateContainerOptions,
    progress: Option<&ProgressTracker>,
) -> VcResult<()> {
    let min_container_bytes = 2 * 1024 * 1024u64; // 2 MiB minimum (256 KiB headers + >= 1.75 MiB data)
    let aligned_total = (opts.total_size_bytes / VC_DATA_UNIT_BYTES as u64) * VC_DATA_UNIT_BYTES as u64;
    if aligned_total < min_container_bytes {
        return Err(VcError::InvalidParameter(
            "Container size must be at least 2 MiB".into(),
        ));
    }

    let outer_data_start = VC_DEFAULT_DATA_OFFSET; // 128 KiB
    let outer_data_len = aligned_total - VC_DEFAULT_DATA_OFFSET - VC_BACKUP_HEADERS_TOTAL;

    // Validate optional Hidden Volume geometry before touching disk
    let hidden_geometry = if let Some(hid) = &opts.hidden {
        let hid_len = (hid.size_bytes / 4096) * 4096;
        if hid_len < 1024 * 1024 {
            return Err(VcError::InvalidParameter(
                "Hidden volume size must be at least 1 MiB".into(),
            ));
        }
        // Keep at least 25% (or >= 1 MiB) at the front for outer volume FAT/exFAT tables & decoy files
        let min_outer_front = (outer_data_len / 4).max(1024 * 1024);
        if hid_len + min_outer_front > outer_data_len {
            return Err(VcError::InvalidParameter(
                "Hidden volume size is too large for the outer container (leave at least 25% for outer decoy filesystem)".into(),
            ));
        }
        let hid_start = outer_data_start + outer_data_len - hid_len;
        Some((hid, hid_start, hid_len))
    } else {
        None
    };

    if let Some(parent) = opts.target_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&opts.target_path)?;
    file.set_len(aligned_total)?;

    let must_full_wipe = !opts.quick_format || hidden_geometry.is_some();
    if let Some(p) = progress {
        let wipe_bytes = if must_full_wipe { aligned_total } else { 4 * VC_HEADER_SIZE as u64 };
        p.set_totals(1, wipe_bytes);
        p.set_phase("Deriving volume header keys…");
        p.set_current_item(
            opts.target_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| opts.target_path.display().to_string()),
        );
    }

    // 1. Generate CSPRNG 256-byte Outer Master Key block & Primary + Backup Outer Headers
    let mut outer_master = Box::new([0u8; 256]);
    let outer_locked = lock_secret_memory(&outer_master[..]);
    rand::rngs::OsRng.fill_bytes(&mut *outer_master);

    let outer_pw = apply_keyfiles(&opts.password, &opts.keyfiles)?;
    let primary_outer_hdr = encode_volume_header(&NewHeaderParams {
        cipher: opts.cipher,
        kdf: opts.kdf,
        password_and_keyfiles: &outer_pw,
        pim: opts.pim,
        hidden_volume_size: 0,
        volume_data_size: outer_data_len,
        encrypted_area_start: outer_data_start,
        encrypted_area_length: outer_data_len,
        sector_size: VC_DATA_UNIT_BYTES as u32,
        master_key_data: &outer_master,
    })?;
    // Backup header ALWAYS uses an independent CSPRNG salt per official VeraCrypt spec!
    let backup_outer_hdr = encode_volume_header(&NewHeaderParams {
        cipher: opts.cipher,
        kdf: opts.kdf,
        password_and_keyfiles: &outer_pw,
        pim: opts.pim,
        hidden_volume_size: 0,
        volume_data_size: outer_data_len,
        encrypted_area_start: outer_data_start,
        encrypted_area_length: outer_data_len,
        sector_size: VC_DATA_UNIT_BYTES as u32,
        master_key_data: &outer_master,
    })?;

    // 2. Build Hidden Header slots (`64..128 KiB` and `total - 64 KiB .. total`):
    //    Either real Hidden Volume headers OR indistinguishable random XTS-encrypted padding!
    let mut hidden_master = Box::new([0u8; 256]);
    let hidden_locked = lock_secret_memory(&hidden_master[..]);
    rand::rngs::OsRng.fill_bytes(&mut *hidden_master);

    let (primary_hidden_slot, backup_hidden_slot) =
        if let Some((hid, hid_start, hid_len)) = &hidden_geometry {
            let hid_pw = apply_keyfiles(&hid.password, &hid.keyfiles)?;
            let h1 = encode_volume_header(&NewHeaderParams {
                cipher: hid.cipher,
                kdf: hid.kdf,
                password_and_keyfiles: &hid_pw,
                pim: hid.pim,
                hidden_volume_size: *hid_len,
                volume_data_size: *hid_len,
                encrypted_area_start: *hid_start,
                encrypted_area_length: *hid_len,
                sector_size: VC_DATA_UNIT_BYTES as u32,
                master_key_data: &hidden_master,
            })?;
            let h2 = encode_volume_header(&NewHeaderParams {
                cipher: hid.cipher,
                kdf: hid.kdf,
                password_and_keyfiles: &hid_pw,
                pim: hid.pim,
                hidden_volume_size: *hid_len,
                volume_data_size: *hid_len,
                encrypted_area_start: *hid_start,
                encrypted_area_length: *hid_len,
                sector_size: VC_DATA_UNIT_BYTES as u32,
                master_key_data: &hidden_master,
            })?;
            (h1, h2)
        } else {
            let mut r1 = vec![0u8; VC_HEADER_SIZE];
            let mut r2 = vec![0u8; VC_HEADER_SIZE];
            rand::rngs::OsRng.fill_bytes(&mut r1);
            rand::rngs::OsRng.fill_bytes(&mut r2);
            (r1, r2)
        };

    // 3. Optional Full Random Ciphertext Wipe (`1 MiB` multi-threaded XTS chunks over ephemeral wipe key)
    if must_full_wipe {
        if let Some(p) = progress {
            p.set_phase("Encrypting free space with multi-threaded XTS stream…");
        }
        let mut wipe_key = [0u8; 192];
        rand::rngs::OsRng.fill_bytes(&mut wipe_key);
        let wipe_engine = VcXtsEngine::from_concatenated_keys(opts.cipher, &wipe_key)?;
        wipe_key.zeroize();

        let chunk_size = 1024 * 1024usize; // 1 MiB parallel XTS batch
        let mut chunk = vec![0u8; chunk_size];
        file.seek(SeekFrom::Start(outer_data_start))?;
        let mut written = 0u64;
        while written < outer_data_len {
            if progress.is_some_and(|p| p.is_cancelled()) {
                drop(file);
                let _ = std::fs::remove_file(&opts.target_path);
                outer_master.zeroize();
                hidden_master.zeroize();
                if outer_locked {
                    unlock_secret_memory(&outer_master[..]);
                }
                if hidden_locked {
                    unlock_secret_memory(&hidden_master[..]);
                }
                return Err(VcError::Cancelled);
            }
            let step = ((outer_data_len - written) as usize).min(chunk_size);
            chunk[..step].fill(0);
            let unit_no = (outer_data_start + written) / (VC_DATA_UNIT_BYTES as u64);
            wipe_engine.encrypt_data_units(unit_no, &mut chunk[..step]);
            file.write_all(&chunk[..step])?;
            written += step as u64;
            if let Some(p) = progress {
                p.add_bytes(step as u64);
            }
        }
    }

    // 4. Write Primary Header (`0..64 KiB`), Hidden Slot (`64..128 KiB`),
    //    Backup Outer Header (`total - 128 KiB .. total - 64 KiB`), and Backup Hidden Slot (`total - 64 KiB .. total`)
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&primary_outer_hdr)?;
    file.write_all(&primary_hidden_slot)?;

    let backup_outer_off = aligned_total - VC_BACKUP_HEADERS_TOTAL;
    file.seek(SeekFrom::Start(backup_outer_off))?;
    file.write_all(&backup_outer_hdr)?;
    file.write_all(&backup_hidden_slot)?;
    if let Some(p) = progress {
        p.add_bytes(4 * VC_HEADER_SIZE as u64);
        p.set_phase("Formatting encrypted inner filesystem…");
    }

    // 5. Format Outer Filesystem
    {
        let outer_dec = DecryptedVolumeHeader {
            cipher: opts.cipher,
            kdf: opts.kdf,
            is_legacy_truecrypt: false,
            is_hidden_volume: false,
            format_version: 5,
            min_program_version: 0x010B,
            hidden_volume_size: 0,
            volume_data_size: outer_data_len,
            encrypted_area_start: outer_data_start,
            encrypted_area_length: outer_data_len,
            flags: 0,
            sector_size: VC_DATA_UNIT_BYTES as u32,
            master_key_data: zeroize::Zeroizing::new(*outer_master),
        };
        let outer_file = file.try_clone()?;
        let mut outer_stream = EncryptedSectorStream::new(outer_file, &outer_dec, false, None)?;
        format_inner_stream(&mut outer_stream, opts.filesystem, &opts.volume_label)?;
    }

    // 6. Format Optional Hidden Filesystem inside `[hid_start .. hid_start + hid_len)`
    if let Some((hid, hid_start, hid_len)) = &hidden_geometry {
        let hid_dec = DecryptedVolumeHeader {
            cipher: hid.cipher,
            kdf: hid.kdf,
            is_legacy_truecrypt: false,
            is_hidden_volume: true,
            format_version: 5,
            min_program_version: 0x010B,
            hidden_volume_size: *hid_len,
            volume_data_size: *hid_len,
            encrypted_area_start: *hid_start,
            encrypted_area_length: *hid_len,
            flags: 0,
            sector_size: VC_DATA_UNIT_BYTES as u32,
            master_key_data: zeroize::Zeroizing::new(*hidden_master),
        };
        let hid_file = file.try_clone()?;
        let mut hid_stream = EncryptedSectorStream::new(hid_file, &hid_dec, false, None)?;
        format_inner_stream(&mut hid_stream, hid.filesystem, &hid.volume_label)?;
    }

    file.sync_all()?;
    if let Some(p) = progress {
        p.inc_items();
    }

    outer_master.zeroize();
    hidden_master.zeroize();
    if outer_locked {
        unlock_secret_memory(&outer_master[..]);
    }
    if hidden_locked {
        unlock_secret_memory(&hidden_master[..]);
    }
    Ok(())
}

/// Read and unlock a volume header from an existing container or raw partition, checking:
/// 1. Hidden header (`64 KiB`, or `len - 64 KiB` if `use_backup_header`)
/// 2. Standard header (`0`, or `len - 128 KiB` if `use_backup_header`)
///
///Wait: in official VeraCrypt, when mounting a file without knowing whether the user entered the
/// Outer password or the Hidden password, VeraCrypt tests the Standard header (`offset 0`) first,
/// and if authentication fails, automatically tests the Hidden header (`offset 65,536`)!
/// Let's follow that exact official VeraCrypt behavior!
pub fn unlock_volume_headers_from_file(
    file: &mut File,
    total_file_len: u64,
    creds: &VcCredentials,
    use_backup_header: bool,
) -> VcResult<DecryptedVolumeHeader> {
    if total_file_len < VC_DEFAULT_DATA_OFFSET + 4096 {
        return Err(VcError::CorruptHeader(
            "File/partition is smaller than minimum encrypted volume header geometry".into(),
        ));
    }

    let (std_off, hid_off) = if use_backup_header {
        (
            total_file_len - VC_BACKUP_HEADERS_TOTAL,
            total_file_len - (VC_HEADER_SIZE as u64),
        )
    } else {
        (0u64, VC_HIDDEN_HEADER_OFFSET)
    };

    let mut std_buf = [0u8; 512];
    file.seek(SeekFrom::Start(std_off))?;
    file.read_exact(&mut std_buf)?;

    let mut hid_buf = [0u8; 512];
    file.seek(SeekFrom::Start(hid_off))?;
    file.read_exact(&mut hid_buf)?;

    unlock_dual_header_slots(&std_buf, &hid_buf, creds, None)
}

/// Change a VeraCrypt volume's Password, Keyfiles, PIM, KDF, or Header Cipher **instantly**
/// without re-encrypting the multi-gigabyte data sectors (re-salts and rewrites both Primary
/// and Embedded Backup `64 KiB` headers).
pub fn rekey_volume_header(
    volume_path: &Path,
    current_creds: &VcCredentials,
    new_creds: &VcCredentials,
) -> VcResult<()> {
    let mut file = OpenOptions::new().read(true).write(true).open(volume_path)?;
    let total_len = file.seek(SeekFrom::End(0))?;
    let dec = unlock_volume_headers_from_file(&mut file, total_len, current_creds, false)?;
    if dec.is_legacy_truecrypt {
        return Err(VcError::ReadOnly);
    }

    let new_kdf = new_creds.kdf.unwrap_or(dec.kdf);
    let new_cipher = new_creds.cipher.unwrap_or(dec.cipher);
    if new_cipher != dec.cipher {
        return Err(VcError::InvalidParameter(
            "Header cipher suite must match the volume data cipher suite when re-keying without full re-encryption".into(),
        ));
    }
    let new_pw = apply_keyfiles(&new_creds.password, &new_creds.keyfiles)?;

    let primary_new = encode_volume_header(&NewHeaderParams {
        cipher: dec.cipher,
        kdf: new_kdf,
        password_and_keyfiles: &new_pw,
        pim: new_creds.pim,
        hidden_volume_size: dec.hidden_volume_size,
        volume_data_size: dec.volume_data_size,
        encrypted_area_start: dec.encrypted_area_start,
        encrypted_area_length: dec.encrypted_area_length,
        sector_size: dec.sector_size,
        master_key_data: &dec.master_key_data,
    })?;
    let backup_new = encode_volume_header(&NewHeaderParams {
        cipher: dec.cipher,
        kdf: new_kdf,
        password_and_keyfiles: &new_pw,
        pim: new_creds.pim,
        hidden_volume_size: dec.hidden_volume_size,
        volume_data_size: dec.volume_data_size,
        encrypted_area_start: dec.encrypted_area_start,
        encrypted_area_length: dec.encrypted_area_length,
        sector_size: dec.sector_size,
        master_key_data: &dec.master_key_data,
    })?;

    let (pri_off, bak_off) = if dec.is_hidden_volume {
        (VC_HIDDEN_HEADER_OFFSET, total_len - (VC_HEADER_SIZE as u64))
    } else {
        (0u64, total_len - VC_BACKUP_HEADERS_TOTAL)
    };

    file.seek(SeekFrom::Start(pri_off))?;
    file.write_all(&primary_new)?;
    file.seek(SeekFrom::Start(bak_off))?;
    file.write_all(&backup_new)?;
    file.sync_all()?;
    Ok(())
}

/// Export an official VeraCrypt-compatible `128 KiB` external Volume Header Backup (`.vhb`) file
/// re-encrypted under a fresh CSPRNG `512`-bit salt so attackers cannot correlate header salts.
pub fn backup_volume_header(
    volume_path: &Path,
    creds: &VcCredentials,
    backup_vhb_out: &Path,
) -> VcResult<()> {
    let mut file = File::open(volume_path)?;
    let total_len = file.seek(SeekFrom::End(0))?;
    let dec = unlock_volume_headers_from_file(&mut file, total_len, creds, false)?;
    let pw = apply_keyfiles(&creds.password, &creds.keyfiles)?;

    let re_encrypted = encode_volume_header(&NewHeaderParams {
        cipher: dec.cipher,
        kdf: dec.kdf,
        password_and_keyfiles: &pw,
        pim: creds.pim,
        hidden_volume_size: dec.hidden_volume_size,
        volume_data_size: dec.volume_data_size,
        encrypted_area_start: dec.encrypted_area_start,
        encrypted_area_length: dec.encrypted_area_length,
        sector_size: dec.sector_size,
        master_key_data: &dec.master_key_data,
    })?;

    let mut random_pad = vec![0u8; VC_HEADER_SIZE];
    rand::rngs::OsRng.fill_bytes(&mut random_pad);

    let mut out = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(backup_vhb_out)?;
    if dec.is_hidden_volume {
        out.write_all(&random_pad)?;
        out.write_all(&re_encrypted)?;
    } else {
        out.write_all(&re_encrypted)?;
        out.write_all(&random_pad)?;
    }
    out.sync_all()?;
    Ok(())
}

/// Restore a VeraCrypt Volume Header from an external `128 KiB` `.vhb` backup file.
pub fn restore_volume_header(
    volume_path: &Path,
    backup_vhb_path: &Path,
    creds: &VcCredentials,
) -> VcResult<()> {
    let mut vhb = File::open(backup_vhb_path)?;
    let vhb_len = vhb.seek(SeekFrom::End(0))?;
    if vhb_len < (VC_HEADER_SIZE as u64) {
        return Err(VcError::CorruptHeader(
            "Header backup file (.vhb) must be at least 64 KiB".into(),
        ));
    }

    let mut raw = vec![0u8; vhb_len.min(VC_BACKUP_HEADERS_TOTAL) as usize];
    vhb.seek(SeekFrom::Start(0))?;
    vhb.read_exact(&mut raw)?;

    let dec = if let Ok(h) = decrypt_volume_header(&raw[0..512], creds, false, None) {
        h
    } else if raw.len() >= VC_HEADER_SIZE + 512 {
        decrypt_volume_header(
            &raw[VC_HEADER_SIZE..VC_HEADER_SIZE + 512],
            creds,
            true,
            None,
        )?
    } else {
        return Err(VcError::AuthFailed);
    };

    let pw = apply_keyfiles(&creds.password, &creds.keyfiles)?;
    let fresh_pri = encode_volume_header(&NewHeaderParams {
        cipher: dec.cipher,
        kdf: dec.kdf,
        password_and_keyfiles: &pw,
        pim: creds.pim,
        hidden_volume_size: dec.hidden_volume_size,
        volume_data_size: dec.volume_data_size,
        encrypted_area_start: dec.encrypted_area_start,
        encrypted_area_length: dec.encrypted_area_length,
        sector_size: dec.sector_size,
        master_key_data: &dec.master_key_data,
    })?;
    let fresh_bak = encode_volume_header(&NewHeaderParams {
        cipher: dec.cipher,
        kdf: dec.kdf,
        password_and_keyfiles: &pw,
        pim: creds.pim,
        hidden_volume_size: dec.hidden_volume_size,
        volume_data_size: dec.volume_data_size,
        encrypted_area_start: dec.encrypted_area_start,
        encrypted_area_length: dec.encrypted_area_length,
        sector_size: dec.sector_size,
        master_key_data: &dec.master_key_data,
    })?;

    let mut vol = OpenOptions::new().read(true).write(true).open(volume_path)?;
    let total_len = vol.seek(SeekFrom::End(0))?;
    let (pri_off, bak_off) = if dec.is_hidden_volume {
        (VC_HIDDEN_HEADER_OFFSET, total_len - (VC_HEADER_SIZE as u64))
    } else {
        (0u64, total_len - VC_BACKUP_HEADERS_TOTAL)
    };
    vol.seek(SeekFrom::Start(pri_off))?;
    vol.write_all(&fresh_pri)?;
    vol.seek(SeekFrom::Start(bak_off))?;
    vol.write_all(&fresh_bak)?;
    vol.sync_all()?;
    Ok(())
}
