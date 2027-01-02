//! Windows memory-locking (`VirtualLock`), raw partition enumeration, free drive-letter probing,
//! and zero-link-dependency runtime-loaded **WinFsp (`winfsp-x64.dll`)** virtual drive mounter
//! exposing mounted VeraCrypt containers as real Windows drive letters (`V:` .. `Z:`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

/// Lock sensitive key material pages in physical RAM (`VirtualLock`) so Windows never swaps
/// live VeraCrypt XTS master keys out to `pagefile.sys`.
#[cfg(windows)]
pub fn lock_secret_memory(buf: &[u8]) -> bool {
    use windows_sys::Win32::System::Memory::VirtualLock;
    if buf.is_empty() {
        return true;
    }
    // SAFETY: `buf` points to `buf.len()` valid initialized bytes in the current process.
    unsafe { VirtualLock(buf.as_ptr().cast(), buf.len()) != 0 }
}

#[cfg(not(windows))]
pub fn lock_secret_memory(_buf: &[u8]) -> bool {
    false
}

/// Unlock previously locked memory pages (`VirtualUnlock`) right after zeroizing key bytes.
#[cfg(windows)]
pub fn unlock_secret_memory(buf: &[u8]) {
    use windows_sys::Win32::System::Memory::VirtualUnlock;
    if buf.is_empty() {
        return;
    }
    // SAFETY: Best-effort unlock of `buf.len()` bytes before deallocation.
    unsafe {
        let _ = VirtualUnlock(buf.as_ptr().cast(), buf.len());
    }
}

#[cfg(not(windows))]
pub fn unlock_secret_memory(_buf: &[u8]) {}

/// Returns unused Windows drive letters ordered from `'Z'` down to `'D'`.
pub fn available_drive_letters() -> Vec<char> {
    let used_mask = crate::logical_drive_bits();
    let mut free = Vec::new();
    for idx in (3u8..26u8).rev() {
        if (used_mask & (1u32 << idx)) == 0 {
            free.push((b'A' + idx) as char);
        }
    }
    free
}

/// Determine total byte capacity of an opened container file or raw Windows partition (`\\?\Volume{GUID}`).
pub fn query_file_or_partition_len(file: &mut std::fs::File) -> std::io::Result<u64> {
    use std::io::{Seek, SeekFrom};

    if let Ok(len) = file.seek(SeekFrom::End(0))
        && len > 0
    {
        file.seek(SeekFrom::Start(0))?;
        return Ok(len);
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::IO::DeviceIoControl;
        use windows_sys::Win32::System::Ioctl::IOCTL_DISK_GET_LENGTH_INFO;

        let mut length_bytes: u64 = 0;
        let mut returned: u32 = 0;
        // SAFETY: `IOCTL_DISK_GET_LENGTH_INFO` writes an 8-byte `GET_LENGTH_INFORMATION` (`u64`)
        // into `length_bytes` for raw partition/volume handles (`\\?\Volume{GUID}`).
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle() as _,
                IOCTL_DISK_GET_LENGTH_INFO,
                std::ptr::null(),
                0,
                (&mut length_bytes as *mut u64).cast(),
                std::mem::size_of::<u64>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 && length_bytes > 0 {
            return Ok(length_bytes);
        }
    }

    Err(std::io::Error::other(
        "Unable to determine container or partition byte capacity",
    ))
}

/// Candidate Windows partition / removable volume path (`\\.\Volume{GUID}`) for raw device mounting.
#[derive(Debug, Clone)]
pub struct PartitionCandidate {
    /// Device path suitable for `File::open` (without trailing backslash, e.g. `\\?\Volume{...}`).
    pub device_path: String,
    /// Human-friendly display label (mounted drive letter or volume GUID summary).
    pub display_label: String,
}

/// Enumerate candidate Windows partitions/volumes (`\\?\Volume{GUID}`) safely without blocking.
#[cfg(windows)]
pub fn enumerate_candidate_partitions() -> Vec<PartitionCandidate> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetVolumePathNamesForVolumeNameW,
    };

    let mut out = Vec::new();
    let mut name_buf = [0u16; 260];
    // SAFETY: `name_buf` is a 260-element UTF-16 output buffer.
    let find_h = unsafe { FindFirstVolumeW(name_buf.as_mut_ptr(), name_buf.len() as u32) };
    if find_h == INVALID_HANDLE_VALUE || find_h.is_null() {
        return out;
    }

    loop {
        let end = name_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(name_buf.len());
        let vol_guid_slash =
            std::ffi::OsString::from_wide(&name_buf[..end]).to_string_lossy().into_owned();
        let device_path = vol_guid_slash.trim_end_matches('\\').to_owned();

        // Query any currently assigned mount point (e.g. "E:\")
        let mut mp_buf = [0u16; 260];
        let mut ret_len = 0u32;
        // SAFETY: `name_buf` is NUL-terminated and `mp_buf` holds 260 UTF-16 code units.
        let ok = unsafe {
            GetVolumePathNamesForVolumeNameW(
                name_buf.as_ptr(),
                mp_buf.as_mut_ptr(),
                mp_buf.len() as u32,
                &mut ret_len,
            )
        };
        let mount_str = if ok != 0 {
            let mend = mp_buf.iter().position(|&c| c == 0).unwrap_or(0);
            std::ffi::OsString::from_wide(&mp_buf[..mend])
                .to_string_lossy()
                .into_owned()
        } else {
            String::new()
        };

        // Skip `C:\` OS boot partition so users never accidentally pick the Windows system drive
        if !mount_str.eq_ignore_ascii_case("C:\\") {
            let short_guid = device_path
                .strip_prefix(r"\\?\")
                .unwrap_or(&device_path);
            let display_label = if mount_str.is_empty() {
                format!("{short_guid} (Raw / Unmounted Partition)")
            } else {
                format!("{} — {short_guid}", mount_str.trim_end_matches('\\'))
            };
            out.push(PartitionCandidate {
                device_path,
                display_label,
            });
        }

        name_buf.fill(0);
        // SAFETY: Advancing valid `find_h` volume enumeration handle.
        let more = unsafe { FindNextVolumeW(find_h, name_buf.as_mut_ptr(), name_buf.len() as u32) };
        if more == 0 {
            break;
        }
    }

    // SAFETY: Closing `FindFirstVolumeW` handle.
    unsafe {
        let _ = FindVolumeClose(find_h);
    }
    out
}

#[cfg(not(windows))]
pub fn enumerate_candidate_partitions() -> Vec<PartitionCandidate> {
    Vec::new()
}

// ============================================================================
// Virtual Filesystem Callbacks & Runtime-Loaded WinFsp (`winfsp-x64.dll`) Bridge
// ============================================================================

#[derive(Debug, Clone, Copy)]
pub struct VfsStat {
    pub is_dir: bool,
    pub size: u64,
    pub readonly: bool,
    /// Windows FILETIME (`100 ns` intervals since `1601-01-01`), or `0` for default.
    pub modified_filetime: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsErr {
    NotFound,
    AlreadyExists,
    AccessDenied,
    NotADirectory,
    IsADirectory,
    DirNotEmpty,
    DiskFull,
    ReadOnly,
    IoError,
}

/// Safe, filesystem-agnostic trait implemented by `zipcat-vc`'s decrypted volume wrapper
/// so `zipcat-sys` can expose any mounted VeraCrypt container as a real Windows drive letter!
pub trait VirtualDriveCallbacks: Send + Sync + 'static {
    fn volume_info(&self) -> (u64, u64, String);
    fn is_read_only(&self) -> bool;
    fn stat(&self, path: &str) -> Result<VfsStat, VfsErr>;
    fn list_dir(&self, dir_path: &str) -> Result<Vec<(String, VfsStat)>, VfsErr>;
    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsErr>;
    fn write_at(
        &self,
        path: &str,
        offset: u64,
        data: &[u8],
        write_to_eof: bool,
        constrained: bool,
    ) -> Result<(usize, VfsStat), VfsErr>;
    fn create(&self, path: &str, is_dir: bool) -> Result<VfsStat, VfsErr>;
    fn truncate(&self, path: &str, new_size: u64) -> Result<VfsStat, VfsErr>;
    fn remove(&self, path: &str, is_dir: bool) -> Result<(), VfsErr>;
    fn rename(&self, old_path: &str, new_path: &str, replace_if_exists: bool)
        -> Result<(), VfsErr>;
    fn flush_volume(&self);
}

#[cfg(windows)]
fn locate_winfsp_dll() -> Option<PathBuf> {
    use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;

    for subkey in [
        r"SOFTWARE\WOW6432Node\WinFsp",
        r"SOFTWARE\WinFsp",
    ] {
        if let Some(install_dir) = crate::query_reg_sz_any(HKEY_LOCAL_MACHINE, subkey, "InstallDir")
        {
            let candidate = PathBuf::from(install_dir).join("bin").join("winfsp-x64.dll");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    for fallback in [
        r"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll",
        r"C:\Program Files\WinFsp\bin\winfsp-x64.dll",
    ] {
        let p = PathBuf::from(fallback);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Returns `true` if `WinFsp` (`winfsp-x64.dll`) is installed on this Windows PC, enabling
/// zero-admin mounting of encrypted containers as real Windows drive letters (`V:` .. `Z:`).
pub fn is_winfsp_available() -> bool {
    #[cfg(windows)]
    {
        locate_winfsp_dll().is_some()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
mod fsp_abi {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, OnceLock, RwLock};

    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    use super::{VfsErr, VfsStat, VirtualDriveCallbacks, locate_winfsp_dll};
    use crate::wide_null;

    type NtStatus = i32;

    const STATUS_SUCCESS: NtStatus = 0;
    const STATUS_INVALID_PARAMETER: NtStatus = -1073741811i32; // 0xC000000D
    const STATUS_NO_SUCH_FILE: NtStatus = -1073741809i32; // 0xC000000F
    const STATUS_ACCESS_DENIED: NtStatus = -1073741790i32; // 0xC0000022
    const STATUS_OBJECT_NAME_NOT_FOUND: NtStatus = -1073741772i32; // 0xC0000034
    const STATUS_OBJECT_NAME_COLLISION: NtStatus = -1073741771i32; // 0xC0000035
    const STATUS_DISK_FULL: NtStatus = -1073741697i32; // 0xC000007F
    const STATUS_FILE_IS_A_DIRECTORY: NtStatus = -1073741638i32; // 0xC00000BA
    const STATUS_DIRECTORY_NOT_EMPTY: NtStatus = -1073741567i32; // 0xC0000101
    const STATUS_NOT_A_DIRECTORY: NtStatus = -1073741565i32; // 0xC0000103
    const STATUS_MEDIA_WRITE_PROTECTED: NtStatus = -1073741662i32; // 0xC00000A2
    const STATUS_UNEXPECTED_IO_ERROR: NtStatus = -1073741591i32; // 0xC00000E9

    const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
    const FSP_CLEANUP_DELETE: u32 = 0x01;

    // VolumeParams.Flags bits (verified against winfsp-msil.dll)
    const CASE_PRESERVED_NAMES: u32 = 0x0000_0002;
    const UNICODE_ON_DISK: u32 = 0x0000_0004;
    const READ_ONLY_VOLUME: u32 = 0x0000_0200;
    const POST_CLEANUP_WHEN_MODIFIED_ONLY: u32 = 0x0000_0400;
    const FLUSH_AND_PURGE_ON_CLEANUP: u32 = 0x0000_4000;
    const UM_FILE_CONTEXT_IS_FULL_CONTEXT: u32 = 0x0002_0000;

    fn map_err(e: VfsErr) -> NtStatus {
        match e {
            VfsErr::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
            VfsErr::AlreadyExists => STATUS_OBJECT_NAME_COLLISION,
            VfsErr::AccessDenied => STATUS_ACCESS_DENIED,
            VfsErr::NotADirectory => STATUS_NOT_A_DIRECTORY,
            VfsErr::IsADirectory => STATUS_FILE_IS_A_DIRECTORY,
            VfsErr::DirNotEmpty => STATUS_DIRECTORY_NOT_EMPTY,
            VfsErr::DiskFull => STATUS_DISK_FULL,
            VfsErr::ReadOnly => STATUS_MEDIA_WRITE_PROTECTED,
            VfsErr::IoError => STATUS_UNEXPECTED_IO_ERROR,
        }
    }

    fn default_filetime() -> u64 {
        // 2027-01-01 in Windows FILETIME ticks
        134_433_216_000_000_000
    }

    fn fill_file_info(stat: VfsStat, out: &mut FspFileInfo) {
        let mut attrs = if stat.is_dir {
            FILE_ATTRIBUTE_DIRECTORY
        } else {
            FILE_ATTRIBUTE_NORMAL
        };
        if stat.readonly {
            attrs |= FILE_ATTRIBUTE_READONLY;
        }
        let ts = if stat.modified_filetime > 0 {
            stat.modified_filetime
        } else {
            default_filetime()
        };
        out.file_attributes = attrs;
        out.reparse_tag = 0;
        out.allocation_size = if stat.is_dir {
            0
        } else {
            stat.size.div_ceil(4096) * 4096
        };
        out.file_size = if stat.is_dir { 0 } else { stat.size };
        out.creation_time = ts;
        out.last_access_time = ts;
        out.last_write_time = ts;
        out.change_time = ts;
        out.index_number = 0;
        out.hard_links = 0;
        out.ea_size = 0;
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct FspFullContext {
        pub user_context: u64,
        pub user_context2: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct FspVolumeParams {
        pub version: u16,
        pub sector_size: u16,
        pub sectors_per_allocation_unit: u16,
        pub max_component_length: u16,
        pub volume_creation_time: u64,
        pub volume_serial_number: u32,
        pub transact_timeout: u32,
        pub irp_timeout: u32,
        pub irp_capacity: u32,
        pub file_info_timeout: u32,
        pub flags: u32,
        pub prefix: [u16; 192],
        pub file_system_name: [u16; 16],
        pub additional_flags: u32,
        pub volume_info_timeout: u32,
        pub dir_info_timeout: u32,
        pub security_timeout: u32,
        pub stream_info_timeout: u32,
        pub ea_timeout: u32,
        pub fsext_control_code: u32,
        pub reserved32: [u32; 1],
        pub reserved64: [u64; 2],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct FspVolumeInfo {
        pub total_size: u64,
        pub free_size: u64,
        pub volume_label_length: u16,
        pub volume_label: [u16; 32],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct FspFileInfo {
        pub file_attributes: u32,
        pub reparse_tag: u32,
        pub allocation_size: u64,
        pub file_size: u64,
        pub creation_time: u64,
        pub last_access_time: u64,
        pub last_write_time: u64,
        pub change_time: u64,
        pub index_number: u64,
        pub hard_links: u32,
        pub ea_size: u32,
    }

    #[repr(C)]
    pub struct FspOpenFileInfo {
        pub file_info: FspFileInfo,
        pub normalized_name: *mut u16,
        pub normalized_name_size: u16,
    }

    #[repr(C)]
    pub struct FspDirInfoBuf {
        pub size: u16,
        pub _pad0: [u8; 6],
        pub file_info: FspFileInfo,
        pub padding: [u8; 24],
        pub file_name_buf: [u16; 260],
    }

    #[repr(C)]
    pub struct FspFileSystemInterface {
        pub ops: [usize; 64],
    }

    // Safety: `FspFileSystemInterface` holds only static `extern "system"` function pointers.
    unsafe impl Sync for FspFileSystemInterface {}

    struct OpenHandle {
        path: String,
        is_dir: bool,
        delete_on_close: bool,
    }

    struct HostState {
        cb: Arc<dyn VirtualDriveCallbacks>,
        next_handle: AtomicU64,
        handles: Mutex<HashMap<u64, OpenHandle>>,
    }

    impl HostState {
        fn insert_handle(&self, path: String, is_dir: bool) -> u64 {
            let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
            self.handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    id,
                    OpenHandle {
                        path,
                        is_dir,
                        delete_on_close: false,
                    },
                );
            id
        }

        fn get_path(&self, id: u64) -> Option<(String, bool)> {
            self.handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&id)
                .map(|h| (h.path.clone(), h.is_dir))
        }
    }

    fn registry() -> &'static RwLock<HashMap<usize, Arc<HostState>>> {
        static REG: OnceLock<RwLock<HashMap<usize, Arc<HostState>>>> = OnceLock::new();
        REG.get_or_init(|| RwLock::new(HashMap::new()))
    }

    fn lookup_host(fs_ptr: *mut c_void) -> Option<Arc<HostState>> {
        registry()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(fs_ptr as usize))
            .cloned()
    }

    unsafe fn pwstr_to_norm_path(pwstr: *const u16) -> String {
        if pwstr.is_null() {
            return "/".to_owned();
        }
        let mut len = 0usize;
        // SAFETY: Scanning NUL-terminated UTF-16 string supplied by WinFsp.
        unsafe {
            while *pwstr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(pwstr, len);
            let s = String::from_utf16_lossy(slice).replace('\\', "/");
            if s.is_empty() { "/".to_owned() } else { s }
        }
    }

    pub struct WinFspProcs {
        pub create: unsafe extern "system" fn(
            *const u16,
            *const FspVolumeParams,
            *const FspFileSystemInterface,
            *mut *mut c_void,
        ) -> NtStatus,
        pub delete: unsafe extern "system" fn(*mut c_void),
        pub set_mount_point: unsafe extern "system" fn(*mut c_void, *const u16) -> NtStatus,
        pub remove_mount_point: unsafe extern "system" fn(*mut c_void),
        pub start_dispatcher: unsafe extern "system" fn(*mut c_void, u32) -> NtStatus,
        pub stop_dispatcher: unsafe extern "system" fn(*mut c_void),
        pub add_dir_info:
            unsafe extern "system" fn(*const FspDirInfoBuf, *mut c_void, u32, *mut u32) -> u8,
    }

    pub fn load_procs() -> Option<&'static WinFspProcs> {
        static PROCS: OnceLock<Option<WinFspProcs>> = OnceLock::new();
        PROCS
            .get_or_init(|| {
                let dll_path = locate_winfsp_dll()?;
                let wide = wide_null(&dll_path.display().to_string());
                // SAFETY: Loading installed `winfsp-x64.dll` from WinFsp's Program Files directory.
                let hmod = unsafe { LoadLibraryW(wide.as_ptr()) };
                if hmod.is_null() {
                    return None;
                }
                macro_rules! sym {
                    ($name:literal, $ty:ty) => {{
                        // SAFETY: Resolving exported C symbol from loaded `winfsp-x64.dll`.
                        let p = unsafe { GetProcAddress(hmod, concat!($name, "\0").as_ptr()) }?;
                        // SAFETY: Function pointer signature matches WinFsp C ABI verified via winfsp-msil.dll.
                        unsafe {
                            std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(p)
                        }
                    }};
                }
                Some(WinFspProcs {
                    create: sym!(
                        "FspFileSystemCreate",
                        unsafe extern "system" fn(
                            *const u16,
                            *const FspVolumeParams,
                            *const FspFileSystemInterface,
                            *mut *mut c_void,
                        ) -> NtStatus
                    ),
                    delete: sym!("FspFileSystemDelete", unsafe extern "system" fn(*mut c_void)),
                    set_mount_point: sym!(
                        "FspFileSystemSetMountPoint",
                        unsafe extern "system" fn(*mut c_void, *const u16) -> NtStatus
                    ),
                    remove_mount_point: sym!(
                        "FspFileSystemRemoveMountPoint",
                        unsafe extern "system" fn(*mut c_void)
                    ),
                    start_dispatcher: sym!(
                        "FspFileSystemStartDispatcher",
                        unsafe extern "system" fn(*mut c_void, u32) -> NtStatus
                    ),
                    stop_dispatcher: sym!(
                        "FspFileSystemStopDispatcher",
                        unsafe extern "system" fn(*mut c_void)
                    ),
                    add_dir_info: sym!(
                        "FspFileSystemAddDirInfo",
                        unsafe extern "system" fn(
                            *const FspDirInfoBuf,
                            *mut c_void,
                            u32,
                            *mut u32,
                        ) -> u8
                    ),
                })
            })
            .as_ref()
    }

    // ---- WinFsp Callbacks (Slots match winfsp-msil.dll offsets / 8) ----

    unsafe extern "system" fn cb_get_volume_info(
        fs: *mut c_void,
        vol_info: *mut FspVolumeInfo,
    ) -> NtStatus {
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        let (total, free, label) = host.cb.volume_info();
        // SAFETY: `vol_info` points to WinFsp's output `FspVolumeInfo` struct.
        unsafe {
            (*vol_info).total_size = total;
            (*vol_info).free_size = free;
            (*vol_info).volume_label.fill(0);
            let wide: Vec<u16> = label.encode_utf16().take(31).collect();
            for (i, &c) in wide.iter().enumerate() {
                (*vol_info).volume_label[i] = c;
            }
            (*vol_info).volume_label_length = (wide.len() * 2) as u16;
        }
        STATUS_SUCCESS
    }

    unsafe extern "system" fn cb_get_security_by_name(
        fs: *mut c_void,
        file_name: *const u16,
        p_file_attrs: *mut u32,
        security_desc: *mut c_void,
        p_sec_size: *mut usize,
    ) -> NtStatus {
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        // SAFETY: Converting NUL-terminated `file_name` from WinFsp.
        let path = unsafe { pwstr_to_norm_path(file_name) };
        let stat = match host.cb.stat(&path) {
            Ok(s) => s,
            Err(e) => return map_err(e),
        };
        // SAFETY: Writing optional `p_file_attrs` and `p_sec_size` outputs when non-null.
        unsafe {
            if !p_file_attrs.is_null() {
                let mut a = if stat.is_dir {
                    FILE_ATTRIBUTE_DIRECTORY
                } else {
                    FILE_ATTRIBUTE_NORMAL
                };
                if stat.readonly {
                    a |= FILE_ATTRIBUTE_READONLY;
                }
                *p_file_attrs = a;
            }
            if !p_sec_size.is_null() {
                let _ = security_desc;
                *p_sec_size = 0;
            }
        }
        STATUS_SUCCESS
    }

    unsafe extern "system" fn cb_create(
        fs: *mut c_void,
        file_name: *const u16,
        create_options: u32,
        _granted_access: u32,
        _file_attributes: u32,
        _security_desc: *mut c_void,
        _alloc_size: u64,
        full_ctx: *mut FspFullContext,
        open_info: *mut FspOpenFileInfo,
    ) -> NtStatus {
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        if host.cb.is_read_only() {
            return STATUS_MEDIA_WRITE_PROTECTED;
        }
        // SAFETY: Reading path from WinFsp `file_name`.
        let path = unsafe { pwstr_to_norm_path(file_name) };
        let is_dir = (create_options & FILE_DIRECTORY_FILE) != 0;
        let stat = match host.cb.create(&path, is_dir) {
            Ok(s) => s,
            Err(e) => return map_err(e),
        };
        let hid = host.insert_handle(path, stat.is_dir);
        // SAFETY: Writing `full_ctx` and `open_info` outputs supplied by WinFsp.
        unsafe {
            (*full_ctx).user_context = 0;
            (*full_ctx).user_context2 = hid;
            fill_file_info(stat, &mut (*open_info).file_info);
        }
        STATUS_SUCCESS
    }

    unsafe extern "system" fn cb_open(
        fs: *mut c_void,
        file_name: *const u16,
        _create_options: u32,
        _granted_access: u32,
        full_ctx: *mut FspFullContext,
        open_info: *mut FspOpenFileInfo,
    ) -> NtStatus {
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        // SAFETY: Reading path from WinFsp `file_name`.
        let path = unsafe { pwstr_to_norm_path(file_name) };
        let stat = match host.cb.stat(&path) {
            Ok(s) => s,
            Err(e) => return map_err(e),
        };
        let hid = host.insert_handle(path, stat.is_dir);
        // SAFETY: Writing `full_ctx` and `open_info` outputs supplied by WinFsp.
        unsafe {
            (*full_ctx).user_context = 0;
            (*full_ctx).user_context2 = hid;
            fill_file_info(stat, &mut (*open_info).file_info);
        }
        STATUS_SUCCESS
    }

    unsafe extern "system" fn cb_overwrite(
        fs: *mut c_void,
        full_ctx: *mut FspFullContext,
        _file_attrs: u32,
        _replace_attrs: u8,
        _alloc_size: u64,
        file_info: *mut FspFileInfo,
    ) -> NtStatus {
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        if host.cb.is_read_only() {
            return STATUS_MEDIA_WRITE_PROTECTED;
        }
        // SAFETY: Reading `full_ctx` handle id.
        let hid = unsafe { (*full_ctx).user_context2 };
        let Some((path, _)) = host.get_path(hid) else {
            return STATUS_INVALID_PARAMETER;
        };
        match host.cb.truncate(&path, 0) {
            Ok(stat) => {
                // SAFETY: Populating `file_info`.
                unsafe { fill_file_info(stat, &mut *file_info) };
                STATUS_SUCCESS
            }
            Err(e) => map_err(e),
        }
    }

    unsafe extern "system" fn cb_cleanup(
        fs: *mut c_void,
        full_ctx: *mut FspFullContext,
        _file_name: *const u16,
        flags: u32,
    ) {
        let Some(host) = lookup_host(fs) else {
            return;
        };
        // SAFETY: Reading `full_ctx` handle id.
        let hid = unsafe { (*full_ctx).user_context2 };
        let should_delete = {
            let mut guard = host.handles.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(h) = guard.get_mut(&hid) {
                if (flags & FSP_CLEANUP_DELETE) != 0 {
                    h.delete_on_close = true;
                }
                if h.delete_on_close {
                    Some((h.path.clone(), h.is_dir))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((path, is_dir)) = should_delete {
            let _ = host.cb.remove(&path, is_dir);
        }
    }

    unsafe extern "system" fn cb_close(fs: *mut c_void, full_ctx: *mut FspFullContext) {
        let Some(host) = lookup_host(fs) else {
            return;
        };
        // SAFETY: Reading `full_ctx` handle id.
        let hid = unsafe { (*full_ctx).user_context2 };
        host.handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&hid);
    }

    unsafe extern "system" fn cb_read(
        fs: *mut c_void,
        full_ctx: *mut FspFullContext,
        buffer: *mut u8,
        offset: u64,
        length: u32,
        bytes_transferred: *mut u32,
    ) -> NtStatus {
        const STATUS_END_OF_FILE: NtStatus = -1073741807i32; // 0xC0000011
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        // SAFETY: Reading `full_ctx` and writing up to `length` bytes into `buffer`.
        unsafe {
            *bytes_transferred = 0;
            let hid = (*full_ctx).user_context2;
            let Some((path, _)) = host.get_path(hid) else {
                return STATUS_INVALID_PARAMETER;
            };
            let out_slice = std::slice::from_raw_parts_mut(buffer, length as usize);
            match host.cb.read_at(&path, offset, out_slice) {
                Ok(0) if length > 0 => STATUS_END_OF_FILE,
                Ok(n) => {
                    *bytes_transferred = n as u32;
                    STATUS_SUCCESS
                }
                Err(e) => map_err(e),
            }
        }
    }

    unsafe extern "system" fn cb_write(
        fs: *mut c_void,
        full_ctx: *mut FspFullContext,
        buffer: *const u8,
        offset: u64,
        length: u32,
        write_to_eof: u8,
        constrained_io: u8,
        bytes_transferred: *mut u32,
        file_info: *mut FspFileInfo,
    ) -> NtStatus {
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        if host.cb.is_read_only() {
            return STATUS_MEDIA_WRITE_PROTECTED;
        }
        // SAFETY: Reading `length` bytes from `buffer` and populating `bytes_transferred` + `file_info`.
        unsafe {
            *bytes_transferred = 0;
            let hid = (*full_ctx).user_context2;
            let Some((path, _)) = host.get_path(hid) else {
                return STATUS_INVALID_PARAMETER;
            };
            let data = std::slice::from_raw_parts(buffer, length as usize);
            match host
                .cb
                .write_at(&path, offset, data, write_to_eof != 0, constrained_io != 0)
            {
                Ok((n, stat)) => {
                    *bytes_transferred = n as u32;
                    fill_file_info(stat, &mut *file_info);
                    STATUS_SUCCESS
                }
                Err(e) => map_err(e),
            }
        }
    }

    unsafe extern "system" fn cb_flush(
        fs: *mut c_void,
        full_ctx: *mut FspFullContext,
        file_info: *mut FspFileInfo,
    ) -> NtStatus {
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        host.cb.flush_volume();
        if !full_ctx.is_null() && !file_info.is_null() {
            // SAFETY: Refreshing `file_info` when flushing a specific open file handle.
            unsafe {
                let hid = (*full_ctx).user_context2;
                if let Some((path, _)) = host.get_path(hid)
                    && let Ok(stat) = host.cb.stat(&path)
                {
                    fill_file_info(stat, &mut *file_info);
                }
            }
        }
        STATUS_SUCCESS
    }

    unsafe extern "system" fn cb_get_file_info(
        fs: *mut c_void,
        full_ctx: *mut FspFullContext,
        file_info: *mut FspFileInfo,
    ) -> NtStatus {
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        // SAFETY: Reading `full_ctx` and populating `file_info`.
        unsafe {
            let hid = (*full_ctx).user_context2;
            let Some((path, _)) = host.get_path(hid) else {
                return STATUS_INVALID_PARAMETER;
            };
            match host.cb.stat(&path) {
                Ok(stat) => {
                    fill_file_info(stat, &mut *file_info);
                    STATUS_SUCCESS
                }
                Err(e) => map_err(e),
            }
        }
    }

    unsafe extern "system" fn cb_set_basic_info(
        fs: *mut c_void,
        full_ctx: *mut FspFullContext,
        _file_attrs: u32,
        _creation_time: u64,
        _last_access_time: u64,
        _last_write_time: u64,
        _change_time: u64,
        file_info: *mut FspFileInfo,
    ) -> NtStatus {
        // SAFETY: Forwarding to `cb_get_file_info` so Explorer attribute/timestamp touches succeed cleanly.
        unsafe { cb_get_file_info(fs, full_ctx, file_info) }
    }

    unsafe extern "system" fn cb_set_file_size(
        fs: *mut c_void,
        full_ctx: *mut FspFullContext,
        new_size: u64,
        set_alloc_size: u8,
        file_info: *mut FspFileInfo,
    ) -> NtStatus {
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        if host.cb.is_read_only() {
            return STATUS_MEDIA_WRITE_PROTECTED;
        }
        // SAFETY: Reading `full_ctx` and updating `file_info`.
        unsafe {
            let hid = (*full_ctx).user_context2;
            let Some((path, _)) = host.get_path(hid) else {
                return STATUS_INVALID_PARAMETER;
            };
            if set_alloc_size != 0
                && let Ok(stat) = host.cb.stat(&path)
            {
                if new_size < stat.size {
                    return match host.cb.truncate(&path, new_size) {
                        Ok(s) => {
                            fill_file_info(s, &mut *file_info);
                            STATUS_SUCCESS
                        }
                        Err(e) => map_err(e),
                    };
                }
                fill_file_info(stat, &mut *file_info);
                return STATUS_SUCCESS;
            }
            match host.cb.truncate(&path, new_size) {
                Ok(s) => {
                    fill_file_info(s, &mut *file_info);
                    STATUS_SUCCESS
                }
                Err(e) => map_err(e),
            }
        }
    }

    unsafe extern "system" fn cb_can_delete(
        fs: *mut c_void,
        full_ctx: *mut FspFullContext,
        _file_name: *const u16,
    ) -> NtStatus {
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        if host.cb.is_read_only() {
            return STATUS_MEDIA_WRITE_PROTECTED;
        }
        // SAFETY: Reading `full_ctx`.
        let hid = unsafe { (*full_ctx).user_context2 };
        let Some((path, is_dir)) = host.get_path(hid) else {
            return STATUS_INVALID_PARAMETER;
        };
        if is_dir
            && let Ok(entries) = host.cb.list_dir(&path)
            && !entries.is_empty()
        {
            return STATUS_DIRECTORY_NOT_EMPTY;
        }
        STATUS_SUCCESS
    }

    unsafe extern "system" fn cb_set_delete(
        fs: *mut c_void,
        full_ctx: *mut FspFullContext,
        _file_name: *const u16,
        delete_file: u8,
    ) -> NtStatus {
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        if host.cb.is_read_only() {
            return STATUS_MEDIA_WRITE_PROTECTED;
        }
        // SAFETY: Reading `full_ctx`.
        let hid = unsafe { (*full_ctx).user_context2 };
        if delete_file != 0
            && let Some((path, is_dir)) = host.get_path(hid)
            && is_dir
            && let Ok(entries) = host.cb.list_dir(&path)
            && !entries.is_empty()
        {
            return STATUS_DIRECTORY_NOT_EMPTY;
        }
        let mut guard = host.handles.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(h) = guard.get_mut(&hid) {
            h.delete_on_close = delete_file != 0;
        }
        STATUS_SUCCESS
    }

    unsafe extern "system" fn cb_rename(
        fs: *mut c_void,
        _full_ctx: *mut FspFullContext,
        file_name: *const u16,
        new_file_name: *const u16,
        replace_if_exists: u8,
    ) -> NtStatus {
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        if host.cb.is_read_only() {
            return STATUS_MEDIA_WRITE_PROTECTED;
        }
        // SAFETY: Converting old & new UTF-16 paths supplied by WinFsp.
        let (old_p, new_p) =
            unsafe { (pwstr_to_norm_path(file_name), pwstr_to_norm_path(new_file_name)) };
        match host.cb.rename(&old_p, &new_p, replace_if_exists != 0) {
            Ok(()) => STATUS_SUCCESS,
            Err(e) => map_err(e),
        }
    }

    unsafe extern "system" fn cb_read_directory(
        fs: *mut c_void,
        full_ctx: *mut FspFullContext,
        _pattern: *const u16,
        marker: *const u16,
        buffer: *mut c_void,
        length: u32,
        bytes_transferred: *mut u32,
    ) -> NtStatus {
        let Some(procs) = load_procs() else {
            return STATUS_INVALID_PARAMETER;
        };
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        // SAFETY: Reading `full_ctx` and optional `marker` UTF-16 string, then packing `FspDirInfoBuf`s.
        unsafe {
            *bytes_transferred = 0;
            let hid = (*full_ctx).user_context2;
            let Some((dir_path, _)) = host.get_path(hid) else {
                return STATUS_INVALID_PARAMETER;
            };
            let marker_str = if marker.is_null() {
                None
            } else {
                let mut len = 0usize;
                while *marker.add(len) != 0 {
                    len += 1;
                }
                Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                    marker, len,
                )))
            };

            let mut entries = match host.cb.list_dir(&dir_path) {
                Ok(list) => list,
                Err(e) => return map_err(e),
            };
            if dir_path != "/"
                && let Ok(cur_stat) = host.cb.stat(&dir_path)
            {
                let mut all = Vec::with_capacity(entries.len() + 2);
                all.push((".".to_owned(), cur_stat));
                all.push(("..".to_owned(), cur_stat));
                all.extend(entries);
                entries = all;
            }
            entries.sort_by_key(|a| a.0.to_ascii_lowercase());

            let mut past_marker = marker_str.is_none();
            for (name, stat) in entries {
                if !past_marker {
                    if marker_str.as_deref() == Some(name.as_str()) {
                        past_marker = true;
                    }
                    continue;
                }

                let mut dir_info = FspDirInfoBuf {
                    size: 0,
                    _pad0: [0; 6],
                    file_info: FspFileInfo::default(),
                    padding: [0; 24],
                    file_name_buf: [0; 260],
                };
                fill_file_info(stat, &mut dir_info.file_info);
                let wide: Vec<u16> = name.encode_utf16().take(255).collect();
                for (i, &c) in wide.iter().enumerate() {
                    dir_info.file_name_buf[i] = c;
                }
                // `FileNameBuf` begins at byte offset 104 inside `FSP_FSCTL_DIR_INFO`
                dir_info.size = (104 + wide.len() * 2) as u16;

                let added = (procs.add_dir_info)(&dir_info, buffer, length, bytes_transferred);
                if added == 0 {
                    return STATUS_SUCCESS;
                }
            }
            // Final null `DirInfo` terminator tells WinFsp no more entries remain
            let _ = (procs.add_dir_info)(ptr::null(), buffer, length, bytes_transferred);
            STATUS_SUCCESS
        }
    }

    unsafe extern "system" fn cb_get_dir_info_by_name(
        fs: *mut c_void,
        full_ctx: *mut FspFullContext,
        file_name: *const u16,
        dir_info: *mut FspDirInfoBuf,
    ) -> NtStatus {
        let Some(host) = lookup_host(fs) else {
            return STATUS_INVALID_PARAMETER;
        };
        // SAFETY: Resolving child `file_name` inside open directory `full_ctx`.
        unsafe {
            let hid = (*full_ctx).user_context2;
            let Some((parent_dir, _)) = host.get_path(hid) else {
                return STATUS_INVALID_PARAMETER;
            };
            let child_raw = pwstr_to_norm_path(file_name);
            let clean_child = child_raw.trim_matches('/');
            let full = if parent_dir == "/" {
                format!("/{clean_child}")
            } else {
                format!("{}/{}", parent_dir.trim_end_matches('/'), clean_child)
            };
            let Ok(stat) = host.cb.stat(&full) else {
                return STATUS_NO_SUCH_FILE;
            };
            (*dir_info).padding = [0; 24];
            (*dir_info).file_name_buf = [0; 260];
            fill_file_info(stat, &mut (*dir_info).file_info);
            let wide: Vec<u16> = clean_child.encode_utf16().take(255).collect();
            for (i, &c) in wide.iter().enumerate() {
                (*dir_info).file_name_buf[i] = c;
            }
            (*dir_info).size = (104 + wide.len() * 2) as u16;
            STATUS_SUCCESS
        }
    }

    fn interface_table() -> &'static FspFileSystemInterface {
        static TABLE: OnceLock<FspFileSystemInterface> = OnceLock::new();
        TABLE.get_or_init(|| {
            let mut ops = [0usize; 64];
            // Exact slot indices verified from `winfsp-msil.dll` (`offset / 8`):
            ops[0] = cb_get_volume_info as *const () as usize; // [0] GetVolumeInfo
            ops[2] = cb_get_security_by_name as *const () as usize; // [16] GetSecurityByName
            ops[3] = cb_create as *const () as usize; // [24] Create
            ops[4] = cb_open as *const () as usize; // [32] Open
            ops[5] = cb_overwrite as *const () as usize; // [40] Overwrite
            ops[6] = cb_cleanup as *const () as usize; // [48] Cleanup
            ops[7] = cb_close as *const () as usize; // [56] Close
            ops[8] = cb_read as *const () as usize; // [64] Read
            ops[9] = cb_write as *const () as usize; // [72] Write
            ops[10] = cb_flush as *const () as usize; // [80] Flush
            ops[11] = cb_get_file_info as *const () as usize; // [88] GetFileInfo
            ops[12] = cb_set_basic_info as *const () as usize; // [96] SetBasicInfo
            ops[13] = cb_set_file_size as *const () as usize; // [104] SetFileSize
            ops[14] = cb_can_delete as *const () as usize; // [112] CanDelete
            ops[15] = cb_rename as *const () as usize; // [120] Rename
            ops[18] = cb_read_directory as *const () as usize; // [144] ReadDirectory
            ops[24] = cb_get_dir_info_by_name as *const () as usize; // [192] GetDirInfoByName
            ops[26] = cb_set_delete as *const () as usize; // [208] SetDelete
            FspFileSystemInterface { ops }
        })
    }

    pub fn start_mount(
        drive_letter: char,
        fs_name: &str,
        read_only: bool,
        callbacks: Arc<dyn VirtualDriveCallbacks>,
    ) -> Result<usize, String> {
        let procs = load_procs().ok_or_else(|| {
            "WinFsp (winfsp-x64.dll) was not found on this machine".to_owned()
        })?;

        let mut params: FspVolumeParams = unsafe {
            // SAFETY: `FspVolumeParams` is a `#[repr(C)]` POD Win32 struct.
            std::mem::zeroed()
        };
        params.version = std::mem::size_of::<FspVolumeParams>() as u16;
        params.sector_size = 4096;
        params.sectors_per_allocation_unit = 1;
        params.max_component_length = 255;
        params.volume_creation_time = default_filetime();
        params.volume_serial_number = 0x5A43_5643; // "ZCVC"
        params.file_info_timeout = 1000;
        params.flags = CASE_PRESERVED_NAMES
            | UNICODE_ON_DISK
            | POST_CLEANUP_WHEN_MODIFIED_ONLY
            | FLUSH_AND_PURGE_ON_CLEANUP
            | UM_FILE_CONTEXT_IS_FULL_CONTEXT
            | if read_only { READ_ONLY_VOLUME } else { 0 };

        for (i, c) in fs_name.encode_utf16().take(15).enumerate() {
            params.file_system_name[i] = c;
        }

        let dev_name = wide_null("WinFsp.Disk");
        let mut fs_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: Calling `FspFileSystemCreate` with valid POD `params` and `'static` interface table.
        let st_create =
            unsafe { (procs.create)(dev_name.as_ptr(), &params, interface_table(), &mut fs_ptr) };
        if st_create < 0 || fs_ptr.is_null() {
            return Err(format!(
                "WinFsp FspFileSystemCreate failed (NTSTATUS 0x{:08X})",
                st_create as u32
            ));
        }

        let host_state = Arc::new(HostState {
            cb: callbacks,
            next_handle: AtomicU64::new(1),
            handles: Mutex::new(HashMap::new()),
        });
        registry()
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(fs_ptr as usize, host_state);

        let mount_point = format!("{}:", drive_letter.to_ascii_uppercase());
        let mp_wide = wide_null(&mount_point);
        // SAFETY: Attaching newly created `fs_ptr` to requested Windows drive letter (e.g. `"Z:"`).
        let st_mp = unsafe { (procs.set_mount_point)(fs_ptr, mp_wide.as_ptr()) };
        if st_mp < 0 {
            registry()
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&(fs_ptr as usize));
            // SAFETY: Cleaning up `fs_ptr` after failed mount point assignment.
            unsafe { (procs.delete)(fs_ptr) };
            return Err(format!(
                "Failed to claim drive letter {mount_point} (NTSTATUS 0x{:08X})",
                st_mp as u32
            ));
        }

        // SAFETY: Starting WinFsp background I/O dispatcher threads (`0` = default CPU thread pool).
        let st_disp = unsafe { (procs.start_dispatcher)(fs_ptr, 0) };
        if st_disp < 0 {
            // SAFETY: Removing mount point and deleting `fs_ptr` on dispatcher startup failure.
            unsafe {
                (procs.remove_mount_point)(fs_ptr);
                (procs.delete)(fs_ptr);
            }
            registry()
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&(fs_ptr as usize));
            return Err(format!(
                "WinFsp dispatcher failed to start (NTSTATUS 0x{:08X})",
                st_disp as u32
            ));
        }

        Ok(fs_ptr as usize)
    }

    pub fn stop_mount(raw_fs_ptr: usize) {
        if raw_fs_ptr == 0 {
            return;
        }
        let Some(procs) = load_procs() else {
            return;
        };
        let fs_ptr = raw_fs_ptr as *mut c_void;
        if let Some(host) = lookup_host(fs_ptr) {
            host.cb.flush_volume();
        }
        // SAFETY: Stopping WinFsp dispatcher, unmounting drive letter, and deleting `FSP_FILE_SYSTEM`.
        unsafe {
            (procs.stop_dispatcher)(fs_ptr);
            (procs.remove_mount_point)(fs_ptr);
            (procs.delete)(fs_ptr);
        }
        registry()
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&raw_fs_ptr);
    }
}

/// Active RAII handle for a mounted WinFsp Windows drive letter (`V:` .. `Z:`).
/// Automatically dismounts the drive letter when dropped or explicitly dismounted.
pub struct MountedWinFspDrive {
    drive_letter: char,
    raw_fs_ptr: Mutex<usize>,
}

impl MountedWinFspDrive {
    pub fn drive_letter(&self) -> char {
        self.drive_letter
    }

    pub fn root_path(&self) -> PathBuf {
        PathBuf::from(format!("{}:\\", self.drive_letter))
    }

    pub fn dismount(&self) {
        let mut guard = self.raw_fs_ptr.lock().unwrap_or_else(|e| e.into_inner());
        let ptr = std::mem::replace(&mut *guard, 0);
        #[cfg(windows)]
        if ptr != 0 {
            fsp_abi::stop_mount(ptr);
        }
        #[cfg(not(windows))]
        let _ = ptr;
    }
}

impl Drop for MountedWinFspDrive {
    fn drop(&mut self) {
        self.dismount();
    }
}

/// Mount a `VirtualDriveCallbacks` implementation onto a real Windows drive letter (`V:` .. `Z:`).
pub fn mount_winfsp_drive(
    drive_letter: char,
    fs_badge: &str,
    read_only: bool,
    callbacks: Arc<dyn VirtualDriveCallbacks>,
) -> Result<MountedWinFspDrive, String> {
    let _ = (&HashMap::<u8, u8>::new, &OnceLock::<u8>::new, &RwLock::<u8>::new);
    #[cfg(windows)]
    {
        let letter = drive_letter.to_ascii_uppercase();
        let raw_ptr = fsp_abi::start_mount(letter, fs_badge, read_only, callbacks)?;
        Ok(MountedWinFspDrive {
            drive_letter: letter,
            raw_fs_ptr: Mutex::new(raw_ptr),
        })
    }
    #[cfg(not(windows))]
    {
        let _ = (drive_letter, fs_badge, read_only, callbacks);
        Err("WinFsp drive mounting is only supported on Windows".into())
    }
}
