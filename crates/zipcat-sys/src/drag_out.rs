//! Native Windows COM/OLE Outbound Drag-and-Drop engine for ZipCat:
//! - Drag real local files (`CF_HDROP`) out to Windows Explorer and external apps (`Copy` / `Move`).
//! - Drag virtual items (Archive entries & Remote SFTP/FTPS/FTP items) using dual-format
//!   `CFSTR_FILEDESCRIPTORW` + `CFSTR_FILECONTENTS` (`IStream` for Explorer/Shell) AND deferred
//!   `CF_HDROP` fallback (for Chromium/Electron/third-party apps), with `IDataObjectAsyncCapability`
//!   so extraction/download runs strictly **on drop** (never while hovering) without freezing UI.
//! - Ephemeral random-UUID staging folders in `%TEMP%\ZipCatDrag\<id>\` are cleaned up
//!   automatically to preserve ZipCat's zero-history privacy guarantee.

use std::path::PathBuf;
use std::sync::Arc;

/// Descriptor for a single virtual file or folder being dragged out of an archive or remote server.
#[derive(Debug, Clone)]
pub struct VirtualDragItem {
    /// Relative path inside the dropped payload (using `\` or `/` separators, e.g. `docs\guide.pdf`).
    pub relative_path: String,
    pub is_dir: bool,
    pub size: u64,
}

/// Callback invoked **once** on actual drop to extract/download the dragged items into an
/// ephemeral staging directory and return that staging root path.
pub type DragMaterializer = Arc<dyn Fn() -> Result<PathBuf, String> + Send + Sync>;

/// Payload passed to [`start_outbound_drag`].
pub enum OutboundDragSource {
    /// Real files/folders already on local disk (zero-copy `CF_HDROP`).
    LocalPaths(Vec<PathBuf>),
    /// Virtual entries from an open Archive or Remote SFTP/FTPS/FTP session.
    /// Materialization is strictly deferred until the drop target calls `GetData` on drop.
    VirtualItems {
        descriptors: Vec<VirtualDragItem>,
        /// Top-level relative names to expose if a non-Shell app requests `CF_HDROP`.
        top_level_names: Vec<String>,
        materializer: DragMaterializer,
    },
}

/// Result of a completed OLE `DoDragDrop` modal operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DragOutcome {
    Copied,
    Moved,
    Cancelled,
    Error,
}

/// Creates a fresh random-UUID ephemeral staging directory under `%TEMP%\ZipCatDrag\`.
/// Uses only hex randomness (never archive or host names) for zero-history privacy.
pub fn create_ephemeral_drag_dir() -> std::io::Result<PathBuf> {
    let base = std::env::temp_dir().join("ZipCatDrag");
    std::fs::create_dir_all(&base)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let dir = base.join(format!("{pid:x}-{nanos:x}"));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Removes any leftover `%TEMP%\ZipCatDrag\*` staging folders from prior sessions.
pub fn cleanup_stale_drag_temp_dirs() {
    let base = std::env::temp_dir().join("ZipCatDrag");
    if let Ok(entries) = std::fs::read_dir(&base) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let _ = std::fs::remove_dir_all(&p);
            } else {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

/// Build raw `DROPFILES` (`CF_HDROP`) bytes (`DROPFILES` header + UTF-16LE paths + double NUL).
pub fn build_dropfiles_bytes(paths: &[PathBuf]) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;

    let mut wide_chars: Vec<u16> = Vec::new();
    for p in paths {
        wide_chars.extend(p.as_os_str().encode_wide());
        wide_chars.push(0);
    }
    wide_chars.push(0); // final double-NUL terminator

    // DROPFILES header is 20 bytes: u32 pFiles, i32 pt.x, i32 pt.y, i32 fNC, i32 fWide
    let header_len = 20usize;
    let mut bytes = Vec::with_capacity(header_len + wide_chars.len() * 2);
    bytes.extend_from_slice(&(header_len as u32).to_le_bytes()); // pFiles
    bytes.extend_from_slice(&0i32.to_le_bytes()); // pt.x
    bytes.extend_from_slice(&0i32.to_le_bytes()); // pt.y
    bytes.extend_from_slice(&0i32.to_le_bytes()); // fNC
    bytes.extend_from_slice(&1i32.to_le_bytes()); // fWide = TRUE
    for ch in wide_chars {
        bytes.extend_from_slice(&ch.to_le_bytes());
    }
    bytes
}

#[cfg(windows)]
mod win_ole {
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    use windows_sys::Win32::Foundation::{
        BOOL, DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS, DV_E_DVASPECT,
        DV_E_FORMATETC, DV_E_LINDEX, DV_E_TYMED, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_POINTER,
        GlobalFree, HGLOBAL, OLE_E_ADVISENOTSUPPORTED, S_FALSE, S_OK,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    };
    use windows_sys::Win32::System::Com::{
        DATADIR_GET, DVASPECT_CONTENT, FORMATETC, STGM_READ, STGM_SHARE_DENY_WRITE, STGMEDIUM,
        STGMEDIUM_0, TYMED_HGLOBAL, TYMED_ISTREAM,
    };
    use windows_sys::Win32::System::DataExchange::RegisterClipboardFormatW;
    use windows_sys::Win32::System::Memory::{GHND, GlobalAlloc, GlobalLock, GlobalUnlock};
    use windows_sys::Win32::System::Ole::{
        CF_HDROP, DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_MOVE, DROPEFFECT_NONE, DoDragDrop,
        OleInitialize, OleUninitialize,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, ReleaseCapture, VK_LBUTTON,
    };
    use windows_sys::Win32::UI::Shell::{
        FD_ATTRIBUTES, FD_FILESIZE, FD_PROGRESSUI, FILEDESCRIPTORW, SHCreateStreamOnFileEx,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_LBUTTONUP};
    use windows_sys::core::{GUID, HRESULT};

    use super::{
        DragMaterializer, DragOutcome, OutboundDragSource, VirtualDragItem, build_dropfiles_bytes,
    };
    use crate::wide_null;

    const MK_LBUTTON: u32 = 0x0001;

    // Standard COM Interface IIDs
    const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_C000_000000000046);
    const IID_IDATAOBJECT: GUID = GUID::from_u128(0x0000010E_0000_0000_C000_000000000046);
    const IID_IDROPSOURCE: GUID = GUID::from_u128(0x00000121_0000_0000_C000_000000000046);
    const IID_IENUMFORMATETC: GUID = GUID::from_u128(0x00000103_0000_0000_C000_000000000046);
    const IID_IDATAOBJECT_ASYNC_CAP: GUID =
        GUID::from_u128(0x3D8B0590_F691_11D2_8EA9_006097DF5BD4);

    fn guid_eq(a: &GUID, b: &GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    fn alloc_hglobal(bytes: &[u8]) -> Option<HGLOBAL> {
        // SAFETY: `GlobalAlloc(GHND, len)` allocates a zero-initialized moveable global block.
        let h = unsafe { GlobalAlloc(GHND, bytes.len()) };
        if h.is_null() {
            return None;
        }
        // SAFETY: Locking freshly allocated `h` to copy `bytes.len()` bytes into it.
        unsafe {
            let dst = GlobalLock(h).cast::<u8>();
            if dst.is_null() {
                GlobalFree(h);
                return None;
            }
            ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
            GlobalUnlock(h);
        }
        Some(h)
    }

    pub(super) fn build_file_group_descriptor_bytes(items: &[VirtualDragItem]) -> Vec<u8> {
        let count = items.len();
        let desc_size = std::mem::size_of::<FILEDESCRIPTORW>();
        let total = 4 + count * desc_size;
        let mut out = vec![0u8; total];
        out[0..4].copy_from_slice(&(count as u32).to_le_bytes());

        for (i, item) in items.iter().enumerate() {
            let mut fd: FILEDESCRIPTORW = unsafe {
                // SAFETY: `FILEDESCRIPTORW` is a `#[repr(C, packed(1))]` POD Win32 struct.
                std::mem::zeroed()
            };
            fd.dwFlags = (FD_ATTRIBUTES | FD_FILESIZE | FD_PROGRESSUI) as u32;
            fd.dwFileAttributes = if item.is_dir {
                FILE_ATTRIBUTE_DIRECTORY
            } else {
                FILE_ATTRIBUTE_NORMAL
            };
            fd.nFileSizeHigh = (item.size >> 32) as u32;
            fd.nFileSizeLow = item.size as u32;

            let win_rel = item.relative_path.replace('/', "\\");
            let wide: Vec<u16> = win_rel.encode_utf16().take(259).collect();
            for (j, &ch) in wide.iter().enumerate() {
                fd.cFileName[j] = ch;
            }

            let offset = 4 + i * desc_size;
            // SAFETY: Copying `desc_size` bytes of initialized POD `fd` into `out[offset..]`.
            unsafe {
                ptr::copy_nonoverlapping(
                    (&raw const fd).cast::<u8>(),
                    out.as_mut_ptr().add(offset),
                    desc_size,
                );
            }
        }
        out
    }

    // ========================================================================
    // 1. IDropSource COM Object
    // ========================================================================

    #[repr(C)]
    struct IDropSourceVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        query_continue_drag: unsafe extern "system" fn(*mut c_void, BOOL, u32) -> HRESULT,
        give_feedback: unsafe extern "system" fn(*mut c_void, DROPEFFECT) -> HRESULT,
    }

    #[repr(C)]
    struct ZipCatDropSource {
        vtbl: *const IDropSourceVtbl,
        refs: AtomicU32,
    }

    static DROP_SOURCE_VTBL: IDropSourceVtbl = IDropSourceVtbl {
        query_interface: ds_query_interface,
        add_ref: ds_add_ref,
        release: ds_release,
        query_continue_drag: ds_query_continue_drag,
        give_feedback: ds_give_feedback,
    };

    unsafe extern "system" fn ds_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if ppv.is_null() || riid.is_null() {
            return E_POINTER;
        }
        // SAFETY: `riid` and `ppv` are non-null COM pointers.
        unsafe {
            *ppv = ptr::null_mut();
            if guid_eq(&*riid, &IID_IUNKNOWN) || guid_eq(&*riid, &IID_IDROPSOURCE) {
                *ppv = this;
                ds_add_ref(this);
                S_OK
            } else {
                E_NOINTERFACE
            }
        }
    }

    unsafe extern "system" fn ds_add_ref(this: *mut c_void) -> u32 {
        // SAFETY: `this` points to a live `ZipCatDropSource`.
        unsafe { (*(this.cast::<ZipCatDropSource>())).refs.fetch_add(1, Ordering::Relaxed) + 1 }
    }

    unsafe extern "system" fn ds_release(this: *mut c_void) -> u32 {
        // SAFETY: `this` was allocated via `Box::into_raw(Box::new(ZipCatDropSource { .. }))`.
        unsafe {
            let prev = (*(this.cast::<ZipCatDropSource>()))
                .refs
                .fetch_sub(1, Ordering::AcqRel);
            if prev == 1 {
                drop(Box::from_raw(this.cast::<ZipCatDropSource>()));
            }
            prev - 1
        }
    }

    unsafe extern "system" fn ds_query_continue_drag(
        _this: *mut c_void,
        escape_pressed: BOOL,
        key_state: u32,
    ) -> HRESULT {
        if escape_pressed != 0 {
            return DRAGDROP_S_CANCEL;
        }
        if (key_state & MK_LBUTTON) == 0 {
            return DRAGDROP_S_DROP;
        }
        S_OK
    }

    unsafe extern "system" fn ds_give_feedback(
        _this: *mut c_void,
        _dw_effect: DROPEFFECT,
    ) -> HRESULT {
        DRAGDROP_S_USEDEFAULTCURSORS
    }

    // ========================================================================
    // 2. IEnumFORMATETC COM Object
    // ========================================================================

    #[repr(C)]
    struct IEnumFormatEtcVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        next: unsafe extern "system" fn(*mut c_void, u32, *mut FORMATETC, *mut u32) -> HRESULT,
        skip: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
        reset: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        clone: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct ZipCatEnumFormatEtc {
        vtbl: *const IEnumFormatEtcVtbl,
        refs: AtomicU32,
        formats: Vec<FORMATETC>,
        index: usize,
    }

    static ENUM_FMT_VTBL: IEnumFormatEtcVtbl = IEnumFormatEtcVtbl {
        query_interface: ef_query_interface,
        add_ref: ef_add_ref,
        release: ef_release,
        next: ef_next,
        skip: ef_skip,
        reset: ef_reset,
        clone: ef_clone,
    };

    unsafe extern "system" fn ef_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if ppv.is_null() || riid.is_null() {
            return E_POINTER;
        }
        // SAFETY: `riid` and `ppv` are valid COM pointers.
        unsafe {
            *ppv = ptr::null_mut();
            if guid_eq(&*riid, &IID_IUNKNOWN) || guid_eq(&*riid, &IID_IENUMFORMATETC) {
                *ppv = this;
                ef_add_ref(this);
                S_OK
            } else {
                E_NOINTERFACE
            }
        }
    }

    unsafe extern "system" fn ef_add_ref(this: *mut c_void) -> u32 {
        // SAFETY: `this` points to a live `ZipCatEnumFormatEtc`.
        unsafe {
            (*(this.cast::<ZipCatEnumFormatEtc>()))
                .refs
                .fetch_add(1, Ordering::Relaxed)
                + 1
        }
    }

    unsafe extern "system" fn ef_release(this: *mut c_void) -> u32 {
        // SAFETY: `this` was allocated via `Box::into_raw`.
        unsafe {
            let prev = (*(this.cast::<ZipCatEnumFormatEtc>()))
                .refs
                .fetch_sub(1, Ordering::AcqRel);
            if prev == 1 {
                drop(Box::from_raw(this.cast::<ZipCatEnumFormatEtc>()));
            }
            prev - 1
        }
    }

    unsafe extern "system" fn ef_next(
        this: *mut c_void,
        celt: u32,
        rgelt: *mut FORMATETC,
        pcelt_fetched: *mut u32,
    ) -> HRESULT {
        if rgelt.is_null() {
            return E_POINTER;
        }
        // SAFETY: `this` is a live `ZipCatEnumFormatEtc`, `rgelt` has capacity `celt`.
        unsafe {
            let me = &mut *(this.cast::<ZipCatEnumFormatEtc>());
            let mut copied = 0u32;
            while copied < celt && me.index < me.formats.len() {
                *rgelt.add(copied as usize) = me.formats[me.index];
                me.index += 1;
                copied += 1;
            }
            if !pcelt_fetched.is_null() {
                *pcelt_fetched = copied;
            }
            if copied == celt { S_OK } else { S_FALSE }
        }
    }

    unsafe extern "system" fn ef_skip(this: *mut c_void, celt: u32) -> HRESULT {
        // SAFETY: `this` is a live `ZipCatEnumFormatEtc`.
        unsafe {
            let me = &mut *(this.cast::<ZipCatEnumFormatEtc>());
            let target = me.index.saturating_add(celt as usize);
            if target <= me.formats.len() {
                me.index = target;
                S_OK
            } else {
                me.index = me.formats.len();
                S_FALSE
            }
        }
    }

    unsafe extern "system" fn ef_reset(this: *mut c_void) -> HRESULT {
        // SAFETY: `this` is a live `ZipCatEnumFormatEtc`.
        unsafe {
            (*(this.cast::<ZipCatEnumFormatEtc>())).index = 0;
        }
        S_OK
    }

    unsafe extern "system" fn ef_clone(this: *mut c_void, ppenum: *mut *mut c_void) -> HRESULT {
        if ppenum.is_null() {
            return E_POINTER;
        }
        // SAFETY: `this` is a live `ZipCatEnumFormatEtc`.
        unsafe {
            let me = &*(this.cast::<ZipCatEnumFormatEtc>());
            let cloned = Box::new(ZipCatEnumFormatEtc {
                vtbl: &ENUM_FMT_VTBL,
                refs: AtomicU32::new(1),
                formats: me.formats.clone(),
                index: me.index,
            });
            *ppenum = Box::into_raw(cloned).cast();
        }
        S_OK
    }

    // ========================================================================
    // 3. Dual-Interface IDataObject + IDataObjectAsyncCapability COM Object
    // ========================================================================

    #[repr(C)]
    struct IDataObjectVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_data: unsafe extern "system" fn(*mut c_void, *const FORMATETC, *mut STGMEDIUM) -> HRESULT,
        get_data_here:
            unsafe extern "system" fn(*mut c_void, *const FORMATETC, *mut STGMEDIUM) -> HRESULT,
        query_get_data: unsafe extern "system" fn(*mut c_void, *const FORMATETC) -> HRESULT,
        get_canonical_format_etc:
            unsafe extern "system" fn(*mut c_void, *const FORMATETC, *mut FORMATETC) -> HRESULT,
        set_data:
            unsafe extern "system" fn(*mut c_void, *const FORMATETC, *const STGMEDIUM, BOOL) -> HRESULT,
        enum_format_etc: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT,
        d_advise: unsafe extern "system" fn(
            *mut c_void,
            *const FORMATETC,
            u32,
            *mut c_void,
            *mut u32,
        ) -> HRESULT,
        d_unadvise: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
        enum_d_advise: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IAsyncCapVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        set_async_mode: unsafe extern "system" fn(*mut c_void, BOOL) -> HRESULT,
        get_async_mode: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT,
        start_operation: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        in_operation: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT,
        end_operation:
            unsafe extern "system" fn(*mut c_void, HRESULT, *mut c_void, u32) -> HRESULT,
    }

    enum PayloadInner {
        Local(Vec<PathBuf>),
        Virtual {
            descriptors: Vec<VirtualDragItem>,
            top_level_names: Vec<String>,
            materializer: DragMaterializer,
            staging_root: Mutex<Option<Result<PathBuf, String>>>,
        },
    }

    impl PayloadInner {
        fn ensure_materialized(&self) -> Result<PathBuf, String> {
            match self {
                Self::Local(_) => Err("not virtual".into()),
                Self::Virtual {
                    materializer,
                    staging_root,
                    ..
                } => {
                    let mut guard = staging_root.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(cached) = guard.as_ref() {
                        return cached.clone();
                    }
                    let res = (materializer)();
                    *guard = Some(res.clone());
                    res
                }
            }
        }

        fn take_staging_for_cleanup(&self) -> Option<PathBuf> {
            if let Self::Virtual { staging_root, .. } = self {
                let guard = staging_root.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(Ok(dir)) = guard.as_ref() {
                    return Some(dir.clone());
                }
            }
            None
        }
    }

    /// Secondary interface subobject at fixed offset inside `ZipCatDataObject`.
    #[repr(C)]
    struct ZipCatDataObject {
        vtbl_data: *const IDataObjectVtbl,
        vtbl_async: *const IAsyncCapVtbl,
        refs: AtomicU32,
        cf_file_descriptor_w: u16,
        cf_file_contents: u16,
        cf_preferred_drop_effect: u16,
        async_mode: AtomicBool,
        in_async_op: AtomicBool,
        used_sync_hdrop: AtomicBool,
        payload: Arc<PayloadInner>,
    }

    impl Drop for ZipCatDataObject {
        fn drop(&mut self) {
            if let Some(dir) = self.payload.take_staging_for_cleanup() {
                // For synchronous `CF_HDROP` consumers (Chrome, Discord, VS Code), give the
                // target process a brief grace window to open the dropped file before removing
                // the ephemeral staging folder.
                if self.used_sync_hdrop.load(Ordering::Relaxed) {
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_secs(12));
                        let _ = std::fs::remove_dir_all(&dir);
                    });
                } else {
                    let _ = std::fs::remove_dir_all(&dir);
                }
            }
        }
    }

    static DATA_OBJECT_VTBL: IDataObjectVtbl = IDataObjectVtbl {
        query_interface: do_query_interface,
        add_ref: do_add_ref,
        release: do_release,
        get_data: do_get_data,
        get_data_here: do_get_data_here,
        query_get_data: do_query_get_data,
        get_canonical_format_etc: do_get_canonical_format_etc,
        set_data: do_set_data,
        enum_format_etc: do_enum_format_etc,
        d_advise: do_d_advise,
        d_unadvise: do_d_unadvise,
        enum_d_advise: do_enum_d_advise,
    };

    static ASYNC_CAP_VTBL: IAsyncCapVtbl = IAsyncCapVtbl {
        query_interface: async_query_interface,
        add_ref: async_add_ref,
        release: async_release,
        set_async_mode: async_set_async_mode,
        get_async_mode: async_get_async_mode,
        start_operation: async_start_operation,
        in_operation: async_in_operation,
        end_operation: async_end_operation,
    };

    #[inline]
    unsafe fn data_obj_from_async(async_ptr: *mut c_void) -> *mut ZipCatDataObject {
        let offset = std::mem::offset_of!(ZipCatDataObject, vtbl_async);
        // SAFETY: `async_ptr` points to the `vtbl_async` field inside `ZipCatDataObject`.
        unsafe { async_ptr.cast::<u8>().sub(offset).cast::<ZipCatDataObject>() }
    }

    unsafe extern "system" fn do_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if ppv.is_null() || riid.is_null() {
            return E_POINTER;
        }
        // SAFETY: `this` is a valid `ZipCatDataObject`, `riid`/`ppv` are valid COM pointers.
        unsafe {
            *ppv = ptr::null_mut();
            let obj = this.cast::<ZipCatDataObject>();
            if guid_eq(&*riid, &IID_IUNKNOWN) || guid_eq(&*riid, &IID_IDATAOBJECT) {
                *ppv = this;
                do_add_ref(this);
                S_OK
            } else if guid_eq(&*riid, &IID_IDATAOBJECT_ASYNC_CAP) {
                *ppv = (&raw mut (*obj).vtbl_async).cast::<c_void>();
                do_add_ref(this);
                S_OK
            } else {
                E_NOINTERFACE
            }
        }
    }

    unsafe extern "system" fn do_add_ref(this: *mut c_void) -> u32 {
        // SAFETY: `this` points to a live `ZipCatDataObject`.
        unsafe { (*(this.cast::<ZipCatDataObject>())).refs.fetch_add(1, Ordering::Relaxed) + 1 }
    }

    unsafe extern "system" fn do_release(this: *mut c_void) -> u32 {
        // SAFETY: `this` was created via `Box::into_raw`.
        unsafe {
            let prev = (*(this.cast::<ZipCatDataObject>()))
                .refs
                .fetch_sub(1, Ordering::AcqRel);
            if prev == 1 {
                drop(Box::from_raw(this.cast::<ZipCatDataObject>()));
            }
            prev - 1
        }
    }

    unsafe extern "system" fn async_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        // SAFETY: Recovering outer `ZipCatDataObject` pointer from `vtbl_async` subobject.
        unsafe { do_query_interface(data_obj_from_async(this).cast(), riid, ppv) }
    }

    unsafe extern "system" fn async_add_ref(this: *mut c_void) -> u32 {
        // SAFETY: Recovering outer `ZipCatDataObject`.
        unsafe { do_add_ref(data_obj_from_async(this).cast()) }
    }

    unsafe extern "system" fn async_release(this: *mut c_void) -> u32 {
        // SAFETY: Recovering outer `ZipCatDataObject`.
        unsafe { do_release(data_obj_from_async(this).cast()) }
    }

    unsafe extern "system" fn async_set_async_mode(this: *mut c_void, f_do_op_async: BOOL) -> HRESULT {
        // SAFETY: Recovering outer `ZipCatDataObject`.
        unsafe {
            (*data_obj_from_async(this))
                .async_mode
                .store(f_do_op_async != 0, Ordering::Relaxed);
        }
        S_OK
    }

    unsafe extern "system" fn async_get_async_mode(
        this: *mut c_void,
        pf_is_op_async: *mut BOOL,
    ) -> HRESULT {
        if pf_is_op_async.is_null() {
            return E_POINTER;
        }
        // SAFETY: `pf_is_op_async` is non-null.
        unsafe {
            let mode = (*data_obj_from_async(this))
                .async_mode
                .load(Ordering::Relaxed);
            *pf_is_op_async = if mode { 1 } else { 0 };
        }
        S_OK
    }

    unsafe extern "system" fn async_start_operation(
        this: *mut c_void,
        _pbc_reserved: *mut c_void,
    ) -> HRESULT {
        // SAFETY: Recovering outer `ZipCatDataObject`.
        unsafe {
            (*data_obj_from_async(this))
                .in_async_op
                .store(true, Ordering::Relaxed);
        }
        S_OK
    }

    unsafe extern "system" fn async_in_operation(
        this: *mut c_void,
        pf_in_async_op: *mut BOOL,
    ) -> HRESULT {
        if pf_in_async_op.is_null() {
            return E_POINTER;
        }
        // SAFETY: `pf_in_async_op` is non-null.
        unsafe {
            let active = (*data_obj_from_async(this))
                .in_async_op
                .load(Ordering::Relaxed);
            *pf_in_async_op = if active { 1 } else { 0 };
        }
        S_OK
    }

    unsafe extern "system" fn async_end_operation(
        this: *mut c_void,
        _h_result: HRESULT,
        _pbc_reserved: *mut c_void,
        _dw_effects: u32,
    ) -> HRESULT {
        // SAFETY: Recovering outer `ZipCatDataObject`.
        unsafe {
            let obj = &*data_obj_from_async(this);
            obj.in_async_op.store(false, Ordering::Relaxed);
            if let Some(dir) = obj.payload.take_staging_for_cleanup() {
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
        S_OK
    }

    fn format_is_supported(obj: &ZipCatDataObject, fmt: &FORMATETC) -> HRESULT {
        if fmt.dwAspect != DVASPECT_CONTENT {
            return DV_E_DVASPECT;
        }
        match obj.payload.as_ref() {
            PayloadInner::Local(_) => {
                if fmt.cfFormat == CF_HDROP || fmt.cfFormat == obj.cf_preferred_drop_effect {
                    if (fmt.tymed & (TYMED_HGLOBAL as u32)) == 0 {
                        return DV_E_TYMED;
                    }
                    return S_OK;
                }
                DV_E_FORMATETC
            }
            PayloadInner::Virtual { descriptors, .. } => {
                if fmt.cfFormat == obj.cf_file_descriptor_w
                    || fmt.cfFormat == CF_HDROP
                    || fmt.cfFormat == obj.cf_preferred_drop_effect
                {
                    if (fmt.tymed & (TYMED_HGLOBAL as u32)) == 0 {
                        return DV_E_TYMED;
                    }
                    return S_OK;
                }
                if fmt.cfFormat == obj.cf_file_contents {
                    if (fmt.tymed & (TYMED_ISTREAM as u32)) == 0 {
                        return DV_E_TYMED;
                    }
                    if fmt.lindex >= 0 && (fmt.lindex as usize) >= descriptors.len() {
                        return DV_E_LINDEX;
                    }
                    return S_OK;
                }
                DV_E_FORMATETC
            }
        }
    }

    unsafe extern "system" fn do_query_get_data(
        this: *mut c_void,
        pformatetc: *const FORMATETC,
    ) -> HRESULT {
        if pformatetc.is_null() {
            return E_POINTER;
        }
        // SAFETY: `this` and `pformatetc` are non-null COM pointers.
        unsafe { format_is_supported(&*(this.cast::<ZipCatDataObject>()), &*pformatetc) }
    }

    unsafe extern "system" fn do_get_data(
        this: *mut c_void,
        pformatetc: *const FORMATETC,
        pmedium: *mut STGMEDIUM,
    ) -> HRESULT {
        if pformatetc.is_null() || pmedium.is_null() {
            return E_POINTER;
        }
        // SAFETY: Valid COM pointers passed to `IDataObject::GetData`.
        unsafe {
            let obj = &*(this.cast::<ZipCatDataObject>());
            let fmt = &*pformatetc;
            let check = format_is_supported(obj, fmt);
            if check != S_OK {
                return check;
            }

            // Preferred Drop Effect (`DROPEFFECT_COPY`)
            if fmt.cfFormat == obj.cf_preferred_drop_effect {
                let eff_bytes = DROPEFFECT_COPY.to_le_bytes();
                let Some(hglobal) = alloc_hglobal(&eff_bytes) else {
                    return E_INVALIDARG;
                };
                *pmedium = STGMEDIUM {
                    tymed: TYMED_HGLOBAL as u32,
                    u: STGMEDIUM_0 { hGlobal: hglobal },
                    pUnkForRelease: ptr::null_mut(),
                };
                return S_OK;
            }

            match obj.payload.as_ref() {
                PayloadInner::Local(paths) => {
                    let drop_bytes = build_dropfiles_bytes(paths);
                    let Some(hglobal) = alloc_hglobal(&drop_bytes) else {
                        return E_INVALIDARG;
                    };
                    *pmedium = STGMEDIUM {
                        tymed: TYMED_HGLOBAL as u32,
                        u: STGMEDIUM_0 { hGlobal: hglobal },
                        pUnkForRelease: ptr::null_mut(),
                    };
                    S_OK
                }
                PayloadInner::Virtual {
                    descriptors,
                    top_level_names,
                    ..
                } => {
                    if fmt.cfFormat == obj.cf_file_descriptor_w {
                        let fgd_bytes = build_file_group_descriptor_bytes(descriptors);
                        let Some(hglobal) = alloc_hglobal(&fgd_bytes) else {
                            return E_INVALIDARG;
                        };
                        *pmedium = STGMEDIUM {
                            tymed: TYMED_HGLOBAL as u32,
                            u: STGMEDIUM_0 { hGlobal: hglobal },
                            pUnkForRelease: ptr::null_mut(),
                        };
                        return S_OK;
                    }

                    if fmt.cfFormat == obj.cf_file_contents {
                        let idx = if fmt.lindex < 0 {
                            0usize
                        } else {
                            fmt.lindex as usize
                        };
                        let Some(desc) = descriptors.get(idx) else {
                            return DV_E_LINDEX;
                        };
                        if desc.is_dir {
                            return DV_E_LINDEX;
                        }
                        let Ok(root) = obj.payload.ensure_materialized() else {
                            return E_INVALIDARG;
                        };
                        let file_path = root.join(desc.relative_path.replace('/', "\\"));
                        let wide = wide_null(&file_path.display().to_string());
                        let mut pstm: *mut c_void = ptr::null_mut();
                        let hr = SHCreateStreamOnFileEx(
                            wide.as_ptr(),
                            STGM_READ | STGM_SHARE_DENY_WRITE,
                            0,
                            0,
                            ptr::null_mut(),
                            &mut pstm,
                        );
                        if hr != S_OK || pstm.is_null() {
                            return E_INVALIDARG;
                        }
                        *pmedium = STGMEDIUM {
                            tymed: TYMED_ISTREAM as u32,
                            u: STGMEDIUM_0 { pstm },
                            pUnkForRelease: ptr::null_mut(),
                        };
                        return S_OK;
                    }

                    if fmt.cfFormat == CF_HDROP {
                        let Ok(root) = obj.payload.ensure_materialized() else {
                            return E_INVALIDARG;
                        };
                        obj.used_sync_hdrop.store(true, Ordering::Relaxed);
                        let real_paths: Vec<PathBuf> = top_level_names
                            .iter()
                            .map(|name| root.join(name.replace('/', "\\")))
                            .filter(|p| p.exists())
                            .collect();
                        if real_paths.is_empty() {
                            return E_INVALIDARG;
                        }
                        let drop_bytes = build_dropfiles_bytes(&real_paths);
                        let Some(hglobal) = alloc_hglobal(&drop_bytes) else {
                            return E_INVALIDARG;
                        };
                        *pmedium = STGMEDIUM {
                            tymed: TYMED_HGLOBAL as u32,
                            u: STGMEDIUM_0 { hGlobal: hglobal },
                            pUnkForRelease: ptr::null_mut(),
                        };
                        return S_OK;
                    }

                    DV_E_FORMATETC
                }
            }
        }
    }

    unsafe extern "system" fn do_get_data_here(
        _this: *mut c_void,
        _pformatetc: *const FORMATETC,
        _pmedium: *mut STGMEDIUM,
    ) -> HRESULT {
        E_NOTIMPL
    }

    unsafe extern "system" fn do_get_canonical_format_etc(
        _this: *mut c_void,
        _pformatect_in: *const FORMATETC,
        pformatetc_out: *mut FORMATETC,
    ) -> HRESULT {
        if !pformatetc_out.is_null() {
            // SAFETY: Clearing `ptd` per `IDataObject::GetCanonicalFormatEtc` contract.
            unsafe {
                (*pformatetc_out).ptd = ptr::null_mut();
            }
        }
        0x00040130 // DATA_S_SAMEFORMATETC
    }

    unsafe extern "system" fn do_set_data(
        _this: *mut c_void,
        _pformatetc: *const FORMATETC,
        _pmedium: *const STGMEDIUM,
        _f_release: BOOL,
    ) -> HRESULT {
        E_NOTIMPL
    }

    unsafe extern "system" fn do_enum_format_etc(
        this: *mut c_void,
        dw_direction: u32,
        ppenum: *mut *mut c_void,
    ) -> HRESULT {
        if ppenum.is_null() {
            return E_POINTER;
        }
        if dw_direction != DATADIR_GET as u32 {
            // SAFETY: Nulling output pointer on unsupported direction.
            unsafe {
                *ppenum = ptr::null_mut();
            }
            return E_NOTIMPL;
        }
        // SAFETY: `this` is a valid `ZipCatDataObject`.
        unsafe {
            let obj = &*(this.cast::<ZipCatDataObject>());
            let mut formats = Vec::new();
            let make_fmt = |cf: u16, tymed: u32| FORMATETC {
                cfFormat: cf,
                ptd: ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT,
                lindex: -1,
                tymed,
            };
            match obj.payload.as_ref() {
                PayloadInner::Local(_) => {
                    formats.push(make_fmt(CF_HDROP, TYMED_HGLOBAL as u32));
                    formats.push(make_fmt(obj.cf_preferred_drop_effect, TYMED_HGLOBAL as u32));
                }
                PayloadInner::Virtual { .. } => {
                    // Advertise Virtual Shell Stream first (preferred by Explorer),
                    // followed by deferred CF_HDROP fallback for Chromium/Electron/3rd-party apps!
                    formats.push(make_fmt(obj.cf_file_descriptor_w, TYMED_HGLOBAL as u32));
                    formats.push(make_fmt(obj.cf_file_contents, TYMED_ISTREAM as u32));
                    formats.push(make_fmt(CF_HDROP, TYMED_HGLOBAL as u32));
                    formats.push(make_fmt(obj.cf_preferred_drop_effect, TYMED_HGLOBAL as u32));
                }
            }
            let enumerator = Box::new(ZipCatEnumFormatEtc {
                vtbl: &ENUM_FMT_VTBL,
                refs: AtomicU32::new(1),
                formats,
                index: 0,
            });
            *ppenum = Box::into_raw(enumerator).cast();
        }
        S_OK
    }

    unsafe extern "system" fn do_d_advise(
        _this: *mut c_void,
        _pformatetc: *const FORMATETC,
        _advf: u32,
        _padvsink: *mut c_void,
        _pdw_connection: *mut u32,
    ) -> HRESULT {
        OLE_E_ADVISENOTSUPPORTED
    }

    unsafe extern "system" fn do_d_unadvise(_this: *mut c_void, _dw_connection: u32) -> HRESULT {
        OLE_E_ADVISENOTSUPPORTED
    }

    unsafe extern "system" fn do_enum_d_advise(
        _this: *mut c_void,
        _ppenum: *mut *mut c_void,
    ) -> HRESULT {
        OLE_E_ADVISENOTSUPPORTED
    }

    pub fn primary_mouse_down() -> bool {
        // SAFETY: `GetAsyncKeyState(VK_LBUTTON)` queries the physical primary mouse button state.
        unsafe { (GetAsyncKeyState(i32::from(VK_LBUTTON)) as u16 & 0x8000) != 0 }
    }

    /// Execute a native Windows OLE `DoDragDrop` session and synthesize `WM_LBUTTONUP` to `hwnd`
    /// afterward so `winit`/`egui` cleanly release pointer-drag state even when OLE consumed the
    /// real mouse-up message.
    pub fn run_do_drag_drop(raw_hwnd: isize, source: OutboundDragSource) -> DragOutcome {
        if !primary_mouse_down() {
            return DragOutcome::Cancelled;
        }
        let cf_fgd_w = {
            let w = wide_null("FileGroupDescriptorW");
            // SAFETY: `w` is NUL-terminated UTF-16.
            unsafe { RegisterClipboardFormatW(w.as_ptr()) as u16 }
        };
        let cf_fc = {
            let w = wide_null("FileContents");
            // SAFETY: `w` is NUL-terminated UTF-16.
            unsafe { RegisterClipboardFormatW(w.as_ptr()) as u16 }
        };
        let cf_pref = {
            let w = wide_null("Preferred DropEffect");
            // SAFETY: `w` is NUL-terminated UTF-16.
            unsafe { RegisterClipboardFormatW(w.as_ptr()) as u16 }
        };

        let (payload, ok_effects, async_default) = match source {
            OutboundDragSource::LocalPaths(paths) => {
                if paths.is_empty() {
                    return DragOutcome::Cancelled;
                }
                (
                    PayloadInner::Local(paths),
                    DROPEFFECT_COPY | DROPEFFECT_MOVE,
                    false,
                )
            }
            OutboundDragSource::VirtualItems {
                descriptors,
                top_level_names,
                materializer,
            } => {
                if descriptors.is_empty() {
                    return DragOutcome::Cancelled;
                }
                (
                    PayloadInner::Virtual {
                        descriptors,
                        top_level_names,
                        materializer,
                        staging_root: Mutex::new(None),
                    },
                    DROPEFFECT_COPY,
                    true,
                )
            }
        };

        // SAFETY: `OleInitialize` is thread-reference-counted; pair every `S_OK`/`S_FALSE`
        // with `OleUninitialize` below.
        let ole_hr = unsafe { OleInitialize(ptr::null()) };
        let ole_inited = ole_hr == S_OK || ole_hr == S_FALSE;
        // SAFETY: `ReleaseCapture` clears `winit`'s `WM_LBUTTONDOWN` mouse capture before `DoDragDrop`.
        unsafe {
            let _ = ReleaseCapture();
        }

        let data_obj = Box::into_raw(Box::new(ZipCatDataObject {
            vtbl_data: &DATA_OBJECT_VTBL,
            vtbl_async: &ASYNC_CAP_VTBL,
            refs: AtomicU32::new(1),
            cf_file_descriptor_w: cf_fgd_w,
            cf_file_contents: cf_fc,
            cf_preferred_drop_effect: cf_pref,
            async_mode: AtomicBool::new(async_default),
            in_async_op: AtomicBool::new(false),
            used_sync_hdrop: AtomicBool::new(false),
            payload: Arc::new(payload),
        }));

        let drop_src = Box::into_raw(Box::new(ZipCatDropSource {
            vtbl: &DROP_SOURCE_VTBL,
            refs: AtomicU32::new(1),
        }));

        let mut effect: DROPEFFECT = DROPEFFECT_NONE;
        // SAFETY: Both COM pointers have refcount 1 and valid COM vtables.
        let hr = unsafe { DoDragDrop(data_obj.cast(), drop_src.cast(), ok_effects, &mut effect) };

        // SAFETY: Release our initial references (if Explorer started an async operation,
        // it holds its own AddRef and will free `data_obj` after `EndOperation`).
        unsafe {
            do_release(data_obj.cast());
            ds_release(drop_src.cast());
            if ole_inited {
                OleUninitialize();
            }
            // OLE's modal `DoDragDrop` loop consumes the physical `WM_LBUTTONUP` message, so
            // `winit`/`egui` would otherwise keep `primary_down = true` and re-trigger dragging
            // on the next frame. Post a clean `WM_LBUTTONUP` to our window to reset input state.
            if raw_hwnd != 0 {
                let _ = PostMessageW(
                    raw_hwnd as windows_sys::Win32::Foundation::HWND,
                    WM_LBUTTONUP,
                    0,
                    0,
                );
            }
        }

        if hr == DRAGDROP_S_DROP {
            if (effect & DROPEFFECT_MOVE) != 0 {
                DragOutcome::Moved
            } else if (effect & DROPEFFECT_COPY) != 0 {
                DragOutcome::Copied
            } else {
                DragOutcome::Cancelled
            }
        } else if hr == DRAGDROP_S_CANCEL {
            DragOutcome::Cancelled
        } else {
            DragOutcome::Error
        }
    }
}

/// Returns `true` if the physical primary mouse button is currently held down.
#[cfg(windows)]
pub fn is_primary_mouse_down() -> bool {
    win_ole::primary_mouse_down()
}

#[cfg(not(windows))]
pub fn is_primary_mouse_down() -> bool {
    false
}

/// Start a native Windows OLE outbound drag-and-drop operation into Windows Explorer or other apps.
#[cfg(windows)]
pub fn start_outbound_drag(raw_hwnd: isize, source: OutboundDragSource) -> DragOutcome {
    win_ole::run_do_drag_drop(raw_hwnd, source)
}

#[cfg(not(windows))]
pub fn start_outbound_drag(_raw_hwnd: isize, _source: OutboundDragSource) -> DragOutcome {
    DragOutcome::Cancelled
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn dropfiles_serializes_utf16_double_nul() {
        let bytes = build_dropfiles_bytes(&[PathBuf::from(r"C:\Temp\a.txt")]);
        assert_eq!(u32::from_le_bytes(bytes[0..4].try_into().unwrap()), 20);
        assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 1); // fWide = TRUE
        // Ends with double NUL (4 zero bytes in UTF-16LE)
        assert_eq!(&bytes[bytes.len() - 4..], &[0, 0, 0, 0]);
    }

    #[test]
    fn file_group_descriptor_serializes_entries_and_flags() {
        let items = vec![
            VirtualDragItem {
                relative_path: "docs/readme.txt".into(),
                is_dir: false,
                size: 4096,
            },
            VirtualDragItem {
                relative_path: "docs".into(),
                is_dir: true,
                size: 0,
            },
        ];
        let buf = win_ole::build_file_group_descriptor_bytes(&items);
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 2);
        let desc_size = std::mem::size_of::<windows_sys::Win32::UI::Shell::FILEDESCRIPTORW>();
        assert_eq!(buf.len(), 4 + 2 * desc_size);
    }
}
