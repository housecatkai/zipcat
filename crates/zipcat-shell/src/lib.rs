//! Native Windows Explorer COM Shell Extension (`zipcat_shell.dll`) for ZipCat.
//!
//! Implements `IClassFactory`, `IShellExtInit`, and `IContextMenu` with zero external
//! runtime dependencies so Windows Explorer loads it instantaneously (<1 ms) and
//! supports multi-file selections (`CF_HDROP`) via UTF-8 listfile handoff to `zipcat.exe`.

use std::path::{Path, PathBuf};

/// Action verbs passed from `zipcat_shell.dll` to `zipcat.exe --shell-action <verb> --listfile <file>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellVerb {
    Open,
    ExtractHere,
    ExtractSubfolder,
    ExtractDialog,
    EncryptDialog,
    TestIntegrity,
    Quick7z,
    QuickZip,
    CompressDialog,
    CompressEncryptDialog,
}

impl ShellVerb {
    pub fn as_cli_arg(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::ExtractHere => "extract-here",
            Self::ExtractSubfolder => "extract-sub",
            Self::ExtractDialog => "extract-dialog",
            Self::EncryptDialog => "encrypt-dialog",
            Self::TestIntegrity => "test",
            Self::Quick7z => "quick-7z",
            Self::QuickZip => "quick-zip",
            Self::CompressDialog => "compress-dialog",
            Self::CompressEncryptDialog => "compress-encrypt-dialog",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuRow {
    Command { label: String, verb: ShellVerb },
    Separator,
}

/// Check if a file path has a recognized archive extension supported by ZipCat.
pub fn is_archive_path(path: &Path) -> bool {
    let Some(raw) = path.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()) else {
        return false;
    };
    let name = if let Some((stem, ext)) = raw.rsplit_once('.')
        && ext.len() == 3
        && ext.bytes().all(|b| b.is_ascii_digit())
    {
        stem
    } else {
        raw.as_str()
    };

    name.ends_with(".7z")
        || name.ends_with(".zip")
        || name.ends_with(".tar")
        || name.ends_with(".tar.gz")
        || name.ends_with(".tgz")
        || name.ends_with(".tar.zst")
        || name.ends_with(".tzst")
        || name.ends_with(".jar")
        || name.ends_with(".apk")
        || name.ends_with(".epub")
}

fn clean_archive_stem(path: &Path) -> String {
    let raw = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_owned());
    let s = raw
        .trim_end_matches(".001")
        .trim_end_matches(".tar.zst")
        .trim_end_matches(".tar.gz")
        .trim_end_matches(".tzst")
        .trim_end_matches(".tgz")
        .trim_end_matches(".7z")
        .trim_end_matches(".zip")
        .trim_end_matches(".tar")
        .trim_end_matches(".jar")
        .trim_end_matches(".apk")
        .trim_end_matches(".epub");
    if s.is_empty() {
        "archive".to_owned()
    } else {
        s.to_owned()
    }
}

fn suggested_archive_stem(paths: &[PathBuf]) -> String {
    if paths.len() == 1 {
        let p = &paths[0];
        if p.is_dir() {
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "archive".to_owned())
        } else {
            p.file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "archive".to_owned())
        }
    } else {
        paths[0]
            .parent()
            .and_then(|d| d.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archive".to_owned())
    }
}

/// Build the context-aware ZipCat submenu rows for a selection in Windows Explorer.
pub fn build_menu_rows(paths: &[PathBuf], is_background_folder: bool) -> Vec<MenuRow> {
    if paths.is_empty() {
        return Vec::new();
    }

    if is_background_folder {
        return vec![
            MenuRow::Command {
                label: "Open Folder in ZipCat".into(),
                verb: ShellVerb::Open,
            },
            MenuRow::Command {
                label: "New Archive Here…".into(),
                verb: ShellVerb::CompressDialog,
            },
        ];
    }

    let all_archives = paths
        .iter()
        .all(|p| !p.is_dir() && is_archive_path(p));

    if paths.len() == 1 && all_archives {
        let stem = clean_archive_stem(&paths[0]);
        return vec![
            MenuRow::Command {
                label: "Open in ZipCat".into(),
                verb: ShellVerb::Open,
            },
            MenuRow::Command {
                label: "Extract Here".into(),
                verb: ShellVerb::ExtractHere,
            },
            MenuRow::Command {
                label: format!("Extract to \"{stem}\\\""),
                verb: ShellVerb::ExtractSubfolder,
            },
            MenuRow::Command {
                label: "Extract Archive…".into(),
                verb: ShellVerb::ExtractDialog,
            },
            MenuRow::Separator,
            MenuRow::Command {
                label: "Encrypt Archive (AES-256)…".into(),
                verb: ShellVerb::EncryptDialog,
            },
            MenuRow::Command {
                label: "Test Archive Integrity".into(),
                verb: ShellVerb::TestIntegrity,
            },
        ];
    }

    let mut rows = Vec::new();
    if all_archives && paths.len() > 1 {
        rows.push(MenuRow::Command {
            label: "Extract Each Archive Here".into(),
            verb: ShellVerb::ExtractHere,
        });
        rows.push(MenuRow::Command {
            label: "Test Archive Integrity".into(),
            verb: ShellVerb::TestIntegrity,
        });
        rows.push(MenuRow::Separator);
    }

    let stem = suggested_archive_stem(paths);
    rows.push(MenuRow::Command {
        label: format!("Add to \"{stem}.7z\""),
        verb: ShellVerb::Quick7z,
    });
    rows.push(MenuRow::Command {
        label: format!("Add to \"{stem}.zip\""),
        verb: ShellVerb::QuickZip,
    });
    rows.push(MenuRow::Command {
        label: "Add to Archive…".into(),
        verb: ShellVerb::CompressDialog,
    });
    rows.push(MenuRow::Command {
        label: "Compress & Encrypt (AES-256)…".into(),
        verb: ShellVerb::CompressEncryptDialog,
    });
    rows
}

// ============================================================================
// Windows COM Implementation (`IClassFactory`, `IShellExtInit`, `IContextMenu`)
// ============================================================================

#[cfg(windows)]
mod win_com {
    use std::ffi::{OsStr, OsString, c_void};
    use std::mem::{offset_of, size_of, zeroed};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;
    use std::ptr::null_mut;
    use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};

    use windows_sys::Win32::Foundation::{
        BOOL, E_FAIL, E_INVALIDARG, E_NOINTERFACE, E_POINTER, HINSTANCE, S_FALSE, S_OK,
    };
    use windows_sys::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateDIBSection, DIB_RGB_COLORS, DeleteObject,
        HBITMAP,
    };
    use windows_sys::Win32::System::Com::{
        DVASPECT_CONTENT, FORMATETC, STGMEDIUM, TYMED_HGLOBAL,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
    use windows_sys::Win32::System::Ole::{CF_HDROP, ReleaseStgMedium};
    use windows_sys::Win32::UI::Shell::{
        CMINVOKECOMMANDINFO, DragQueryFileW, HDROP, SHGetPathFromIDListW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreatePopupMenu, HMENU, InsertMenuItemW, MENUITEMINFOW, MFT_SEPARATOR, MFT_STRING,
        MIIM_BITMAP, MIIM_FTYPE, MIIM_ID, MIIM_STRING, MIIM_SUBMENU,
    };
    use windows_sys::core::{GUID, HRESULT};

    use super::{MenuRow, ShellVerb, build_menu_rows};

    const CLASS_E_NOAGGREGATION: HRESULT = 0x8004_0110_u32 as i32;
    const CLASS_E_CLASSNOTAVAILABLE: HRESULT = 0x8004_0111_u32 as i32;
    const SELFREG_E_CLASS: HRESULT = 0x8004_0201_u32 as i32;
    const CMF_DEFAULTONLY: u32 = 0x0000_0001;
    const DLL_PROCESS_ATTACH: u32 = 1;

    // {8E4C7A21-5F3B-4D92-A6C1-2B8E9D4F1A73}
    const CLSID_ZIPCAT_SHELL: GUID = GUID::from_u128(0x8e4c7a21_5f3b_4d92_a6c1_2b8e9d4f1a73);
    const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
    const IID_ICLASSFACTORY: GUID = GUID::from_u128(0x00000001_0000_0000_c000_000000000046);
    const IID_ICONTEXTMENU: GUID = GUID::from_u128(0x000214e4_0000_0000_c000_000000000046);
    const IID_ISHELLEXTINIT: GUID = GUID::from_u128(0x000214e8_0000_0000_c000_000000000046);

    static DLL_REF_COUNT: AtomicU32 = AtomicU32::new(0);
    static DLL_HINSTANCE: AtomicIsize = AtomicIsize::new(0);

    fn guid_eq(a: &GUID, b: &GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    fn wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn dll_module_path() -> Option<PathBuf> {
        let hinst = DLL_HINSTANCE.load(Ordering::Relaxed) as HINSTANCE;
        let mut buf = vec![0u16; 1024];
        // SAFETY: `buf` is a writable UTF-16 buffer of `buf.len()` elements.
        let len = unsafe { GetModuleFileNameW(hinst, buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 || len >= buf.len() {
            return None;
        }
        Some(PathBuf::from(OsString::from_wide(&buf[..len])))
    }

    // ------------------------------------------------------------------------
    // Minimal IDataObject Vtable (only GetData is called)
    // ------------------------------------------------------------------------
    #[repr(C)]
    struct IDataObjectVtbl {
        query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_data: unsafe extern "system" fn(*mut c_void, *const FORMATETC, *mut STGMEDIUM) -> HRESULT,
    }

    #[repr(C)]
    struct RawDataObject {
        vtbl: *const IDataObjectVtbl,
    }

    // ------------------------------------------------------------------------
    // IClassFactory Vtable & Object
    // ------------------------------------------------------------------------
    #[repr(C)]
    struct IClassFactoryVtbl {
        query_interface: unsafe extern "system" fn(*mut ClassFactory, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut ClassFactory) -> u32,
        release: unsafe extern "system" fn(*mut ClassFactory) -> u32,
        create_instance: unsafe extern "system" fn(*mut ClassFactory, *mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        lock_server: unsafe extern "system" fn(*mut ClassFactory, BOOL) -> HRESULT,
    }

    #[repr(C)]
    struct ClassFactory {
        vtbl: *const IClassFactoryVtbl,
        refs: AtomicU32,
    }

    static CLASS_FACTORY_VTBL: IClassFactoryVtbl = IClassFactoryVtbl {
        query_interface: cf_query_interface,
        add_ref: cf_add_ref,
        release: cf_release,
        create_instance: cf_create_instance,
        lock_server: cf_lock_server,
    };

    unsafe extern "system" fn cf_query_interface(
        this: *mut ClassFactory,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if ppv.is_null() || riid.is_null() {
            return E_POINTER;
        }
        // SAFETY: `riid` and `ppv` were checked non-null.
        let iid = unsafe { &*riid };
        if guid_eq(iid, &IID_IUNKNOWN) || guid_eq(iid, &IID_ICLASSFACTORY) {
            // SAFETY: `this` is a valid `ClassFactory` instance.
            unsafe {
                *ppv = this.cast();
                cf_add_ref(this);
            }
            S_OK
        } else {
            // SAFETY: `ppv` is non-null.
            unsafe {
                *ppv = null_mut();
            }
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn cf_add_ref(this: *mut ClassFactory) -> u32 {
        // SAFETY: `this` is a valid `ClassFactory` pointer allocated via `Box::into_raw`.
        unsafe { (*this).refs.fetch_add(1, Ordering::Relaxed) + 1 }
    }

    unsafe extern "system" fn cf_release(this: *mut ClassFactory) -> u32 {
        // SAFETY: `this` is a valid `ClassFactory` pointer allocated via `Box::into_raw`.
        let prev = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) };
        if prev == 1 {
            // SAFETY: Last reference released; reclaim heap allocation.
            unsafe {
                drop(Box::from_raw(this));
            }
            DLL_REF_COUNT.fetch_sub(1, Ordering::AcqRel);
            0
        } else {
            prev - 1
        }
    }

    unsafe extern "system" fn cf_create_instance(
        _this: *mut ClassFactory,
        punk_outer: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv` is non-null.
        unsafe {
            *ppv = null_mut();
        }
        if !punk_outer.is_null() {
            return CLASS_E_NOAGGREGATION;
        }
        let obj = ZipCatContextMenu::new_boxed();
        // SAFETY: `obj` was just allocated with refcount 1; QueryInterface increments on match,
        // and Release drops our initial refcount.
        unsafe {
            let hr = cm_query_interface(obj, riid, ppv);
            cm_release(obj);
            hr
        }
    }

    unsafe extern "system" fn cf_lock_server(_this: *mut ClassFactory, flock: BOOL) -> HRESULT {
        if flock != 0 {
            DLL_REF_COUNT.fetch_add(1, Ordering::Relaxed);
        } else {
            DLL_REF_COUNT.fetch_sub(1, Ordering::AcqRel);
        }
        S_OK
    }

    // ------------------------------------------------------------------------
    // ZipCatContextMenu (implements IContextMenu + IShellExtInit)
    // ------------------------------------------------------------------------
    #[repr(C)]
    struct IContextMenuVtbl {
        query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        query_context_menu: unsafe extern "system" fn(*mut c_void, HMENU, u32, u32, u32, u32) -> HRESULT,
        invoke_command: unsafe extern "system" fn(*mut c_void, *const CMINVOKECOMMANDINFO) -> HRESULT,
        get_command_string: unsafe extern "system" fn(*mut c_void, usize, u32, *const u32, *mut u8, u32) -> HRESULT,
    }

    #[repr(C)]
    struct IShellExtInitVtbl {
        query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        initialize: unsafe extern "system" fn(*mut c_void, *const c_void, *mut c_void, isize) -> HRESULT,
    }

    #[repr(C)]
    struct ZipCatContextMenu {
        ctx_vtbl: *const IContextMenuVtbl,
        init_vtbl: *const IShellExtInitVtbl,
        refs: AtomicU32,
        selected_paths: Vec<PathBuf>,
        is_background: bool,
        verbs: Vec<ShellVerb>,
        menu_bitmap: HBITMAP,
    }

    impl Drop for ZipCatContextMenu {
        fn drop(&mut self) {
            if !self.menu_bitmap.is_null() {
                // SAFETY: `self.menu_bitmap` was created by `CreateDIBSection` and belongs to this instance.
                unsafe {
                    DeleteObject(self.menu_bitmap);
                }
            }
        }
    }

    static CONTEXT_MENU_VTBL: IContextMenuVtbl = IContextMenuVtbl {
        query_interface: cm_query_interface,
        add_ref: cm_add_ref,
        release: cm_release,
        query_context_menu: cm_query_context_menu,
        invoke_command: cm_invoke_command,
        get_command_string: cm_get_command_string,
    };

    static SHELL_EXT_INIT_VTBL: IShellExtInitVtbl = IShellExtInitVtbl {
        query_interface: sei_query_interface,
        add_ref: sei_add_ref,
        release: sei_release,
        initialize: sei_initialize,
    };

    impl ZipCatContextMenu {
        fn new_boxed() -> *mut c_void {
            DLL_REF_COUNT.fetch_add(1, Ordering::Relaxed);
            let boxed = Box::new(Self {
                ctx_vtbl: &CONTEXT_MENU_VTBL,
                init_vtbl: &SHELL_EXT_INIT_VTBL,
                refs: AtomicU32::new(1),
                selected_paths: Vec::new(),
                is_background: false,
                verbs: Vec::new(),
                menu_bitmap: create_brand_menu_bitmap(),
            });
            Box::into_raw(boxed).cast()
        }
    }

    #[inline]
    unsafe fn from_sei_this(this: *mut c_void) -> *mut ZipCatContextMenu {
        // SAFETY: `this` points to the `init_vtbl` field inside `ZipCatContextMenu`.
        unsafe {
            this.cast::<u8>()
                .sub(offset_of!(ZipCatContextMenu, init_vtbl))
                .cast::<ZipCatContextMenu>()
        }
    }

    unsafe extern "system" fn cm_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if ppv.is_null() || riid.is_null() {
            return E_POINTER;
        }
        let obj = this.cast::<ZipCatContextMenu>();
        // SAFETY: `riid` and `obj` are valid non-null pointers.
        let iid = unsafe { &*riid };
        if guid_eq(iid, &IID_IUNKNOWN) || guid_eq(iid, &IID_ICONTEXTMENU) {
            // SAFETY: `obj` points to `ctx_vtbl` at offset 0.
            unsafe {
                *ppv = obj.cast();
                cm_add_ref(this);
            }
            S_OK
        } else if guid_eq(iid, &IID_ISHELLEXTINIT) {
            // SAFETY: `init_vtbl` is a valid interface pointer inside `obj`.
            unsafe {
                *ppv = (&raw mut (*obj).init_vtbl).cast();
                cm_add_ref(this);
            }
            S_OK
        } else {
            // SAFETY: `ppv` is non-null.
            unsafe {
                *ppv = null_mut();
            }
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn cm_add_ref(this: *mut c_void) -> u32 {
        let obj = this.cast::<ZipCatContextMenu>();
        // SAFETY: `obj` is a live `ZipCatContextMenu`.
        unsafe { (*obj).refs.fetch_add(1, Ordering::Relaxed) + 1 }
    }

    unsafe extern "system" fn cm_release(this: *mut c_void) -> u32 {
        let obj = this.cast::<ZipCatContextMenu>();
        // SAFETY: `obj` is a live `ZipCatContextMenu`.
        let prev = unsafe { (*obj).refs.fetch_sub(1, Ordering::AcqRel) };
        if prev == 1 {
            // SAFETY: Last reference dropped; free `ZipCatContextMenu` and decrement module lock count.
            unsafe {
                drop(Box::from_raw(obj));
            }
            DLL_REF_COUNT.fetch_sub(1, Ordering::AcqRel);
            0
        } else {
            prev - 1
        }
    }

    unsafe extern "system" fn sei_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        // SAFETY: `this` is an `IShellExtInit` interface pointer on `ZipCatContextMenu`.
        let base = unsafe { from_sei_this(this) };
        // SAFETY: Delegating to base `IContextMenu::QueryInterface`.
        unsafe { cm_query_interface(base.cast(), riid, ppv) }
    }

    unsafe extern "system" fn sei_add_ref(this: *mut c_void) -> u32 {
        // SAFETY: `this` is an `IShellExtInit` interface pointer on `ZipCatContextMenu`.
        let base = unsafe { from_sei_this(this) };
        // SAFETY: Delegating to base `AddRef`.
        unsafe { cm_add_ref(base.cast()) }
    }

    unsafe extern "system" fn sei_release(this: *mut c_void) -> u32 {
        // SAFETY: `this` is an `IShellExtInit` interface pointer on `ZipCatContextMenu`.
        let base = unsafe { from_sei_this(this) };
        // SAFETY: Delegating to base `Release`.
        unsafe { cm_release(base.cast()) }
    }

    unsafe extern "system" fn sei_initialize(
        this: *mut c_void,
        pidl_folder: *const c_void,
        pdtobj: *mut c_void,
        _hkey_progid: isize,
    ) -> HRESULT {
        // SAFETY: Recovering `ZipCatContextMenu` from `IShellExtInit` pointer.
        let obj = unsafe { &mut *from_sei_this(this) };
        obj.selected_paths.clear();
        obj.is_background = false;

        if !pdtobj.is_null() {
            let data_obj = pdtobj.cast::<RawDataObject>();
            let fmt = FORMATETC {
                cfFormat: CF_HDROP,
                ptd: null_mut(),
                dwAspect: DVASPECT_CONTENT,
                lindex: -1,
                tymed: TYMED_HGLOBAL as u32,
            };
            // SAFETY: Zeroed `STGMEDIUM` is valid before `IDataObject::GetData`.
            let mut stg: STGMEDIUM = unsafe { zeroed() };
            // SAFETY: Calling COM `IDataObject::GetData` on Explorer-supplied object.
            let hr = unsafe { ((*(*data_obj).vtbl).get_data)(pdtobj, &fmt, &mut stg) };
            if hr == S_OK {
                // SAFETY: `stg.u.hGlobal` holds an `HDROP` when `GetData(CF_HDROP)` returns `S_OK`.
                let hdrop: HDROP = unsafe { stg.u.hGlobal };
                if !hdrop.is_null() {
                    // SAFETY: Passing `0xFFFF_FFFF` queries the number of dropped/selected files.
                    let count = unsafe { DragQueryFileW(hdrop, u32::MAX, null_mut(), 0) };
                    for idx in 0..count {
                        // SAFETY: Querying required buffer length in UTF-16 code units.
                        let needed = unsafe { DragQueryFileW(hdrop, idx, null_mut(), 0) } as usize;
                        if needed > 0 {
                            let mut buf = vec![0u16; needed + 1];
                            // SAFETY: `buf` has capacity `needed + 1` UTF-16 code units.
                            let copied = unsafe {
                                DragQueryFileW(hdrop, idx, buf.as_mut_ptr(), buf.len() as u32)
                            } as usize;
                            if copied > 0 {
                                obj.selected_paths
                                    .push(PathBuf::from(OsString::from_wide(&buf[..copied])));
                            }
                        }
                    }
                }
                // SAFETY: Releasing `STGMEDIUM` returned by `GetData`.
                unsafe {
                    ReleaseStgMedium(&mut stg);
                }
            }
        }

        // Background right-click inside a folder supplies `pidl_folder` with no `pdtobj` files.
        if obj.selected_paths.is_empty() && !pidl_folder.is_null() {
            let mut buf = vec![0u16; 1024];
            // SAFETY: `pidl_folder` is supplied by Explorer and `buf` is at least `MAX_PATH` wide chars.
            let ok = unsafe { SHGetPathFromIDListW(pidl_folder.cast(), buf.as_mut_ptr()) };
            if ok != 0 {
                let len = buf.iter().position(|&c| c == 0).unwrap_or(0);
                if len > 0 {
                    obj.selected_paths
                        .push(PathBuf::from(OsString::from_wide(&buf[..len])));
                    obj.is_background = true;
                }
            }
        }

        if obj.selected_paths.is_empty() {
            E_FAIL
        } else {
            S_OK
        }
    }

    unsafe extern "system" fn cm_query_context_menu(
        this: *mut c_void,
        hmenu: HMENU,
        index_menu: u32,
        id_cmd_first: u32,
        id_cmd_last: u32,
        uflags: u32,
    ) -> HRESULT {
        if (uflags & CMF_DEFAULTONLY) != 0 {
            return 0; // MAKE_HRESULT(SEVERITY_SUCCESS, 0, 0)
        }

        let obj = this.cast::<ZipCatContextMenu>();
        // SAFETY: `obj` is a valid `ZipCatContextMenu`.
        let obj = unsafe { &mut *obj };
        let rows = build_menu_rows(&obj.selected_paths, obj.is_background);
        if rows.is_empty() {
            return 0;
        }

        // SAFETY: Creating Win32 popup submenu for cascading "ZipCat" menu.
        let submenu = unsafe { CreatePopupMenu() };
        if submenu.is_null() {
            return 0;
        }

        obj.verbs.clear();
        let mut next_id = id_cmd_first;
        let mut sub_pos = 0u32;

        for row in rows {
            match row {
                MenuRow::Separator => {
                    // SAFETY: Zeroed `MENUITEMINFOW` initialized with `cbSize` for separator insertion.
                    let mut sep: MENUITEMINFOW = unsafe { zeroed() };
                    sep.cbSize = size_of::<MENUITEMINFOW>() as u32;
                    sep.fMask = MIIM_FTYPE;
                    sep.fType = MFT_SEPARATOR;
                    // SAFETY: `submenu` is a valid `HMENU`.
                    unsafe {
                        InsertMenuItemW(submenu, sub_pos, 1, &sep);
                    }
                    sub_pos += 1;
                }
                MenuRow::Command { label, verb } => {
                    if next_id > id_cmd_last {
                        break;
                    }
                    let mut text_w = wide_null(&label);
                    // SAFETY: Zeroed `MENUITEMINFOW` initialized with `cbSize` and live `text_w` buffer.
                    let mut item: MENUITEMINFOW = unsafe { zeroed() };
                    item.cbSize = size_of::<MENUITEMINFOW>() as u32;
                    item.fMask = MIIM_ID | MIIM_STRING | MIIM_FTYPE;
                    item.fType = MFT_STRING;
                    item.wID = next_id;
                    item.dwTypeData = text_w.as_mut_ptr();
                    // SAFETY: `submenu` and `item` are valid for the duration of `InsertMenuItemW`.
                    let inserted = unsafe { InsertMenuItemW(submenu, sub_pos, 1, &item) };
                    if inserted != 0 {
                        obj.verbs.push(verb);
                        next_id += 1;
                        sub_pos += 1;
                    }
                }
            }
        }

        let mut root_title = wide_null("ZipCat");
        // SAFETY: Zeroed `MENUITEMINFOW` initialized for top-level cascading "ZipCat" entry.
        let mut root_item: MENUITEMINFOW = unsafe { zeroed() };
        root_item.cbSize = size_of::<MENUITEMINFOW>() as u32;
        root_item.fMask = MIIM_SUBMENU | MIIM_STRING | MIIM_FTYPE;
        root_item.fType = MFT_STRING;
        root_item.hSubMenu = submenu;
        root_item.dwTypeData = root_title.as_mut_ptr();
        if !obj.menu_bitmap.is_null() {
            root_item.fMask |= MIIM_BITMAP;
            root_item.hbmpItem = obj.menu_bitmap;
        }

        // SAFETY: Inserting cascading submenu into Explorer's `hmenu` at `index_menu`.
        unsafe {
            InsertMenuItemW(hmenu, index_menu, 1, &root_item);
        }

        // Return MAKE_HRESULT(SEVERITY_SUCCESS, 0, count_allocated_ids)
        ((next_id - id_cmd_first) + 1) as HRESULT
    }

    unsafe extern "system" fn cm_invoke_command(
        this: *mut c_void,
        pici: *const CMINVOKECOMMANDINFO,
    ) -> HRESULT {
        if pici.is_null() {
            return E_POINTER;
        }
        // SAFETY: `pici` was checked non-null.
        let info = unsafe { &*pici };
        let verb_ptr = info.lpVerb as usize;
        // High-word non-zero means string verb; ZipCat uses integer menu command offsets.
        if (verb_ptr >> 16) != 0 {
            return E_INVALIDARG;
        }

        let obj = this.cast::<ZipCatContextMenu>();
        // SAFETY: `obj` is a valid `ZipCatContextMenu`.
        let obj = unsafe { &*obj };
        let Some(&verb) = obj.verbs.get(verb_ptr) else {
            return E_INVALIDARG;
        };

        if spawn_zipcat_action(verb, &obj.selected_paths) {
            S_OK
        } else {
            E_FAIL
        }
    }

    unsafe extern "system" fn cm_get_command_string(
        _this: *mut c_void,
        _id_cmd: usize,
        _utype: u32,
        _pwreserved: *const u32,
        _psz_name: *mut u8,
        _cch_max: u32,
    ) -> HRESULT {
        E_INVALIDARG
    }

    fn spawn_zipcat_action(verb: ShellVerb, paths: &[PathBuf]) -> bool {
        let Some(dll_path) = dll_module_path() else {
            return false;
        };
        let exe_path = dll_path.with_file_name("zipcat.exe");
        if !exe_path.is_file() {
            return false;
        }

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let list_path = std::env::temp_dir().join(format!(
            "zipcat-shell-{}-{nanos}.lst",
            std::process::id()
        ));

        let mut content = String::new();
        for p in paths {
            content.push_str(&p.to_string_lossy());
            content.push('\n');
        }
        if std::fs::write(&list_path, content.as_bytes()).is_err() {
            return false;
        }

        let spawned = std::process::Command::new(&exe_path)
            .args(["--shell-action", verb.as_cli_arg(), "--listfile"])
            .arg(&list_path)
            .spawn();
        if spawned.is_ok() {
            true
        } else {
            let _ = std::fs::remove_file(&list_path);
            false
        }
    }

    /// Create a crisp 16x16 32-bit premultiplied BGRA `HBITMAP` of the ZipCat badge
    /// for Explorer's context menu icon.
    fn create_brand_menu_bitmap() -> HBITMAP {
        const S: i32 = 16;
        // SAFETY: Zeroed `BITMAPINFO` configured as top-down 32-bit ARGB DIB.
        let mut bmi: BITMAPINFO = unsafe { zeroed() };
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: S,
            biHeight: -S, // top-down
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        };

        let mut bits: *mut c_void = null_mut();
        // SAFETY: Creating a 16x16 memory DIB section; `bits` receives pointer to 16*16*4 bytes.
        let hbmp = unsafe {
            CreateDIBSection(null_mut(), &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0)
        };
        if hbmp.is_null() || bits.is_null() {
            return null_mut();
        }

        // Paint crisp rounded dark-indigo tile + white cat silhouette + emerald eyes + orange nose
        // SAFETY: `bits` points to `16 * 16 * 4` writable bytes allocated by `CreateDIBSection`.
        let out = unsafe { std::slice::from_raw_parts_mut(bits.cast::<u8>(), (S * S * 4) as usize) };
        for row in 0..S {
            for col in 0..S {
                let u = (col as f32 + 0.5) / S as f32;
                let v = (row as f32 + 0.5) / S as f32;

                // Rounded square mask
                let qx = (u - 0.5).abs() - 0.30;
                let qy = (v - 0.5).abs() - 0.30;
                let dist = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt()
                    + qx.max(qy).min(0.0)
                    - 0.18;
                let alpha = (0.5 - dist * S as f32).clamp(0.0, 1.0);

                // Background indigo (#1e2235)
                let (mut r, mut g, mut b) = (0.13_f32, 0.15_f32, 0.24_f32);

                // Cat head + pointed ears
                let hx = (u - 0.5) / 0.31;
                let hy = (v - 0.56) / 0.25;
                let in_head = hx * hx + hy * hy <= 1.0;
                let in_left_ear = (0.22..=0.44).contains(&u)
                    && (0.20..=0.52).contains(&v)
                    && (v - 0.20) >= (u - 0.22) * 1.1;
                let in_right_ear = (0.56..=0.78).contains(&u)
                    && (0.20..=0.52).contains(&v)
                    && (v - 0.20) >= (0.78 - u) * 1.1;

                if in_head || in_left_ear || in_right_ear {
                    r = 0.95;
                    g = 0.96;
                    b = 0.98;
                }

                // Emerald eyes
                let le = (u - 0.38).powi(2) + (v - 0.53).powi(2);
                let re = (u - 0.62).powi(2) + (v - 0.53).powi(2);
                if le <= 0.0065 || re <= 0.0065 {
                    r = 0.31;
                    g = 0.78;
                    b = 0.47;
                }

                // Housecat Orange nose / zipper pull (#f97316)
                if (u - 0.5).abs() <= 0.08 && (0.62..=0.78).contains(&v) {
                    r = 0.98;
                    g = 0.45;
                    b = 0.09;
                }

                // Premultiplied BGRA for Windows GDI menu alpha blending
                let idx = ((row * S + col) * 4) as usize;
                out[idx] = (b * alpha * 255.0).round() as u8;
                out[idx + 1] = (g * alpha * 255.0).round() as u8;
                out[idx + 2] = (r * alpha * 255.0).round() as u8;
                out[idx + 3] = (alpha * 255.0).round() as u8;
            }
        }
        hbmp
    }

    // ------------------------------------------------------------------------
    // Exported COM Entry Points
    // ------------------------------------------------------------------------

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn DllMain(
        hinst_dll: HINSTANCE,
        fdw_reason: u32,
        _lpv_reserved: *mut c_void,
    ) -> BOOL {
        if fdw_reason == DLL_PROCESS_ATTACH {
            DLL_HINSTANCE.store(hinst_dll as isize, Ordering::Relaxed);
        }
        1
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn DllCanUnloadNow() -> HRESULT {
        if DLL_REF_COUNT.load(Ordering::Acquire) == 0 {
            S_OK
        } else {
            S_FALSE
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn DllGetClassObject(
        rclsid: *const GUID,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if ppv.is_null() || rclsid.is_null() || riid.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv` and `rclsid` were checked non-null.
        unsafe {
            *ppv = null_mut();
        }
        // SAFETY: `rclsid` is non-null.
        let clsid = unsafe { &*rclsid };
        if !guid_eq(clsid, &CLSID_ZIPCAT_SHELL) {
            return CLASS_E_CLASSNOTAVAILABLE;
        }

        DLL_REF_COUNT.fetch_add(1, Ordering::Relaxed);
        let factory = Box::into_raw(Box::new(ClassFactory {
            vtbl: &CLASS_FACTORY_VTBL,
            refs: AtomicU32::new(1),
        }));
        // SAFETY: `factory` was just allocated with refcount 1; QueryInterface adds a ref on success.
        unsafe {
            let hr = cf_query_interface(factory, riid, ppv);
            cf_release(factory);
            hr
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn DllRegisterServer() -> HRESULT {
        let Some(dll_path) = dll_module_path() else {
            return SELFREG_E_CLASS;
        };
        let exe_path = dll_path.with_file_name("zipcat.exe");
        match zipcat_sys::register_shell_extension(&dll_path, &exe_path) {
            Ok(()) => S_OK,
            Err(_) => SELFREG_E_CLASS,
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn DllUnregisterServer() -> HRESULT {
        match zipcat_sys::unregister_shell_extension() {
            Ok(()) => S_OK,
            Err(_) => SELFREG_E_CLASS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_archive_context_menu_for_single_archive() {
        let rows = build_menu_rows(&[PathBuf::from(r"C:\Downloads\backup.7z")], false);
        assert!(rows.iter().any(|r| matches!(
            r,
            MenuRow::Command {
                verb: ShellVerb::ExtractHere,
                ..
            }
        )));
        assert!(rows.iter().any(|r| matches!(
            r,
            MenuRow::Command {
                verb: ShellVerb::EncryptDialog,
                ..
            }
        )));
        assert!(rows.iter().any(|r| matches!(
            r,
            MenuRow::Command {
                verb: ShellVerb::TestIntegrity,
                ..
            }
        )));
    }

    #[test]
    fn builds_compression_menu_for_regular_files() {
        let rows = build_menu_rows(
            &[
                PathBuf::from(r"C:\Docs\report.pdf"),
                PathBuf::from(r"C:\Docs\notes.txt"),
            ],
            false,
        );
        assert!(rows.iter().any(|r| matches!(
            r,
            MenuRow::Command {
                verb: ShellVerb::Quick7z,
                ..
            }
        )));
        assert!(rows.iter().any(|r| matches!(
            r,
            MenuRow::Command {
                verb: ShellVerb::CompressEncryptDialog,
                ..
            }
        )));
    }
}
