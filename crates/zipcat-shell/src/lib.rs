//! Native Windows Explorer COM Shell Extension (`zipcat_shell.dll`) for ZipCat.
//!
//! Implements BOTH:
//! 1. **Modern Windows 11 `IExplorerCommand` + `IEnumExplorerCommand` + `IObjectWithSite`**:
//!    - `{8E4C7A21-5F3B-4D92-A6C1-2B8E9D4F1A74}` — Direct top-level **"Open with ZipCat"** button
//!      on the modern Windows 11 floating right-click menu (zero *"Show more options"* click).
//!    - `{8E4C7A21-5F3B-4D92-A6C1-2B8E9D4F1A75}` — Top-level **"ZipCat ▸"** cascading submenu
//!      on the modern Windows 11 right-click menu exposing context-aware Extract, Compress,
//!      Encrypt (AES-256), and Test Integrity actions.
//! 2. **Classic Win32 `IClassFactory` + `IShellExtInit` + `IContextMenu`**:
//!    - `{8E4C7A21-5F3B-4D92-A6C1-2B8E9D4F1A73}` — Instant (<1 ms) cascading menu for Windows 10
//!      and classic Explorer views, with UTF-8 listfile handoff to `zipcat.exe`.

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
                label: "Open with ZipCat".into(),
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
                label: "Open with ZipCat".into(),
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
    if paths.len() == 1 {
        rows.push(MenuRow::Command {
            label: "Open with ZipCat".into(),
            verb: ShellVerb::Open,
        });
        rows.push(MenuRow::Separator);
    }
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
// Windows COM Implementation (`IClassFactory`, `IExplorerCommand`, `IContextMenu`)
// ============================================================================

#[cfg(windows)]
mod win_com {
    use std::ffi::{OsStr, OsString, c_void};
    use std::mem::{offset_of, size_of, zeroed};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;
    use std::ptr::null_mut;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};

    use windows_sys::Win32::Foundation::{
        BOOL, E_FAIL, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, HINSTANCE,
        S_FALSE, S_OK,
    };
    use windows_sys::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateDIBSection, DIB_RGB_COLORS, DeleteObject,
        HBITMAP,
    };
    use windows_sys::Win32::System::Com::{
        CoTaskMemAlloc, CoTaskMemFree, DVASPECT_CONTENT, FORMATETC, STGMEDIUM, TYMED_HGLOBAL,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        GetModuleFileNameW, GetModuleHandleExW,
    };
    use windows_sys::Win32::System::Ole::{CF_HDROP, ReleaseStgMedium};
    use windows_sys::Win32::UI::Shell::{
        CMINVOKECOMMANDINFO, DragQueryFileW, HDROP, SHGetPathFromIDListW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreatePopupMenu, HMENU, InsertMenuItemW, MENUITEMINFOW, MFT_SEPARATOR, MFT_STRING,
        MIIM_BITMAP, MIIM_FTYPE, MIIM_ID, MIIM_STRING, MIIM_SUBMENU,
    };
    use windows_sys::core::{GUID, HRESULT};

    use super::{
        MenuRow, ShellVerb, build_menu_rows, clean_archive_stem, is_archive_path,
        suggested_archive_stem,
    };

    const CLASS_E_NOAGGREGATION: HRESULT = 0x8004_0110_u32 as i32;
    const CLASS_E_CLASSNOTAVAILABLE: HRESULT = 0x8004_0111_u32 as i32;
    const SELFREG_E_CLASS: HRESULT = 0x8004_0201_u32 as i32;
    const CMF_DEFAULTONLY: u32 = 0x0000_0001;
    const DLL_PROCESS_ATTACH: u32 = 1;

    // `IExplorerCommand` flags & states (`shobjidl_core.h`)
    const ECF_DEFAULT: u32 = 0x000;
    const ECF_HASSUBCOMMANDS: u32 = 0x001;
    const ECF_ISSEPARATOR: u32 = 0x008;
    const ECS_ENABLED: u32 = 0x0;
    const ECS_HIDDEN: u32 = 0x2;
    const SIGDN_FILESYSPATH: u32 = 0x8005_8000;

    // Classic `IContextMenu` CLSID: {8E4C7A21-5F3B-4D92-A6C1-2B8E9D4F1A73}
    pub(crate) const CLSID_ZIPCAT_SHELL: GUID =
        GUID::from_u128(0x8e4c7a21_5f3b_4d92_a6c1_2b8e9d4f1a73);
    // Modern Windows 11 Top-Level "Open with ZipCat" CLSID: {8E4C7A21-5F3B-4D92-A6C1-2B8E9D4F1A74}
    pub(crate) const CLSID_ZIPCAT_OPEN_CMD: GUID =
        GUID::from_u128(0x8e4c7a21_5f3b_4d92_a6c1_2b8e9d4f1a74);
    // Modern Windows 11 Top-Level "ZipCat ▸" Submenu CLSID: {8E4C7A21-5F3B-4D92-A6C1-2B8E9D4F1A75}
    pub(crate) const CLSID_ZIPCAT_MODERN_MENU: GUID =
        GUID::from_u128(0x8e4c7a21_5f3b_4d92_a6c1_2b8e9d4f1a75);

    pub(crate) const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
    pub(crate) const IID_ICLASSFACTORY: GUID =
        GUID::from_u128(0x00000001_0000_0000_c000_000000000046);
    const IID_ICONTEXTMENU: GUID = GUID::from_u128(0x000214e4_0000_0000_c000_000000000046);
    const IID_ISHELLEXTINIT: GUID = GUID::from_u128(0x000214e8_0000_0000_c000_000000000046);

    pub(crate) const IID_IEXPLORERCOMMAND: GUID =
        GUID::from_u128(0xa08ce4d0_fa25_44ab_b57c_c7b1c323e0b9);
    pub(crate) const IID_IENUMEXPLORERCOMMAND: GUID =
        GUID::from_u128(0xa88826f8_186f_4987_aade_ea0cef8fbfe8);
    const IID_IOBJECTWITHSITE: GUID = GUID::from_u128(0xfc4801a3_2ba9_11cf_a229_00aa003d7352);
    const IID_ISERVICEPROVIDER: GUID = GUID::from_u128(0x6d5140c1_7436_11ce_8034_00aa006009fa);
    const SID_STOPLEVELBROWSER: GUID = GUID::from_u128(0x4c96be40_915c_11cf_99d3_00aa004ae837);
    const IID_ISHELLBROWSER: GUID = GUID::from_u128(0x000214e2_0000_0000_c000_000000000046);
    const IID_IFOLDERVIEW: GUID = GUID::from_u128(0xcde725b0_ccc9_4519_917e_325d72fab4ce);
    const IID_ISHELLITEM: GUID = GUID::from_u128(0x43826d1e_e718_42ee_bc55_a1e261c37bfe);

    static DLL_REF_COUNT: AtomicU32 = AtomicU32::new(0);
    static DLL_HINSTANCE: AtomicIsize = AtomicIsize::new(0);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum FactoryTarget {
        ClassicContextMenu,
        ModernOpenWithZipCat,
        ModernZipCatSubmenu,
    }

    fn guid_eq(a: &GUID, b: &GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    fn wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn alloc_co_task_wide(s: &str) -> *mut u16 {
        let wide = wide_null(s);
        let byte_len = wide.len() * size_of::<u16>();
        // SAFETY: Allocating `byte_len` bytes from the COM task allocator as required by `IExplorerCommand`.
        let ptr = unsafe { CoTaskMemAlloc(byte_len).cast::<u16>() };
        if !ptr.is_null() {
            // SAFETY: `ptr` points to `wide.len()` newly allocated `u16` elements.
            unsafe {
                std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            }
        }
        ptr
    }

    fn dll_module_path() -> Option<PathBuf> {
        let mut hmod: HINSTANCE = null_mut();
        // Resolve `zipcat_shell.dll`'s own `HMODULE` directly from this function's code address so
        // `GetModuleFileNameW` always returns `zipcat_shell.dll` (never `dllhost.exe` or `explorer.exe`).
        // SAFETY: Passing a code pointer inside `zipcat_shell` with `UNCHANGED_REFCOUNT`.
        let ok = unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                (dll_module_path as *const ()).cast::<u16>(),
                &mut hmod,
            )
        };
        let hinst = if ok != 0 && !hmod.is_null() {
            hmod
        } else {
            let cached = DLL_HINSTANCE.load(Ordering::Relaxed) as HINSTANCE;
            if cached.is_null() {
                return None;
            }
            cached
        };

        let mut buf = vec![0u16; 1024];
        // SAFETY: `hinst` is a non-null module handle and `buf` is a writable UTF-16 buffer.
        let len = unsafe { GetModuleFileNameW(hinst, buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 || len >= buf.len() {
            return None;
        }
        Some(PathBuf::from(OsString::from_wide(&buf[..len])))
    }

    fn resolve_sibling_zipcat_exe() -> Option<PathBuf> {
        if let Some(dll_p) = dll_module_path() {
            let exe = dll_p.with_file_name("zipcat.exe");
            if exe.is_file() {
                return Some(exe);
            }
        }
        zipcat_sys::verified_msi_install_dir()
            .map(|d| d.join("zipcat.exe"))
            .filter(|p| p.is_file())
    }

    // ------------------------------------------------------------------------
    // Minimal COM Interface Vtables (`IUnknown`, `IDataObject`, `IShellItemArray`, `IShellItem`, `IServiceProvider`, `IShellBrowser`, `IFolderView`)
    // ------------------------------------------------------------------------
    #[repr(C)]
    struct RawUnknownVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    struct RawUnknown {
        vtbl: *const RawUnknownVtbl,
    }

    #[repr(C)]
    struct IDataObjectVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_data:
            unsafe extern "system" fn(*mut c_void, *const FORMATETC, *mut STGMEDIUM) -> HRESULT,
    }

    #[repr(C)]
    struct RawDataObject {
        vtbl: *const IDataObjectVtbl,
    }

    #[repr(C)]
    struct RawShellItemArrayVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        bind_to_handler: *const c_void,
        get_property_store: *const c_void,
        get_property_description_list: *const c_void,
        get_attributes: *const c_void,
        get_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
        get_item_at: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct RawShellItemArray {
        vtbl: *const RawShellItemArrayVtbl,
    }

    #[repr(C)]
    struct RawShellItemVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        bind_to_handler: *const c_void,
        get_parent: *const c_void,
        get_display_name: unsafe extern "system" fn(*mut c_void, u32, *mut *mut u16) -> HRESULT,
    }

    #[repr(C)]
    struct RawShellItem {
        vtbl: *const RawShellItemVtbl,
    }

    #[repr(C)]
    struct RawServiceProviderVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        query_service: unsafe extern "system" fn(
            *mut c_void,
            *const GUID,
            *const GUID,
            *mut *mut c_void,
        ) -> HRESULT,
    }

    #[repr(C)]
    struct RawServiceProvider {
        vtbl: *const RawServiceProviderVtbl,
    }

    #[repr(C)]
    struct RawShellBrowserVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_window: *const c_void,
        context_sensitive_help: *const c_void,
        insert_menus_sb: *const c_void,
        set_menu_sb: *const c_void,
        remove_menus_sb: *const c_void,
        set_status_text_sb: *const c_void,
        enable_modeless_sb: *const c_void,
        translate_accelerator_sb: *const c_void,
        browse_object: *const c_void,
        get_view_state_stream: *const c_void,
        get_control_window: *const c_void,
        send_control_msg: *const c_void,
        query_active_shell_view:
            unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct RawShellBrowser {
        vtbl: *const RawShellBrowserVtbl,
    }

    #[repr(C)]
    struct RawFolderViewVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_current_view_mode: *const c_void,
        set_current_view_mode: *const c_void,
        get_folder:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct RawFolderView {
        vtbl: *const RawFolderViewVtbl,
    }

    fn path_from_shell_item(psi: *mut c_void) -> Option<PathBuf> {
        if psi.is_null() {
            return None;
        }
        let item = psi.cast::<RawShellItem>();
        let mut psz: *mut u16 = null_mut();
        // SAFETY: Calling `IShellItem::GetDisplayName(SIGDN_FILESYSPATH)` on Explorer-provided pointer.
        let hr = unsafe { ((*(*item).vtbl).get_display_name)(psi, SIGDN_FILESYSPATH, &mut psz) };
        if hr != S_OK || psz.is_null() {
            return None;
        }
        // SAFETY: `psz` is a NUL-terminated UTF-16 string allocated via `CoTaskMemAlloc`.
        let out = unsafe {
            let mut len = 0usize;
            while *psz.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(psz, len);
            let pb = PathBuf::from(OsString::from_wide(slice));
            CoTaskMemFree(psz.cast());
            pb
        };
        (!out.as_os_str().is_empty()).then_some(out)
    }

    fn extract_paths_from_shell_item_array(psi_array: *mut c_void) -> Vec<PathBuf> {
        if psi_array.is_null() {
            return Vec::new();
        }
        let arr = psi_array.cast::<RawShellItemArray>();
        let mut count = 0u32;
        // SAFETY: Calling `IShellItemArray::GetCount`.
        let hr = unsafe { ((*(*arr).vtbl).get_count)(psi_array, &mut count) };
        if hr != S_OK || count == 0 {
            return Vec::new();
        }
        let mut paths = Vec::with_capacity(count.min(4096) as usize);
        for idx in 0..count.min(4096) {
            let mut item: *mut c_void = null_mut();
            // SAFETY: Calling `IShellItemArray::GetItemAt(idx)`.
            let ihr = unsafe { ((*(*arr).vtbl).get_item_at)(psi_array, idx, &mut item) };
            if ihr == S_OK && !item.is_null() {
                if let Some(p) = path_from_shell_item(item) {
                    paths.push(p);
                }
                // SAFETY: Releasing `IShellItem` returned by `GetItemAt`.
                unsafe {
                    let unk = item.cast::<RawUnknown>();
                    ((*(*unk).vtbl).release)(item);
                }
            }
        }
        paths
    }

    fn extract_folder_from_site(site: *mut c_void) -> Option<PathBuf> {
        if site.is_null() {
            return None;
        }
        // SAFETY: Navigating COM `IUnknown` -> `IServiceProvider` -> `IFolderView` -> `IShellItem`,
        // balancing every successful `QueryInterface` / `QueryService` / `GetFolder` with `Release`.
        unsafe {
            let unk = site.cast::<RawUnknown>();
            let mut sp_ptr: *mut c_void = null_mut();
            if ((*(*unk).vtbl).query_interface)(site, &IID_ISERVICEPROVIDER, &mut sp_ptr) != S_OK
                || sp_ptr.is_null()
            {
                return None;
            }
            let sp = sp_ptr.cast::<RawServiceProvider>();

            let mut fv_ptr: *mut c_void = null_mut();
            if ((*(*sp).vtbl).query_service)(sp_ptr, &IID_IFOLDERVIEW, &IID_IFOLDERVIEW, &mut fv_ptr)
                != S_OK
                || fv_ptr.is_null()
            {
                let mut sb_ptr: *mut c_void = null_mut();
                if ((*(*sp).vtbl).query_service)(
                    sp_ptr,
                    &SID_STOPLEVELBROWSER,
                    &IID_ISHELLBROWSER,
                    &mut sb_ptr,
                ) == S_OK
                    && !sb_ptr.is_null()
                {
                    let sb = sb_ptr.cast::<RawShellBrowser>();
                    let mut sv_ptr: *mut c_void = null_mut();
                    if ((*(*sb).vtbl).query_active_shell_view)(sb_ptr, &mut sv_ptr) == S_OK
                        && !sv_ptr.is_null()
                    {
                        let sv_unk = sv_ptr.cast::<RawUnknown>();
                        let _ = ((*(*sv_unk).vtbl).query_interface)(
                            sv_ptr,
                            &IID_IFOLDERVIEW,
                            &mut fv_ptr,
                        );
                        ((*(*sv_unk).vtbl).release)(sv_ptr);
                    }
                    let sb_unk = sb_ptr.cast::<RawUnknown>();
                    ((*(*sb_unk).vtbl).release)(sb_ptr);
                }
            }
            let sp_unk = sp_ptr.cast::<RawUnknown>();
            ((*(*sp_unk).vtbl).release)(sp_ptr);

            if fv_ptr.is_null() {
                return None;
            }
            let fv = fv_ptr.cast::<RawFolderView>();
            let mut item_ptr: *mut c_void = null_mut();
            let hr = ((*(*fv).vtbl).get_folder)(fv_ptr, &IID_ISHELLITEM, &mut item_ptr);
            let fv_unk = fv_ptr.cast::<RawUnknown>();
            ((*(*fv_unk).vtbl).release)(fv_ptr);

            if hr != S_OK || item_ptr.is_null() {
                return None;
            }
            let path = path_from_shell_item(item_ptr);
            let item_unk = item_ptr.cast::<RawUnknown>();
            ((*(*item_unk).vtbl).release)(item_ptr);
            path
        }
    }

    // ------------------------------------------------------------------------
    // IClassFactory Vtable & Object
    // ------------------------------------------------------------------------
    #[repr(C)]
    struct IClassFactoryVtbl {
        query_interface:
            unsafe extern "system" fn(*mut ClassFactory, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut ClassFactory) -> u32,
        release: unsafe extern "system" fn(*mut ClassFactory) -> u32,
        create_instance: unsafe extern "system" fn(
            *mut ClassFactory,
            *mut c_void,
            *const GUID,
            *mut *mut c_void,
        ) -> HRESULT,
        lock_server: unsafe extern "system" fn(*mut ClassFactory, BOOL) -> HRESULT,
    }

    #[repr(C)]
    struct ClassFactory {
        vtbl: *const IClassFactoryVtbl,
        refs: AtomicU32,
        target: FactoryTarget,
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
        this: *mut ClassFactory,
        punk_outer: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if ppv.is_null() || this.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv` is non-null.
        unsafe {
            *ppv = null_mut();
        }
        if !punk_outer.is_null() {
            return CLASS_E_NOAGGREGATION;
        }
        // SAFETY: `this` is a valid `ClassFactory`.
        let target = unsafe { (*this).target };
        match target {
            FactoryTarget::ClassicContextMenu => {
                let obj = ZipCatContextMenu::new_boxed();
                // SAFETY: `obj` was allocated with refcount 1; QueryInterface increments on match.
                unsafe {
                    let hr = cm_query_interface(obj, riid, ppv);
                    cm_release(obj);
                    hr
                }
            }
            FactoryTarget::ModernOpenWithZipCat => {
                let obj = ModernExplorerCommand::new_boxed(ModernCmdKind::TopLevelOpenWith, None);
                // SAFETY: `obj` was allocated with refcount 1.
                unsafe {
                    let hr = ec_query_interface(obj, riid, ppv);
                    ec_release(obj);
                    hr
                }
            }
            FactoryTarget::ModernZipCatSubmenu => {
                let obj = ModernExplorerCommand::new_boxed(ModernCmdKind::TopLevelSubmenuRoot, None);
                // SAFETY: `obj` was allocated with refcount 1.
                unsafe {
                    let hr = ec_query_interface(obj, riid, ppv);
                    ec_release(obj);
                    hr
                }
            }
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
    // Modern Windows 11 `IExplorerCommand` + `IObjectWithSite` + `IEnumExplorerCommand`
    // ------------------------------------------------------------------------
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ModernCmdKind {
        /// Direct top-level `"Open with ZipCat"` button on the modern Windows 11 context menu.
        TopLevelOpenWith,
        /// Top-level `"ZipCat ▸"` cascading flyout root (`ECF_HASSUBCOMMANDS`).
        TopLevelSubmenuRoot,
        /// Child subcommand inside `"ZipCat ▸"`.
        SubExtractHere,
        SubExtractSubfolder,
        SubExtractDialog,
        SubArchiveSeparator,
        SubEncryptArchive,
        SubTestIntegrity,
        SubQuick7z,
        SubQuickZip,
        SubCompressDialog,
        SubCompressEncrypt,
    }

    const ALL_SUBCOMMANDS: [ModernCmdKind; 10] = [
        ModernCmdKind::SubExtractHere,
        ModernCmdKind::SubExtractSubfolder,
        ModernCmdKind::SubExtractDialog,
        ModernCmdKind::SubArchiveSeparator,
        ModernCmdKind::SubEncryptArchive,
        ModernCmdKind::SubTestIntegrity,
        ModernCmdKind::SubQuick7z,
        ModernCmdKind::SubQuickZip,
        ModernCmdKind::SubCompressDialog,
        ModernCmdKind::SubCompressEncrypt,
    ];

    #[repr(C)]
    struct IExplorerCommandVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_title:
            unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut u16) -> HRESULT,
        get_icon:
            unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut u16) -> HRESULT,
        get_tool_tip:
            unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut u16) -> HRESULT,
        get_canonical_name: unsafe extern "system" fn(*mut c_void, *mut GUID) -> HRESULT,
        get_state:
            unsafe extern "system" fn(*mut c_void, *mut c_void, BOOL, *mut u32) -> HRESULT,
        invoke: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> HRESULT,
        get_flags: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
        enum_sub_commands:
            unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IObjectWithSiteVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        set_site: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        get_site:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct ModernExplorerCommand {
        ec_vtbl: *const IExplorerCommandVtbl,
        ows_vtbl: *const IObjectWithSiteVtbl,
        refs: AtomicU32,
        kind: ModernCmdKind,
        site_ptr: AtomicIsize,
        bg_folder_fallback: Mutex<Option<PathBuf>>,
    }

    impl Drop for ModernExplorerCommand {
        fn drop(&mut self) {
            let prev_site = self.site_ptr.swap(0, Ordering::AcqRel);
            if prev_site != 0 {
                let raw = prev_site as *mut c_void;
                // SAFETY: Releasing `IUnknown` site pointer previously `AddRef`'d in `SetSite`.
                unsafe {
                    let unk = raw.cast::<RawUnknown>();
                    ((*(*unk).vtbl).release)(raw);
                }
            }
        }
    }

    static EXPLORER_COMMAND_VTBL: IExplorerCommandVtbl = IExplorerCommandVtbl {
        query_interface: ec_query_interface,
        add_ref: ec_add_ref,
        release: ec_release,
        get_title: ec_get_title,
        get_icon: ec_get_icon,
        get_tool_tip: ec_get_tool_tip,
        get_canonical_name: ec_get_canonical_name,
        get_state: ec_get_state,
        invoke: ec_invoke,
        get_flags: ec_get_flags,
        enum_sub_commands: ec_enum_sub_commands,
    };

    static OBJECT_WITH_SITE_VTBL: IObjectWithSiteVtbl = IObjectWithSiteVtbl {
        query_interface: ows_query_interface,
        add_ref: ows_add_ref,
        release: ows_release,
        set_site: ows_set_site,
        get_site: ows_get_site,
    };

    impl ModernExplorerCommand {
        fn new_boxed(kind: ModernCmdKind, bg_fallback: Option<PathBuf>) -> *mut c_void {
            DLL_REF_COUNT.fetch_add(1, Ordering::Relaxed);
            let boxed = Box::new(Self {
                ec_vtbl: &EXPLORER_COMMAND_VTBL,
                ows_vtbl: &OBJECT_WITH_SITE_VTBL,
                refs: AtomicU32::new(1),
                kind,
                site_ptr: AtomicIsize::new(0),
                bg_folder_fallback: Mutex::new(bg_fallback),
            });
            Box::into_raw(boxed).cast()
        }

        fn resolve_selection(&self, psi_array: *mut c_void) -> (Vec<PathBuf>, bool) {
            let direct = extract_paths_from_shell_item_array(psi_array);
            if !direct.is_empty() {
                return (direct, false);
            }
            let site_raw = self.site_ptr.load(Ordering::Acquire) as *mut c_void;
            if let Some(folder) = extract_folder_from_site(site_raw) {
                if let Ok(mut guard) = self.bg_folder_fallback.lock() {
                    *guard = Some(folder.clone());
                }
                return (vec![folder], true);
            }
            if let Ok(guard) = self.bg_folder_fallback.lock()
                && let Some(ref folder) = *guard
            {
                return (vec![folder.clone()], true);
            }
            (Vec::new(), true)
        }
    }

    #[inline]
    unsafe fn from_ows_this(this: *mut c_void) -> *mut ModernExplorerCommand {
        // SAFETY: `this` points to `ows_vtbl` inside `ModernExplorerCommand`.
        unsafe {
            this.cast::<u8>()
                .sub(offset_of!(ModernExplorerCommand, ows_vtbl))
                .cast::<ModernExplorerCommand>()
        }
    }

    unsafe extern "system" fn ec_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if ppv.is_null() || riid.is_null() {
            return E_POINTER;
        }
        let obj = this.cast::<ModernExplorerCommand>();
        // SAFETY: `riid` is non-null.
        let iid = unsafe { &*riid };
        if guid_eq(iid, &IID_IUNKNOWN) || guid_eq(iid, &IID_IEXPLORERCOMMAND) {
            // SAFETY: `obj` points to `ec_vtbl` at offset 0.
            unsafe {
                *ppv = obj.cast();
                ec_add_ref(this);
            }
            S_OK
        } else if guid_eq(iid, &IID_IOBJECTWITHSITE) {
            // SAFETY: `ows_vtbl` is a valid secondary vtable field on `ModernExplorerCommand`.
            unsafe {
                *ppv = (&raw mut (*obj).ows_vtbl).cast();
                ec_add_ref(this);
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

    unsafe extern "system" fn ec_add_ref(this: *mut c_void) -> u32 {
        let obj = this.cast::<ModernExplorerCommand>();
        // SAFETY: `obj` is a valid `ModernExplorerCommand`.
        unsafe { (*obj).refs.fetch_add(1, Ordering::Relaxed) + 1 }
    }

    unsafe extern "system" fn ec_release(this: *mut c_void) -> u32 {
        let obj = this.cast::<ModernExplorerCommand>();
        // SAFETY: `obj` is a valid `ModernExplorerCommand`.
        let prev = unsafe { (*obj).refs.fetch_sub(1, Ordering::AcqRel) };
        if prev == 1 {
            // SAFETY: Last reference released; drop instance and decrement module count.
            unsafe {
                drop(Box::from_raw(obj));
            }
            DLL_REF_COUNT.fetch_sub(1, Ordering::AcqRel);
            0
        } else {
            prev - 1
        }
    }

    unsafe extern "system" fn ows_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        // SAFETY: `this` is an `IObjectWithSite` pointer on `ModernExplorerCommand`.
        let base = unsafe { from_ows_this(this) };
        // SAFETY: Delegating to primary `IExplorerCommand::QueryInterface`.
        unsafe { ec_query_interface(base.cast(), riid, ppv) }
    }

    unsafe extern "system" fn ows_add_ref(this: *mut c_void) -> u32 {
        // SAFETY: `this` is an `IObjectWithSite` pointer on `ModernExplorerCommand`.
        let base = unsafe { from_ows_this(this) };
        // SAFETY: Delegating to primary `AddRef`.
        unsafe { ec_add_ref(base.cast()) }
    }

    unsafe extern "system" fn ows_release(this: *mut c_void) -> u32 {
        // SAFETY: `this` is an `IObjectWithSite` pointer on `ModernExplorerCommand`.
        let base = unsafe { from_ows_this(this) };
        // SAFETY: Delegating to primary `Release`.
        unsafe { ec_release(base.cast()) }
    }

    unsafe extern "system" fn ows_set_site(this: *mut c_void, punk_site: *mut c_void) -> HRESULT {
        // SAFETY: Recovering `ModernExplorerCommand` from `IObjectWithSite`.
        let obj = unsafe { &*from_ows_this(this) };
        if !punk_site.is_null() {
            // SAFETY: `AddRef`ing incoming `IUnknown` site pointer.
            unsafe {
                let unk = punk_site.cast::<RawUnknown>();
                ((*(*unk).vtbl).add_ref)(punk_site);
            }
            if let Some(folder) = extract_folder_from_site(punk_site)
                && let Ok(mut guard) = obj.bg_folder_fallback.lock()
            {
                *guard = Some(folder);
            }
        }
        let prev = obj.site_ptr.swap(punk_site as isize, Ordering::AcqRel);
        if prev != 0 {
            let raw = prev as *mut c_void;
            // SAFETY: Releasing previous `IUnknown` site pointer.
            unsafe {
                let unk = raw.cast::<RawUnknown>();
                ((*(*unk).vtbl).release)(raw);
            }
        }
        S_OK
    }

    unsafe extern "system" fn ows_get_site(
        this: *mut c_void,
        riid: *const GUID,
        ppv_site: *mut *mut c_void,
    ) -> HRESULT {
        if ppv_site.is_null() || riid.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv_site` is non-null.
        unsafe {
            *ppv_site = null_mut();
        }
        // SAFETY: Recovering `ModernExplorerCommand` from `IObjectWithSite`.
        let obj = unsafe { &*from_ows_this(this) };
        let cur = obj.site_ptr.load(Ordering::Acquire) as *mut c_void;
        if cur.is_null() {
            return E_FAIL;
        }
        // SAFETY: Delegating `QueryInterface` to stored `IUnknown` site pointer.
        unsafe {
            let unk = cur.cast::<RawUnknown>();
            ((*(*unk).vtbl).query_interface)(cur, riid, ppv_site)
        }
    }

    unsafe extern "system" fn ec_get_title(
        this: *mut c_void,
        psi_array: *mut c_void,
        ppsz_name: *mut *mut u16,
    ) -> HRESULT {
        if ppsz_name.is_null() {
            return E_POINTER;
        }
        // SAFETY: `this` is a valid `ModernExplorerCommand`.
        let obj = unsafe { &*(this.cast::<ModernExplorerCommand>()) };
        if obj.kind == ModernCmdKind::SubArchiveSeparator {
            // SAFETY: `ppsz_name` is non-null.
            unsafe {
                *ppsz_name = null_mut();
            }
            return S_FALSE;
        }

        let (paths, is_bg) = obj.resolve_selection(psi_array);
        let title = match obj.kind {
            ModernCmdKind::TopLevelOpenWith => "Open with ZipCat".to_owned(),
            ModernCmdKind::TopLevelSubmenuRoot => "ZipCat".to_owned(),
            ModernCmdKind::SubExtractHere => {
                if paths.len() > 1 {
                    "Extract Each Archive Here".to_owned()
                } else {
                    "Extract Here".to_owned()
                }
            }
            ModernCmdKind::SubExtractSubfolder => {
                let stem = paths
                    .first()
                    .map(|p| clean_archive_stem(p))
                    .unwrap_or_else(|| "archive".into());
                format!("Extract to \"{stem}\\\"")
            }
            ModernCmdKind::SubExtractDialog => "Extract Archive…".to_owned(),
            ModernCmdKind::SubArchiveSeparator => String::new(),
            ModernCmdKind::SubEncryptArchive => "Encrypt Archive (AES-256)…".to_owned(),
            ModernCmdKind::SubTestIntegrity => "Test Archive Integrity".to_owned(),
            ModernCmdKind::SubQuick7z => {
                let stem = if paths.is_empty() {
                    "archive".into()
                } else {
                    suggested_archive_stem(&paths)
                };
                format!("Add to \"{stem}.7z\"")
            }
            ModernCmdKind::SubQuickZip => {
                let stem = if paths.is_empty() {
                    "archive".into()
                } else {
                    suggested_archive_stem(&paths)
                };
                format!("Add to \"{stem}.zip\"")
            }
            ModernCmdKind::SubCompressDialog => {
                if is_bg {
                    "New Archive Here…".to_owned()
                } else {
                    "Add to Archive…".to_owned()
                }
            }
            ModernCmdKind::SubCompressEncrypt => "Compress & Encrypt (AES-256)…".to_owned(),
        };

        let allocated = alloc_co_task_wide(&title);
        // SAFETY: `ppsz_name` is non-null.
        unsafe {
            *ppsz_name = allocated;
        }
        if allocated.is_null() {
            E_OUTOFMEMORY
        } else {
            S_OK
        }
    }

    unsafe extern "system" fn ec_get_icon(
        this: *mut c_void,
        _psi_array: *mut c_void,
        ppsz_icon: *mut *mut u16,
    ) -> HRESULT {
        if ppsz_icon.is_null() {
            return E_POINTER;
        }
        // SAFETY: `this` is a valid `ModernExplorerCommand`.
        let obj = unsafe { &*(this.cast::<ModernExplorerCommand>()) };
        if !matches!(
            obj.kind,
            ModernCmdKind::TopLevelOpenWith | ModernCmdKind::TopLevelSubmenuRoot
        ) {
            // SAFETY: Submenu items use clean text alignment without redundant repeated icons.
            unsafe {
                *ppsz_icon = null_mut();
            }
            return E_NOTIMPL;
        }

        // Return the embedded numeric icon resource (`-101`) directly from `zipcat_shell.dll`
        // (matching Microsoft's recommended `IExplorerCommand::GetIcon` `<dll_path>,-101` format
        // with zero disk probes on File Explorer's UI thread), falling back to sibling `zipcat.exe,0`.
        let icon_spec = if let Some(dll_p) = dll_module_path() {
            format!("{},-101", dll_p.display())
        } else if let Some(exe) = resolve_sibling_zipcat_exe() {
            format!("{},0", exe.display())
        } else {
            // SAFETY: `ppsz_icon` is non-null.
            unsafe {
                *ppsz_icon = null_mut();
            }
            return E_NOTIMPL;
        };

        let allocated = alloc_co_task_wide(&icon_spec);
        // SAFETY: `ppsz_icon` is non-null.
        unsafe {
            *ppsz_icon = allocated;
        }
        if allocated.is_null() {
            E_OUTOFMEMORY
        } else {
            S_OK
        }
    }

    unsafe extern "system" fn ec_get_tool_tip(
        _this: *mut c_void,
        _psi_array: *mut c_void,
        ppsz_infotip: *mut *mut u16,
    ) -> HRESULT {
        if !ppsz_infotip.is_null() {
            // SAFETY: `ppsz_infotip` is non-null.
            unsafe {
                *ppsz_infotip = null_mut();
            }
        }
        E_NOTIMPL
    }

    unsafe extern "system" fn ec_get_canonical_name(
        this: *mut c_void,
        pguid_cmd: *mut GUID,
    ) -> HRESULT {
        if pguid_cmd.is_null() {
            return E_POINTER;
        }
        // SAFETY: `this` is a valid `ModernExplorerCommand`.
        let obj = unsafe { &*(this.cast::<ModernExplorerCommand>()) };
        let g = match obj.kind {
            ModernCmdKind::TopLevelOpenWith => CLSID_ZIPCAT_OPEN_CMD,
            ModernCmdKind::TopLevelSubmenuRoot => CLSID_ZIPCAT_MODERN_MENU,
            other => GUID::from_u128(0x8e4c7a21_5f3b_4d92_a6c1_2b8e9d4f1b00 + other as u128),
        };
        // SAFETY: `pguid_cmd` is non-null.
        unsafe {
            *pguid_cmd = g;
        }
        S_OK
    }

    unsafe extern "system" fn ec_get_state(
        this: *mut c_void,
        psi_array: *mut c_void,
        _f_ok_to_be_slow: BOOL,
        p_cmd_state: *mut u32,
    ) -> HRESULT {
        if p_cmd_state.is_null() {
            return E_POINTER;
        }
        // SAFETY: `this` is a valid `ModernExplorerCommand`.
        let obj = unsafe { &*(this.cast::<ModernExplorerCommand>()) };

        if matches!(
            obj.kind,
            ModernCmdKind::TopLevelOpenWith | ModernCmdKind::TopLevelSubmenuRoot
        ) {
            let _ = obj.resolve_selection(psi_array);
            // SAFETY: `p_cmd_state` is non-null.
            unsafe {
                *p_cmd_state = ECS_ENABLED;
            }
            return S_OK;
        }

        let (paths, is_bg) = obj.resolve_selection(psi_array);
        if paths.is_empty() {
            // SAFETY: `p_cmd_state` is non-null.
            unsafe {
                *p_cmd_state = ECS_HIDDEN;
            }
            return S_OK;
        }

        let all_archives = !is_bg && paths.iter().all(|p| !p.is_dir() && is_archive_path(p));
        let single_archive = all_archives && paths.len() == 1;

        let visible = match obj.kind {
            ModernCmdKind::TopLevelOpenWith | ModernCmdKind::TopLevelSubmenuRoot => true,
            ModernCmdKind::SubExtractHere | ModernCmdKind::SubTestIntegrity => all_archives,
            ModernCmdKind::SubExtractSubfolder
            | ModernCmdKind::SubExtractDialog
            | ModernCmdKind::SubEncryptArchive => single_archive,
            ModernCmdKind::SubArchiveSeparator => all_archives && paths.len() > 1,
            ModernCmdKind::SubQuick7z
            | ModernCmdKind::SubQuickZip
            | ModernCmdKind::SubCompressEncrypt => !is_bg && !single_archive,
            ModernCmdKind::SubCompressDialog => is_bg || !single_archive,
        };

        // SAFETY: `p_cmd_state` is non-null.
        unsafe {
            *p_cmd_state = if visible { ECS_ENABLED } else { ECS_HIDDEN };
        }
        S_OK
    }

    unsafe extern "system" fn ec_invoke(
        this: *mut c_void,
        psi_array: *mut c_void,
        _pbc: *mut c_void,
    ) -> HRESULT {
        // SAFETY: `this` is a valid `ModernExplorerCommand`.
        let obj = unsafe { &*(this.cast::<ModernExplorerCommand>()) };
        let (paths, _) = obj.resolve_selection(psi_array);
        if paths.is_empty() {
            return E_FAIL;
        }

        let verb = match obj.kind {
            ModernCmdKind::TopLevelOpenWith => ShellVerb::Open,
            ModernCmdKind::SubExtractHere => ShellVerb::ExtractHere,
            ModernCmdKind::SubExtractSubfolder => ShellVerb::ExtractSubfolder,
            ModernCmdKind::SubExtractDialog => ShellVerb::ExtractDialog,
            ModernCmdKind::SubEncryptArchive => ShellVerb::EncryptDialog,
            ModernCmdKind::SubTestIntegrity => ShellVerb::TestIntegrity,
            ModernCmdKind::SubQuick7z => ShellVerb::Quick7z,
            ModernCmdKind::SubQuickZip => ShellVerb::QuickZip,
            ModernCmdKind::SubCompressDialog => ShellVerb::CompressDialog,
            ModernCmdKind::SubCompressEncrypt => ShellVerb::CompressEncryptDialog,
            ModernCmdKind::TopLevelSubmenuRoot | ModernCmdKind::SubArchiveSeparator => {
                return E_NOTIMPL;
            }
        };

        if spawn_zipcat_action(verb, &paths) {
            S_OK
        } else {
            E_FAIL
        }
    }

    unsafe extern "system" fn ec_get_flags(this: *mut c_void, p_flags: *mut u32) -> HRESULT {
        if p_flags.is_null() {
            return E_POINTER;
        }
        // SAFETY: `this` is a valid `ModernExplorerCommand`.
        let obj = unsafe { &*(this.cast::<ModernExplorerCommand>()) };
        let flags = match obj.kind {
            ModernCmdKind::TopLevelSubmenuRoot => ECF_HASSUBCOMMANDS,
            ModernCmdKind::SubArchiveSeparator => ECF_ISSEPARATOR,
            _ => ECF_DEFAULT,
        };
        // SAFETY: `p_flags` is non-null.
        unsafe {
            *p_flags = flags;
        }
        S_OK
    }

    unsafe extern "system" fn ec_enum_sub_commands(
        this: *mut c_void,
        pp_enum: *mut *mut c_void,
    ) -> HRESULT {
        if pp_enum.is_null() {
            return E_POINTER;
        }
        // SAFETY: `this` is a valid `ModernExplorerCommand`.
        let obj = unsafe { &*(this.cast::<ModernExplorerCommand>()) };
        if obj.kind != ModernCmdKind::TopLevelSubmenuRoot {
            // SAFETY: `pp_enum` is non-null.
            unsafe {
                *pp_enum = null_mut();
            }
            return E_NOTIMPL;
        }
        let bg_fallback = obj
            .bg_folder_fallback
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let enumerator = ExplorerCommandEnumerator::new_boxed(bg_fallback);
        // SAFETY: `pp_enum` receives a freshly allocated `IEnumExplorerCommand` with refcount 1.
        unsafe {
            *pp_enum = enumerator;
        }
        S_OK
    }

    // ------------------------------------------------------------------------
    // `IEnumExplorerCommand` Implementation
    // ------------------------------------------------------------------------
    #[repr(C)]
    struct IEnumExplorerCommandVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        next: unsafe extern "system" fn(
            *mut c_void,
            u32,
            *mut *mut c_void,
            *mut u32,
        ) -> HRESULT,
        skip: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
        reset: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        clone: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct ExplorerCommandEnumerator {
        vtbl: *const IEnumExplorerCommandVtbl,
        refs: AtomicU32,
        cursor: AtomicU32,
        bg_fallback: Option<PathBuf>,
    }

    static ENUM_EXPLORER_COMMAND_VTBL: IEnumExplorerCommandVtbl = IEnumExplorerCommandVtbl {
        query_interface: eec_query_interface,
        add_ref: eec_add_ref,
        release: eec_release,
        next: eec_next,
        skip: eec_skip,
        reset: eec_reset,
        clone: eec_clone,
    };

    impl ExplorerCommandEnumerator {
        fn new_boxed(bg_fallback: Option<PathBuf>) -> *mut c_void {
            DLL_REF_COUNT.fetch_add(1, Ordering::Relaxed);
            let boxed = Box::new(Self {
                vtbl: &ENUM_EXPLORER_COMMAND_VTBL,
                refs: AtomicU32::new(1),
                cursor: AtomicU32::new(0),
                bg_fallback,
            });
            Box::into_raw(boxed).cast()
        }
    }

    unsafe extern "system" fn eec_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if ppv.is_null() || riid.is_null() {
            return E_POINTER;
        }
        // SAFETY: `riid` is non-null.
        let iid = unsafe { &*riid };
        if guid_eq(iid, &IID_IUNKNOWN) || guid_eq(iid, &IID_IENUMEXPLORERCOMMAND) {
            // SAFETY: `this` is a valid `ExplorerCommandEnumerator`.
            unsafe {
                *ppv = this;
                eec_add_ref(this);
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

    unsafe extern "system" fn eec_add_ref(this: *mut c_void) -> u32 {
        let obj = this.cast::<ExplorerCommandEnumerator>();
        // SAFETY: `obj` is a valid `ExplorerCommandEnumerator`.
        unsafe { (*obj).refs.fetch_add(1, Ordering::Relaxed) + 1 }
    }

    unsafe extern "system" fn eec_release(this: *mut c_void) -> u32 {
        let obj = this.cast::<ExplorerCommandEnumerator>();
        // SAFETY: `obj` is a valid `ExplorerCommandEnumerator`.
        let prev = unsafe { (*obj).refs.fetch_sub(1, Ordering::AcqRel) };
        if prev == 1 {
            // SAFETY: Reclaiming heap allocation on final release.
            unsafe {
                drop(Box::from_raw(obj));
            }
            DLL_REF_COUNT.fetch_sub(1, Ordering::AcqRel);
            0
        } else {
            prev - 1
        }
    }

    unsafe extern "system" fn eec_next(
        this: *mut c_void,
        celt: u32,
        p_ui_command: *mut *mut c_void,
        pcelt_fetched: *mut u32,
    ) -> HRESULT {
        if p_ui_command.is_null() {
            return E_POINTER;
        }
        if celt > 1 && pcelt_fetched.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `this` is a valid `ExplorerCommandEnumerator`.
        let obj = unsafe { &*(this.cast::<ExplorerCommandEnumerator>()) };
        let mut fetched = 0u32;
        while fetched < celt {
            let idx = obj.cursor.load(Ordering::Acquire) as usize;
            if idx >= ALL_SUBCOMMANDS.len() {
                break;
            }
            obj.cursor.store((idx + 1) as u32, Ordering::Release);
            let child =
                ModernExplorerCommand::new_boxed(ALL_SUBCOMMANDS[idx], obj.bg_fallback.clone());
            // SAFETY: Writing `fetched`th output pointer inside caller-allocated array of length `celt`.
            unsafe {
                *p_ui_command.add(fetched as usize) = child;
            }
            fetched += 1;
        }
        if !pcelt_fetched.is_null() {
            // SAFETY: `pcelt_fetched` was checked non-null.
            unsafe {
                *pcelt_fetched = fetched;
            }
        }
        if fetched == celt {
            S_OK
        } else {
            S_FALSE
        }
    }

    unsafe extern "system" fn eec_skip(this: *mut c_void, celt: u32) -> HRESULT {
        // SAFETY: `this` is a valid `ExplorerCommandEnumerator`.
        let obj = unsafe { &*(this.cast::<ExplorerCommandEnumerator>()) };
        let cur = obj.cursor.load(Ordering::Acquire);
        let next = cur.saturating_add(celt);
        let max = ALL_SUBCOMMANDS.len() as u32;
        obj.cursor.store(next.min(max), Ordering::Release);
        if next <= max {
            S_OK
        } else {
            S_FALSE
        }
    }

    unsafe extern "system" fn eec_reset(this: *mut c_void) -> HRESULT {
        // SAFETY: `this` is a valid `ExplorerCommandEnumerator`.
        let obj = unsafe { &*(this.cast::<ExplorerCommandEnumerator>()) };
        obj.cursor.store(0, Ordering::Release);
        S_OK
    }

    unsafe extern "system" fn eec_clone(
        this: *mut c_void,
        ppenum: *mut *mut c_void,
    ) -> HRESULT {
        if ppenum.is_null() {
            return E_POINTER;
        }
        // SAFETY: `this` is a valid `ExplorerCommandEnumerator`.
        let obj = unsafe { &*(this.cast::<ExplorerCommandEnumerator>()) };
        let cloned = ExplorerCommandEnumerator::new_boxed(obj.bg_fallback.clone());
        // SAFETY: `cloned` is a freshly allocated `ExplorerCommandEnumerator`.
        unsafe {
            (*(cloned.cast::<ExplorerCommandEnumerator>()))
                .cursor
                .store(obj.cursor.load(Ordering::Acquire), Ordering::Release);
            *ppenum = cloned;
        }
        S_OK
    }

    // ------------------------------------------------------------------------
    // Classic `ZipCatContextMenu` (`IContextMenu` + `IShellExtInit`)
    // ------------------------------------------------------------------------
    #[repr(C)]
    struct IContextMenuVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        query_context_menu:
            unsafe extern "system" fn(*mut c_void, HMENU, u32, u32, u32, u32) -> HRESULT,
        invoke_command:
            unsafe extern "system" fn(*mut c_void, *const CMINVOKECOMMANDINFO) -> HRESULT,
        get_command_string: unsafe extern "system" fn(
            *mut c_void,
            usize,
            u32,
            *const u32,
            *mut u8,
            u32,
        ) -> HRESULT,
    }

    #[repr(C)]
    struct IShellExtInitVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        initialize: unsafe extern "system" fn(
            *mut c_void,
            *const c_void,
            *mut c_void,
            isize,
        ) -> HRESULT,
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
                        let needed =
                            unsafe { DragQueryFileW(hdrop, idx, null_mut(), 0) } as usize;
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
        let Some(exe_path) = resolve_sibling_zipcat_exe() else {
            return false;
        };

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
    /// for classic Explorer context menu icons.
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
        let out =
            unsafe { std::slice::from_raw_parts_mut(bits.cast::<u8>(), (S * S * 4) as usize) };
        for row in 0..S {
            for col in 0..S {
                let u = (col as f32 + 0.5) / S as f32;
                let v = (row as f32 + 0.5) / S as f32;

                let qx = (u - 0.5).abs() - 0.30;
                let qy = (v - 0.5).abs() - 0.30;
                let dist = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt()
                    + qx.max(qy).min(0.0)
                    - 0.18;
                let alpha = (0.5 - dist * S as f32).clamp(0.0, 1.0);

                let (mut r, mut g, mut b) = (0.13_f32, 0.15_f32, 0.24_f32);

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

                let le = (u - 0.38).powi(2) + (v - 0.53).powi(2);
                let re = (u - 0.62).powi(2) + (v - 0.53).powi(2);
                if le <= 0.0065 || re <= 0.0065 {
                    r = 0.31;
                    g = 0.78;
                    b = 0.47;
                }

                if (u - 0.5).abs() <= 0.08 && (0.62..=0.78).contains(&v) {
                    r = 0.98;
                    g = 0.45;
                    b = 0.09;
                }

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
        let target = if guid_eq(clsid, &CLSID_ZIPCAT_SHELL) {
            FactoryTarget::ClassicContextMenu
        } else if guid_eq(clsid, &CLSID_ZIPCAT_OPEN_CMD) {
            FactoryTarget::ModernOpenWithZipCat
        } else if guid_eq(clsid, &CLSID_ZIPCAT_MODERN_MENU) {
            FactoryTarget::ModernZipCatSubmenu
        } else {
            return CLASS_E_CLASSNOTAVAILABLE;
        };

        DLL_REF_COUNT.fetch_add(1, Ordering::Relaxed);
        let factory = Box::into_raw(Box::new(ClassFactory {
            vtbl: &CLASS_FACTORY_VTBL,
            refs: AtomicU32::new(1),
            target,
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

    #[cfg(test)]
    pub(crate) mod com_tests {
        use super::*;

        fn read_and_free_co_wide(ptr: *mut u16) -> String {
            assert!(!ptr.is_null());
            // SAFETY: `ptr` was allocated via `CoTaskMemAlloc` with NUL terminator.
            unsafe {
                let mut len = 0usize;
                while *ptr.add(len) != 0 {
                    len += 1;
                }
                let s = OsString::from_wide(std::slice::from_raw_parts(ptr, len))
                    .to_string_lossy()
                    .into_owned();
                CoTaskMemFree(ptr.cast());
                s
            }
        }

        #[test]
        fn win11_explorer_commands_instantiate_and_enumerate_subcommands() {
            // SAFETY: Testing our in-proc COM `DllGetClassObject`, `IClassFactory`, `IExplorerCommand`,
            // and `IEnumExplorerCommand` implementations end-to-end with balanced `Release` calls.
            unsafe {
                // 1. Test `CLSID_ZIPCAT_OPEN_CMD` ("Open with ZipCat" top-level button)
                let mut cf_open: *mut c_void = null_mut();
                assert_eq!(
                    DllGetClassObject(&CLSID_ZIPCAT_OPEN_CMD, &IID_ICLASSFACTORY, &mut cf_open),
                    S_OK
                );
                let cf = cf_open.cast::<ClassFactory>();
                let mut cmd_open: *mut c_void = null_mut();
                assert_eq!(
                    ((*(*cf).vtbl).create_instance)(
                        cf,
                        null_mut(),
                        &IID_IEXPLORERCOMMAND,
                        &mut cmd_open
                    ),
                    S_OK
                );
                ((*(*cf).vtbl).release)(cf);

                let ec = cmd_open.cast::<ModernExplorerCommand>();
                let mut title_ptr: *mut u16 = null_mut();
                assert_eq!(
                    ((*(*ec).ec_vtbl).get_title)(cmd_open, null_mut(), &mut title_ptr),
                    S_OK
                );
                assert_eq!(read_and_free_co_wide(title_ptr), "Open with ZipCat");

                let mut icon_ptr: *mut u16 = null_mut();
                assert_eq!(
                    ((*(*ec).ec_vtbl).get_icon)(cmd_open, null_mut(), &mut icon_ptr),
                    S_OK
                );
                let open_icon = read_and_free_co_wide(icon_ptr);
                assert!(
                    open_icon.ends_with(",-101"),
                    "Expected Win11 command icon resource `<module>,-101`, got {open_icon}"
                );

                let mut flags = 99u32;
                assert_eq!(((*(*ec).ec_vtbl).get_flags)(cmd_open, &mut flags), S_OK);
                assert_eq!(flags, ECF_DEFAULT);

                let mut state = 99u32;
                assert_eq!(
                    ((*(*ec).ec_vtbl).get_state)(cmd_open, null_mut(), 0, &mut state),
                    S_OK
                );
                assert_eq!(state, ECS_ENABLED);
                ((*(*ec).ec_vtbl).release)(cmd_open);

                // 2. Test `CLSID_ZIPCAT_MODERN_MENU` ("ZipCat ▸" cascading flyout + `IEnumExplorerCommand`)
                let mut cf_menu: *mut c_void = null_mut();
                assert_eq!(
                    DllGetClassObject(&CLSID_ZIPCAT_MODERN_MENU, &IID_ICLASSFACTORY, &mut cf_menu),
                    S_OK
                );
                let cf2 = cf_menu.cast::<ClassFactory>();
                let mut cmd_menu: *mut c_void = null_mut();
                assert_eq!(
                    ((*(*cf2).vtbl).create_instance)(
                        cf2,
                        null_mut(),
                        &IID_IEXPLORERCOMMAND,
                        &mut cmd_menu
                    ),
                    S_OK
                );
                ((*(*cf2).vtbl).release)(cf2);

                let ec_menu = cmd_menu.cast::<ModernExplorerCommand>();
                let mut root_title: *mut u16 = null_mut();
                assert_eq!(
                    ((*(*ec_menu).ec_vtbl).get_title)(cmd_menu, null_mut(), &mut root_title),
                    S_OK
                );
                assert_eq!(read_and_free_co_wide(root_title), "ZipCat");

                let mut root_icon_ptr: *mut u16 = null_mut();
                assert_eq!(
                    ((*(*ec_menu).ec_vtbl).get_icon)(cmd_menu, null_mut(), &mut root_icon_ptr),
                    S_OK
                );
                let root_icon = read_and_free_co_wide(root_icon_ptr);
                assert!(
                    root_icon.ends_with(",-101"),
                    "Expected Win11 root submenu icon resource `<module>,-101`, got {root_icon}"
                );

                let mut root_flags = 0u32;
                assert_eq!(
                    ((*(*ec_menu).ec_vtbl).get_flags)(cmd_menu, &mut root_flags),
                    S_OK
                );
                assert_eq!(root_flags, ECF_HASSUBCOMMANDS);

                let mut enum_ptr: *mut c_void = null_mut();
                assert_eq!(
                    ((*(*ec_menu).ec_vtbl).enum_sub_commands)(cmd_menu, &mut enum_ptr),
                    S_OK
                );
                assert!(!enum_ptr.is_null());

                let enumerator = enum_ptr.cast::<ExplorerCommandEnumerator>();
                let mut count = 0usize;
                loop {
                    let mut sub_cmd: *mut c_void = null_mut();
                    let mut fetched = 0u32;
                    let hr = ((*(*enumerator).vtbl).next)(enum_ptr, 1, &mut sub_cmd, &mut fetched);
                    if hr != S_OK || fetched == 0 {
                        break;
                    }
                    count += 1;
                    let sub_ec = sub_cmd.cast::<ModernExplorerCommand>();
                    ((*(*sub_ec).ec_vtbl).release)(sub_cmd);
                }
                assert_eq!(count, ALL_SUBCOMMANDS.len());

                ((*(*enumerator).vtbl).release)(enum_ptr);
                ((*(*ec_menu).ec_vtbl).release)(cmd_menu);
            }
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
                verb: ShellVerb::Open,
                ..
            }
        )));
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
