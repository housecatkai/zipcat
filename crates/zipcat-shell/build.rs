fn main() {
    println!("cargo:rerun-if-changed=../../assets/zipcat.ico");
    #[cfg(windows)]
    {
        let app_ico = std::path::Path::new("../../assets/zipcat.ico");
        if app_ico.is_file() {
            let mut res = winresource::WindowsResource::new();
            // Resource ID 1 (default) and explicit ID 101 for Windows 11 `IExplorerCommand::GetIcon` (`zipcat_shell.dll,-101`)
            res.set_icon("../../assets/zipcat.ico");
            res.set_icon_with_id("../../assets/zipcat.ico", "101");
            let _ = res.compile();
        }
    }
}
