fn main() {
    println!("cargo:rerun-if-changed=../../assets/zipcat.ico");
    println!("cargo:rerun-if-changed=../../assets/zipcat-archive.ico");
    #[cfg(windows)]
    {
        let app_ico = std::path::Path::new("../../assets/zipcat.ico");
        let arch_ico = std::path::Path::new("../../assets/zipcat-archive.ico");
        if app_ico.is_file() {
            let mut res = winresource::WindowsResource::new();
            // Resource ID "1" (icon index 0): Main ZipCat application icon
            res.set_icon("../../assets/zipcat.ico");
            // Resource ID "2" (icon index 1): Zipped-folder archive filetype icon
            if arch_ico.is_file() {
                res.set_icon_with_id("../../assets/zipcat-archive.ico", "2");
            }
            let _ = res.compile();
        }
    }
}
