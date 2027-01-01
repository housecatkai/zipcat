fn main() {
    println!("cargo:rerun-if-changed=../../assets/zipcat.ico");
    #[cfg(windows)]
    {
        let ico_path = std::path::Path::new("../../assets/zipcat.ico");
        if ico_path.is_file() {
            let mut res = winresource::WindowsResource::new();
            res.set_icon("../../assets/zipcat.ico");
            let _ = res.compile();
        }
    }
}
