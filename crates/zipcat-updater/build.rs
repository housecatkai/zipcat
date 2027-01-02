//! Embeds the ZipCat icon and complete PE version metadata in `zipcat-updater.exe`.

fn main() {
    println!("cargo:rerun-if-changed=../../assets/zipcat.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let app_ico = std::path::Path::new("../../assets/zipcat.ico");
    if app_ico.is_file() {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/zipcat.ico")
            .set("ProductName", "ZipCat")
            .set("FileDescription", "ZipCat Package Updater")
            .set("OriginalFilename", "zipcat-updater.exe")
            .set("InternalName", "zipcat-updater")
            .set("CompanyName", "Housecat")
            .set(
                "LegalCopyright",
                "MIT licensed. See LICENSE for copyright notices.",
            );
        res.compile().expect("embedding Windows resources for zipcat-updater");
    }
}
