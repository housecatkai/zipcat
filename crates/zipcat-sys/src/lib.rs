//! Thin Windows integration helpers for ZipCat (Zone.Identifier MotW propagation,
//! file associations, and shell helpers).

use std::path::Path;

/// Reads the NTFS `Zone.Identifier` Alternate Data Stream from `source` (if present)
/// and copies it to `target` so Windows preserves Mark-of-the-Web security metadata
/// on extracted files.
#[cfg(windows)]
pub fn propagate_zone_identifier(source: &Path, target: &Path) -> std::io::Result<bool> {
    let mut src_ads = source.as_os_str().to_os_string();
    src_ads.push(":Zone.Identifier");
    let data = match std::fs::read(&src_ads) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };

    let mut dst_ads = target.as_os_str().to_os_string();
    dst_ads.push(":Zone.Identifier");
    std::fs::write(&dst_ads, data)?;
    Ok(true)
}

#[cfg(not(windows))]
pub fn propagate_zone_identifier(_source: &Path, _target: &Path) -> std::io::Result<bool> {
    Ok(false)
}
