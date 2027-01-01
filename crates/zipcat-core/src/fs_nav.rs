//! Local filesystem navigation, drive discovery, formatting, and file previews.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{ArchiveFormat, ZipCatError};

/// An item inside a local filesystem directory (7-Zip File Explorer view).
#[derive(Debug, Clone)]
pub struct LocalItem {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    /// Populated when this local file is a recognized archive ZipCat can browse inside.
    pub archive_format: Option<ArchiveFormat>,
    pub size: u64,
    pub modified: String,
    pub readonly: bool,
}

/// Standard user quick-access folders for the sidebar.
#[derive(Debug, Clone)]
pub struct PinnedFolder {
    pub label: &'static str,
    pub kind: PinnedKind,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedKind {
    Downloads,
    Documents,
    Desktop,
    Home,
}

/// Discover mounted drive roots (`C:\`, `D:\`, etc. on Windows; `/` on Unix)
/// instantaneously via the kernel logical-drive bitmask without blocking I/O probes.
pub fn list_drives() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let mask = zipcat_sys::logical_drive_bits();
        let mut drives = Vec::new();
        for bit in 0..26u32 {
            if (mask & (1u32 << bit)) != 0 {
                let letter = (b'A' + bit as u8) as char;
                drives.push(PathBuf::from(format!("{letter}:\\")));
            }
        }
        if drives.is_empty() {
            drives.push(PathBuf::from("C:\\"));
        }
        drives
    }
    #[cfg(not(windows))]
    {
        vec![PathBuf::from("/")]
    }
}

/// Resolve standard user folders (`Downloads`, `Documents`, `Desktop`, `Home`).
pub fn user_pinned_folders() -> Vec<PinnedFolder> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);

    let Some(home) = home else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (label, kind, sub) in [
        ("Downloads", PinnedKind::Downloads, Some("Downloads")),
        ("Documents", PinnedKind::Documents, Some("Documents")),
        ("Desktop", PinnedKind::Desktop, Some("Desktop")),
        ("Home", PinnedKind::Home, None),
    ] {
        let candidate = match sub {
            Some(s) => home.join(s),
            None => home.clone(),
        };
        if candidate.is_dir() {
            out.push(PinnedFolder {
                label,
                kind,
                path: candidate,
            });
        }
    }
    out
}

/// Return a sensible initial directory when ZipCat opens as a File Explorer.
pub fn default_start_dir() -> PathBuf {
    for pinned in user_pinned_folders() {
        if pinned.kind == PinnedKind::Downloads || pinned.kind == PinnedKind::Home {
            return pinned.path;
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("C:\\"))
}

/// List the contents of a local directory, sorted folders-first then alphabetically.
pub fn list_local_dir(dir: &Path) -> Result<Vec<LocalItem>, ZipCatError> {
    let mut items = Vec::new();
    for entry in fs::read_dir(dir)? {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let is_dir = meta.is_dir();
        let size = if is_dir { 0 } else { meta.len() };
        let archive_format = if is_dir {
            None
        } else {
            ArchiveFormat::from_path(&path)
        };
        let modified = meta
            .modified()
            .ok()
            .map(format_system_time)
            .unwrap_or_else(|| "—".to_owned());
        let readonly = meta.permissions().readonly();

        items.push(LocalItem {
            name,
            path,
            is_dir,
            archive_format,
            size,
            modified,
            readonly,
        });
    }

    items.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    Ok(items)
}

/// Format byte counts using binary IEC units (`0 B`, `12.4 KiB`, `148.6 MiB`, `2.14 GiB`).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.1} MiB", b / MIB)
    } else if b < TIB {
        format!("{:.2} GiB", b / GIB)
    } else {
        format!("{:.2} TiB", b / TIB)
    }
}

/// Convert a `SystemTime` into `YYYY-MM-DD HH:MM` UTC without external date crates.
pub fn format_system_time(time: SystemTime) -> String {
    let Ok(dur) = time.duration_since(UNIX_EPOCH) else {
        return "—".to_owned();
    };
    let secs = dur.as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;

    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}")
}

/// Format raw bytes into either a readable UTF-8 text snippet or a hex + ASCII dump.
pub fn format_preview_bytes(sample: &[u8], total_size: u64) -> String {
    if sample.is_empty() {
        return "[Empty file · 0 B]".to_owned();
    }

    // Check if the buffer looks like printable UTF-8 text (no NUL bytes).
    if !sample.contains(&0) {
        if let Ok(text) = std::str::from_utf8(sample) {
            return truncate_text_lines(text, 40);
        }
        // Handle partial multi-byte UTF-8 sequence at the end of a truncated sample
        for trim in 1..=3 {
            if sample.len() > trim
                && let Ok(text) = std::str::from_utf8(&sample[..sample.len() - trim])
            {
                let mut out = truncate_text_lines(text, 40);
                if total_size as usize > sample.len() {
                    out.push_str("\n…");
                }
                return out;
            }
        }
    }

    // Binary hex + ASCII preview
    let mut out = format!("[Binary · {}]\n", format_bytes(total_size));
    let shown = sample.len().min(256);
    for (row_idx, chunk) in sample[..shown].chunks(16).enumerate() {
        use std::fmt::Write as _;
        let offset = row_idx * 16;
        let _ = write!(&mut out, "{offset:08X}  ");
        for i in 0..16 {
            if let Some(b) = chunk.get(i) {
                let _ = write!(&mut out, "{b:02X} ");
            } else {
                out.push_str("   ");
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push(' ');
        for &b in chunk {
            let ch = if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            };
            out.push(ch);
        }
        out.push('\n');
    }
    out.trim_end().to_owned()
}

fn truncate_text_lines(text: &str, max_lines: usize) -> String {
    let mut lines = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if i >= max_lines {
            lines.push("…");
            break;
        }
        lines.push(line);
    }
    lines.join("\n")
}

/// Read a read-only preview of a local file on disk (up to `max_bytes`).
pub fn read_local_preview(path: &Path, max_bytes: usize) -> Result<String, ZipCatError> {
    let meta = fs::metadata(path)?;
    if meta.is_dir() {
        let count = fs::read_dir(path).map(|rd| rd.count()).unwrap_or(0);
        return Ok(format!("Folder · {count} items"));
    }
    if let Some(fmt) = ArchiveFormat::from_path(path) {
        return Ok(format!(
            "{} archive · {}\nDouble-click to browse inside this archive.",
            fmt.display_name(),
            format_bytes(meta.len())
        ));
    }
    let mut file = File::open(path)?;
    let cap = max_bytes.min(meta.len() as usize);
    let mut buf = vec![0u8; cap];
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    Ok(format_preview_bytes(&buf, meta.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bytes_and_previews() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(format_bytes(10 * 1024 * 1024), "10.0 MiB");

        let txt = format_preview_bytes(b"fn main() {}\n", 13);
        assert_eq!(txt, "fn main() {}");

        let bin = format_preview_bytes(&[0x37, 0x7A, 0x00, 0xAF], 1024);
        assert!(bin.starts_with("[Binary · 1.0 KiB]"));
        assert!(bin.contains("37 7A 00 AF"));
    }
}
