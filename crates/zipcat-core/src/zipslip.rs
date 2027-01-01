//! Defense against ZipSlip path-traversal attacks during archive extraction.

use std::path::{Component, Path, PathBuf};

use crate::ZipCatError;

/// Validates and normalizes an archive entry path so it can never escape `dest_root`.
///
/// Rejects:
/// - Parent directory traversal (`..`)
/// - Absolute paths (`/etc/passwd`, `\Windows\System32`)
/// - Windows drive prefixes (`C:\...`) and UNC paths (`\\server\share`)
/// - Null bytes
pub fn sanitize_entry_path(raw: &str) -> Result<PathBuf, ZipCatError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(ZipCatError::UnsafePath(raw.to_owned()));
    }

    // Normalize Windows/POSIX separators before checking components.
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') || normalized.starts_with("//") {
        return Err(ZipCatError::UnsafePath(raw.to_owned()));
    }

    // Reject Windows drive letters like "C:foo" or "C:/foo" even on non-Windows hosts.
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ZipCatError::UnsafePath(raw.to_owned()));
    }

    let mut clean = PathBuf::new();
    for component in Path::new(&normalized).components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ZipCatError::UnsafePath(raw.to_owned()));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(ZipCatError::UnsafePath(raw.to_owned()));
    }

    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_clean_relative_paths() {
        assert_eq!(
            sanitize_entry_path("src/main.rs").unwrap(),
            PathBuf::from("src").join("main.rs")
        );
        assert_eq!(
            sanitize_entry_path("./docs/readme.md").unwrap(),
            PathBuf::from("docs").join("readme.md")
        );
        assert_eq!(
            sanitize_entry_path(r"nested\dir\file.txt").unwrap(),
            PathBuf::from("nested").join("dir").join("file.txt")
        );
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        for bad in [
            "../evil.txt",
            "foo/../../evil.txt",
            r"foo\..\..\evil.txt",
            "/etc/passwd",
            r"\Windows\System32\cmd.exe",
            r"C:\Windows\win.ini",
            r"\\server\share\file.txt",
            "bad\0name.txt",
            "",
        ] {
            assert!(
                sanitize_entry_path(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }
}
