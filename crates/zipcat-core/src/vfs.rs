//! Virtual directory hierarchy for folder-by-folder archive navigation (7-Zip style).

use std::collections::BTreeMap;

use crate::{ArchiveEntry, ArchiveSummary};

/// A single item (virtual folder or file) shown in one directory level of an archive.
#[derive(Debug, Clone)]
pub struct VirtualItem {
    /// Immediate display name within the current folder (e.g. `"src"` or `"Cargo.toml"`).
    pub name: String,
    /// Full normalized archive-internal path (no leading or trailing slash).
    pub full_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub packed_size: u64,
    pub method: String,
    pub encrypted: bool,
    pub crc32: Option<u32>,
    /// Number of descendant files inside this virtual folder (0 for files).
    pub child_files: usize,
}

impl VirtualItem {
    pub fn ratio_percent(&self) -> f64 {
        if self.size == 0 {
            if self.is_dir { 0.0 } else { 100.0 }
        } else {
            (self.packed_size as f64 / self.size as f64) * 100.0
        }
    }
}

/// Pre-indexed directory tree over an `ArchiveSummary`.
#[derive(Debug, Clone, Default)]
pub struct ArchiveTree {
    /// Maps normalized parent folder path (`""` for root, `"src"`, `"src/core"`)
    /// to its immediate sorted children.
    children: BTreeMap<String, Vec<VirtualItem>>,
}

impl ArchiveTree {
    pub fn from_summary(summary: &ArchiveSummary) -> Self {
        // Solid archives (like 7z or tar.zst) report packed size at container level
        // rather than per-file; compute an overall ratio so per-item estimates are meaningful.
        let overall_ratio = if summary.total_size > 0 {
            (summary.total_packed as f64 / summary.total_size as f64).clamp(0.0, 2.0)
        } else {
            1.0
        };
        let solid_like = matches!(
            summary.format,
            crate::ArchiveFormat::SevenZip
                | crate::ArchiveFormat::TarGz
                | crate::ArchiveFormat::TarZst
        );

        // First collect all direct file entries and explicit directories.
        // Map: parent_dir -> child_name -> VirtualItem
        let mut levels: BTreeMap<String, BTreeMap<String, VirtualItem>> = BTreeMap::new();

        for entry in &summary.entries {
            let norm = normalize_archive_path(&entry.path);
            if norm.is_empty() {
                continue;
            }

            let est_packed = if solid_like && entry.packed_size == entry.size && entry.size > 0 {
                ((entry.size as f64) * overall_ratio).round() as u64
            } else {
                entry.packed_size
            };

            let parts: Vec<&str> = norm.split('/').collect();

            // Ensure all ancestor directories exist and roll up file stats into them.
            let mut ancestor_path = String::new();
            for &dir_name in &parts[..parts.len().saturating_sub(1)] {
                let parent = ancestor_path.clone();
                if !ancestor_path.is_empty() {
                    ancestor_path.push('/');
                }
                ancestor_path.push_str(dir_name);

                let dir_item = levels
                    .entry(parent)
                    .or_default()
                    .entry(dir_name.to_owned())
                    .or_insert_with(|| VirtualItem {
                        name: dir_name.to_owned(),
                        full_path: ancestor_path.clone(),
                        is_dir: true,
                        size: 0,
                        packed_size: 0,
                        method: entry.method.clone(),
                        encrypted: entry.encrypted,
                        crc32: None,
                        child_files: 0,
                    });
                dir_item.is_dir = true;
                if !entry.is_dir {
                    dir_item.size = dir_item.size.saturating_add(entry.size);
                    dir_item.packed_size = dir_item.packed_size.saturating_add(est_packed);
                    dir_item.child_files += 1;
                }
                dir_item.encrypted |= entry.encrypted;
            }

            // Insert the leaf item itself
            let leaf_name = parts[parts.len() - 1];
            let parent = if parts.len() > 1 {
                parts[..parts.len() - 1].join("/")
            } else {
                String::new()
            };

            let slot = levels.entry(parent).or_default();
            if entry.is_dir {
                slot.entry(leaf_name.to_owned())
                    .or_insert_with(|| VirtualItem {
                        name: leaf_name.to_owned(),
                        full_path: norm.clone(),
                        is_dir: true,
                        size: 0,
                        packed_size: 0,
                        method: entry.method.clone(),
                        encrypted: entry.encrypted,
                        crc32: None,
                        child_files: 0,
                    })
                    .is_dir = true;
                // Ensure an entry in `levels` exists for empty directories too
                levels.entry(norm).or_default();
            } else {
                slot.insert(
                    leaf_name.to_owned(),
                    VirtualItem {
                        name: leaf_name.to_owned(),
                        full_path: norm,
                        is_dir: false,
                        size: entry.size,
                        packed_size: est_packed,
                        method: entry.method.clone(),
                        encrypted: entry.encrypted,
                        crc32: entry.crc32,
                        child_files: 0,
                    },
                );
            }
        }

        let mut children = BTreeMap::new();
        for (parent, map) in levels {
            let mut vec: Vec<VirtualItem> = map.into_values().collect();
            vec.sort_by(|a, b| {
                b.is_dir
                    .cmp(&a.is_dir)
                    .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            });
            children.insert(parent, vec);
        }

        Self { children }
    }

    /// Return the immediate items inside `subpath` (`""` for the archive root).
    pub fn list_dir(&self, subpath: &str) -> &[VirtualItem] {
        let key = normalize_archive_path(subpath);
        self.children.get(&key).map_or(&[], Vec::as_slice)
    }

    /// Check whether `subpath` is a valid directory inside the archive.
    pub fn has_dir(&self, subpath: &str) -> bool {
        let key = normalize_archive_path(subpath);
        key.is_empty() || self.children.contains_key(&key)
    }
}

/// Normalize archive paths by converting backslashes to `/` and trimming leading/trailing `/`.
pub fn normalize_archive_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let trimmed = replaced.trim_matches('/');
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if !seg.is_empty() && seg != "." {
            parts.push(seg);
        }
    }
    parts.join("/")
}

/// Match whether an `ArchiveEntry` falls under any of the requested virtual paths.
pub fn entry_matches_selection(entry: &ArchiveEntry, selected_paths: &[String]) -> bool {
    let norm = normalize_archive_path(&entry.path);
    selected_paths.iter().any(|sel| {
        let s = normalize_archive_path(sel);
        norm == s || norm.starts_with(&format!("{s}/"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ArchiveFormat;

    #[test]
    fn builds_nested_virtual_hierarchy_and_rolls_up_sizes() {
        let summary = ArchiveSummary {
            format: ArchiveFormat::SevenZip,
            entries: vec![
                ArchiveEntry {
                    path: "src/core/engine.rs".into(),
                    is_dir: false,
                    size: 1000,
                    packed_size: 1000,
                    method: "LZMA2".into(),
                    encrypted: true,
                    crc32: Some(0x1234),
                },
                ArchiveEntry {
                    path: "src/main.rs".into(),
                    is_dir: false,
                    size: 500,
                    packed_size: 500,
                    method: "LZMA2".into(),
                    encrypted: true,
                    crc32: Some(0x5678),
                },
                ArchiveEntry {
                    path: "README.md".into(),
                    is_dir: false,
                    size: 500,
                    packed_size: 500,
                    method: "LZMA2".into(),
                    encrypted: true,
                    crc32: Some(0x9ABC),
                },
            ],
            total_size: 2000,
            total_packed: 800,
            encrypted: true,
            headers_encrypted: true,
        };

        let tree = ArchiveTree::from_summary(&summary);
        let root = tree.list_dir("");
        assert_eq!(root.len(), 2);
        assert!(root[0].is_dir);
        assert_eq!(root[0].name, "src");
        assert_eq!(root[0].size, 1500);
        assert_eq!(root[0].packed_size, 600);
        assert_eq!(root[0].child_files, 2);
        assert_eq!(root[1].name, "README.md");

        let src = tree.list_dir("src");
        assert_eq!(src.len(), 2);
        assert_eq!(src[0].name, "core");
        assert!(src[0].is_dir);
        assert_eq!(src[1].name, "main.rs");
    }
}
