//! High-level archive listing, extraction, creation, previewing, modification, and verification.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;

use crate::crypto::{EncryptOptions, Passphrase};
use crate::fs_nav::format_preview_bytes;
use crate::jobs::ProgressTracker;
use crate::vfs::{entry_matches_selection, normalize_archive_path};
use crate::zipslip::sanitize_entry_path;
use crate::{
    ArchiveEntry, ArchiveFormat, ArchiveSummary, CompressionLevel, OverwriteMode, ZipCatError,
};

/// Options controlling archive creation.
#[derive(Clone)]
pub struct CreateOptions {
    pub format: ArchiveFormat,
    pub level: CompressionLevel,
    pub threads: usize,
    pub encryption: EncryptOptions,
    /// Optional volume split size in bytes (creates `<archive>.001`, `.002`, …).
    pub split_volume_bytes: Option<u64>,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            format: ArchiveFormat::SevenZip,
            level: CompressionLevel::Normal,
            threads: num_threads(),
            encryption: EncryptOptions::default(),
            split_volume_bytes: None,
        }
    }
}

/// Options controlling archive extraction.
#[derive(Clone)]
pub struct ExtractOptions {
    pub overwrite: OverwriteMode,
    pub preserve_motw: bool,
    /// When `Some`, extract only entries matching these normalized virtual paths/prefixes.
    pub selected_paths: Option<Vec<String>>,
    /// Optional virtual directory prefix (e.g. `"docs/sub"`) to strip from extracted entry
    /// paths so dragging `docs/sub/file.txt` from inside `docs/sub` extracts `file.txt` at root.
    pub strip_prefix: Option<String>,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            overwrite: OverwriteMode::Overwrite,
            preserve_motw: true,
            selected_paths: None,
            strip_prefix: None,
        }
    }
}

/// Resolve an archive entry path after optionally stripping a leading virtual directory prefix,
/// preserving full ZipSlip traversal sanitization.
fn resolve_stripped_rel_path(
    raw_entry_name: &str,
    strip_prefix: Option<&str>,
) -> Result<Option<PathBuf>, ZipCatError> {
    let norm = normalize_archive_path(raw_entry_name);
    let effective = if let Some(pref) = strip_prefix.map(normalize_archive_path)
        && !pref.is_empty()
    {
        if norm == pref {
            return Ok(None);
        }
        let pref_slash = format!("{pref}/");
        norm.strip_prefix(&pref_slash).unwrap_or(&norm)
    } else {
        norm.as_str()
    };
    if effective.is_empty() {
        return Ok(None);
    }
    Ok(Some(sanitize_entry_path(effective)?))
}

/// Collect relative `(path, is_dir, size)` descriptors for outbound drag-and-drop from an
/// open archive, stripping `current_subpath` so dragged items land directly at the drop root.
pub fn collect_drag_descriptors(
    summary: &ArchiveSummary,
    selected_paths: &[String],
    current_subpath: &str,
) -> Vec<(String, bool, u64)> {
    let pref = normalize_archive_path(current_subpath);
    let pref_slash = if pref.is_empty() {
        String::new()
    } else {
        format!("{pref}/")
    };
    let mut out = Vec::new();
    for entry in &summary.entries {
        if !entry_matches_selection(entry, selected_paths) {
            continue;
        }
        let norm = normalize_archive_path(&entry.path);
        let rel = if !pref_slash.is_empty() {
            if norm == pref {
                continue;
            }
            norm.strip_prefix(&pref_slash).unwrap_or(&norm)
        } else {
            norm.as_str()
        };
        if rel.is_empty() {
            continue;
        }
        out.push((rel.to_owned(), entry.is_dir, entry.size));
    }
    out
}

/// Returns the default logical CPU thread count for parallel codecs.
pub fn num_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}

/// Resolve a `.001` multi-volume archive into a reassembled temp file when needed,
/// returning `(effective_path, optional_temp_cleanup_path)`.
struct ResolvedArchive {
    path: PathBuf,
    temp_joined: Option<PathBuf>,
}

impl Drop for ResolvedArchive {
    fn drop(&mut self) {
        if let Some(tmp) = &self.temp_joined {
            let _ = fs::remove_file(tmp);
        }
    }
}

fn resolve_split_archive(archive_path: &Path) -> Result<ResolvedArchive, ZipCatError> {
    let name = archive_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if let Some((base_name, ext)) = name.rsplit_once('.')
        && ext == "001"
        && let Some(parent) = archive_path.parent()
    {
        let joined = std::env::temp_dir().join(format!(
            "zipcat-join-{}-{base_name}",
            std::process::id()
        ));
        let mut out = BufWriter::new(File::create(&joined)?);
        let mut idx = 1u32;
        loop {
            let part = parent.join(format!("{base_name}.{idx:03}"));
            if !part.is_file() {
                break;
            }
            let mut reader = BufReader::new(File::open(&part)?);
            io::copy(&mut reader, &mut out)?;
            idx += 1;
        }
        out.flush()?;
        return Ok(ResolvedArchive {
            path: joined.clone(),
            temp_joined: Some(joined),
        });
    }

    Ok(ResolvedArchive {
        path: archive_path.to_path_buf(),
        temp_joined: None,
    })
}

/// List entries and summary metadata of an archive without extracting to disk.
pub fn list_archive(
    archive_path: &Path,
    passphrase: Option<&Passphrase>,
) -> Result<ArchiveSummary, ZipCatError> {
    let format = ArchiveFormat::from_path(archive_path)
        .ok_or_else(|| ZipCatError::UnsupportedFormat(archive_path.display().to_string()))?;
    let resolved = resolve_split_archive(archive_path)?;

    match format {
        ArchiveFormat::Zip => list_zip(&resolved.path),
        ArchiveFormat::SevenZip => list_7z(&resolved.path, passphrase),
        ArchiveFormat::Tar | ArchiveFormat::TarGz | ArchiveFormat::TarZst => {
            list_tar(&resolved.path, format)
        }
    }
}

/// Extract an entire archive into `dest_dir` with default options.
pub fn extract_archive(
    archive_path: &Path,
    dest_dir: &Path,
    passphrase: Option<&Passphrase>,
) -> Result<usize, ZipCatError> {
    extract_archive_with_options(
        archive_path,
        dest_dir,
        passphrase,
        &ExtractOptions::default(),
        None,
    )
}

/// Extract all or selected entries from an archive with progress and conflict handling.
pub fn extract_archive_with_options(
    archive_path: &Path,
    dest_dir: &Path,
    passphrase: Option<&Passphrase>,
    options: &ExtractOptions,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let format = ArchiveFormat::from_path(archive_path)
        .ok_or_else(|| ZipCatError::UnsupportedFormat(archive_path.display().to_string()))?;
    let resolved = resolve_split_archive(archive_path)?;

    fs::create_dir_all(dest_dir)?;

    match format {
        ArchiveFormat::Zip => {
            extract_zip(&resolved.path, archive_path, dest_dir, passphrase, options, progress)
        }
        ArchiveFormat::SevenZip => {
            extract_7z(&resolved.path, archive_path, dest_dir, passphrase, options, progress)
        }
        ArchiveFormat::Tar | ArchiveFormat::TarGz | ArchiveFormat::TarZst => {
            extract_tar(&resolved.path, archive_path, dest_dir, format, options, progress)
        }
    }
}

/// Create an archive from one or more input files or directories.
pub fn create_archive(
    archive_path: &Path,
    inputs: &[PathBuf],
    options: &CreateOptions,
) -> Result<usize, ZipCatError> {
    create_archive_with_progress(archive_path, inputs, options, None)
}

/// Create an archive with live byte/item progress, cancellation, and optional volume splitting.
pub fn create_archive_with_progress(
    archive_path: &Path,
    inputs: &[PathBuf],
    options: &CreateOptions,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    if let Some(tracker) = progress {
        tracker.set_phase("Scanning files…");
    }
    let files = collect_inputs(inputs)?;
    if let Some(tracker) = progress {
        let total_bytes: u64 = files
            .iter()
            .filter(|(p, _)| p.is_file())
            .filter_map(|(p, _)| fs::metadata(p).ok().map(|m| m.len()))
            .sum();
        let total_files = files.iter().filter(|(p, _)| p.is_file()).count() as u64;
        tracker.set_totals(total_files, total_bytes);
        tracker.set_phase("Compressing…");
    }

    if let Some(parent) = archive_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let result = match options.format {
        ArchiveFormat::Zip => create_zip(archive_path, &files, options, progress),
        ArchiveFormat::SevenZip => create_7z(archive_path, &files, options, progress),
        ArchiveFormat::Tar | ArchiveFormat::TarGz | ArchiveFormat::TarZst => {
            create_tar(archive_path, &files, options, progress)
        }
    };

    if matches!(result, Err(ZipCatError::Cancelled)) {
        let _ = fs::remove_file(archive_path);
        return result;
    }

    let count = result?;

    if let Some(part_size) = options.split_volume_bytes.filter(|&s| s > 0) {
        split_into_volumes(archive_path, part_size)?;
    }

    Ok(count)
}

fn split_into_volumes(archive_path: &Path, part_size: u64) -> Result<(), ZipCatError> {
    let total = fs::metadata(archive_path)?.len();
    if total <= part_size {
        return Ok(());
    }
    let file_name = archive_path
        .file_name()
        .ok_or_else(|| ZipCatError::Codec("invalid archive filename".into()))?
        .to_string_lossy()
        .into_owned();
    let parent = archive_path.parent().unwrap_or_else(|| Path::new("."));
    let mut reader = BufReader::with_capacity(256 * 1024, File::open(archive_path)?);
    let mut part_idx = 1u32;
    let mut buf = vec![0u8; 128 * 1024];

    loop {
        let part_path = parent.join(format!("{file_name}.{part_idx:03}"));
        let mut written = 0u64;
        let mut out: Option<BufWriter<File>> = None;

        while written < part_size {
            let to_read = ((part_size - written) as usize).min(buf.len());
            let n = reader.read(&mut buf[..to_read])?;
            if n == 0 {
                break;
            }
            let writer = match &mut out {
                Some(w) => w,
                None => out.insert(BufWriter::new(File::create(&part_path)?)),
            };
            writer.write_all(&buf[..n])?;
            written += n as u64;
        }

        if let Some(mut w) = out {
            w.flush()?;
            part_idx += 1;
        } else {
            break;
        }
    }

    drop(reader);
    fs::remove_file(archive_path)?;
    Ok(())
}

/// Test archive integrity by decoding all streams in memory without writing to disk.
pub fn test_archive(
    archive_path: &Path,
    passphrase: Option<&Passphrase>,
) -> Result<usize, ZipCatError> {
    test_archive_with_progress(archive_path, passphrase, None)
}

/// Test archive integrity with progress reporting and cancellation.
pub fn test_archive_with_progress(
    archive_path: &Path,
    passphrase: Option<&Passphrase>,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let format = ArchiveFormat::from_path(archive_path)
        .ok_or_else(|| ZipCatError::UnsupportedFormat(archive_path.display().to_string()))?;
    let resolved = resolve_split_archive(archive_path)?;

    match format {
        ArchiveFormat::Zip => test_zip(&resolved.path, passphrase, progress),
        ArchiveFormat::SevenZip => test_7z(&resolved.path, passphrase, progress),
        ArchiveFormat::Tar | ArchiveFormat::TarGz | ArchiveFormat::TarZst => {
            test_tar(&resolved.path, format, progress)
        }
    }
}

/// Stream up to `max_bytes` from a single archive entry in memory for instant Quick Preview.
pub fn read_entry_preview(
    archive_path: &Path,
    entry_path: &str,
    passphrase: Option<&Passphrase>,
    max_bytes: usize,
) -> Result<String, ZipCatError> {
    let format = ArchiveFormat::from_path(archive_path)
        .ok_or_else(|| ZipCatError::UnsupportedFormat(archive_path.display().to_string()))?;
    let resolved = resolve_split_archive(archive_path)?;
    let target = normalize_archive_path(entry_path);

    match format {
        ArchiveFormat::Zip => preview_zip(&resolved.path, &target, passphrase, max_bytes),
        ArchiveFormat::SevenZip => preview_7z(&resolved.path, &target, passphrase, max_bytes),
        ArchiveFormat::Tar | ArchiveFormat::TarGz | ArchiveFormat::TarZst => {
            preview_tar(&resolved.path, format, &target, max_bytes)
        }
    }
}

/// Delete one or more virtual files/folders from an existing archive atomically.
pub fn delete_entries(
    archive_path: &Path,
    delete_paths: &[String],
    passphrase: Option<&Passphrase>,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let summary = list_archive(archive_path, passphrase)?;
    let stage = temp_work_dir("del");
    fs::create_dir_all(&stage)?;

    let res = (|| -> Result<usize, ZipCatError> {
        extract_archive_with_options(
            archive_path,
            &stage,
            passphrase,
            &ExtractOptions {
                overwrite: OverwriteMode::Overwrite,
                preserve_motw: false,
                selected_paths: None,
                strip_prefix: None,
            },
            progress,
        )?;

        let mut removed = 0usize;
        for raw in delete_paths {
            let rel = sanitize_entry_path(&normalize_archive_path(raw))?;
            let target = stage.join(rel);
            if target.is_dir() {
                fs::remove_dir_all(&target)?;
                removed += 1;
            } else if target.is_file() {
                fs::remove_file(&target)?;
                removed += 1;
            }
        }

        repack_dir_to_archive(&stage, archive_path, summary.format, passphrase, summary.headers_encrypted, progress)?;
        Ok(removed)
    })();

    let _ = fs::remove_dir_all(&stage);
    res
}

/// Add local files or folders into an existing archive (optionally under `target_subpath`).
pub fn add_paths_to_archive(
    archive_path: &Path,
    new_inputs: &[PathBuf],
    target_subpath: &str,
    passphrase: Option<&Passphrase>,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let summary = list_archive(archive_path, passphrase)?;
    let stage = temp_work_dir("add");
    fs::create_dir_all(&stage)?;

    let res = (|| -> Result<usize, ZipCatError> {
        extract_archive_with_options(
            archive_path,
            &stage,
            passphrase,
            &ExtractOptions {
                overwrite: OverwriteMode::Overwrite,
                preserve_motw: false,
                selected_paths: None,
                strip_prefix: None,
            },
            None,
        )?;

        let dest_base = if target_subpath.trim().is_empty() {
            stage.clone()
        } else {
            let rel = sanitize_entry_path(&normalize_archive_path(target_subpath))?;
            let sub = stage.join(rel);
            fs::create_dir_all(&sub)?;
            sub
        };

        let mut added = 0usize;
        for src in new_inputs {
            let Some(name) = src.file_name() else {
                continue;
            };
            let dst = dest_base.join(name);
            added += copy_path_recursive(src, &dst)?;
        }

        repack_dir_to_archive(
            &stage,
            archive_path,
            summary.format,
            passphrase,
            summary.headers_encrypted,
            progress,
        )?;
        Ok(added)
    })();

    let _ = fs::remove_dir_all(&stage);
    res
}

/// Re-encrypt (or lock an unencrypted) archive into `target_path` with new `CreateOptions`.
pub fn reencrypt_archive(
    source_archive: &Path,
    target_archive: &Path,
    current_passphrase: Option<&Passphrase>,
    new_options: &CreateOptions,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let stage = temp_work_dir("reenc");
    fs::create_dir_all(&stage)?;

    let res = (|| -> Result<usize, ZipCatError> {
        extract_archive_with_options(
            source_archive,
            &stage,
            current_passphrase,
            &ExtractOptions {
                overwrite: OverwriteMode::Overwrite,
                preserve_motw: false,
                selected_paths: None,
                strip_prefix: None,
            },
            None,
        )?;

        let top_items: Vec<PathBuf> = fs::read_dir(&stage)?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .collect();

        let tmp_out = target_archive.with_extension("zipcat-tmp");
        let count = create_archive_with_progress(&tmp_out, &top_items, new_options, progress)?;
        if tmp_out.is_file() {
            fs::rename(&tmp_out, target_archive)?;
        }
        Ok(count)
    })();

    let _ = fs::remove_dir_all(&stage);
    res
}

fn temp_work_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("zipcat-{tag}-{}-{nanos}", std::process::id()))
}

fn copy_path_recursive(src: &Path, dst: &Path) -> Result<usize, ZipCatError> {
    if src.is_dir() {
        fs::create_dir_all(dst)?;
        let mut count = 0;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            count += copy_path_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
        Ok(count)
    } else {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, dst)?;
        Ok(1)
    }
}

fn repack_dir_to_archive(
    stage_dir: &Path,
    archive_path: &Path,
    format: ArchiveFormat,
    passphrase: Option<&Passphrase>,
    encrypt_filenames: bool,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let top_items: Vec<PathBuf> = fs::read_dir(stage_dir)?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    let tmp_out = archive_path.with_extension("zipcat-tmp");
    let opts = CreateOptions {
        format,
        level: CompressionLevel::Normal,
        threads: num_threads(),
        encryption: EncryptOptions {
            passphrase: passphrase.cloned(),
            encrypt_filenames,
        },
        split_volume_bytes: None,
    };
    let count = create_archive_with_progress(&tmp_out, &top_items, &opts, progress)?;
    fs::rename(&tmp_out, archive_path)?;
    Ok(count)
}

fn resolve_output_target(dest_dir: &Path, rel: &Path, mode: OverwriteMode) -> Option<PathBuf> {
    let candidate = dest_dir.join(rel);
    if !candidate.exists() {
        return Some(candidate);
    }
    match mode {
        OverwriteMode::Overwrite => Some(candidate),
        OverwriteMode::Skip => None,
        OverwriteMode::AutoRename => {
            let stem = candidate
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".to_owned());
            let ext = candidate
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy()))
                .unwrap_or_default();
            let parent = candidate.parent().unwrap_or(dest_dir);
            for i in 1..10_000 {
                let alt = parent.join(format!("{stem} ({i}){ext}"));
                if !alt.exists() {
                    return Some(alt);
                }
            }
            Some(candidate)
        }
    }
}

/// Wraps any `Read` stream so every chunk consumed by a streaming codec (such as 7z LZMA2,
/// tar/gzip/zstd, or zip) updates `ProgressTracker` live and honors mid-file cancellation.
struct ProgressReader<'a, R> {
    inner: R,
    progress: Option<&'a ProgressTracker>,
}

impl<'a, R> ProgressReader<'a, R> {
    fn new(inner: R, progress: Option<&'a ProgressTracker>) -> Self {
        Self { inner, progress }
    }
}

impl<R: Read> Read for ProgressReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(p) = self.progress
            && p.is_cancelled()
        {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "zipcat-cancelled",
            ));
        }
        let n = self.inner.read(buf)?;
        if n > 0
            && let Some(p) = self.progress
        {
            p.add_bytes(n as u64);
        }
        Ok(n)
    }
}

fn copy_with_progress<R: Read + ?Sized, W: Write>(
    reader: &mut R,
    writer: &mut W,
    progress: Option<&ProgressTracker>,
) -> Result<u64, ZipCatError> {
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        if let Some(p) = progress
            && p.is_cancelled()
        {
            return Err(ZipCatError::Cancelled);
        }
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        total += n as u64;
        if let Some(p) = progress {
            p.add_bytes(n as u64);
        }
    }
    Ok(total)
}

// ============================================================================
// ZIP Implementation
// ============================================================================

fn list_zip(path: &Path) -> Result<ArchiveSummary, ZipCatError> {
    let file = File::open(path)?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| ZipCatError::Codec(e.to_string()))?;
    let mut entries = Vec::with_capacity(archive.len());
    let mut total_size = 0u64;
    let mut total_packed = 0u64;
    let mut encrypted = false;

    for i in 0..archive.len() {
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| ZipCatError::Codec(e.to_string()))?;
        let is_enc = entry.encrypted();
        encrypted |= is_enc;
        total_size += entry.size();
        total_packed += entry.compressed_size();
        entries.push(ArchiveEntry {
            path: entry.name().to_owned(),
            is_dir: entry.is_dir(),
            size: entry.size(),
            packed_size: entry.compressed_size(),
            method: format!("{:?}", entry.compression()),
            encrypted: is_enc,
            crc32: Some(entry.crc32()),
        });
    }

    Ok(ArchiveSummary {
        format: ArchiveFormat::Zip,
        entries,
        total_size,
        total_packed,
        encrypted,
        headers_encrypted: false,
    })
}

fn extract_zip(
    path: &Path,
    motw_source: &Path,
    dest_dir: &Path,
    passphrase: Option<&Passphrase>,
    options: &ExtractOptions,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let file = File::open(path)?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| ZipCatError::Codec(e.to_string()))?;
    if let Some(p) = progress {
        p.set_phase("Extracting…");
        let mut total_bytes = 0u64;
        let mut total_items = 0u64;
        for i in 0..archive.len() {
            if let Ok(raw) = archive.by_index_raw(i)
                && !raw.is_dir()
            {
                if let Some(sel) = &options.selected_paths {
                    let probe = ArchiveEntry {
                        path: raw.name().to_owned(),
                        is_dir: false,
                        size: raw.size(),
                        packed_size: raw.compressed_size(),
                        method: String::new(),
                        encrypted: raw.encrypted(),
                        crc32: None,
                    };
                    if !entry_matches_selection(&probe, sel) {
                        continue;
                    }
                }
                total_bytes += raw.size();
                total_items += 1;
            }
        }
        p.set_totals(total_items, total_bytes);
    }

    let mut count = 0usize;
    for i in 0..archive.len() {
        if let Some(p) = progress
            && p.is_cancelled()
        {
            return Err(ZipCatError::Cancelled);
        }

        if let Some(sel) = &options.selected_paths {
            let raw = archive
                .by_index_raw(i)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?;
            let probe = ArchiveEntry {
                path: raw.name().to_owned(),
                is_dir: raw.is_dir(),
                size: raw.size(),
                packed_size: raw.compressed_size(),
                method: String::new(),
                encrypted: raw.encrypted(),
                crc32: None,
            };
            if !entry_matches_selection(&probe, sel) {
                continue;
            }
        }

        let mut entry = if let Some(pw) = passphrase.filter(|p| !p.is_empty()) {
            archive
                .by_index_decrypt(i, pw.as_str().as_bytes())
                .map_err(|e| ZipCatError::Encryption(e.to_string()))?
        } else {
            let raw_enc = archive
                .by_index_raw(i)
                .map(|e| e.encrypted())
                .unwrap_or(false);
            if raw_enc {
                return Err(ZipCatError::Encryption(
                    "archive entry is encrypted; passphrase required".into(),
                ));
            }
            archive
                .by_index(i)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?
        };

        let Some(rel) = resolve_stripped_rel_path(entry.name(), options.strip_prefix.as_deref())?
        else {
            continue;
        };
        if entry.is_dir() {
            fs::create_dir_all(dest_dir.join(rel))?;
        } else {
            let Some(out_path) = resolve_output_target(dest_dir, &rel, options.overwrite) else {
                continue;
            };
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if let Some(p) = progress {
                p.set_current_item(entry.name().to_owned());
            }
            let mut out = BufWriter::new(File::create(&out_path)?);
            copy_with_progress(&mut entry, &mut out, progress)?;
            out.flush()?;
            if options.preserve_motw {
                let _ = zipcat_sys::propagate_zone_identifier(motw_source, &out_path);
            }
            if let Some(p) = progress {
                p.inc_items();
            }
            count += 1;
        }
    }

    Ok(count)
}

fn test_zip(
    path: &Path,
    passphrase: Option<&Passphrase>,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let file = File::open(path)?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| ZipCatError::Codec(e.to_string()))?;
    if let Some(p) = progress {
        p.set_phase("Testing integrity…");
        let mut total_bytes = 0u64;
        let mut total_items = 0u64;
        for i in 0..archive.len() {
            if let Ok(raw) = archive.by_index_raw(i)
                && !raw.is_dir()
            {
                total_bytes += raw.size();
                total_items += 1;
            }
        }
        p.set_totals(total_items, total_bytes);
    }
    let mut count = 0usize;
    let mut sink = io::sink();

    for i in 0..archive.len() {
        let mut entry = if let Some(pw) = passphrase.filter(|p| !p.is_empty()) {
            archive
                .by_index_decrypt(i, pw.as_str().as_bytes())
                .map_err(|e| ZipCatError::Encryption(e.to_string()))?
        } else {
            let raw_enc = archive
                .by_index_raw(i)
                .map(|e| e.encrypted())
                .unwrap_or(false);
            if raw_enc {
                return Err(ZipCatError::Encryption(
                    "archive is encrypted; passphrase required".into(),
                ));
            }
            archive
                .by_index(i)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?
        };
        if !entry.is_dir() {
            copy_with_progress(&mut entry, &mut sink, progress)?;
            if let Some(p) = progress {
                p.inc_items();
            }
            count += 1;
        }
    }
    Ok(count)
}

fn preview_zip(
    path: &Path,
    target_norm: &str,
    passphrase: Option<&Passphrase>,
    max_bytes: usize,
) -> Result<String, ZipCatError> {
    let file = File::open(path)?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| ZipCatError::Codec(e.to_string()))?;

    for i in 0..archive.len() {
        let (norm, is_dir, size, is_enc) = {
            let raw = archive
                .by_index_raw(i)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?;
            (
                normalize_archive_path(raw.name()),
                raw.is_dir(),
                raw.size(),
                raw.encrypted(),
            )
        };
        if norm != target_norm {
            continue;
        }
        if is_dir {
            return Ok("Virtual folder inside ZIP archive.".to_owned());
        }
        if is_enc && passphrase.is_none_or(|p| p.is_empty()) {
            return Ok("[Encrypted entry — unlock with passphrase to preview]".to_owned());
        }
        let mut entry = if let Some(pw) = passphrase.filter(|p| !p.is_empty()) {
            archive
                .by_index_decrypt(i, pw.as_str().as_bytes())
                .map_err(|e| ZipCatError::Encryption(e.to_string()))?
        } else {
            archive
                .by_index(i)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?
        };
        let mut sample = Vec::with_capacity(max_bytes.min(size as usize));
        (&mut entry).take(max_bytes as u64).read_to_end(&mut sample)?;
        return Ok(format_preview_bytes(&sample, size));
    }

    Ok("Virtual folder inside ZIP archive.".to_owned())
}

fn create_zip(
    archive_path: &Path,
    files: &[(PathBuf, String)],
    options: &CreateOptions,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let file = File::create(archive_path)?;
    let mut writer = zip::ZipWriter::new(BufWriter::new(file));

    let method = match options.level {
        CompressionLevel::Store => zip::CompressionMethod::Stored,
        _ => zip::CompressionMethod::Deflated,
    };

    let level_num = match options.level {
        CompressionLevel::Store => None,
        CompressionLevel::Fast => Some(1),
        CompressionLevel::Normal => Some(6),
        CompressionLevel::High => Some(8),
        CompressionLevel::Ultra => Some(9),
    };

    let mut file_opts = zip::write::SimpleFileOptions::default()
        .compression_method(method)
        .compression_level(level_num);
    if let Some(pw) = options
        .encryption
        .passphrase
        .as_ref()
        .filter(|p| !p.is_empty())
    {
        file_opts = file_opts.with_aes_encryption(zip::AesMode::Aes256, pw.as_str());
    }

    let mut count = 0usize;
    for (src, rel_name) in files {
        if let Some(p) = progress
            && p.is_cancelled()
        {
            return Err(ZipCatError::Cancelled);
        }
        if src.is_dir() {
            writer
                .add_directory(rel_name, file_opts)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?;
        } else {
            if let Some(p) = progress {
                p.set_current_item(rel_name.clone());
            }
            writer
                .start_file(rel_name, file_opts)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?;
            let mut input = BufReader::new(File::open(src)?);
            copy_with_progress(&mut input, &mut writer, progress)?;
            if let Some(p) = progress {
                p.inc_items();
            }
            count += 1;
        }
    }

    if let Some(p) = progress {
        p.set_phase("Finalizing archive…");
    }
    writer
        .finish()
        .map_err(|e| ZipCatError::Codec(e.to_string()))?;
    Ok(count)
}

// ============================================================================
// 7-Zip Implementation (with AES-256 + Encrypted Headers/Filenames)
// ============================================================================

fn classify_7z_error(err: sevenz_rust2::Error) -> ZipCatError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("password")
        || lower.contains("aes")
        || lower.contains("decrypt")
        || lower.contains("encrypted")
    {
        ZipCatError::Encryption(msg)
    } else {
        ZipCatError::Codec(msg)
    }
}

fn archive_7z_uses_aes(archive: &sevenz_rust2::Archive) -> bool {
    archive.blocks.iter().any(|b| {
        b.coders
            .iter()
            .any(|c| c.encoder_method_id() == sevenz_rust2::EncoderMethod::AES256_SHA256.id())
    })
}

fn list_7z(path: &Path, passphrase: Option<&Passphrase>) -> Result<ArchiveSummary, ZipCatError> {
    let has_pw = passphrase.is_some_and(|p| !p.is_empty());
    let pw = match passphrase.filter(|p| !p.is_empty()) {
        Some(p) => sevenz_rust2::Password::from(p.as_str()),
        None => sevenz_rust2::Password::empty(),
    };
    let mut file = File::open(path)?;
    let archive = sevenz_rust2::Archive::read(&mut file, &pw).map_err(classify_7z_error)?;

    // Check if reading WITHOUT a password would fail -> confirms headers themselves are encrypted!
    let headers_encrypted = if has_pw {
        let mut probe = File::open(path)?;
        sevenz_rust2::Archive::read(&mut probe, &sevenz_rust2::Password::empty()).is_err()
    } else {
        false
    };
    let encrypted = headers_encrypted || archive_7z_uses_aes(&archive);

    let mut entries = Vec::with_capacity(archive.files.len());
    let mut total_size = 0u64;

    for f in &archive.files {
        total_size += f.size;
        entries.push(ArchiveEntry {
            path: f.name.clone(),
            is_dir: f.is_directory,
            size: f.size,
            packed_size: f.size,
            method: "LZMA2".to_owned(),
            encrypted,
            crc32: if f.has_crc { Some(f.crc as u32) } else { None },
        });
    }

    let file_size = fs::metadata(path).map(|m| m.len()).unwrap_or(total_size);
    Ok(ArchiveSummary {
        format: ArchiveFormat::SevenZip,
        entries,
        total_size,
        total_packed: file_size,
        encrypted,
        headers_encrypted,
    })
}

fn extract_7z(
    path: &Path,
    motw_source: &Path,
    dest_dir: &Path,
    passphrase: Option<&Passphrase>,
    options: &ExtractOptions,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let summary = list_7z(path, passphrase)?;
    if summary.encrypted && passphrase.is_none_or(|p| p.is_empty()) {
        return Err(ZipCatError::Encryption(
            "archive is encrypted; passphrase required".into(),
        ));
    }
    if let Some(p) = progress {
        let files_count = summary.entries.iter().filter(|e| !e.is_dir).count() as u64;
        p.set_totals(files_count, summary.total_size);
        p.set_phase("Extracting…");
    }

    let pw = match passphrase.filter(|p| !p.is_empty()) {
        Some(p) => sevenz_rust2::Password::from(p.as_str()),
        None => sevenz_rust2::Password::empty(),
    };
    let mut count = 0usize;
    let mut cancelled = false;
    let file = File::open(path)?;

    let res = sevenz_rust2::decompress_with_extract_fn_and_password(
        file,
        dest_dir,
        pw,
        |entry, reader, _dest| {
            if let Some(p) = progress
                && p.is_cancelled()
            {
                cancelled = true;
                return Ok(false);
            }
            if let Some(sel) = &options.selected_paths {
                let probe = ArchiveEntry {
                    path: entry.name.clone(),
                    is_dir: entry.is_directory,
                    size: entry.size,
                    packed_size: entry.size,
                    method: String::new(),
                    encrypted: false,
                    crc32: None,
                };
                if !entry_matches_selection(&probe, sel) {
                    // Drain stream so solid block decoder advances AND progress bar keeps moving
                    let mut sink = io::sink();
                    if let Err(ZipCatError::Cancelled) =
                        copy_with_progress(reader, &mut sink, progress)
                    {
                        cancelled = true;
                        return Ok(false);
                    }
                    return Ok(true);
                }
            }

            let rel_opt =
                resolve_stripped_rel_path(&entry.name, options.strip_prefix.as_deref()).map_err(
                    |e| sevenz_rust2::Error::Io(io::Error::other(e.to_string()), Default::default()),
                )?;
            let Some(rel) = rel_opt else {
                let mut sink = io::sink();
                let _ = copy_with_progress(reader, &mut sink, progress);
                return Ok(true);
            };
            if entry.is_directory {
                fs::create_dir_all(dest_dir.join(rel))?;
            } else {
                let Some(target) = resolve_output_target(dest_dir, &rel, options.overwrite) else {
                    let mut sink = io::sink();
                    let _ = copy_with_progress(reader, &mut sink, progress);
                    return Ok(true);
                };
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                if let Some(p) = progress {
                    p.set_current_item(entry.name.clone());
                }
                let mut out = BufWriter::new(File::create(&target)?);
                match copy_with_progress(reader, &mut out, progress) {
                    Ok(_) => {}
                    Err(ZipCatError::Cancelled) => {
                        cancelled = true;
                        return Ok(false);
                    }
                    Err(ZipCatError::Io(e)) => return Err(e.into()),
                    Err(other) => {
                        return Err(sevenz_rust2::Error::Io(
                            io::Error::other(other.to_string()),
                            Default::default(),
                        ));
                    }
                }
                out.flush()?;
                if options.preserve_motw {
                    let _ = zipcat_sys::propagate_zone_identifier(motw_source, &target);
                }
                if let Some(p) = progress {
                    p.inc_items();
                }
                count += 1;
            }
            Ok(true)
        },
    );

    if cancelled {
        return Err(ZipCatError::Cancelled);
    }
    res.map_err(classify_7z_error)?;
    Ok(count)
}

fn test_7z(
    path: &Path,
    passphrase: Option<&Passphrase>,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let summary = list_7z(path, passphrase)?;
    if summary.encrypted && passphrase.is_none_or(|p| p.is_empty()) {
        return Err(ZipCatError::Encryption(
            "archive is encrypted; passphrase required".into(),
        ));
    }
    if let Some(p) = progress {
        let files_count = summary.entries.iter().filter(|e| !e.is_dir).count() as u64;
        p.set_totals(files_count, summary.total_size);
        p.set_phase("Extracting…");
    }
    let pw = match passphrase.filter(|p| !p.is_empty()) {
        Some(p) => sevenz_rust2::Password::from(p.as_str()),
        None => sevenz_rust2::Password::empty(),
    };

    let mut count = 0usize;
    let mut cancelled = false;
    let file = File::open(path)?;
    let res = sevenz_rust2::decompress_with_extract_fn_and_password(
        file,
        std::env::temp_dir(),
        pw,
        |entry, reader, _| {
            if entry.is_directory {
                return Ok(true);
            }
            let mut sink = io::sink();
            match copy_with_progress(reader, &mut sink, progress) {
                Ok(_) => {
                    if let Some(p) = progress {
                        p.inc_items();
                    }
                    count += 1;
                    Ok(true)
                }
                Err(ZipCatError::Cancelled) => {
                    cancelled = true;
                    Ok(false)
                }
                Err(ZipCatError::Io(e)) => Err(e.into()),
                Err(other) => Err(sevenz_rust2::Error::Io(
                    io::Error::other(other.to_string()),
                    Default::default(),
                )),
            }
        },
    );
    if cancelled {
        return Err(ZipCatError::Cancelled);
    }
    res.map_err(classify_7z_error)?;
    Ok(count)
}

fn preview_7z(
    path: &Path,
    target_norm: &str,
    passphrase: Option<&Passphrase>,
    max_bytes: usize,
) -> Result<String, ZipCatError> {
    let summary = list_7z(path, passphrase)?;
    if summary.encrypted && passphrase.is_none_or(|p| p.is_empty()) {
        return Ok("[Encrypted 7z entry — unlock with passphrase to preview]".to_owned());
    }
    let pw = match passphrase.filter(|p| !p.is_empty()) {
        Some(p) => sevenz_rust2::Password::from(p.as_str()),
        None => sevenz_rust2::Password::empty(),
    };

    let mut found: Option<String> = None;
    let file = File::open(path)?;
    sevenz_rust2::decompress_with_extract_fn_and_password(
        file,
        std::env::temp_dir(),
        pw,
        |entry, reader, _| {
            let norm = normalize_archive_path(&entry.name);
            if norm == target_norm {
                if entry.is_directory {
                    found = Some("Virtual folder inside 7z archive.".to_owned());
                } else {
                    let mut sample = Vec::with_capacity(max_bytes.min(entry.size as usize));
                    reader.take(max_bytes as u64).read_to_end(&mut sample)?;
                    found = Some(format_preview_bytes(&sample, entry.size));
                }
                return Ok(false);
            }
            io::copy(reader, &mut io::sink())?;
            Ok(true)
        },
    )
    .map_err(classify_7z_error)?;

    Ok(found.unwrap_or_else(|| "Virtual folder inside 7z archive.".to_owned()))
}

fn create_7z(
    archive_path: &Path,
    files: &[(PathBuf, String)],
    options: &CreateOptions,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let mut writer = sevenz_rust2::ArchiveWriter::create(archive_path)
        .map_err(|e| ZipCatError::Codec(e.to_string()))?;

    let lzma_level = match options.level {
        CompressionLevel::Store => 0,
        CompressionLevel::Fast => 2,
        CompressionLevel::Normal => 6,
        CompressionLevel::High => 8,
        CompressionLevel::Ultra => 9,
    };

    let lzma_cfg = if options.level == CompressionLevel::Store {
        sevenz_rust2::EncoderConfiguration::new(sevenz_rust2::EncoderMethod::COPY)
    } else {
        sevenz_rust2::encoder_options::Lzma2Options::from_level(lzma_level).into()
    };

    if let Some(pw) = options
        .encryption
        .passphrase
        .as_ref()
        .filter(|p| !p.is_empty())
    {
        let methods = vec![
            sevenz_rust2::encoder_options::AesEncoderOptions::new(sevenz_rust2::Password::from(
                pw.as_str(),
            ))
            .into(),
            lzma_cfg,
        ];
        writer.set_content_methods(methods);
        writer.set_encrypt_header(options.encryption.encrypt_filenames);
    } else {
        writer.set_content_methods(vec![lzma_cfg]);
    }

    let mut count = 0usize;
    for (src, rel_name) in files {
        if let Some(p) = progress
            && p.is_cancelled()
        {
            return Err(ZipCatError::Cancelled);
        }
        let entry = sevenz_rust2::ArchiveEntry::from_path(src, rel_name.clone());
        if src.is_dir() {
            writer
                .push_archive_entry::<&[u8]>(entry, None)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?;
        } else {
            if let Some(p) = progress {
                p.set_current_item(rel_name.clone());
            }
            let file = File::open(src)?;
            let prog_reader =
                ProgressReader::new(BufReader::with_capacity(64 * 1024, file), progress);
            if let Err(err) = writer.push_archive_entry(entry, Some(prog_reader)) {
                if progress.is_some_and(ProgressTracker::is_cancelled) {
                    return Err(ZipCatError::Cancelled);
                }
                return Err(ZipCatError::Codec(err.to_string()));
            }
            if let Some(p) = progress {
                p.inc_items();
            }
            count += 1;
        }
    }

    if let Some(p) = progress {
        p.set_phase("Writing 7z headers…");
    }
    writer
        .finish()
        .map_err(|e| ZipCatError::Codec(e.to_string()))?;
    Ok(count)
}

// ============================================================================
// TAR / TAR.GZ / TAR.ZST Implementation
// ============================================================================

fn open_tar_reader_with_progress<'a>(
    path: &Path,
    format: ArchiveFormat,
    progress: Option<&'a ProgressTracker>,
) -> Result<Box<dyn Read + 'a>, ZipCatError> {
    let raw = File::open(path)?;
    if let Some(p) = progress {
        let compressed_len = raw.metadata().map(|m| m.len()).unwrap_or(0);
        p.set_totals(0, compressed_len);
    }
    let file = BufReader::with_capacity(64 * 1024, ProgressReader::new(raw, progress));
    match format {
        ArchiveFormat::Tar => Ok(Box::new(file)),
        ArchiveFormat::TarGz => Ok(Box::new(GzDecoder::new(file))),
        ArchiveFormat::TarZst => {
            let dec = zstd::stream::read::Decoder::new(file)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?;
            Ok(Box::new(dec))
        }
        _ => unreachable!(),
    }
}

fn open_tar_reader(path: &Path, format: ArchiveFormat) -> Result<Box<dyn Read>, ZipCatError> {
    open_tar_reader_with_progress(path, format, None)
}

fn list_tar(path: &Path, format: ArchiveFormat) -> Result<ArchiveSummary, ZipCatError> {
    let reader = open_tar_reader(path, format)?;
    let mut archive = tar::Archive::new(reader);
    let mut entries = Vec::new();
    let mut total_size = 0u64;
    let method = match format {
        ArchiveFormat::Tar => "Store",
        ArchiveFormat::TarGz => "Gzip",
        ArchiveFormat::TarZst => "Zstd",
        _ => "TAR",
    };

    for item in archive.entries()? {
        let entry = item?;
        let entry_path = entry.path()?.to_string_lossy().into_owned();
        let size = entry.size();
        total_size += size;
        entries.push(ArchiveEntry {
            path: entry_path,
            is_dir: entry.header().entry_type().is_dir(),
            size,
            packed_size: size,
            method: method.to_owned(),
            encrypted: false,
            crc32: None,
        });
    }

    let packed = fs::metadata(path).map(|m| m.len()).unwrap_or(total_size);
    Ok(ArchiveSummary {
        format,
        entries,
        total_size,
        total_packed: packed,
        encrypted: false,
        headers_encrypted: false,
    })
}

fn extract_tar(
    path: &Path,
    motw_source: &Path,
    dest_dir: &Path,
    format: ArchiveFormat,
    options: &ExtractOptions,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    if let Some(p) = progress {
        p.set_phase("Extracting…");
    }
    let reader = open_tar_reader_with_progress(path, format, progress)?;
    let mut archive = tar::Archive::new(reader);
    let mut count = 0usize;

    for item in archive.entries()? {
        if let Some(p) = progress
            && p.is_cancelled()
        {
            return Err(ZipCatError::Cancelled);
        }
        let mut entry = match item {
            Ok(e) => e,
            Err(_) if progress.is_some_and(ProgressTracker::is_cancelled) => {
                return Err(ZipCatError::Cancelled);
            }
            Err(e) => return Err(e.into()),
        };
        let raw_path = entry.path()?.to_string_lossy().into_owned();
        let is_dir = entry.header().entry_type().is_dir();

        if let Some(sel) = &options.selected_paths {
            let probe = ArchiveEntry {
                path: raw_path.clone(),
                is_dir,
                size: entry.size(),
                packed_size: entry.size(),
                method: String::new(),
                encrypted: false,
                crc32: None,
            };
            if !entry_matches_selection(&probe, sel) {
                continue;
            }
        }

        let Some(rel) = resolve_stripped_rel_path(&raw_path, options.strip_prefix.as_deref())?
        else {
            continue;
        };
        if is_dir {
            fs::create_dir_all(dest_dir.join(rel))?;
        } else {
            let Some(out_path) = resolve_output_target(dest_dir, &rel, options.overwrite) else {
                continue;
            };
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if let Some(p) = progress {
                p.set_current_item(raw_path.clone());
            }
            let mut out = BufWriter::new(File::create(&out_path)?);
            // Underlying compressed/raw file bytes are already tracked live by `ProgressReader`.
            if let Err(err) = io::copy(&mut entry, &mut out) {
                if progress.is_some_and(ProgressTracker::is_cancelled) {
                    return Err(ZipCatError::Cancelled);
                }
                return Err(err.into());
            }
            out.flush()?;
            if options.preserve_motw {
                let _ = zipcat_sys::propagate_zone_identifier(motw_source, &out_path);
            }
            if let Some(p) = progress {
                p.inc_items();
            }
            count += 1;
        }
    }
    Ok(count)
}

fn test_tar(
    path: &Path,
    format: ArchiveFormat,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    if let Some(p) = progress {
        p.set_phase("Testing integrity…");
    }
    let reader = open_tar_reader_with_progress(path, format, progress)?;
    let mut archive = tar::Archive::new(reader);
    let mut count = 0usize;
    let mut sink = io::sink();

    for item in archive.entries()? {
        if progress.is_some_and(ProgressTracker::is_cancelled) {
            return Err(ZipCatError::Cancelled);
        }
        let mut entry = item?;
        if !entry.header().entry_type().is_dir() {
            if let Err(err) = io::copy(&mut entry, &mut sink) {
                if progress.is_some_and(ProgressTracker::is_cancelled) {
                    return Err(ZipCatError::Cancelled);
                }
                return Err(err.into());
            }
            if let Some(p) = progress {
                p.inc_items();
            }
            count += 1;
        }
    }
    Ok(count)
}

fn preview_tar(
    path: &Path,
    format: ArchiveFormat,
    target_norm: &str,
    max_bytes: usize,
) -> Result<String, ZipCatError> {
    let reader = open_tar_reader(path, format)?;
    let mut archive = tar::Archive::new(reader);

    for item in archive.entries()? {
        let mut entry = item?;
        let raw_path = entry.path()?.to_string_lossy().into_owned();
        if normalize_archive_path(&raw_path) == target_norm {
            if entry.header().entry_type().is_dir() {
                return Ok("Virtual folder inside TAR archive.".to_owned());
            }
            let size = entry.size();
            let mut sample = Vec::with_capacity(max_bytes.min(size as usize));
            (&mut entry).take(max_bytes as u64).read_to_end(&mut sample)?;
            return Ok(format_preview_bytes(&sample, size));
        }
    }
    Ok("Virtual folder inside TAR archive.".to_owned())
}

fn create_tar(
    archive_path: &Path,
    files: &[(PathBuf, String)],
    options: &CreateOptions,
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let file = BufWriter::new(File::create(archive_path)?);
    let count;

    match options.format {
        ArchiveFormat::Tar => {
            let mut builder = tar::Builder::new(file);
            count = write_tar_entries(&mut builder, files, progress)?;
            builder.finish()?;
        }
        ArchiveFormat::TarGz => {
            let level = match options.level {
                CompressionLevel::Store => Compression::none(),
                CompressionLevel::Fast => Compression::fast(),
                CompressionLevel::Normal => Compression::default(),
                CompressionLevel::High | CompressionLevel::Ultra => Compression::best(),
            };
            let enc = GzEncoder::new(file, level);
            let mut builder = tar::Builder::new(enc);
            count = write_tar_entries(&mut builder, files, progress)?;
            let enc = builder.into_inner()?;
            enc.finish()?;
        }
        ArchiveFormat::TarZst => {
            let zstd_level = match options.level {
                CompressionLevel::Store => 1,
                CompressionLevel::Fast => 3,
                CompressionLevel::Normal => 6,
                CompressionLevel::High => 12,
                CompressionLevel::Ultra => 19,
            };
            let mut enc = zstd::stream::write::Encoder::new(file, zstd_level)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?;
            let _ = enc.multithread(options.threads.max(1) as u32);
            let mut builder = tar::Builder::new(enc);
            count = write_tar_entries(&mut builder, files, progress)?;
            let enc = builder.into_inner()?;
            enc.finish().map_err(|e| ZipCatError::Codec(e.to_string()))?;
        }
        _ => unreachable!(),
    }

    Ok(count)
}

fn write_tar_entries<W: Write>(
    builder: &mut tar::Builder<W>,
    files: &[(PathBuf, String)],
    progress: Option<&ProgressTracker>,
) -> Result<usize, ZipCatError> {
    let mut count = 0usize;
    for (src, rel_name) in files {
        if let Some(p) = progress
            && p.is_cancelled()
        {
            return Err(ZipCatError::Cancelled);
        }
        if src.is_dir() {
            builder.append_dir(rel_name, src)?;
        } else {
            if let Some(p) = progress {
                p.set_current_item(rel_name.clone());
            }
            let meta = fs::metadata(src)?;
            let mut header = tar::Header::new_gnu();
            header.set_metadata(&meta);
            header.set_cksum();
            let file = File::open(src)?;
            let prog_reader =
                ProgressReader::new(BufReader::with_capacity(64 * 1024, file), progress);
            if let Err(err) = builder.append_data(&mut header, rel_name, prog_reader) {
                if progress.is_some_and(ProgressTracker::is_cancelled) {
                    return Err(ZipCatError::Cancelled);
                }
                return Err(err.into());
            }
            if let Some(p) = progress {
                p.inc_items();
            }
            count += 1;
        }
    }
    Ok(count)
}

// ============================================================================
// Input Walking Helper
// ============================================================================

fn collect_inputs(inputs: &[PathBuf]) -> Result<Vec<(PathBuf, String)>, ZipCatError> {
    let mut out = Vec::new();
    for input in inputs {
        let base_name = input
            .file_name()
            .ok_or_else(|| ZipCatError::UnsafePath(input.display().to_string()))?
            .to_string_lossy()
            .into_owned();
        if input.is_dir() {
            walk_dir(input, &base_name, &mut out)?;
        } else {
            out.push((input.clone(), base_name));
        }
    }
    Ok(out)
}

fn walk_dir(dir: &Path, prefix: &str, out: &mut Vec<(PathBuf, String)>) -> Result<(), ZipCatError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = format!("{prefix}/{name}");
        if path.is_dir() {
            out.push((path.clone(), format!("{rel}/")));
            walk_dir(&path, &rel, out)?;
        } else {
            out.push((path, rel));
        }
    }
    Ok(())
}

/// List entries of a `.zip` archive from any `Read + Seek` stream (including sparse network
/// range readers for instant remote `.zip` Central-Directory browsing without full download).
pub fn list_zip_from_reader<R: Read + io::Seek>(reader: R) -> Result<ArchiveSummary, ZipCatError> {
    let mut archive =
        zip::ZipArchive::new(reader).map_err(|e| ZipCatError::Codec(e.to_string()))?;
    let mut entries = Vec::with_capacity(archive.len());
    let mut total_size = 0u64;
    let mut total_packed = 0u64;
    let mut encrypted = false;

    for i in 0..archive.len() {
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| ZipCatError::Codec(e.to_string()))?;
        let is_enc = entry.encrypted();
        encrypted |= is_enc;
        total_size += entry.size();
        total_packed += entry.compressed_size();
        entries.push(ArchiveEntry {
            path: entry.name().to_owned(),
            is_dir: entry.is_dir(),
            size: entry.size(),
            packed_size: entry.compressed_size(),
            method: format!("{:?}", entry.compression()),
            encrypted: is_enc,
            crc32: Some(entry.crc32()),
        });
    }

    Ok(ArchiveSummary {
        format: ArchiveFormat::Zip,
        entries,
        total_size,
        total_packed,
        encrypted,
        headers_encrypted: false,
    })
}

/// Preview an entry inside a `.zip` archive from any `Read + Seek` stream.
pub fn preview_zip_from_reader<R: Read + io::Seek>(
    reader: R,
    entry_path: &str,
    passphrase: Option<&Passphrase>,
    max_bytes: usize,
) -> Result<String, ZipCatError> {
    let target_norm = normalize_archive_path(entry_path);
    let mut archive =
        zip::ZipArchive::new(reader).map_err(|e| ZipCatError::Codec(e.to_string()))?;
    for i in 0..archive.len() {
        let (norm, is_dir, size, is_enc) = {
            let raw = archive
                .by_index_raw(i)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?;
            (
                normalize_archive_path(raw.name()),
                raw.is_dir(),
                raw.size(),
                raw.encrypted(),
            )
        };
        if norm != target_norm {
            continue;
        }
        if is_dir {
            return Ok("Virtual folder inside remote ZIP archive.".to_owned());
        }
        if is_enc && passphrase.is_none_or(|p| p.is_empty()) {
            return Ok("[Encrypted entry — unlock with passphrase to preview]".to_owned());
        }
        let mut entry = if let Some(pw) = passphrase.filter(|p| !p.is_empty()) {
            archive
                .by_index_decrypt(i, pw.as_str().as_bytes())
                .map_err(|e| ZipCatError::Encryption(e.to_string()))?
        } else {
            archive
                .by_index(i)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?
        };
        let mut sample = Vec::with_capacity(max_bytes.min(size as usize));
        (&mut entry).take(max_bytes as u64).read_to_end(&mut sample)?;
        return Ok(format_preview_bytes(&sample, size));
    }
    Ok("Entry not found in remote ZIP archive.".to_owned())
}

/// Stream selected entries directly out of a local archive (`.7z`, `.zip`, `.tar`, `.tar.gz`, `.tar.zst`)
/// into a caller-provided callback without writing any decrypted temporary files to local disk.
pub fn stream_archive_entries<F>(
    archive_path: &Path,
    passphrase: Option<&Passphrase>,
    selected_paths: Option<&[String]>,
    mut on_entry: F,
) -> Result<usize, ZipCatError>
where
    F: FnMut(&str, bool, u64, &mut dyn Read) -> Result<(), ZipCatError>,
{
    let format = ArchiveFormat::from_path(archive_path)
        .ok_or_else(|| ZipCatError::UnsupportedFormat(archive_path.display().to_string()))?;
    let resolved = resolve_split_archive(archive_path)?;
    let mut count = 0usize;

    match format {
        ArchiveFormat::Zip => {
            let file = File::open(&resolved.path)?;
            let mut archive =
                zip::ZipArchive::new(file).map_err(|e| ZipCatError::Codec(e.to_string()))?;
            for i in 0..archive.len() {
                let (name, is_dir, size, is_enc) = {
                    let raw = archive
                        .by_index_raw(i)
                        .map_err(|e| ZipCatError::Codec(e.to_string()))?;
                    (
                        raw.name().to_owned(),
                        raw.is_dir(),
                        raw.size(),
                        raw.encrypted(),
                    )
                };
                if let Some(sel) = selected_paths {
                    let probe = ArchiveEntry {
                        path: name.clone(),
                        is_dir,
                        size,
                        packed_size: size,
                        method: String::new(),
                        encrypted: is_enc,
                        crc32: None,
                    };
                    if !entry_matches_selection(&probe, sel) {
                        continue;
                    }
                }
                let clean_rel = sanitize_entry_path(&name)?
                    .to_string_lossy()
                    .replace('\\', "/");
                if is_dir {
                    on_entry(&clean_rel, true, 0, &mut io::empty())?;
                    continue;
                }
                let mut entry = if let Some(pw) = passphrase.filter(|p| !p.is_empty()) {
                    archive
                        .by_index_decrypt(i, pw.as_str().as_bytes())
                        .map_err(|e| ZipCatError::Encryption(e.to_string()))?
                } else {
                    if is_enc {
                        return Err(ZipCatError::Encryption(
                            "archive entry is encrypted; passphrase required".into(),
                        ));
                    }
                    archive
                        .by_index(i)
                        .map_err(|e| ZipCatError::Codec(e.to_string()))?
                };
                on_entry(&clean_rel, false, size, &mut entry)?;
                count += 1;
            }
        }
        ArchiveFormat::SevenZip => {
            let summary = list_7z(&resolved.path, passphrase)?;
            if summary.encrypted && passphrase.is_none_or(|p| p.is_empty()) {
                return Err(ZipCatError::Encryption(
                    "archive is encrypted; passphrase required".into(),
                ));
            }
            let pw = match passphrase.filter(|p| !p.is_empty()) {
                Some(p) => sevenz_rust2::Password::from(p.as_str()),
                None => sevenz_rust2::Password::empty(),
            };
            let file = File::open(&resolved.path)?;
            let mut callback_err: Option<ZipCatError> = None;
            let res = sevenz_rust2::decompress_with_extract_fn_and_password(
                file,
                Path::new("."),
                pw,
                |entry, reader, _| {
                    if let Some(sel) = selected_paths {
                        let probe = ArchiveEntry {
                            path: entry.name.clone(),
                            is_dir: entry.is_directory,
                            size: entry.size,
                            packed_size: entry.size,
                            method: String::new(),
                            encrypted: false,
                            crc32: None,
                        };
                        if !entry_matches_selection(&probe, sel) {
                            io::copy(reader, &mut io::sink())?;
                            return Ok(true);
                        }
                    }
                    let clean_rel = match sanitize_entry_path(&entry.name) {
                        Ok(p) => p.to_string_lossy().replace('\\', "/"),
                        Err(e) => {
                            callback_err = Some(e);
                            return Ok(false);
                        }
                    };
                    let step = if entry.is_directory {
                        on_entry(&clean_rel, true, 0, &mut io::empty())
                    } else {
                        let r = on_entry(&clean_rel, false, entry.size, reader);
                        if r.is_ok() {
                            count += 1;
                        }
                        r
                    };
                    if let Err(e) = step {
                        callback_err = Some(e);
                        return Ok(false);
                    }
                    Ok(true)
                },
            );
            if let Some(err) = callback_err {
                return Err(err);
            }
            res.map_err(classify_7z_error)?;
        }
        ArchiveFormat::Tar | ArchiveFormat::TarGz | ArchiveFormat::TarZst => {
            let file = BufReader::new(File::open(&resolved.path)?);
            let reader: Box<dyn Read> = match format {
                ArchiveFormat::Tar => Box::new(file),
                ArchiveFormat::TarGz => Box::new(GzDecoder::new(file)),
                ArchiveFormat::TarZst => {
                    Box::new(zstd::stream::read::Decoder::new(file)?)
                }
                _ => unreachable!(),
            };
            let mut tar_arch = tar::Archive::new(reader);
            for item in tar_arch.entries()? {
                let mut entry = item?;
                let raw_path = entry.path()?.to_string_lossy().into_owned();
                let is_dir = entry.header().entry_type().is_dir();
                let size = entry.size();
                if let Some(sel) = selected_paths {
                    let probe = ArchiveEntry {
                        path: raw_path.clone(),
                        is_dir,
                        size,
                        packed_size: size,
                        method: String::new(),
                        encrypted: false,
                        crc32: None,
                    };
                    if !entry_matches_selection(&probe, sel) {
                        continue;
                    }
                }
                let clean_rel = sanitize_entry_path(&raw_path)?
                    .to_string_lossy()
                    .replace('\\', "/");
                if is_dir {
                    on_entry(&clean_rel, true, 0, &mut io::empty())?;
                } else {
                    on_entry(&clean_rel, false, size, &mut entry)?;
                    count += 1;
                }
            }
        }
    }

    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_preview_delete_and_reencrypt() {
        let base = std::env::temp_dir().join(format!("zipcat-rt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("sample");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("hello.txt"), b"Hello from ZipCat!").unwrap();
        fs::write(src_dir.join("extra.txt"), b"Remove me later").unwrap();

        for (ext, fmt) in [
            ("test.zip", ArchiveFormat::Zip),
            ("test.tar.zst", ArchiveFormat::TarZst),
        ] {
            let archive = base.join(ext);
            let opts = CreateOptions {
                format: fmt,
                ..Default::default()
            };
            let created = create_archive(&archive, std::slice::from_ref(&src_dir), &opts).unwrap();
            assert_eq!(created, 2);

            let summary = list_archive(&archive, None).unwrap();
            assert_eq!(summary.format, fmt);
            assert!(!summary.entries.is_empty());

            let preview = read_entry_preview(&archive, "sample/hello.txt", None, 4096).unwrap();
            assert_eq!(preview, "Hello from ZipCat!");

            let out_dir = base.join(format!("out-{ext}"));
            let extracted = extract_archive(&archive, &out_dir, None).unwrap();
            assert_eq!(extracted, 2);
            assert_eq!(
                fs::read(out_dir.join("sample").join("hello.txt")).unwrap(),
                b"Hello from ZipCat!"
            );
        }

        // Delete an entry from test.zip and confirm only hello.txt remains
        let zip_path = base.join("test.zip");
        delete_entries(&zip_path, &["sample/extra.txt".to_owned()], None, None).unwrap();
        let after_del = list_archive(&zip_path, None).unwrap();
        assert_eq!(after_del.entries.iter().filter(|e| !e.is_dir).count(), 1);

        // Re-encrypt test.zip into a 7z archive with AES-256 + encrypted filenames (headers)
        let enc_7z = base.join("secret.7z");
        let pw = Passphrase::new("zipcat-test-pass");
        let enc_opts = CreateOptions {
            format: ArchiveFormat::SevenZip,
            encryption: EncryptOptions {
                passphrase: Some(pw.clone()),
                encrypt_filenames: true,
            },
            ..Default::default()
        };
        assert_eq!(
            reencrypt_archive(&zip_path, &enc_7z, None, &enc_opts, None).unwrap(),
            1
        );
        // Listing without the password must fail when headers are encrypted
        assert!(list_archive(&enc_7z, None).is_err());
        let enc_summary = list_archive(&enc_7z, Some(&pw)).unwrap();
        assert!(enc_summary.encrypted);
        assert!(enc_summary.headers_encrypted);

        let enc_preview =
            read_entry_preview(&enc_7z, "sample/hello.txt", Some(&pw), 4096).unwrap();
        assert_eq!(enc_preview, "Hello from ZipCat!");

        let out_7z = base.join("out-7z");
        assert_eq!(extract_archive(&enc_7z, &out_7z, Some(&pw)).unwrap(), 1);
        assert_eq!(
            fs::read(out_7z.join("sample").join("hello.txt")).unwrap(),
            b"Hello from ZipCat!"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn progress_reporting_tracks_bytes_across_7z_zip_and_tar_zst() {
        let base = std::env::temp_dir().join(format!("zipcat-prog-{}", std::process::id()));
        let src_dir = base.join("payload");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&src_dir).unwrap();
        let big_payload = vec![b'Z'; 256 * 1024];
        fs::write(src_dir.join("blob.bin"), &big_payload).unwrap();

        for (name, fmt) in [
            ("prog.7z", ArchiveFormat::SevenZip),
            ("prog.zip", ArchiveFormat::Zip),
            ("prog.tar.zst", ArchiveFormat::TarZst),
        ] {
            let arch = base.join(name);
            let c_tracker = ProgressTracker::new();
            let opts = CreateOptions {
                format: fmt,
                level: CompressionLevel::Fast,
                ..Default::default()
            };
            let created = create_archive_with_progress(
                &arch,
                std::slice::from_ref(&src_dir),
                &opts,
                Some(&c_tracker),
            )
            .unwrap();
            assert_eq!(created, 1);
            let c_snap = c_tracker.snapshot();
            assert_eq!(c_snap.bytes_total, big_payload.len() as u64);
            assert_eq!(c_snap.bytes_done, big_payload.len() as u64);
            assert_eq!(c_snap.items_done, 1);
            assert!((c_snap.fraction - 1.0).abs() < 1e-4);

            let e_tracker = ProgressTracker::new();
            let out_dir = base.join(format!("out-{name}"));
            let extracted = extract_archive_with_options(
                &arch,
                &out_dir,
                None,
                &ExtractOptions::default(),
                Some(&e_tracker),
            )
            .unwrap();
            assert_eq!(extracted, 1);
            let e_snap = e_tracker.snapshot();
            assert!(e_snap.bytes_total > 0);
            assert!(e_snap.bytes_done > 0);
            assert_eq!(e_snap.items_done, 1);
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn extract_with_strip_prefix_drops_at_root() {
        let base = std::env::temp_dir().join(format!("zipcat-strip-{}", std::process::id()));
        let src_dir = base.join("docs");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("guide.txt"), b"hello drag-out").unwrap();

        let arch = base.join("docs.7z");
        let opts = CreateOptions {
            format: ArchiveFormat::SevenZip,
            level: CompressionLevel::Fast,
            ..Default::default()
        };
        create_archive(&arch, std::slice::from_ref(&src_dir), &opts).unwrap();

        let summary = list_archive(&arch, None).unwrap();
        let descs = collect_drag_descriptors(&summary, &["docs/guide.txt".into()], "docs");
        assert_eq!(descs.len(), 1);
        assert_eq!(descs[0].0, "guide.txt");

        let out = base.join("dropped");
        let ext_opts = ExtractOptions {
            overwrite: OverwriteMode::Overwrite,
            preserve_motw: false,
            selected_paths: Some(vec!["docs/guide.txt".into()]),
            strip_prefix: Some("docs".into()),
        };
        let n = extract_archive_with_options(&arch, &out, None, &ext_opts, None).unwrap();
        assert_eq!(n, 1);
        assert_eq!(fs::read(out.join("guide.txt")).unwrap(), b"hello drag-out");

        let _ = fs::remove_dir_all(&base);
    }
}
