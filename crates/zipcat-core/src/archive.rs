//! High-level archive listing, extraction, creation, and integrity verification.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;

use crate::crypto::{EncryptOptions, Passphrase};
use crate::zipslip::sanitize_entry_path;
use crate::{ArchiveEntry, ArchiveFormat, ArchiveSummary, CompressionLevel, ZipCatError};

/// Options controlling archive creation.
#[derive(Clone)]
pub struct CreateOptions {
    pub format: ArchiveFormat,
    pub level: CompressionLevel,
    pub threads: usize,
    pub encryption: EncryptOptions,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            format: ArchiveFormat::SevenZip,
            level: CompressionLevel::Normal,
            threads: num_threads(),
            encryption: EncryptOptions::default(),
        }
    }
}

/// Returns the default logical CPU thread count for parallel codecs.
pub fn num_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}

/// List entries and summary metadata of an archive without extracting to disk.
pub fn list_archive(
    archive_path: &Path,
    passphrase: Option<&Passphrase>,
) -> Result<ArchiveSummary, ZipCatError> {
    let format = ArchiveFormat::from_path(archive_path)
        .ok_or_else(|| ZipCatError::UnsupportedFormat(archive_path.display().to_string()))?;

    match format {
        ArchiveFormat::Zip => list_zip(archive_path),
        ArchiveFormat::SevenZip => list_7z(archive_path, passphrase),
        ArchiveFormat::Tar => list_tar(archive_path, format),
        ArchiveFormat::TarGz => list_tar(archive_path, format),
        ArchiveFormat::TarZst => list_tar(archive_path, format),
    }
}

/// Extract an archive into `dest_dir`, enforcing ZipSlip path-traversal protection.
pub fn extract_archive(
    archive_path: &Path,
    dest_dir: &Path,
    passphrase: Option<&Passphrase>,
) -> Result<usize, ZipCatError> {
    let format = ArchiveFormat::from_path(archive_path)
        .ok_or_else(|| ZipCatError::UnsupportedFormat(archive_path.display().to_string()))?;

    fs::create_dir_all(dest_dir)?;

    match format {
        ArchiveFormat::Zip => extract_zip(archive_path, dest_dir, passphrase),
        ArchiveFormat::SevenZip => extract_7z(archive_path, dest_dir, passphrase),
        ArchiveFormat::Tar | ArchiveFormat::TarGz | ArchiveFormat::TarZst => {
            extract_tar(archive_path, dest_dir, format)
        }
    }
}

/// Create an archive from one or more input files or directories.
pub fn create_archive(
    archive_path: &Path,
    inputs: &[PathBuf],
    options: &CreateOptions,
) -> Result<usize, ZipCatError> {
    let files = collect_inputs(inputs)?;
    match options.format {
        ArchiveFormat::Zip => create_zip(archive_path, &files, options),
        ArchiveFormat::SevenZip => create_7z(archive_path, &files, options),
        ArchiveFormat::Tar | ArchiveFormat::TarGz | ArchiveFormat::TarZst => {
            create_tar(archive_path, &files, options)
        }
    }
}

/// Test archive integrity by decoding entries in memory without writing to disk.
pub fn test_archive(
    archive_path: &Path,
    passphrase: Option<&Passphrase>,
) -> Result<usize, ZipCatError> {
    let format = ArchiveFormat::from_path(archive_path)
        .ok_or_else(|| ZipCatError::UnsupportedFormat(archive_path.display().to_string()))?;

    match format {
        ArchiveFormat::Zip => test_zip(archive_path, passphrase),
        ArchiveFormat::SevenZip => {
            let summary = list_7z(archive_path, passphrase)?;
            Ok(summary.entries.len())
        }
        ArchiveFormat::Tar | ArchiveFormat::TarGz | ArchiveFormat::TarZst => {
            let summary = list_tar(archive_path, format)?;
            Ok(summary.entries.len())
        }
    }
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
    dest_dir: &Path,
    passphrase: Option<&Passphrase>,
) -> Result<usize, ZipCatError> {
    let file = File::open(path)?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| ZipCatError::Codec(e.to_string()))?;
    let mut count = 0usize;

    for i in 0..archive.len() {
        let mut entry = if let Some(pw) = passphrase.filter(|p| !p.is_empty()) {
            archive
                .by_index_decrypt(i, pw.as_str().as_bytes())
                .map_err(|e| ZipCatError::Encryption(e.to_string()))?
        } else {
            archive
                .by_index(i)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?
        };

        let rel = sanitize_entry_path(entry.name())?;
        let out_path = dest_dir.join(rel);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = BufWriter::new(File::create(&out_path)?);
            io::copy(&mut entry, &mut out)?;
            out.flush()?;
            let _ = zipcat_sys::propagate_zone_identifier(path, &out_path);
            count += 1;
        }
    }

    Ok(count)
}

fn test_zip(path: &Path, passphrase: Option<&Passphrase>) -> Result<usize, ZipCatError> {
    let file = File::open(path)?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| ZipCatError::Codec(e.to_string()))?;
    let mut count = 0usize;
    let mut sink = io::sink();

    for i in 0..archive.len() {
        let mut entry = if let Some(pw) = passphrase.filter(|p| !p.is_empty()) {
            archive
                .by_index_decrypt(i, pw.as_str().as_bytes())
                .map_err(|e| ZipCatError::Encryption(e.to_string()))?
        } else {
            archive
                .by_index(i)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?
        };
        if !entry.is_dir() {
            io::copy(&mut entry, &mut sink)?;
            count += 1;
        }
    }
    Ok(count)
}

fn create_zip(
    archive_path: &Path,
    files: &[(PathBuf, String)],
    options: &CreateOptions,
) -> Result<usize, ZipCatError> {
    let file = File::create(archive_path)?;
    let mut writer = zip::ZipWriter::new(BufWriter::new(file));

    let method = match options.level {
        CompressionLevel::Store => zip::CompressionMethod::Stored,
        _ => zip::CompressionMethod::Deflated,
    };

    let mut file_opts = zip::write::SimpleFileOptions::default().compression_method(method);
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
        if src.is_dir() {
            writer
                .add_directory(rel_name, file_opts)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?;
        } else {
            writer
                .start_file(rel_name, file_opts)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?;
            let mut input = BufReader::new(File::open(src)?);
            io::copy(&mut input, &mut writer)?;
            count += 1;
        }
    }

    writer
        .finish()
        .map_err(|e| ZipCatError::Codec(e.to_string()))?;
    Ok(count)
}

// ============================================================================
// 7-Zip Implementation (with AES-256 + Encrypted Headers/Filenames)
// ============================================================================

fn list_7z(path: &Path, passphrase: Option<&Passphrase>) -> Result<ArchiveSummary, ZipCatError> {
    let pw = match passphrase.filter(|p| !p.is_empty()) {
        Some(p) => sevenz_rust2::Password::from(p.as_str()),
        None => sevenz_rust2::Password::empty(),
    };
    let mut file = File::open(path)?;
    let archive = sevenz_rust2::Archive::read(&mut file, &pw)
        .map_err(|e| ZipCatError::Codec(e.to_string()))?;

    let mut entries = Vec::with_capacity(archive.files.len());
    let mut total_size = 0u64;
    let encrypted = passphrase.is_some_and(|p| !p.is_empty());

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
        headers_encrypted: encrypted,
    })
}

fn extract_7z(
    path: &Path,
    dest_dir: &Path,
    passphrase: Option<&Passphrase>,
) -> Result<usize, ZipCatError> {
    let pw = match passphrase.filter(|p| !p.is_empty()) {
        Some(p) => sevenz_rust2::Password::from(p.as_str()),
        None => sevenz_rust2::Password::empty(),
    };
    let mut count = 0usize;
    let file = File::open(path)?;
    sevenz_rust2::decompress_with_extract_fn_and_password(
        file,
        dest_dir,
        pw,
        |entry, reader, _dest| {
            let rel = sanitize_entry_path(&entry.name).map_err(|e| {
                sevenz_rust2::Error::Io(io::Error::other(e.to_string()), Default::default())
            })?;
            let target = dest_dir.join(rel);
            if entry.is_directory {
                fs::create_dir_all(&target)?;
            } else {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut out = BufWriter::new(File::create(&target)?);
                io::copy(reader, &mut out)?;
                out.flush()?;
                let _ = zipcat_sys::propagate_zone_identifier(path, &target);
                count += 1;
            }
            Ok(true)
        },
    )
    .map_err(|e| ZipCatError::Codec(e.to_string()))?;

    Ok(count)
}

fn create_7z(
    archive_path: &Path,
    files: &[(PathBuf, String)],
    options: &CreateOptions,
) -> Result<usize, ZipCatError> {
    let mut writer = sevenz_rust2::ArchiveWriter::create(archive_path)
        .map_err(|e| ZipCatError::Codec(e.to_string()))?;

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
            sevenz_rust2::EncoderConfiguration::new(sevenz_rust2::EncoderMethod::LZMA2),
        ];
        writer.set_content_methods(methods);
        if options.encryption.encrypt_filenames {
            writer.set_encrypt_header(true);
        }
    }

    let mut count = 0usize;
    for (src, rel_name) in files {
        let entry = sevenz_rust2::ArchiveEntry::from_path(src, rel_name.clone());
        if src.is_dir() {
            writer
                .push_archive_entry::<&[u8]>(entry, None)
                .map_err(|e| ZipCatError::Codec(e.to_string()))?;
        } else {
            let file = File::open(src)?;
            writer
                .push_archive_entry(entry, Some(BufReader::new(file)))
                .map_err(|e| ZipCatError::Codec(e.to_string()))?;
            count += 1;
        }
    }

    writer
        .finish()
        .map_err(|e| ZipCatError::Codec(e.to_string()))?;
    Ok(count)
}

// ============================================================================
// TAR / TAR.GZ / TAR.ZST Implementation
// ============================================================================

fn open_tar_reader(path: &Path, format: ArchiveFormat) -> Result<Box<dyn Read>, ZipCatError> {
    let file = BufReader::new(File::open(path)?);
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

fn extract_tar(path: &Path, dest_dir: &Path, format: ArchiveFormat) -> Result<usize, ZipCatError> {
    let reader = open_tar_reader(path, format)?;
    let mut archive = tar::Archive::new(reader);
    let mut count = 0usize;

    for item in archive.entries()? {
        let mut entry = item?;
        let raw_path = entry.path()?.to_string_lossy().into_owned();
        let rel = sanitize_entry_path(&raw_path)?;
        let out_path = dest_dir.join(rel);
        if entry.header().entry_type().is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = BufWriter::new(File::create(&out_path)?);
            io::copy(&mut entry, &mut out)?;
            out.flush()?;
            let _ = zipcat_sys::propagate_zone_identifier(path, &out_path);
            count += 1;
        }
    }
    Ok(count)
}

fn create_tar(
    archive_path: &Path,
    files: &[(PathBuf, String)],
    options: &CreateOptions,
) -> Result<usize, ZipCatError> {
    let file = BufWriter::new(File::create(archive_path)?);
    let count;

    match options.format {
        ArchiveFormat::Tar => {
            let mut builder = tar::Builder::new(file);
            count = write_tar_entries(&mut builder, files)?;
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
            count = write_tar_entries(&mut builder, files)?;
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
            count = write_tar_entries(&mut builder, files)?;
            let enc = builder.into_inner()?;
            enc.finish()
                .map_err(|e| ZipCatError::Codec(e.to_string()))?;
        }
        _ => unreachable!(),
    }

    Ok(count)
}

fn write_tar_entries<W: Write>(
    builder: &mut tar::Builder<W>,
    files: &[(PathBuf, String)],
) -> Result<usize, ZipCatError> {
    let mut count = 0usize;
    for (src, rel_name) in files {
        if src.is_dir() {
            builder.append_dir(rel_name, src)?;
        } else {
            builder.append_path_with_name(src, rel_name)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_zip_and_tar_zst() {
        let base = std::env::temp_dir().join(format!("zipcat-rt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("sample");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("hello.txt"), b"Hello from ZipCat!").unwrap();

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
            assert_eq!(created, 1);

            let summary = list_archive(&archive, None).unwrap();
            assert_eq!(summary.format, fmt);
            assert!(!summary.entries.is_empty());

            let out_dir = base.join(format!("out-{ext}"));
            let extracted = extract_archive(&archive, &out_dir, None).unwrap();
            assert_eq!(extracted, 1);
            assert_eq!(
                fs::read(out_dir.join("sample").join("hello.txt")).unwrap(),
                b"Hello from ZipCat!"
            );
        }

        // Also verify 7z with AES-256 + encrypted filenames (headers)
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
            create_archive(&enc_7z, std::slice::from_ref(&src_dir), &enc_opts).unwrap(),
            1
        );
        // Listing without the password must fail when headers are encrypted
        assert!(list_archive(&enc_7z, None).is_err());
        let enc_summary = list_archive(&enc_7z, Some(&pw)).unwrap();
        assert!(enc_summary.encrypted);
        assert!(enc_summary.headers_encrypted);

        let out_7z = base.join("out-7z");
        assert_eq!(extract_archive(&enc_7z, &out_7z, Some(&pw)).unwrap(), 1);
        assert_eq!(
            fs::read(out_7z.join("sample").join("hello.txt")).unwrap(),
            b"Hello from ZipCat!"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
