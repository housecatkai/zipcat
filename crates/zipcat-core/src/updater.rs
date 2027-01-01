//! Silent GitHub Releases auto-updater with SHA-256 verification.
//!
//! Checks `https://api.github.com/repos/housecatkai/zipcat/releases` on launch,
//! downloads the matching MSI installer (when installed under Program Files) or
//! Portable ZIP (when running portably), verifies its `.sha256` checksum, and
//! launches the update seamlessly.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use serde::Deserialize;

use crate::crypto::hash_file;
use crate::ZipCatError;

pub const GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/housecatkai/zipcat/releases?per_page=10";

const USER_AGENT: &str = concat!("ZipCat/", env!("CARGO_PKG_VERSION"));

/// How ZipCat is currently installed on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallMode {
    /// Installed under Program Files via the WiX MSI package.
    Msi,
    /// Running as a portable folder anywhere else on disk.
    Portable,
}

/// Progress/status events emitted by the background auto-updater.
#[derive(Debug, Clone)]
pub enum UpdateEvent {
    Checking,
    UpToDate,
    Downloading { version: String },
    Installing { version: String },
    Failed(String),
}

/// A discovered newer GitHub release ready to download.
#[derive(Debug, Clone)]
pub struct AvailableRelease {
    pub tag: String,
    pub version: (u64, u64, u64),
    pub asset_name: String,
    pub asset_url: String,
    pub sha256_url: Option<String>,
    pub mode: InstallMode,
}

#[derive(Debug, Deserialize)]
struct GhRelease {
    tag_name: String,
    draft: bool,
    assets: Vec<GhAsset>,
}

#[derive(Debug, Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

/// Detect whether the running executable is in Program Files (MSI) or Portable.
pub fn detect_install_mode() -> InstallMode {
    let Ok(exe) = std::env::current_exe() else {
        return InstallMode::Portable;
    };
    let lower = exe.to_string_lossy().to_ascii_lowercase();
    if lower.contains("\\program files\\") || lower.contains("\\program files (x86)\\") {
        InstallMode::Msi
    } else {
        InstallMode::Portable
    }
}

/// Parse a `major.minor.patch` tuple from tags like `v0.1.1-beta`, `0.1.1`, or `v1.2.0`.
pub fn parse_version(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` if `candidate` is strictly newer than `current`.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_version(current), parse_version(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .user_agent(USER_AGENT)
        .build()
        .into()
}

/// Query GitHub Releases for a newer release matching the current install mode.
pub fn check_for_update(
    current_version: &str,
    mode: InstallMode,
) -> Result<Option<AvailableRelease>, ZipCatError> {
    let agent = http_agent();
    let body = agent
        .get(GITHUB_RELEASES_API)
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| ZipCatError::Codec(format!("update check failed: {e}")))?
        .body_mut()
        .read_to_string()
        .map_err(|e| ZipCatError::Codec(format!("failed reading release feed: {e}")))?;

    let releases: Vec<GhRelease> = serde_json::from_str(&body)
        .map_err(|e| ZipCatError::Codec(format!("invalid release JSON: {e}")))?;

    let mut best: Option<AvailableRelease> = None;
    for rel in releases.into_iter().filter(|r| !r.draft) {
        if !is_newer_version(current_version, &rel.tag_name) {
            continue;
        }
        let Some(ver) = parse_version(&rel.tag_name) else {
            continue;
        };

        let wanted_ext = match mode {
            InstallMode::Msi => ".msi",
            InstallMode::Portable => ".zip",
        };
        let Some(asset) = rel
            .assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().ends_with(wanted_ext))
        else {
            continue;
        };

        let sha_name = format!("{}.sha256", asset.name);
        let sha_url = rel
            .assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(&sha_name))
            .map(|a| a.browser_download_url.clone());

        let candidate = AvailableRelease {
            tag: rel.tag_name,
            version: ver,
            asset_name: asset.name.clone(),
            asset_url: asset.browser_download_url.clone(),
            sha256_url: sha_url,
            mode,
        };

        if best.as_ref().is_none_or(|b| candidate.version > b.version) {
            best = Some(candidate);
        }
    }

    Ok(best)
}

/// Download a release asset into `%TEMP%\zipcat-updates\` and verify its SHA-256 checksum.
pub fn download_and_verify(release: &AvailableRelease) -> Result<PathBuf, ZipCatError> {
    let update_dir = std::env::temp_dir().join("zipcat-updates");
    fs::create_dir_all(&update_dir)?;
    let dest_path = update_dir.join(&release.asset_name);

    let agent = http_agent();
    let mut resp = agent
        .get(&release.asset_url)
        .call()
        .map_err(|e| ZipCatError::Codec(format!("download failed: {e}")))?;
    let mut reader = resp.body_mut().as_reader();
    let mut out = BufWriter::new(File::create(&dest_path)?);
    io::copy(&mut reader, &mut out)?;
    out.flush()?;
    drop(out);

    if let Some(sha_url) = &release.sha256_url {
        let sha_text = agent
            .get(sha_url)
            .call()
            .map_err(|e| ZipCatError::Codec(format!("checksum download failed: {e}")))?
            .body_mut()
            .read_to_string()
            .map_err(|e| ZipCatError::Codec(format!("checksum read failed: {e}")))?;

        let expected = sha_text
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let actual = hash_file(&dest_path)?.sha256;
        if expected.len() != 64 || actual != expected {
            let _ = fs::remove_file(&dest_path);
            return Err(ZipCatError::Encryption(format!(
                "SHA-256 mismatch for {} (expected {expected}, got {actual})",
                release.asset_name
            )));
        }
    }

    Ok(dest_path)
}

/// Trigger installation of a verified update package.
///
/// - **MSI**: Launches `msiexec /i <msi> /passive /norestart` so Windows upgrades cleanly.
/// - **Portable ZIP**: Extracts to a staging folder and spawns a detached PowerShell
///   helper that waits for this process to exit, copies the new binaries in place, and
///   relaunches `zipcat.exe`.
#[cfg(windows)]
pub fn launch_installer(package_path: &Path, mode: InstallMode) -> Result<(), ZipCatError> {
    use std::process::Command;

    match mode {
        InstallMode::Msi => {
            Command::new("msiexec.exe")
                .arg("/i")
                .arg(package_path)
                .arg("/passive")
                .arg("/norestart")
                .spawn()?;
            Ok(())
        }
        InstallMode::Portable => {
            let exe = std::env::current_exe()?;
            let install_dir = exe
                .parent()
                .ok_or_else(|| ZipCatError::Codec("cannot determine install directory".into()))?;
            let stage_dir = std::env::temp_dir().join("zipcat-updates").join("stage");
            let _ = fs::remove_dir_all(&stage_dir);
            crate::archive::extract_archive(package_path, &stage_dir, None)?;

            let pid = std::process::id();
            let script_path = std::env::temp_dir()
                .join("zipcat-updates")
                .join("apply-portable-update.ps1");
            let script = format!(
                "$ErrorActionPreference = 'SilentlyContinue'\n\
                 try {{ Wait-Process -Id {pid} -Timeout 15 }} catch {{}}\n\
                 Start-Sleep -Milliseconds 300\n\
                 Remove-Item -Path '{install}\\*.dll.old' -Force\n\
                 Get-ChildItem -Path '{install}\\*.dll' | ForEach-Object {{ Rename-Item -Path $_.FullName -NewName ($_.Name + '.old') -Force }}\n\
                 Copy-Item -Path '{stage}/*' -Destination '{install}' -Recurse -Force\n\
                 Start-Process -FilePath '{exe}'\n",
                stage = stage_dir.display(),
                install = install_dir.display(),
                exe = exe.display(),
            );
            fs::write(&script_path, script)?;

            Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-WindowStyle",
                    "Hidden",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                ])
                .arg(&script_path)
                .spawn()?;
            Ok(())
        }
    }
}

#[cfg(not(windows))]
pub fn launch_installer(_package_path: &Path, _mode: InstallMode) -> Result<(), ZipCatError> {
    Err(ZipCatError::Codec(
        "automatic install is only supported on Windows".into(),
    ))
}

/// Spawn a silent background thread on app launch that checks GitHub Releases,
/// downloads + verifies any newer release, and triggers installation automatically.
pub fn spawn_auto_update(current_version: &'static str) -> Receiver<UpdateEvent> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("zipcat-updater".into())
        .spawn(move || {
            let _ = tx.send(UpdateEvent::Checking);
            let mode = detect_install_mode();
            match check_for_update(current_version, mode) {
                Ok(None) => {
                    let _ = tx.send(UpdateEvent::UpToDate);
                }
                Ok(Some(release)) => {
                    let ver = release.tag.clone();
                    let _ = tx.send(UpdateEvent::Downloading {
                        version: ver.clone(),
                    });
                    match download_and_verify(&release) {
                        Ok(path) => match launch_installer(&path, release.mode) {
                            Ok(()) => {
                                let _ = tx.send(UpdateEvent::Installing { version: ver });
                            }
                            Err(e) => {
                                let _ = tx.send(UpdateEvent::Failed(e.to_string()));
                            }
                        },
                        Err(e) => {
                            let _ = tx.send(UpdateEvent::Failed(e.to_string()));
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(UpdateEvent::Failed(e.to_string()));
                }
            }
        })
        .ok();
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_compares_versions() {
        assert_eq!(parse_version("v0.1.0-beta"), Some((0, 1, 0)));
        assert_eq!(parse_version("0.1.1"), Some((0, 1, 1)));
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));

        assert!(is_newer_version("0.1.0", "v0.1.1-beta"));
        assert!(is_newer_version("0.1.1", "v0.2.0"));
        assert!(!is_newer_version("0.1.1", "v0.1.1-beta"));
        assert!(!is_newer_version("0.2.0", "v0.1.9-beta"));
    }
}
