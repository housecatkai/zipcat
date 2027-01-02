//! Dedicated branded GitHub Releases auto-updater (`zipcat-updater.exe`) coordinator
//! with mandatory SHA-256 verification.
//!
//! Checks `https://api.github.com/repos/housecatkai/zipcat/releases` automatically on launch
//! (and periodically while running in the System Tray), downloads the matching MSI installer
//! or Portable ZIP, verifies its `.sha256` checksum, stages and launches the dedicated
//! borderless `zipcat-updater.exe` helper, closes `zipcat.exe` cleanly before the MSI runs,
//! executes `msiexec /qn /norestart` silently, and relaunches `zipcat.exe`.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use serde::Deserialize;

use crate::ZipCatError;
use crate::crypto::hash_file;

pub const GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/housecatkai/zipcat/releases?per_page=10";

const USER_AGENT: &str = concat!("ZipCat/", env!("CARGO_PKG_VERSION"));

/// How ZipCat is currently installed on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallMode {
    /// Installed under Program Files (or `HKLM\Software\Housecat\ZipCat\InstallDir`) via the WiX MSI package.
    Msi,
    /// Running as a portable folder anywhere else on disk.
    Portable,
}

/// Verified update package downloaded to `%TEMP%\zipcat-updates\` and ready to hand off to `zipcat-updater.exe`.
#[derive(Debug, Clone)]
pub struct VerifiedUpdatePackage {
    pub path: PathBuf,
    pub sha256_hex: String,
    pub version_tag: String,
    pub mode: InstallMode,
}

/// Progress/status events emitted by the background auto-update checker & downloader.
#[derive(Debug, Clone)]
pub enum UpdateEvent {
    Checking,
    UpToDate,
    Downloading { version: String },
    ReadyToInstall(VerifiedUpdatePackage),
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
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Debug, Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

/// Detect whether the running executable was installed via the MSI package or is Portable.
pub fn detect_install_mode() -> InstallMode {
    let Ok(exe) = std::env::current_exe() else {
        return InstallMode::Portable;
    };
    detect_install_mode_for_exe(&exe)
}

/// Detect install mode for an explicit executable path (`zipcat.exe` or `zipcat-updater.exe`).
pub fn detect_install_mode_for_exe(exe: &Path) -> InstallMode {
    if let Some(msi_dir) = zipcat_sys::verified_msi_install_dir() {
        let norm = |p: &Path| {
            p.to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_ascii_lowercase()
        };
        if exe.parent().is_some_and(|parent| norm(parent) == norm(&msi_dir)) {
            return InstallMode::Msi;
        }
    }
    let lower = exe.to_string_lossy().to_ascii_lowercase();
    if lower.contains("\\program files\\") || lower.contains("\\program files (x86)\\") {
        InstallMode::Msi
    } else {
        InstallMode::Portable
    }
}

/// Parse a `major.minor.patch` tuple from tags like `v0.1.1-beta`, `0.1.1`, or `v2.1.0`.
pub fn parse_version(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Parse a 64-hex-character SHA-256 string (or `sha256sum`-formatted `<64-hex>  <filename>` line)
/// into its canonical lowercase 64-hex representation.
pub fn parse_sha256_hex(raw: &str) -> Option<String> {
    let token = raw.split_whitespace().next()?.trim();
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(token.to_ascii_lowercase())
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

/// Query GitHub Releases for a newer stable release matching the current install mode.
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

    parse_best_release_from_feed(&body, current_version, mode)
}

pub fn parse_best_release_from_feed(
    body: &str,
    current_version: &str,
    mode: InstallMode,
) -> Result<Option<AvailableRelease>, ZipCatError> {
    let releases: Vec<GhRelease> = serde_json::from_str(body)
        .map_err(|e| ZipCatError::Codec(format!("invalid release JSON: {e}")))?;

    let mut best: Option<AvailableRelease> = None;
    for rel in releases.into_iter().filter(|r| !r.draft && !r.prerelease) {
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

        // Require published `.sha256` companion asset for integrity verification.
        if sha_url.is_none() {
            continue;
        }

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
pub fn download_and_verify_package(
    release: &AvailableRelease,
) -> Result<VerifiedUpdatePackage, ZipCatError> {
    let sha_url = release.sha256_url.as_ref().ok_or_else(|| {
        ZipCatError::Encryption(format!(
            "Release {} is missing its .sha256 checksum file",
            release.tag
        ))
    })?;

    let agent = http_agent();
    let sha_text = agent
        .get(sha_url)
        .call()
        .map_err(|e| ZipCatError::Codec(format!("checksum download failed: {e}")))?
        .body_mut()
        .read_to_string()
        .map_err(|e| ZipCatError::Codec(format!("checksum read failed: {e}")))?;

    let expected = parse_sha256_hex(&sha_text).ok_or_else(|| {
        ZipCatError::Encryption(format!(
            "Invalid SHA-256 checksum format for {}",
            release.asset_name
        ))
    })?;

    let update_dir = std::env::temp_dir().join("zipcat-updates");
    fs::create_dir_all(&update_dir)?;
    let dest_path = update_dir.join(&release.asset_name);

    let mut resp = agent
        .get(&release.asset_url)
        .call()
        .map_err(|e| ZipCatError::Codec(format!("download failed: {e}")))?;
    let mut reader = resp.body_mut().as_reader();
    let mut out = BufWriter::new(File::create(&dest_path)?);
    io::copy(&mut reader, &mut out)?;
    out.flush()?;
    drop(out);

    let actual = hash_file(&dest_path)?.sha256;
    if actual != expected {
        let _ = fs::remove_file(&dest_path);
        return Err(ZipCatError::Encryption(format!(
            "SHA-256 mismatch for {} (expected {expected}, got {actual})",
            release.asset_name
        )));
    }

    Ok(VerifiedUpdatePackage {
        path: dest_path,
        sha256_hex: expected,
        version_tag: release.tag.clone(),
        mode: release.mode,
    })
}

/// Download a release asset and return its verified local path.
pub fn download_and_verify(release: &AvailableRelease) -> Result<PathBuf, ZipCatError> {
    Ok(download_and_verify_package(release)?.path)
}

/// Stage and launch the dedicated branded borderless `zipcat-updater.exe` binary.
///
/// - Copies `zipcat-updater.exe` into a unique per-attempt `%TEMP%\ZipCat-update\v<ver>-<pid>\`
///   folder so `msiexec.exe` (or portable extraction) can replace the installed updater binary
///   without `ERROR_SHARING_VIOLATION`.
/// - For **MSI** installations, elevates `zipcat-updater.exe` (`"runas"`), which ensures
///   `zipcat.exe` has completely closed, holds an anti-TOCTOU read lock on the `.msi`, runs
///   `msiexec.exe /i <msi> /qn /norestart ZIPCAT_FROM_UPDATER=1` silently, and relaunches
///   `zipcat.exe` de-elevated as the desktop user.
/// - For **Portable ZIP** installations, runs `zipcat-updater.exe` without elevation to wait for
///   `zipcat.exe` to close, swap the updated binaries in place, and relaunch `zipcat.exe`.
#[cfg(windows)]
pub fn launch_dedicated_updater(
    pkg: &VerifiedUpdatePackage,
    relaunch_in_background: bool,
) -> Result<(), ZipCatError> {
    // Re-verify on-disk SHA-256 immediately before handing off to the updater process.
    let actual = hash_file(&pkg.path)?.sha256;
    if actual != pkg.sha256_hex {
        return Err(ZipCatError::Encryption(
            "Downloaded installer changed after verification; update aborted.".into(),
        ));
    }

    let current_exe = std::env::current_exe()?;
    let relaunch_gui = current_exe
        .parent()
        .map(|d| d.join("zipcat.exe"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| current_exe.clone());
    let is_gui_caller = current_exe
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("zipcat.exe"));
    let ver_clean = pkg.version_tag.trim().trim_start_matches(['v', 'V']);
    let our_pid = std::process::id();

    let installed_updater = current_exe
        .parent()
        .map(|d| d.join("zipcat-updater.exe"))
        .filter(|p| p.is_file());

    if let Some(src_updater) = installed_updater {
        let base_temp = std::env::temp_dir().join("ZipCat-update");
        if let Ok(entries) = fs::read_dir(&base_temp) {
            for entry in entries.flatten() {
                let _ = fs::remove_dir_all(entry.path());
                let _ = fs::remove_file(entry.path());
            }
        }
        let run_dir = base_temp.join(format!("v{ver_clean}-{our_pid}"));
        fs::create_dir_all(&run_dir)?;
        let staged_updater = run_dir.join("zipcat-updater.exe");
        fs::copy(&src_updater, &staged_updater)?;

        let pkg_flag = match pkg.mode {
            InstallMode::Msi => "--msi",
            InstallMode::Portable => "--portable-zip",
        };
        let wait_flag = if is_gui_caller {
            format!(" --wait-pid {our_pid}")
        } else {
            String::new()
        };
        let bg_flag = if relaunch_in_background {
            " --background"
        } else {
            ""
        };
        let args = format!(
            "{pkg_flag} \"{}\" --sha256 \"{}\" --relaunch \"{}\" --version \"{}\"{wait_flag}{bg_flag}",
            pkg.path.display(),
            pkg.sha256_hex,
            relaunch_gui.display(),
            ver_clean,
        );
        let elevate = matches!(pkg.mode, InstallMode::Msi);
        zipcat_sys::shell_launch(&staged_updater, &args, elevate, relaunch_in_background)?;
        return Ok(());
    }

    // Fallback when running from a dev build without a sibling `zipcat-updater.exe`
    launch_fallback_installer(&pkg.path, pkg.mode, &relaunch_gui)
}

#[cfg(not(windows))]
pub fn launch_dedicated_updater(
    _pkg: &VerifiedUpdatePackage,
    _relaunch_in_background: bool,
) -> Result<(), ZipCatError> {
    Err(ZipCatError::Codec(
        "automatic install is only supported on Windows".into(),
    ))
}

#[cfg(windows)]
fn launch_fallback_installer(
    package_path: &Path,
    mode: InstallMode,
    current_exe: &Path,
) -> Result<(), ZipCatError> {
    use std::process::Command;

    match mode {
        InstallMode::Msi => {
            let pkg_str = package_path.to_string_lossy();
            if pkg_str.contains('"') || pkg_str.chars().any(char::is_control) {
                return Err(ZipCatError::Codec("invalid MSI path".into()));
            }
            let msiexec = zipcat_sys::system_directory()
                .map(|d| d.join("msiexec.exe"))
                .unwrap_or_else(|| PathBuf::from("msiexec.exe"));
            let args = format!("/i \"{pkg_str}\" /qn /norestart RELAUNCH_APP=1");
            zipcat_sys::shell_launch(&msiexec, &args, true, false)?;
            Ok(())
        }
        InstallMode::Portable => {
            let install_dir = current_exe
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
                exe = current_exe.display(),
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

/// Spawn a silent background thread that checks GitHub Releases and downloads + SHA-256-verifies
/// any newer release, emitting [`UpdateEvent::ReadyToInstall`] so the GUI can launch
/// `zipcat-updater.exe` and exit cleanly before the MSI executes.
pub fn spawn_auto_update(current_version: &'static str) -> Receiver<UpdateEvent> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("zipcat-updater-check".into())
        .spawn(move || {
            let _ = tx.send(UpdateEvent::Checking);
            let mode = detect_install_mode();
            match check_for_update(current_version, mode) {
                Ok(None) => {
                    let _ = tx.send(UpdateEvent::UpToDate);
                }
                Ok(Some(release)) => {
                    let ver = release.tag.clone();
                    let _ = tx.send(UpdateEvent::Downloading { version: ver });
                    match download_and_verify_package(&release) {
                        Ok(pkg) => {
                            let _ = tx.send(UpdateEvent::ReadyToInstall(pkg));
                        }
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
        assert_eq!(parse_version("1.2.3.4"), None);

        assert!(is_newer_version("0.1.0", "v0.1.1-beta"));
        assert!(is_newer_version("0.1.1", "v0.2.0"));
        assert!(!is_newer_version("0.1.1", "v0.1.1-beta"));
        assert!(!is_newer_version("0.2.0", "v0.1.9-beta"));
    }

    #[test]
    fn parses_sha256_hex_and_feed_requires_checksum() {
        let valid_sha = "a".repeat(64);
        assert_eq!(
            parse_sha256_hex(&format!("{valid_sha}  ZipCat-2.1.0-x64.msi")),
            Some(valid_sha.clone())
        );
        assert_eq!(parse_sha256_hex("short"), None);
        assert_eq!(parse_sha256_hex(&"z".repeat(64)), None);

        let feed = r#"[
            {
                "tag_name": "v2.1.0",
                "draft": false,
                "prerelease": false,
                "assets": [
                    { "name": "ZipCat-2.1.0-x64.msi", "browser_download_url": "https://example.com/ZipCat-2.1.0-x64.msi" },
                    { "name": "ZipCat-2.1.0-x64.msi.sha256", "browser_download_url": "https://example.com/ZipCat-2.1.0-x64.msi.sha256" }
                ]
            }
        ]"#;
        let rel = parse_best_release_from_feed(feed, "2.0.1", InstallMode::Msi)
            .unwrap()
            .expect("should find v2.1.0 MSI");
        assert_eq!(rel.version, (2, 1, 0));
        assert!(rel.sha256_url.is_some());

        // Missing `.sha256` companion must be skipped
        let no_sha_feed = r#"[
            {
                "tag_name": "v2.1.0",
                "draft": false,
                "prerelease": false,
                "assets": [
                    { "name": "ZipCat-2.1.0-x64.msi", "browser_download_url": "https://example.com/ZipCat-2.1.0-x64.msi" }
                ]
            }
        ]"#;
        assert!(
            parse_best_release_from_feed(no_sha_feed, "2.0.1", InstallMode::Msi)
                .unwrap()
                .is_none()
        );
    }
}
