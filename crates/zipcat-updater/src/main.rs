//! Branded, borderless dedicated updater for ZipCat (`zipcat-updater.exe`),
//! designed consistently with Housecat TaskMan (`TaskCat`) using ZipCat's logo and assets.
//!
//! Responsibilities & Security Guarantees:
//! - Automatically checks GitHub Releases when invoked directly (`--check` or no flags),
//!   or installs a pre-downloaded package (`--msi` / `--portable-zip`) with a mandatory
//!   64-hex-character `--sha256` digest.
//! - Holds a write-denying file lock (`FILE_SHARE_READ` only) on the `.msi` across SHA-256
//!   verification and `msiexec.exe /qn /norestart` execution, eliminating TOCTOU races.
//! - Guarantees `zipcat.exe` (including background System Tray instances) is completely closed
//!   before `msiexec.exe` or file replacement begins.
//! - Runs the MSI silently (`msiexec.exe /i <msi> /qn /norestart ZIPCAT_FROM_UPDATER=1`) with
//!   `CREATE_NO_WINDOW`.
//! - Resolves the post-update `zipcat.exe` from the verified MSI `InstallDir`
//!   (`HKLM\Software\Housecat\ZipCat\InstallDir`), relaunches ZipCat de-elevated as the
//!   interactive desktop user, confirms the respawned process stays alive, and holds the
//!   completion state briefly for clear visual confirmation.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../zipcat-gui/src/logo.rs"]
mod logo;

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, RichText};
use sha2::{Digest, Sha256};
use zipcat_core::updater::{
    InstallMode, check_for_update, detect_install_mode_for_exe, download_and_verify_package,
    parse_sha256_hex,
};
use zipcat_sys::UpdaterInstanceLock;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const UPDATER_MUTEX: &str = r"Local\HousecatZipCatUpdaterActive";
const GUI_STABILITY_WINDOW: Duration = Duration::from_millis(1100);
const POST_DONE_HOLD: Duration = Duration::from_millis(2600);

// Housecat Obsidian & Orange updater design tokens (consistent with TaskCat's `hck-updater.exe`)
const BG_SURFACE: Color32 = Color32::from_rgb(20, 23, 31);
const BG_BORDER: Color32 = Color32::from_rgb(46, 52, 68);
const ACCENT: Color32 = Color32::from_rgb(249, 115, 22);
const GOOD: Color32 = Color32::from_rgb(76, 195, 138);
const BAD: Color32 = Color32::from_rgb(239, 98, 98);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(238, 241, 247);
const TEXT_MUTED: Color32 = Color32::from_rgb(154, 163, 180);

#[derive(Parser, Debug, Clone)]
#[command(name = "zipcat-updater", about = "Dedicated Branded Updater for ZipCat")]
struct Args {
    /// Path to the downloaded `.msi` installer package.
    #[arg(long)]
    msi: Option<PathBuf>,

    /// Path to the downloaded Portable `.zip` package.
    #[arg(long)]
    portable_zip: Option<PathBuf>,

    /// Mandatory expected 64-hex-character SHA-256 digest of `--msi` or `--portable-zip`.
    #[arg(long, default_value = "")]
    sha256: String,

    /// Installed `zipcat.exe` path (validated against verified `InstallDir` in MSI mode).
    #[arg(long)]
    relaunch: Option<PathBuf>,

    /// Target version label (e.g. `2.1.0`).
    #[arg(long, default_value = "")]
    version: String,

    /// Optional PID of the invoking `zipcat.exe` process to wait on before running the installer.
    #[arg(long)]
    wait_pid: Option<u32>,

    /// Relaunch `zipcat.exe` quietly into the System Tray (`--background`) after updating.
    #[arg(long)]
    background: bool,

    /// Automatically check GitHub Releases for a newer ZipCat release, download, close ZipCat,
    /// install silently, and relaunch (default when invoked with no package arguments).
    #[arg(long)]
    check: bool,

    /// Post-install verification & relaunch handoff invoked by WiX `InstallFinalize` if no
    /// primary updater window is currently active.
    #[arg(long)]
    post_install: bool,
}

impl Args {
    fn is_standalone_check(&self) -> bool {
        self.check
            || (self.msi.is_none() && self.portable_zip.is_none() && !self.post_install)
    }
}

#[derive(Clone)]
struct ProgressState {
    heading_override: Option<String>,
    version_badge: String,
    stage: String,
    detail: String,
    progress: f32,
    done: bool,
    quit_immediately: bool,
    error: Option<String>,
}

impl Default for ProgressState {
    fn default() -> Self {
        Self {
            heading_override: None,
            version_badge: String::new(),
            stage: "Preparing update…".into(),
            detail: "Verifying installer package integrity".into(),
            progress: 0.06,
            done: false,
            quit_immediately: false,
            error: None,
        }
    }
}

struct UpdaterApp {
    state: Arc<Mutex<ProgressState>>,
    logo_tex: Option<egui::TextureHandle>,
    done_at: Option<Instant>,
    hwnd: Option<isize>,
    behind_foreground: bool,
    pushed_back_once: bool,
    _instance_lock: Arc<Mutex<Option<UpdaterInstanceLock>>>,
}

impl UpdaterApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        args: Args,
        behind_foreground: bool,
        instance_lock: Option<UpdaterInstanceLock>,
    ) -> Self {
        install_windows_segoe_font(&cc.egui_ctx);

        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BG_SURFACE;
        visuals.window_fill = BG_SURFACE;
        cc.egui_ctx.set_visuals(visuals);
        cc.egui_ctx.all_styles_mut(|style| {
            style.interaction.selectable_labels = false;
        });

        let hwnd = {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            cc.window_handle().ok().and_then(|h| match h.as_raw() {
                RawWindowHandle::Win32(w) => Some(w.hwnd.get()),
                _ => None,
            })
        };
        if let Some(h) = hwnd {
            zipcat_sys::apply_dwm_rounded_frame(h, (46, 52, 68));
            zipcat_sys::install_window_subclass(h);
            if behind_foreground {
                zipcat_sys::place_window_behind_foreground(h);
            }
        }

        let initial = if args.post_install {
            ProgressState {
                heading_override: None,
                version_badge: args.version.clone(),
                stage: "Starting ZipCat…".into(),
                detail: "Launching updated ZipCat application".into(),
                progress: 0.88,
                done: false,
                quit_immediately: false,
                error: None,
            }
        } else if args.is_standalone_check() {
            ProgressState {
                heading_override: Some("ZipCat Updater".into()),
                version_badge: env!("CARGO_PKG_VERSION").to_owned(),
                stage: "Checking for updates…".into(),
                detail: "Contacting GitHub Releases for newer ZipCat packages".into(),
                progress: 0.08,
                done: false,
                quit_immediately: false,
                error: None,
            }
        } else {
            ProgressState {
                version_badge: args.version.clone(),
                ..ProgressState::default()
            }
        };

        let state = Arc::new(Mutex::new(initial));
        let lock_shared = Arc::new(Mutex::new(instance_lock));

        let worker_state = Arc::clone(&state);
        let worker_lock = Arc::clone(&lock_shared);
        let worker_args = args;
        let ctx = cc.egui_ctx.clone();

        std::thread::Builder::new()
            .name("zipcat-updater-worker".into())
            .spawn(move || {
                if worker_args.post_install {
                    relaunch_and_verify_zipcat(&worker_args, &worker_state, &ctx, true);
                } else if worker_args.is_standalone_check() {
                    run_standalone_check_pipeline(worker_args, worker_state, worker_lock, ctx);
                } else {
                    run_install_pipeline(worker_args, worker_state, ctx);
                }
            })
            .expect("spawn zipcat-updater worker thread");

        let logo_tex = Some(cc.egui_ctx.load_texture(
            "zipcat-updater-logo",
            egui::ColorImage::from_rgba_unmultiplied([96, 96], &logo::rgba(96)),
            egui::TextureOptions::LINEAR,
        ));

        Self {
            state,
            logo_tex,
            done_at: None,
            hwnd,
            behind_foreground,
            pushed_back_once: false,
            _instance_lock: lock_shared,
        }
    }
}

impl eframe::App for UpdaterApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if self.behind_foreground && !self.pushed_back_once {
            self.pushed_back_once = true;
            if let Some(h) = self.hwnd {
                zipcat_sys::place_window_behind_foreground(h);
            }
        }
        let ctx = ui.ctx().clone();
        let snap = self.state.lock().map(|s| s.clone()).unwrap_or_default();

        if snap.quit_immediately {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        if snap.done {
            let started = *self.done_at.get_or_insert_with(Instant::now);
            if started.elapsed() >= POST_DONE_HOLD {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
        }

        // Guard against external WM_CLOSE while MSI execution or relaunch is in flight.
        let allow_close = snap.quit_immediately
            || snap.error.is_some()
            || (snap.done && self.done_at.is_some_and(|t| t.elapsed() >= POST_DONE_HOLD));
        if ctx.input(|i| i.viewport().close_requested()) && !allow_close {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }

        let frame = egui::Frame::new()
            .fill(BG_SURFACE)
            .stroke(egui::Stroke::new(1.5, BG_BORDER))
            .corner_radius(12.0)
            .inner_margin(egui::Margin::same(22));

        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            let drag = ui.interact(
                ui.max_rect(),
                egui::Id::unique("zipcat-updater-drag"),
                egui::Sense::drag(),
            );
            if drag.drag_started() {
                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }

            ui.horizontal(|ui| {
                if let Some(tex) = &self.logo_tex {
                    ui.add(egui::Image::new(tex).fit_to_exact_size(egui::vec2(52.0, 52.0)));
                }
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        let heading = if let Some(ref custom) = snap.heading_override {
                            custom.as_str()
                        } else if snap.done {
                            "ZipCat Updated"
                        } else {
                            "Updating ZipCat"
                        };
                        ui.label(
                            RichText::new(heading)
                                .size(20.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        if !snap.version_badge.is_empty() {
                            ui.add_space(4.0);
                            let badge_color = if snap.done { GOOD } else { ACCENT };
                            egui::Frame::new()
                                .fill(badge_color.gamma_multiply(0.18))
                                .corner_radius(5.0)
                                .inner_margin(egui::Margin::symmetric(7, 2))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "v{}",
                                            snap.version_badge
                                                .trim()
                                                .trim_start_matches(['v', 'V'])
                                        ))
                                        .small()
                                        .strong()
                                        .color(badge_color),
                                    );
                                });
                        }
                    });
                    ui.add_space(2.0);
                    ui.label(RichText::new(&snap.stage).size(13.5).color(TEXT_PRIMARY));
                    ui.label(RichText::new(&snap.detail).size(12.0).color(TEXT_MUTED));
                });
            });

            ui.add_space(18.0);

            let bar_color = if snap.error.is_some() {
                BAD
            } else if snap.done {
                GOOD
            } else {
                ACCENT
            };
            let desired = egui::vec2(ui.available_width(), 10.0);
            let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(rect, 5.0, Color32::from_rgb(33, 38, 50));

            let frac = snap.progress.clamp(0.0, 1.0);
            if frac > 0.0 {
                let fill = egui::Rect::from_min_max(
                    rect.min,
                    egui::pos2(rect.left() + rect.width() * frac, rect.bottom()),
                );
                painter.rect_filled(fill, 5.0, bar_color.gamma_multiply(0.85));
            }
            if !snap.done && snap.error.is_none() {
                let t = (ui.input(|i| i.time) * 0.8) as f32;
                let sweep_w = (rect.width() * 0.25).clamp(48.0, 120.0);
                let sx0 = (rect.left() - sweep_w) + (rect.width() + sweep_w) * t.fract();
                let sx1 = sx0 + sweep_w;
                let clamped = egui::Rect::from_min_max(
                    egui::pos2(sx0.max(rect.left()), rect.top()),
                    egui::pos2(sx1.min(rect.right()), rect.bottom()),
                );
                if clamped.width() > 0.5 {
                    painter.rect_filled(clamped, 5.0, bar_color);
                }
            }

            ui.add_space(10.0);
            if let Some(err) = &snap.error {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(err).small().color(BAD));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Close").clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                });
            } else {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{:.0}%", frac * 100.0))
                            .small()
                            .color(TEXT_MUTED),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new("Built by your favorite Housecat")
                                .small()
                                .italics()
                                .color(TEXT_MUTED),
                        );
                    });
                });
            }
        });

        ctx.request_repaint_after(Duration::from_millis(30));
    }
}

fn install_windows_segoe_font(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let segoe = Path::new(r"C:\Windows\Fonts\segoeui.ttf");
    if let Ok(bytes) = fs::read(segoe) {
        fonts
            .font_data
            .insert("SegoeUI".into(), Arc::new(FontData::from_owned(bytes)));
        if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
            prop.insert(0, "SegoeUI".into());
        }
    }
    ctx.set_fonts(fonts);
}

fn set_state(
    state: &Arc<Mutex<ProgressState>>,
    ctx: &egui::Context,
    stage: &str,
    detail: &str,
    progress: f32,
) {
    if let Ok(mut s) = state.lock() {
        s.stage = stage.to_owned();
        s.detail = detail.to_owned();
        s.progress = progress;
    }
    ctx.request_repaint();
}

fn set_error(state: &Arc<Mutex<ProgressState>>, ctx: &egui::Context, err: String) {
    if let Ok(mut s) = state.lock() {
        s.heading_override = None;
        s.stage = "Update failed".to_owned();
        s.detail = "ZipCat could not complete the update.".to_owned();
        s.error = Some(err);
    }
    ctx.request_repaint();
}

fn parse_expected_sha256(raw: &str) -> Result<String, String> {
    parse_sha256_hex(raw).ok_or_else(|| {
        "Missing or invalid 64-character SHA-256 checksum; update aborted.".to_owned()
    })
}

fn compute_sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Resolve the authoritative installed `zipcat.exe` binary.
/// In MSI mode, strictly prefers `HKLM\Software\Housecat\ZipCat\InstallDir` (`Program Files\ZipCat\zipcat.exe`).
fn resolve_verified_zipcat_exe(
    requested_relaunch: Option<&Path>,
    is_msi_mode: bool,
) -> Option<PathBuf> {
    if is_msi_mode && let Some(install_dir) = zipcat_sys::verified_msi_install_dir() {
        let canonical = install_dir.join("zipcat.exe");
        if canonical.is_file() {
            return Some(canonical);
        }
    }
    if let Some(req) = requested_relaunch {
        let is_zipcat = req
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("zipcat.exe"));
        if is_zipcat && req.is_file() {
            return Some(req.to_path_buf());
        }
    }
    if let Ok(self_exe) = std::env::current_exe()
        && let Some(parent) = self_exe.parent()
    {
        let sibling = parent.join("zipcat.exe");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    if let Some(install_dir) = zipcat_sys::verified_msi_install_dir() {
        let canonical = install_dir.join("zipcat.exe");
        if canonical.is_file() {
            return Some(canonical);
        }
    }
    None
}

fn cleanup_temp_downloads(explicit_pkg: Option<&Path>) {
    if let Some(p) = explicit_pkg {
        let _ = fs::remove_file(p);
    }
    let dl_dir = std::env::temp_dir().join("zipcat-updates");
    if let Ok(entries) = fs::read_dir(&dl_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("msi") || e.eq_ignore_ascii_case("zip"))
            {
                let _ = fs::remove_file(p);
            }
        }
    }
}

/// Guarantees that all running `zipcat.exe` processes (including background System Tray instances)
/// have completely exited before `msiexec.exe` or portable binary replacement is triggered.
fn ensure_zipcat_closed(
    args: &Args,
    state: &Arc<Mutex<ProgressState>>,
    ctx: &egui::Context,
) {
    let mut pids = zipcat_sys::live_process_pids("zipcat.exe");
    if let Some(wp) = args.wait_pid
        && wp != 0
        && !pids.contains(&wp)
    {
        pids.push(wp);
    }
    if pids.is_empty() && zipcat_sys::live_process_pids("zipcat.exe").is_empty() {
        return;
    }

    set_state(
        state,
        ctx,
        "Closing ZipCat…",
        "Waiting for ZipCat to close cleanly before installing",
        0.18,
    );

    // 1. Signal graceful exit over ZipCat's Named Pipe IPC (bypasses `close_to_tray` persistence)
    // and post `WM_CLOSE` to any top-level `zipcat.exe` windows.
    let _ = zipcat_sys::try_forward_to_running_instance("__QUIT_FOR_UPDATE__");
    let active_pids = zipcat_sys::live_process_pids("zipcat.exe");
    if !active_pids.is_empty() {
        zipcat_sys::request_close_process_windows(&active_pids);
    }

    if let Some(wp) = args.wait_pid {
        let _ = zipcat_sys::wait_or_terminate_pid(wp, 3500, false);
    }

    // 2. Poll up to 5.5s for graceful process shutdown.
    let graceful_deadline = Instant::now() + Duration::from_millis(5500);
    while Instant::now() < graceful_deadline {
        let rem = zipcat_sys::live_process_pids("zipcat.exe");
        if rem.is_empty() {
            // Brief settle delay so kernel file handles & Named Pipe are released.
            std::thread::sleep(Duration::from_millis(200));
            return;
        }
        let _ = zipcat_sys::try_forward_to_running_instance("__QUIT_FOR_UPDATE__");
        zipcat_sys::request_close_process_windows(&rem);
        std::thread::sleep(Duration::from_millis(160));
    }

    // 3. Fallback: forcefully terminate any wedged `zipcat.exe` instance so `msiexec.exe`
    // never encounters locked binaries or prompts for a reboot.
    for pid in zipcat_sys::live_process_pids("zipcat.exe") {
        let _ = zipcat_sys::wait_or_terminate_pid(pid, 1500, true);
    }
    let final_deadline = Instant::now() + Duration::from_millis(2000);
    while Instant::now() < final_deadline && !zipcat_sys::live_process_pids("zipcat.exe").is_empty()
    {
        std::thread::sleep(Duration::from_millis(120));
    }
}

/// Standalone check-and-update pipeline when `zipcat-updater.exe` is run directly.
fn run_standalone_check_pipeline(
    mut args: Args,
    state: Arc<Mutex<ProgressState>>,
    lock_shared: Arc<Mutex<Option<UpdaterInstanceLock>>>,
    ctx: egui::Context,
) {
    let target_exe = args
        .relaunch
        .clone()
        .or_else(|| resolve_verified_zipcat_exe(None, false))
        .or_else(|| std::env::current_exe().ok());
    let mode = target_exe
        .as_deref()
        .map(detect_install_mode_for_exe)
        .unwrap_or(InstallMode::Msi);

    let current_ver = env!("CARGO_PKG_VERSION");
    match check_for_update(current_ver, mode) {
        Ok(None) => {
            if let Ok(mut s) = state.lock() {
                s.heading_override = Some("ZipCat Up to Date".into());
                s.stage = "You're running the latest release".into();
                s.detail = format!("ZipCat v{current_ver} is already up to date.");
                s.progress = 1.0;
                s.done = true;
            }
            ctx.request_repaint();
        }
        Ok(Some(release)) => {
            let clean_ver = release
                .tag
                .trim()
                .trim_start_matches(['v', 'V'])
                .to_owned();
            if let Ok(mut s) = state.lock() {
                s.heading_override = None;
                s.version_badge = clean_ver.clone();
                s.stage = "Downloading update…".into();
                s.detail = format!("Downloading and verifying {}", release.asset_name);
                s.progress = 0.14;
            }
            ctx.request_repaint();

            let pkg = match download_and_verify_package(&release) {
                Ok(p) => p,
                Err(e) => {
                    set_error(&state, &ctx, format!("Download failed: {e}"));
                    return;
                }
            };

            // If MSI mode and this standalone check process isn't elevated yet, stage a copy
            // in `%TEMP%\ZipCat-update\` and elevate (`runas`) seamlessly.
            if matches!(pkg.mode, InstallMode::Msi)
                && !zipcat_sys::is_current_process_elevated()
                && let Ok(self_exe) = std::env::current_exe()
            {
                let run_dir = std::env::temp_dir()
                    .join("ZipCat-update")
                    .join(format!("v{clean_ver}-{}", std::process::id()));
                let _ = fs::create_dir_all(&run_dir);
                let staged = run_dir.join("zipcat-updater.exe");
                let target_bin = if fs::copy(&self_exe, &staged).is_ok() {
                    staged
                } else {
                    self_exe
                };

                let relaunch_arg = resolve_verified_zipcat_exe(args.relaunch.as_deref(), true)
                    .map(|p| format!(" --relaunch \"{}\"", p.display()))
                    .unwrap_or_default();
                let cmd_args = format!(
                    "--msi \"{}\" --sha256 \"{}\" --version \"{}\"{relaunch_arg}",
                    pkg.path.display(),
                    pkg.sha256_hex,
                    clean_ver
                );

                // Release our single-instance mutex before elevating the child updater window.
                if let Ok(mut guard) = lock_shared.lock() {
                    let _ = guard.take();
                }

                match zipcat_sys::shell_launch(&target_bin, &cmd_args, true, false) {
                    Ok(()) => {
                        if let Ok(mut s) = state.lock() {
                            s.quit_immediately = true;
                        }
                        ctx.request_repaint();
                        return;
                    }
                    Err(e) => {
                        set_error(&state, &ctx, format!("Administrator elevation cancelled: {e}"));
                        return;
                    }
                }
            }

            args.version = clean_ver;
            args.sha256 = pkg.sha256_hex;
            if args.relaunch.is_none() {
                args.relaunch = resolve_verified_zipcat_exe(None, matches!(pkg.mode, InstallMode::Msi));
            }
            match pkg.mode {
                InstallMode::Msi => args.msi = Some(pkg.path),
                InstallMode::Portable => args.portable_zip = Some(pkg.path),
            }
            run_install_pipeline(args, state, ctx);
        }
        Err(e) => {
            set_error(&state, &ctx, e.to_string());
        }
    }
}

fn run_install_pipeline(args: Args, state: Arc<Mutex<ProgressState>>, ctx: egui::Context) {
    if let Ok(mut s) = state.lock() {
        s.heading_override = None;
        if !args.version.is_empty() {
            s.version_badge = args.version.clone();
        }
    }

    let expected_sha = match parse_expected_sha256(&args.sha256) {
        Ok(s) => s,
        Err(msg) => {
            set_error(&state, &ctx, msg);
            return;
        }
    };

    if let Some(msi_path) = args.msi.as_deref() {
        run_msi_pipeline(&args, msi_path, &expected_sha, &state, &ctx);
    } else if let Some(zip_path) = args.portable_zip.as_deref() {
        run_portable_pipeline(&args, zip_path, &expected_sha, &state, &ctx);
    } else {
        set_error(
            &state,
            &ctx,
            "Missing --msi or --portable-zip package path; update aborted.".into(),
        );
    }
}

fn run_msi_pipeline(
    args: &Args,
    msi_path: &Path,
    expected_sha: &str,
    state: &Arc<Mutex<ProgressState>>,
    ctx: &egui::Context,
) {
    // 1. Open `.msi` with `FILE_SHARE_READ` ONLY (denying concurrent writes & deletes)
    // and hold `msi_lock` across SHA-256 verification AND the entire `msiexec.exe` run!
    set_state(
        state,
        ctx,
        "Verifying installer…",
        "Locking MSI package and checking SHA-256 integrity",
        0.10,
    );
    let mut msi_lock = match zipcat_sys::open_read_locked(msi_path) {
        Ok(f) => f,
        Err(e) => {
            set_error(state, ctx, format!("Cannot lock installer for verification: {e}"));
            return;
        }
    };
    let mut bytes = Vec::new();
    if let Err(e) = msi_lock.read_to_end(&mut bytes) {
        set_error(state, ctx, format!("Cannot read installer package: {e}"));
        return;
    }
    let actual_sha = compute_sha256_hex(&bytes);
    drop(bytes); // Release RAM buffer while keeping `msi_lock` handle open!

    if actual_sha != expected_sha {
        set_error(
            state,
            ctx,
            "Installer SHA-256 checksum mismatch; update aborted.".into(),
        );
        return;
    }

    // 2. Ensure `zipcat.exe` (window + System Tray) is 100% closed before triggering `msiexec`.
    ensure_zipcat_closed(args, state, ctx);

    // 3. Run `msiexec.exe /i <msi> /qn /norestart ZIPCAT_FROM_UPDATER=1` silently.
    set_state(
        state,
        ctx,
        "Installing update…",
        "Applying ZipCat MSI package silently in the background",
        0.28,
    );

    let msiexec = zipcat_sys::system_directory()
        .map(|d| d.join("msiexec.exe"))
        .unwrap_or_else(|| PathBuf::from("msiexec.exe"));

    let mut cmd = Command::new(&msiexec);
    cmd.arg("/i")
        .arg(msi_path)
        .args(["/qn", "/norestart", "ZIPCAT_FROM_UPDATER=1"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            set_error(state, ctx, format!("Could not start Windows Installer: {e}"));
            return;
        }
    };

    let install_start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let code = status.code().unwrap_or(-1);
                if code != 0 && code != 3010 && code != 1641 {
                    set_error(
                        state,
                        ctx,
                        format!("Windows Installer exited with error code {code}."),
                    );
                    return;
                }
                break;
            }
            Ok(None) => {
                let elapsed = install_start.elapsed().as_secs_f32();
                let p = 0.28 + (0.56 * (1.0 - (-elapsed / 9.0).exp()));
                set_state(
                    state,
                    ctx,
                    "Installing update…",
                    "Updating ZipCat binaries, CLI, and Explorer integration",
                    p,
                );
                std::thread::sleep(Duration::from_millis(80));
            }
            Err(e) => {
                set_error(state, ctx, format!("Installer wait error: {e}"));
                return;
            }
        }
    }

    // Release the read lock now that `msiexec` has finished so temp files can be deleted.
    drop(msi_lock);
    cleanup_temp_downloads(Some(msi_path));

    // 4. Relaunch updated `zipcat.exe` de-elevated and confirm it spawned cleanly.
    relaunch_and_verify_zipcat(args, state, ctx, true);
}

fn run_portable_pipeline(
    args: &Args,
    zip_path: &Path,
    expected_sha: &str,
    state: &Arc<Mutex<ProgressState>>,
    ctx: &egui::Context,
) {
    set_state(
        state,
        ctx,
        "Verifying package…",
        "Locking portable ZIP and checking SHA-256 integrity",
        0.10,
    );
    let mut zip_lock = match zipcat_sys::open_read_locked(zip_path) {
        Ok(f) => f,
        Err(e) => {
            set_error(state, ctx, format!("Cannot lock portable archive: {e}"));
            return;
        }
    };
    let mut bytes = Vec::new();
    if let Err(e) = zip_lock.read_to_end(&mut bytes) {
        set_error(state, ctx, format!("Cannot read portable archive: {e}"));
        return;
    }
    let actual_sha = compute_sha256_hex(&bytes);
    drop(bytes);

    if actual_sha != expected_sha {
        set_error(
            state,
            ctx,
            "Portable package SHA-256 checksum mismatch; update aborted.".into(),
        );
        return;
    }

    let Some(target_exe) = resolve_verified_zipcat_exe(args.relaunch.as_deref(), false) else {
        set_error(
            state,
            ctx,
            "Could not determine target ZipCat portable folder.".into(),
        );
        return;
    };
    let Some(install_dir) = target_exe.parent() else {
        set_error(state, ctx, "Invalid portable installation directory.".into());
        return;
    };

    // Ensure `zipcat.exe` is completely closed before replacing binaries.
    ensure_zipcat_closed(args, state, ctx);

    set_state(
        state,
        ctx,
        "Installing update…",
        "Extracting and updating portable ZipCat binaries",
        0.42,
    );
    let stage_dir = std::env::temp_dir()
        .join("zipcat-updates")
        .join(format!("stage-{}", std::process::id()));
    let _ = fs::remove_dir_all(&stage_dir);
    if let Err(e) = zipcat_core::archive::extract_archive(zip_path, &stage_dir, None) {
        set_error(state, ctx, format!("Failed extracting update archive: {e}"));
        return;
    }

    // Clean up old `.dll.old` files and rename any Explorer-loaded `zipcat_shell.dll` aside.
    if let Ok(entries) = fs::read_dir(install_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.ends_with(".dll.old") {
                let _ = fs::remove_file(&p);
            } else if name.to_ascii_lowercase().ends_with(".dll") {
                let _ = fs::rename(&p, install_dir.join(format!("{name}.old")));
            }
        }
    }

    set_state(
        state,
        ctx,
        "Installing update…",
        "Applying updated files into ZipCat directory",
        0.74,
    );
    if let Err(e) = copy_dir_recursive(&stage_dir, install_dir) {
        set_error(state, ctx, format!("Failed writing updated binaries: {e}"));
        return;
    }

    let _ = fs::remove_dir_all(&stage_dir);
    drop(zip_lock);
    cleanup_temp_downloads(Some(zip_path));

    relaunch_and_verify_zipcat(args, state, ctx, false);
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_recursive(&p, &target)?;
        } else {
            fs::copy(&p, &target)?;
        }
    }
    Ok(())
}

/// Relaunch `zipcat.exe` as the interactive desktop user and verify the respawned process
/// stays alive across startup initialization.
fn relaunch_and_verify_zipcat(
    args: &Args,
    state: &Arc<Mutex<ProgressState>>,
    ctx: &egui::Context,
    is_msi_mode: bool,
) {
    set_state(
        state,
        ctx,
        "Starting ZipCat…",
        "Launching updated ZipCat application",
        0.90,
    );

    if let Some(verified_gui) = resolve_verified_zipcat_exe(args.relaunch.as_deref(), is_msi_mode)
        && !zipcat_sys::is_current_process_elevated()
    {
        zipcat_sys::ensure_magnet_handler_synced_for_exe(&verified_gui, &args.version);
    }

    let mut gui_ok = !zipcat_sys::live_process_pids("zipcat.exe").is_empty();
    if !gui_ok
        && let Some(verified_gui) = resolve_verified_zipcat_exe(args.relaunch.as_deref(), is_msi_mode)
    {
        let launch_in_bg = args.background || zipcat_sys::has_active_other_foreground_app();
        let launch_args: &[&str] = if launch_in_bg { &["--background"] } else { &[] };

        let _ = zipcat_sys::launch_as_desktop_user(&verified_gui, launch_args);

        let first_wait = Instant::now() + Duration::from_secs(3);
        while Instant::now() < first_wait {
            if !zipcat_sys::live_process_pids("zipcat.exe").is_empty() {
                gui_ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(160));
        }

        // Retry once if Explorer / process creation was momentarily busy right after MSI registration.
        if !gui_ok {
            set_state(
                state,
                ctx,
                "Starting ZipCat…",
                "Respawning ZipCat desktop window",
                0.95,
            );
            let _ = zipcat_sys::launch_as_desktop_user(&verified_gui, launch_args);
            let second_wait = Instant::now() + Duration::from_secs(4);
            while Instant::now() < second_wait {
                if !zipcat_sys::live_process_pids("zipcat.exe").is_empty() {
                    gui_ok = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(160));
            }
        }

        if gui_ok {
            set_state(
                state,
                ctx,
                "Starting ZipCat…",
                "Confirming ZipCat interface is active",
                0.98,
            );
            let stability_deadline = Instant::now() + GUI_STABILITY_WINDOW;
            while Instant::now() < stability_deadline {
                std::thread::sleep(Duration::from_millis(180));
                if zipcat_sys::live_process_pids("zipcat.exe").is_empty() {
                    gui_ok = false;
                    break;
                }
            }
            if !gui_ok {
                let _ = zipcat_sys::launch_as_desktop_user(&verified_gui, launch_args);
                let retry_wait = Instant::now() + Duration::from_secs(3);
                while Instant::now() < retry_wait {
                    if !zipcat_sys::live_process_pids("zipcat.exe").is_empty() {
                        gui_ok = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(160));
                }
            }
        }
    }

    let ver_label = args.version.trim().trim_start_matches(['v', 'V']);
    let app_label = if ver_label.is_empty() {
        "ZipCat".to_owned()
    } else {
        format!("ZipCat v{ver_label}")
    };
    let detail = if gui_ok {
        format!("{app_label} has respawned and is ready.")
    } else {
        format!("{app_label} installed — open ZipCat from the Start Menu.")
    };

    if let Ok(mut s) = state.lock() {
        s.heading_override = None;
        s.stage = "Update complete!".to_owned();
        s.detail = detail;
        s.progress = 1.0;
        s.done = true;
    }
    ctx.request_repaint();
}

fn main() -> eframe::Result<()> {
    let args = Args::parse();
    let instance_lock = zipcat_sys::acquire_updater_mutex(UPDATER_MUTEX);
    if instance_lock.is_none() {
        // Another `zipcat-updater.exe` window is already running (including primary updater
        // driving post-install verification + relaunch when WiX triggers `--post-install`).
        return Ok(());
    }

    let behind_foreground =
        (args.background || args.post_install) && zipcat_sys::has_active_other_foreground_app();
    let viewport = egui::ViewportBuilder::default()
        .with_title("ZipCat Updater")
        .with_decorations(false)
        .with_resizable(false)
        .with_active(!behind_foreground)
        .with_inner_size([460.0, 175.0])
        .with_icon(Arc::new(egui::IconData {
            rgba: logo::rgba(64),
            width: 64,
            height: 64,
        }));

    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        centered: true,
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "ZipCat Updater",
        options,
        Box::new(move |cc| {
            Ok(Box::new(UpdaterApp::new(
                cc,
                args,
                behind_foreground,
                instance_lock,
            )))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_or_malformed_sha256_arguments() {
        assert!(parse_expected_sha256("").is_err());
        assert!(parse_expected_sha256("1234").is_err());
        assert!(parse_expected_sha256(&"z".repeat(64)).is_err());
        assert_eq!(
            parse_expected_sha256(&"A".repeat(64)).unwrap(),
            "a".repeat(64)
        );
    }

    #[test]
    fn parses_msi_portable_standalone_and_post_install_cli_modes() {
        let full = Args::try_parse_from([
            "zipcat-updater",
            "--msi",
            r"C:\Temp\ZipCat-2.1.0-x64.msi",
            "--sha256",
            &"b".repeat(64),
            "--relaunch",
            r"C:\Program Files\ZipCat\zipcat.exe",
            "--version",
            "2.1.0",
            "--wait-pid",
            "4242",
            "--background",
        ])
        .unwrap();
        assert!(!full.post_install);
        assert!(!full.is_standalone_check());
        assert_eq!(full.version, "2.1.0");
        assert_eq!(full.wait_pid, Some(4242));
        assert!(full.background);

        let post =
            Args::try_parse_from(["zipcat-updater", "--post-install", "--version", "2.1.0"])
                .unwrap();
        assert!(post.post_install);
        assert!(!post.is_standalone_check());

        let standalone = Args::try_parse_from(["zipcat-updater"]).unwrap();
        assert!(standalone.is_standalone_check());
    }
}
