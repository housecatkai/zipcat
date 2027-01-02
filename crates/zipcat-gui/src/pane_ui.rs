//! Clean, spacious, dynamically responsive 7-Zip + Windows-File-Explorer workspace:
//! - Windows-Explorer-style hybrid Address Bar (clickable breadcrumb path segments + click
//!   blank area / `Ctrl+L` / `Alt+D` to edit full path or `sftp://`, `ftps://`, `ftp://` URI)
//! - Remote Server Connection Strip with **Unencrypted FTP Warning Icon**, one-click
//!   **Open in Both Panes**, and **Instant Server-Side Copy / Move (`⚡`)** when both Dual-Pane
//!   views share the same remote server
//! - Single / Dual-Pane Explorer tables (`Local`, `Archive`, `Remote`, and `RemoteArchive`).

use std::path::{Path, PathBuf};

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Id, Layout, Margin, Pos2, Rect, RichText, Sense,
    Stroke, StrokeKind, TextureHandle, TextureOptions, Ui, Vec2,
};
use egui_extras::{Column, TableBuilder};
use zipcat_core::ArchiveFormat;
use zipcat_core::fs_nav::format_bytes;
use zipcat_net::{RemoteEntry, SessionId};
use zipcat_vc::{VcMountId, is_veracrypt_extension};

use crate::logo;
use crate::state::{
    ExplorerPane, HistoryEntry, PaneLocation, RemoteMkdirModalState, SortCol, ZipCatApp,
    reveal_in_explorer,
};
use crate::theme::{self, ACCENT, ACCENT_BTN, BLUE, GREEN, PURPLE, Palette, WARN, icon};
use crate::vc_modals_ui::{VcMkdirModalState, VcModalTab};

const CELL_PAD_X: i8 = 12;
const HEADER_HEIGHT: f32 = 32.0;
const ROW_HEIGHT: f32 = 32.0;

enum PaneAction {
    FocusThisPane,
    SubmitAddress(String),
    EnterLocalDir(PathBuf),
    EnterArchive(PathBuf),
    SetArchiveSubpath(String),
    EnterRemoteDir {
        session_id: SessionId,
        remote_dir: String,
    },
    EnterRemoteZip {
        session_id: SessionId,
        remote_zip_path: String,
        remote_zip_size: u64,
    },
    CloneRemoteToOtherPane,
    PromptRemoteMkdir {
        session_id: SessionId,
        parent_dir: String,
    },
    DisconnectRemote,
    GoUp,
    GoBack,
    GoForward,
    Refresh,
    OpenExtract,
    OpenCompress(bool),
    OpenEncrypt,
    TestArchive,
    DeleteSelected,
    DualTransferCopy,
    DualTransferMove,
    RevealOnDisk(PathBuf),
    CopyText(String),
    StartOutboundDrag(String),
    MountVeraCryptFile(PathBuf),
    OpenVcHeaderTools(PathBuf),
    EnterVcDir {
        mount_id: VcMountId,
        vc_dir: String,
    },
    CloneVcToOtherPane,
    PromptVcMkdir {
        mount_id: VcMountId,
        parent_vc_dir: String,
    },
    DismountVc(VcMountId),
}

#[derive(Clone)]
struct DualTransferContext {
    copy_label: String,
    copy_tip: String,
    move_label: Option<String>,
    move_tip: String,
    same_server_instant: bool,
}

pub fn render_workspace(ui: &mut Ui, app: &mut ZipCatApp, p: &Palette) {
    let ctx = ui.ctx().clone();
    egui::CentralPanel::default()
        .frame(
            egui::Frame::new()
                .fill(p.canvas_bg)
                .inner_margin(Margin::symmetric(10, 10)),
        )
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            // 0. One-Click Default Archive Handler Prompt Banner
            if !app.is_default_handler && !app.prefs.dismissed_default_app_prompt {
                render_default_handler_prompt(ui, app, p);
            }

            // 1. Archive Info Strip (when browsing inside a local or remote archive)
            if app.active_pane().is_in_archive() {
                render_archive_info_strip(ui, app, p);
            }

            // 2. Live Multi-Threaded Archive Job Progress Banner (when active)
            render_job_banner(ui, app, p);

            // 3. Single-Pane or Dual-Pane File, Archive & Network Explorer
            let avail_h = ui.available_height().max(0.0);
            let show_grid = false;
            let filter = app.filter.trim().to_ascii_lowercase();

            if app.prefs.dual_pane {
                let total_w = ui.available_width();
                let gap = 12.0;
                let usable_w = (total_w - gap).max(120.0);
                let left_w = (usable_w * 0.5).floor();
                let right_w = (usable_w - left_w).max(60.0);

                let same_server = app.both_panes_on_same_server();
                let active_idx = app.active_tab_index();
                let left_ctx = compute_dual_context(
                    &app.secondary_pane.location,
                    &app.tabs[active_idx].location,
                    true,
                    same_server,
                );
                let right_ctx = compute_dual_context(
                    &app.tabs[active_idx].location,
                    &app.secondary_pane.location,
                    false,
                    same_server,
                );

                let mut left_actions = Vec::new();
                let mut right_actions = Vec::new();
                let mut left_rect = Rect::NOTHING;
                let mut right_rect = Rect::NOTHING;

                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;

                    let left_resp = ui.allocate_ui_with_layout(
                        Vec2::new(left_w, avail_h),
                        Layout::top_down(Align::Min),
                        |ui| {
                            render_single_pane(
                                ui,
                                "secondary_pane",
                                &mut app.secondary_pane,
                                app.secondary_focused,
                                true,
                                same_server,
                                show_grid,
                                &filter,
                                left_ctx.as_ref(),
                                p,
                                &mut left_actions,
                            );
                        },
                    );
                    left_rect = left_resp.response.rect;

                    let right_resp = ui.allocate_ui_with_layout(
                        Vec2::new(right_w, avail_h),
                        Layout::top_down(Align::Min),
                        |ui| {
                            let active_idx = app.active_tab_index();
                            render_single_pane(
                                ui,
                                "primary_pane",
                                &mut app.tabs[active_idx],
                                !app.secondary_focused,
                                true,
                                same_server,
                                show_grid,
                                &filter,
                                right_ctx.as_ref(),
                                p,
                                &mut right_actions,
                            );
                        },
                    );
                    right_rect = right_resp.response.rect;
                });

                for act in left_actions {
                    apply_pane_action(app, true, act, &ctx);
                }
                for act in right_actions {
                    apply_pane_action(app, false, act, &ctx);
                }

                // Activate whichever pane the user clicks anywhere inside (blank table space,
                // header, address bar, or any item) so the subtle active-pane glow and sidebar
                // Places & Drives always track the user's selected pane immediately.
                if let Some(pt) = ctx.input(|i| {
                    (i.pointer.primary_pressed() || i.pointer.secondary_pressed())
                        .then(|| i.pointer.interact_pos())
                        .flatten()
                }) {
                    if left_rect.contains(pt) && !app.secondary_focused {
                        app.secondary_focused = true;
                        app.sync_inspector();
                    } else if right_rect.contains(pt) && app.secondary_focused {
                        app.secondary_focused = false;
                        app.sync_inspector();
                    }
                }

                // Active Dual-Pane Drag-to-Copy overlay & drop target handling
                if let Some(drag) = app.internal_drag.clone() {
                    let mouse_down = zipcat_sys::is_primary_mouse_down();
                    let pointer_pos = ctx.input(|i| i.pointer.latest_pos());
                    let esc = ctx.input(|i| i.key_pressed(egui::Key::Escape));
                    let target_rect = if drag.source_is_secondary {
                        right_rect
                    } else {
                        left_rect
                    };
                    let hovering_target =
                        pointer_pos.is_some_and(|pt| target_rect.contains(pt));

                    if esc {
                        app.internal_drag = None;
                        ctx.stop_dragging();
                    } else if mouse_down {
                        // Seamless hand-off to native Windows OLE outbound drag when leaving ZipCat
                        let outside_window = pointer_pos
                            .is_none_or(|pt| !ctx.content_rect().shrink(6.0).contains(pt));
                        if outside_window {
                            app.internal_drag = None;
                            app.prepare_outbound_drag(
                                drag.source_is_secondary,
                                &drag.dragged_name,
                            );
                        } else {
                            let overlay = ctx.layer_painter(egui::LayerId::new(
                                egui::Order::Foreground,
                                Id::unique("dual_pane_drop_overlay"),
                            ));
                            if hovering_target {
                                overlay.rect_filled(
                                    target_rect,
                                    theme::SURFACE_RADIUS,
                                    ACCENT.gamma_multiply(0.08),
                                );
                                overlay.rect_stroke(
                                    target_rect,
                                    theme::SURFACE_RADIUS,
                                    Stroke::new(2.0_f32, ACCENT),
                                    StrokeKind::Inside,
                                );
                                let badge_rect = Rect::from_center_size(
                                    Pos2::new(target_rect.center().x, target_rect.top() + 24.0),
                                    Vec2::new(210.0, 26.0),
                                );
                                overlay.rect_filled(
                                    badge_rect,
                                    theme::CONTROL_RADIUS,
                                    ACCENT_BTN,
                                );
                                overlay.text(
                                    badge_rect.center(),
                                    egui::Align2::CENTER_CENTER,
                                    "Drop here to Copy (original kept)",
                                    FontId::proportional(11.8),
                                    Color32::WHITE,
                                );
                            }
                            if let Some(pt) = pointer_pos {
                                let pill_pos = Pos2::new(pt.x + 14.0, pt.y + 14.0);
                                egui::Area::new(Id::unique("dual_pane_drag_cursor_pill"))
                                    .order(egui::Order::Tooltip)
                                    .fixed_pos(pill_pos)
                                    .interactable(false)
                                    .show(&ctx, |ui| {
                                        egui::Frame::new()
                                            .fill(p.window_bg)
                                            .stroke(Stroke::new(
                                                1.2_f32,
                                                if hovering_target { ACCENT } else { p.border_ctrl },
                                            ))
                                            .corner_radius(theme::CONTROL_RADIUS)
                                            .inner_margin(Margin::symmetric(10, 5))
                                            .show(ui, |ui| {
                                                ui.horizontal(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 6.0;
                                                    ui.label(
                                                        RichText::new("+")
                                                            .size(12.5)
                                                            .strong()
                                                            .color(GREEN),
                                                    );
                                                    ui.label(
                                                        RichText::new(&drag.label)
                                                            .size(12.0)
                                                            .strong()
                                                            .color(p.text_primary),
                                                    );
                                                });
                                            });
                                    });
                            }
                            ctx.set_cursor_icon(if hovering_target {
                                egui::CursorIcon::Copy
                            } else {
                                egui::CursorIcon::Grabbing
                            });
                            ctx.request_repaint();
                        }
                    } else {
                        let finished = app.internal_drag.take();
                        ctx.stop_dragging();
                        if hovering_target
                            && let Some(d) = finished
                        {
                            app.finish_dual_pane_drop_copy(d);
                        }
                    }
                }
            } else {
                let mut actions = Vec::new();
                let active_idx = app.active_tab_index();
                ui.allocate_ui_with_layout(
                    Vec2::new(ui.available_width(), avail_h),
                    Layout::top_down(Align::Min),
                    |ui| {
                        render_single_pane(
                            ui,
                            "primary_pane",
                            &mut app.tabs[active_idx],
                            true,
                            false,
                            false,
                            show_grid,
                            &filter,
                            None,
                            p,
                            &mut actions,
                        );
                    },
                );
                for act in actions {
                    apply_pane_action(app, false, act, &ctx);
                }
            }
        });
}

fn compute_dual_context(
    src: &PaneLocation,
    dst: &PaneLocation,
    is_left: bool,
    same_server: bool,
) -> Option<DualTransferContext> {
    let arrow = if is_left { "→" } else { "←" };
    match (src, dst) {
        (PaneLocation::Remote { .. }, PaneLocation::Remote { .. }) if same_server => {
            Some(DualTransferContext {
                copy_label: if is_left {
                    format!("⚡ Copy {arrow}")
                } else {
                    format!("{arrow} ⚡ Copy")
                },
                copy_tip: "Instant Server-Side Copy on remote host (zero local download/upload)"
                    .into(),
                move_label: Some(if is_left {
                    format!("⚡ Move {arrow}")
                } else {
                    format!("{arrow} ⚡ Move")
                }),
                move_tip: "Instant Server-Side Move on remote host (atomic rename, zero network bytes)"
                    .into(),
                same_server_instant: true,
            })
        }
        (PaneLocation::Remote { .. }, PaneLocation::Remote { .. }) => Some(DualTransferContext {
            copy_label: if is_left {
                format!("Relay {arrow}")
            } else {
                format!("{arrow} Relay")
            },
            copy_tip: "Stream selected items directly in RAM to the other server".into(),
            move_label: None,
            move_tip: String::new(),
            same_server_instant: false,
        }),
        (PaneLocation::Local { .. }, PaneLocation::Remote { .. }) => Some(DualTransferContext {
            copy_label: if is_left {
                format!("↑ Upload {arrow}")
            } else {
                format!("{arrow} ↑ Upload")
            },
            copy_tip: "Multi-threaded upload of selected local files to remote server (F5)".into(),
            move_label: None,
            move_tip: String::new(),
            same_server_instant: false,
        }),
        (PaneLocation::Remote { .. }, PaneLocation::Local { .. }) => Some(DualTransferContext {
            copy_label: if is_left {
                format!("↓ Download {arrow}")
            } else {
                format!("{arrow} ↓ Download")
            },
            copy_tip: "Multi-threaded download of selected remote files to local folder (F5)".into(),
            move_label: None,
            move_tip: String::new(),
            same_server_instant: false,
        }),
        (PaneLocation::Archive { .. }, PaneLocation::Remote { .. }) => Some(DualTransferContext {
            copy_label: if is_left {
                format!("Stream {arrow}")
            } else {
                format!("{arrow} Stream")
            },
            copy_tip: "Extract & upload directly to remote server with zero temporary disk files"
                .into(),
            move_label: None,
            move_tip: String::new(),
            same_server_instant: false,
        }),
        (PaneLocation::Remote { .. }, PaneLocation::Archive { .. }) => Some(DualTransferContext {
            copy_label: if is_left {
                format!("Pack {arrow}")
            } else {
                format!("{arrow} Pack")
            },
            copy_tip: "Download & pack selected remote files into the other pane's archive".into(),
            move_label: None,
            move_tip: String::new(),
            same_server_instant: false,
        }),
        (PaneLocation::Local { .. }, PaneLocation::Archive { .. }) => Some(DualTransferContext {
            copy_label: if is_left {
                format!("Add {arrow}")
            } else {
                format!("{arrow} Add")
            },
            copy_tip: "Pack selected local files directly into the other pane's archive".into(),
            move_label: None,
            move_tip: String::new(),
            same_server_instant: false,
        }),
        (PaneLocation::Archive { .. }, PaneLocation::Local { .. }) => Some(DualTransferContext {
            copy_label: if is_left {
                format!("Extract {arrow}")
            } else {
                format!("{arrow} Extract")
            },
            copy_tip: "Extract archive into the other pane's local folder".into(),
            move_label: None,
            move_tip: String::new(),
            same_server_instant: false,
        }),
        (PaneLocation::Local { .. }, PaneLocation::Local { .. }) => Some(DualTransferContext {
            copy_label: if is_left {
                format!("Copy {arrow}")
            } else {
                format!("{arrow} Copy")
            },
            copy_tip: "Copy selected files to the other pane".into(),
            move_label: Some(if is_left {
                format!("Move {arrow}")
            } else {
                format!("{arrow} Move")
            }),
            move_tip: "Move selected files to the other pane".into(),
            same_server_instant: false,
        }),
        (PaneLocation::Local { .. }, PaneLocation::VeraCrypt { summary, .. }) => {
            (!summary.read_only).then(|| DualTransferContext {
                copy_label: if is_left {
                    format!("🔒 Encrypt {arrow}")
                } else {
                    format!("{arrow} 🔒 Encrypt")
                },
                copy_tip: "Encrypt & import selected local items into mounted encrypted volume".into(),
                move_label: Some(if is_left {
                    format!("Move {arrow}")
                } else {
                    format!("{arrow} Move")
                }),
                move_tip: "Encrypt into volume and remove plaintext source".into(),
                same_server_instant: false,
            })
        }
        (PaneLocation::VeraCrypt { summary, .. }, PaneLocation::Local { .. }) => {
            Some(DualTransferContext {
                copy_label: if is_left {
                    format!("🔓 Decrypt {arrow}")
                } else {
                    format!("{arrow} 🔓 Decrypt")
                },
                copy_tip: "Decrypt & extract selected vault items to local folder".into(),
                move_label: (!summary.read_only).then(|| {
                    if is_left {
                        format!("Move {arrow}")
                    } else {
                        format!("{arrow} Move")
                    }
                }),
                move_tip: "Extract to local folder and remove from encrypted volume".into(),
                same_server_instant: false,
            })
        }
        (
            PaneLocation::VeraCrypt {
                mount_id: s_id,
                summary: s_sum,
                ..
            },
            PaneLocation::VeraCrypt {
                mount_id: d_id,
                summary: d_sum,
                ..
            },
        ) if !d_sum.read_only => Some(DualTransferContext {
            copy_label: if is_left {
                format!("Vault Copy {arrow}")
            } else {
                format!("{arrow} Vault Copy")
            },
            copy_tip: "Stream directly between mounted encrypted volumes".into(),
            move_label: (!s_sum.read_only).then(|| {
                if s_id == d_id {
                    if is_left {
                        format!("⚡ Move {arrow}")
                    } else {
                        format!("{arrow} ⚡ Move")
                    }
                } else if is_left {
                    format!("Move {arrow}")
                } else {
                    format!("{arrow} Move")
                }
            }),
            move_tip: "Move selected items across encrypted vault folders".into(),
            same_server_instant: s_id == d_id,
        }),
        (PaneLocation::Archive { .. }, PaneLocation::VeraCrypt { summary, .. })
            if !summary.read_only =>
        {
            Some(DualTransferContext {
                copy_label: if is_left {
                    format!("Unpack {arrow}")
                } else {
                    format!("{arrow} Unpack")
                },
                copy_tip: "Extract archive entries directly into the mounted encrypted volume"
                    .into(),
                move_label: None,
                move_tip: String::new(),
                same_server_instant: false,
            })
        }
        _ => None,
    }
}

fn render_default_handler_prompt(ui: &mut Ui, app: &mut ZipCatApp, p: &Palette) {
    let mut set_default = false;
    let mut dismiss = false;

    egui::Frame::new()
        .fill(p.window_bg)
        .stroke(Stroke::new(1.0_f32, ACCENT.gamma_multiply(0.65)))
        .corner_radius(theme::SURFACE_RADIUS)
        .inner_margin(Margin::symmetric(14, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;

                let arch_ico_id = Id::unique("zipcat-archive-filetype-tex");
                let arch_tex = ui
                    .data(|d| d.get_temp::<TextureHandle>(arch_ico_id))
                    .unwrap_or_else(|| {
                        let tex = ui.ctx().load_texture(
                            "zipcat-archive-32",
                            egui::ColorImage::from_rgba_unmultiplied(
                                [32, 32],
                                &logo::archive_rgba(32),
                            ),
                            TextureOptions::LINEAR,
                        );
                        ui.data_mut(|d| d.insert_temp(arch_ico_id, tex.clone()));
                        tex
                    });
                ui.add(egui::Image::new(&arch_tex).fit_to_exact_size(Vec2::new(24.0, 24.0)));

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(
                        RichText::new(
                            "Make ZipCat your default app for archives, encrypted containers & magnet links?",
                        )
                        .size(12.5)
                        .strong()
                        .color(p.text_primary),
                    );
                    ui.label(
                        RichText::new(
                            "Sets all unlocked formats (.7z, .zip, .tar, .gz, .zst, .hc, .torrent, magnet:) in one click and opens Windows Default Apps if confirmation is needed.",
                        )
                        .size(11.3)
                        .color(p.text_weak),
                    );
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if ui.button("Not now").clicked() {
                        dismiss = true;
                    }
                    if theme::primary_button(ui, true, Some(icon::CHECK), "Make ZipCat Default")
                        .clicked()
                    {
                        set_default = true;
                    }
                });
            });
        });

    if set_default {
        app.apply_default_archive_handler();
    } else if dismiss {
        app.dismiss_default_app_prompt();
    }
}

fn render_archive_info_strip(ui: &mut Ui, app: &mut ZipCatApp, p: &Palette) {
    let (summary, is_remote_zip) = match &app.active_pane().location {
        PaneLocation::Archive { summary, .. } => (summary.clone(), false),
        PaneLocation::RemoteArchive { summary, .. } => (summary.clone(), true),
        _ => return,
    };

    let format_badge = if is_remote_zip {
        "Remote ZIP · Sparse Range Stream"
    } else {
        summary.format.short_badge()
    };
    let packed_str = format_bytes(summary.total_packed);
    let ratio_str = format!(
        "({:.1}% of {})",
        summary.ratio_percent(),
        format_bytes(summary.total_size)
    );
    let encrypted = summary.encrypted;
    let headers_encrypted = summary.headers_encrypted;

    let mut click_encrypt = false;
    let mut click_exit_archive = false;

    theme::card_frame(p, Margin::symmetric(14, 7)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;

            theme::status_dot(ui, ACCENT);
            ui.label(
                RichText::new(format_badge)
                    .size(12.3)
                    .strong()
                    .color(p.text_primary),
            );

            ui.label(RichText::new("·").color(p.text_weak));

            ui.label(
                RichText::new(format!("{packed_str} packed"))
                    .size(12.3)
                    .strong()
                    .color(p.text_primary),
            );
            ui.label(RichText::new(ratio_str).size(12.0).color(p.text_weak));

            if !is_remote_zip {
                ui.add_space(6.0);
                let (shield_fill, shield_fg, shield_txt) = if encrypted {
                    (
                        PURPLE.gamma_multiply(0.16),
                        PURPLE,
                        if headers_encrypted {
                            "AES-256 · Filenames Encrypted"
                        } else {
                            "AES-256 · Data Encrypted"
                        },
                    )
                } else {
                    (p.faint_bg, p.text_weak, "Unencrypted · Lock…")
                };

                let shield_resp = egui::Frame::new()
                    .fill(shield_fill)
                    .corner_radius(theme::CONTROL_RADIUS)
                    .inner_margin(Margin::symmetric(8, 2))
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.x = 5.0;
                        let g = if encrypted { icon::LOCK } else { icon::UNLOCK };
                        ui.label(theme::icon_text(ui, g, "🔒", 11.0, shield_fg));
                        ui.label(RichText::new(shield_txt).size(11.5).strong().color(shield_fg));
                    })
                    .response
                    .interact(Sense::click());
                if shield_resp
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text("Configure AES-256 archive & filename encryption")
                    .clicked()
                {
                    click_encrypt = true;
                }
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .small_button(RichText::new("↑ Exit Archive").size(11.5))
                    .on_hover_text("Step back out to the parent folder")
                    .clicked()
                {
                    click_exit_archive = true;
                }
            });
        });
    });

    if click_encrypt {
        app.open_encrypt_dialog();
    }
    if click_exit_archive {
        let is_sec = app.prefs.dual_pane && app.secondary_focused;
        match &app.active_pane().location {
            PaneLocation::Archive { archive_path, .. } => {
                if let Some(parent) = archive_path.parent().map(Path::to_path_buf) {
                    let focus_name = archive_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned());
                    let pane = app.active_pane_mut();
                    pane.navigate_local(parent, true);
                    pane.focused = focus_name;
                    app.sync_inspector();
                }
            }
            PaneLocation::RemoteArchive {
                session_id,
                parent_remote_dir,
                ..
            } => {
                let sid = *session_id;
                let pdir = parent_remote_dir.clone();
                app.navigate_remote_dir(sid, pdir, is_sec, true);
            }
            _ => {}
        }
    }
}

fn render_job_banner(ui: &mut Ui, app: &mut ZipCatApp, p: &Palette) {
    let Some(job) = &app.job else {
        return;
    };
    let snap = job.tracker.snapshot();
    let mut cancel_clicked = false;

    egui::Frame::new()
        .fill(p.window_bg)
        .stroke(Stroke::new(1.0_f32, ACCENT.gamma_multiply(0.85)))
        .corner_radius(theme::SURFACE_RADIUS)
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                theme::status_dot(ui, ACCENT);
                ui.label(
                    RichText::new(&job.title)
                        .size(12.5)
                        .strong()
                        .color(p.text_primary),
                );
                if !snap.phase.is_empty() {
                    ui.label(RichText::new(format!("· {}", snap.phase)).size(11.8).color(p.text_weak));
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button("Cancel").clicked() {
                        cancel_clicked = true;
                    }
                    ui.add_space(8.0);
                    let mut parts = Vec::new();
                    if snap.bytes_total > 0 {
                        parts.push(format!("{:.1}%", snap.fraction * 100.0));
                        parts.push(format!(
                            "{} / {}",
                            format_bytes(snap.bytes_done),
                            format_bytes(snap.bytes_total)
                        ));
                    } else if snap.items_total > 0 {
                        parts.push(format!("{:.0}%", snap.fraction * 100.0));
                    } else {
                        parts.push("Working…".to_owned());
                    }
                    if snap.mib_per_sec > 0.05 {
                        parts.push(format!("{:.1} MiB/s", snap.mib_per_sec));
                    }
                    if let Some(eta) = snap.eta_seconds {
                        let eta_s = if eta >= 3600 {
                            format!("{:02}:{:02}:{:02}", eta / 3600, (eta % 3600) / 60, eta % 60)
                        } else {
                            format!("{:02}:{:02}", eta / 60, eta % 60)
                        };
                        parts.push(format!("ETA {eta_s}"));
                    }
                    if snap.items_total > 0 {
                        parts.push(format!("{}/{} files", snap.items_done, snap.items_total));
                    }
                    ui.label(
                        RichText::new(parts.join(" · "))
                            .monospace()
                            .size(11.5)
                            .color(p.text_secondary),
                    );
                });
            });

            if !snap.current_item.is_empty() {
                ui.add(
                    egui::Label::new(
                        RichText::new(&snap.current_item)
                            .monospace()
                            .size(11.0)
                            .color(p.text_weak),
                    )
                    .truncate(),
                );
            }

            ui.add_space(5.0);
            let (track_rect, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 6.0), Sense::hover());
            ui.painter()
                .rect_filled(track_rect, CornerRadius::same(3), p.extreme_bg);
            if snap.bytes_total == 0 && snap.items_total == 0 {
                // Smooth animated indeterminate shimmer during initial file scan / header read
                let t = (ui.ctx().input(|i| i.time) * 0.85).fract() as f32;
                let seg_w = (track_rect.width() * 0.28).max(36.0);
                let start_x = track_rect.left() - seg_w + (track_rect.width() + seg_w) * t;
                let clipped = Rect::from_min_max(
                    Pos2::new(start_x.max(track_rect.left()), track_rect.top()),
                    Pos2::new((start_x + seg_w).min(track_rect.right()), track_rect.bottom()),
                );
                if clipped.width() > 1.0 {
                    ui.painter()
                        .rect_filled(clipped, CornerRadius::same(3), ACCENT);
                }
            } else {
                let fill_w = (track_rect.width() * snap.fraction.clamp(0.02, 1.0)).max(6.0);
                let fill_rect = Rect::from_min_size(track_rect.min, Vec2::new(fill_w, 6.0));
                ui.painter()
                    .rect_filled(fill_rect, CornerRadius::same(3), ACCENT);
                let inner_grad =
                    Rect::from_min_size(track_rect.min, Vec2::new(fill_w * 0.45, 6.0));
                ui.painter()
                    .rect_filled(inner_grad, CornerRadius::same(3), ACCENT_BTN);
            }
        });

    if cancel_clicked && let Some(job) = &app.job {
        job.tracker.cancel();
    }
}

#[allow(clippy::too_many_arguments)]
fn render_single_pane(
    ui: &mut Ui,
    pane_id: &str,
    pane: &mut ExplorerPane,
    is_focused_pane: bool,
    is_dual_pane_mode: bool,
    same_server_both_panes: bool,
    show_grid: bool,
    filter: &str,
    dual_ctx: Option<&DualTransferContext>,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) {
    let (pane_stroke, pane_shadow) = if is_dual_pane_mode && is_focused_pane {
        (
            Stroke::new(1.25_f32, ACCENT.gamma_multiply(0.75)),
            egui::Shadow {
                offset: [0, 0],
                blur: 14,
                spread: 1,
                color: ACCENT.gamma_multiply(0.26),
            },
        )
    } else if is_focused_pane {
        (Stroke::new(1.0_f32, p.border_ctrl), egui::Shadow::NONE)
    } else {
        (Stroke::new(1.0_f32, p.border_surf), egui::Shadow::NONE)
    };

    egui::Frame::new()
        .fill(p.window_bg)
        .stroke(pane_stroke)
        .shadow(pane_shadow)
        .corner_radius(theme::SURFACE_RADIUS)
        .inner_margin(Margin::ZERO)
        .show(ui, |ui| {
            // Measure inside `egui::Frame` so `2 * pane_stroke.width` is already accounted for
            // and the outer bordered card never exceeds the parent panel's available bounds.
            let inner_w = ui.available_width().max(0.0);
            let inner_h = ui.available_height().max(0.0);
            ui.set_width(inner_w);
            ui.set_max_width(inner_w);
            ui.set_height(inner_h);
            ui.set_max_height(inner_h);
            ui.spacing_mut().item_spacing = Vec2::ZERO;

            // 1. Windows-File-Explorer-style Navigation & Address Bar
            render_explorer_address_bar(ui, pane_id, pane, dual_ctx, p, actions);

            // 2. Remote Server Connection Bar (shown when connected to SFTP/SSH/FTPS/FTP)
            if pane.is_remote() {
                let w = ui.available_width();
                let (div0, _) = ui.allocate_exact_size(Vec2::new(w, 1.0), Sense::hover());
                ui.painter().rect_filled(div0, 0.0, p.border_surf);
                render_remote_connection_strip(
                    ui,
                    pane,
                    is_dual_pane_mode,
                    same_server_both_panes,
                    p,
                    actions,
                );
            } else if pane.is_veracrypt() {
                let w = ui.available_width();
                let (div0, _) = ui.allocate_exact_size(Vec2::new(w, 1.0), Sense::hover());
                ui.painter().rect_filled(div0, 0.0, p.border_surf);
                render_vc_connection_strip(ui, pane, p, actions);
            }

            // Hairline divider above table
            let w = ui.available_width();
            let (div, _) = ui.allocate_exact_size(Vec2::new(w, 1.0), Sense::hover());
            ui.painter().rect_filled(div, 0.0, p.border_surf);

            // 3. File, Archive, or Remote Explorer Table
            ui.push_id(pane_id, |ui| {
                ui.visuals_mut().widgets.noninteractive.bg_stroke = Stroke::new(
                    1.0_f32,
                    p.border_surf
                        .gamma_multiply(if show_grid { 0.65 } else { 0.28 }),
                );
                ui.visuals_mut().widgets.hovered.bg_stroke =
                    Stroke::new(1.5_f32, ACCENT.gamma_multiply(0.75));
                ui.visuals_mut().widgets.active.bg_stroke = Stroke::new(1.5_f32, ACCENT);

                match &pane.location {
                    PaneLocation::Local { .. } => {
                        render_local_table(ui, pane, show_grid, filter, dual_ctx, p, actions);
                    }
                    PaneLocation::Archive { .. } | PaneLocation::RemoteArchive { .. } => {
                        render_archive_table(ui, pane, show_grid, filter, dual_ctx, p, actions);
                    }
                    PaneLocation::Remote { .. } => {
                        render_remote_table(ui, pane, show_grid, filter, dual_ctx, p, actions);
                    }
                    PaneLocation::VeraCrypt { .. } => {
                        render_vc_table(ui, pane, show_grid, filter, dual_ctx, p, actions);
                    }
                }
            });
        });
}

const ADDR_BAR_HEIGHT: f32 = 30.0;
const NAV_BTN_WIDTH: f32 = 28.0;
const TABLE_BOTTOM_INSET: f32 = 4.0;
const TABLE_TRAILING_SPACER: f32 = 6.0;

/// Computes the exact scrollable viewport height available below `TableBuilder::header(HEADER_HEIGHT)`
/// so the `ScrollArea` never extends past the bottom border of the explorer pane card.
#[inline]
fn explorer_table_body_height(ui: &Ui) -> f32 {
    (ui.available_height() - HEADER_HEIGHT - ui.spacing().item_spacing.y - TABLE_BOTTOM_INSET)
        .max(0.0)
}

#[derive(Debug, Clone, Copy)]
struct AddressBarLayoutMetrics {
    back_rect: Rect,
    forward_rect: Rect,
    up_rect: Rect,
    addr_rect: Rect,
    icon_rect: Rect,
    content_center_y: f32,
    trailing_edit_rect: Option<Rect>,
    refresh_rect: Rect,
    dual_copy_rect: Option<Rect>,
    dual_move_rect: Option<Rect>,
}

impl Default for AddressBarLayoutMetrics {
    fn default() -> Self {
        Self {
            back_rect: Rect::NOTHING,
            forward_rect: Rect::NOTHING,
            up_rect: Rect::NOTHING,
            addr_rect: Rect::NOTHING,
            icon_rect: Rect::NOTHING,
            content_center_y: 0.0,
            trailing_edit_rect: None,
            refresh_rect: Rect::NOTHING,
            dual_copy_rect: None,
            dual_move_rect: None,
        }
    }
}

/// Windows File Explorer-style hybrid Navigation & Working Address Bar:
/// - Left: Back, Forward, Up buttons (`28 × 30 px`, vertically flush with the `30 px` Address Box)
/// - Center: Framed `30 px` Address Box displaying the leading location/security icon, clickable
///   breadcrumb segments (or inline `TextEdit` on click-blank-space / `[✎]` / `Ctrl+L` / `Alt+D`)
///   all centered on the exact same vertical midline `addr_rect.center().y`
/// - Right: Contextual Dual-Pane Transfer buttons (`⚡ Copy`, `⚡ Move`) + Refresh (`28 × 30 px`)
fn render_explorer_address_bar(
    ui: &mut Ui,
    pane_id: &str,
    pane: &mut ExplorerPane,
    dual_ctx: Option<&DualTransferContext>,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) -> AddressBarLayoutMetrics {
    let mut metrics = AddressBarLayoutMetrics::default();

    egui::Frame::new()
        .fill(p.faint_bg)
        .corner_radius(CornerRadius {
            nw: 8,
            ne: 8,
            sw: 0,
            se: 0,
        })
        .inner_margin(Margin::symmetric(8, 5))
        .show(ui, |ui| {
            let row_w = ui.available_width();
            ui.allocate_ui_with_layout(
                Vec2::new(row_w, ADDR_BAR_HEIGHT),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_width(row_w);
                    ui.set_min_height(ADDR_BAR_HEIGHT);
                    ui.spacing_mut().item_spacing.x = 3.0;

                    let back_resp =
                        nav_icon_btn(ui, !pane.back_stack.is_empty(), icon::BACK, "←", "Back", p);
                    metrics.back_rect = back_resp.rect;
                    if back_resp.clicked() {
                        actions.push(PaneAction::GoBack);
                    }

                    let fwd_resp = nav_icon_btn(
                        ui,
                        !pane.forward_stack.is_empty(),
                        icon::FORWARD,
                        "→",
                        "Forward",
                        p,
                    );
                    metrics.forward_rect = fwd_resp.rect;
                    if fwd_resp.clicked() {
                        actions.push(PaneAction::GoForward);
                    }

                    let up_resp = nav_icon_btn(
                        ui,
                        true,
                        icon::FOLDER_UP,
                        "↑",
                        "Up one level (Backspace)",
                        p,
                    );
                    metrics.up_rect = up_resp.rect;
                    if up_resp.clicked() {
                        actions.push(PaneAction::GoUp);
                    }

                    ui.add_space(4.0);

                    // Measure exact right-side button widths so the Address Box fills the exact middle
                    // with symmetric 7px breathing room on both sides.
                    let copy_w = dual_ctx.map(|dc| measure_nav_pill_width(ui, &dc.copy_label));
                    let move_w = dual_ctx
                        .and_then(|dc| dc.move_label.as_deref())
                        .map(|lbl| measure_nav_pill_width(ui, lbl));

                    let mut right_total_w = NAV_BTN_WIDTH; // Refresh button
                    if let Some(cw) = copy_w {
                        right_total_w += 4.0 + cw;
                    }
                    if let Some(mw) = move_w {
                        right_total_w += 4.0 + mw;
                    }

                    let addr_w = (ui.available_width() - right_total_w - 7.0).max(110.0);
                    let (addr_rect, _) = ui.allocate_exact_size(
                        Vec2::new(addr_w, ADDR_BAR_HEIGHT),
                        Sense::hover(),
                    );
                    metrics.addr_rect = addr_rect;

                    // Paint outer `30 px` Address Box
                    let addr_stroke = if pane.editing_address {
                        Stroke::new(1.25_f32, ACCENT)
                    } else if pane.is_unencrypted_remote() {
                        Stroke::new(1.0_f32, WARN.gamma_multiply(0.85))
                    } else {
                        Stroke::new(1.0_f32, p.border_ctrl)
                    };
                    ui.painter().rect(
                        addr_rect,
                        theme::CONTROL_RADIUS,
                        p.input_bg,
                        addr_stroke,
                        StrokeKind::Inside,
                    );

                    // Inner content geometry — every element shares `addr_rect.center().y`!
                    let inner_rect = addr_rect.shrink2(Vec2::new(8.0, 0.0));
                    let icon_rect = Rect::from_min_size(
                        Pos2::new(inner_rect.left(), inner_rect.top()),
                        Vec2::new(18.0, ADDR_BAR_HEIGHT),
                    );
                    metrics.icon_rect = icon_rect;
                    draw_address_leading_icon(ui, pane_id, icon_rect, pane, p);

                    if pane.editing_address {
                        let content_left = (icon_rect.right() + 5.0).min(inner_rect.right() - 20.0);
                        let content_w = (inner_rect.right() - content_left).max(40.0);
                        let font = FontId::proportional(12.4);
                        let row_h = ui.fonts_mut(|f| f.row_height(&font));
                        let edit_h = (row_h + 2.0).min(ADDR_BAR_HEIGHT - 2.0);
                        let edit_rect = Rect::from_center_size(
                            Pos2::new(content_left + content_w * 0.5, addr_rect.center().y),
                            Vec2::new(content_w, edit_h),
                        );

                        let edit_id = Id::unique((pane_id, "explorer_addr_input"));
                        let mut child_ui = ui.new_child(
                            egui::UiBuilder::new()
                                .max_rect(edit_rect)
                                .layout(Layout::left_to_right(Align::Center)),
                        );
                        child_ui.spacing_mut().interact_size.y = edit_h;
                        let out = egui::TextEdit::singleline(&mut pane.address_input)
                            .id(edit_id)
                            .frame(egui::Frame::NONE)
                            .margin(Margin::ZERO)
                            .desired_width(content_w)
                            .font(font)
                            .align(egui::Align2::LEFT_CENTER)
                            .hint_text(
                                "Enter path (C:\\...) or remote URI (sftp://user@host/path)…",
                            )
                            .show(&mut child_ui);
                        metrics.content_center_y = out.response.rect.center().y;

                        if pane.focus_address_next_frame {
                            pane.focus_address_next_frame = false;
                            out.response.request_focus();
                            let mut state = out.state;
                            let end = pane.address_input.chars().count();
                            state.cursor.set_char_range(Some(
                                egui::text::CCursorRange::two(
                                    egui::text::CCursor::new(0),
                                    egui::text::CCursor::new(end),
                                ),
                            ));
                            state.store(ui.ctx(), out.response.id);
                        }

                        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let esc = ui.input(|i| i.key_pressed(egui::Key::Escape));
                        if esc {
                            pane.editing_address = false;
                            pane.address_input = pane.display_address();
                        } else if enter {
                            let submitted = pane.address_input.clone();
                            pane.editing_address = false;
                            actions.push(PaneAction::FocusThisPane);
                            actions.push(PaneAction::SubmitAddress(submitted));
                        } else if out.response.lost_focus() {
                            pane.editing_address = false;
                            pane.address_input = pane.display_address();
                        }
                    } else {
                        // Trailing `[✎]` edit button centered vertically on `addr_rect.center().y`
                        let edit_btn_rect = Rect::from_center_size(
                            Pos2::new(inner_rect.right() - 11.0, addr_rect.center().y),
                            Vec2::new(22.0, 22.0),
                        );
                        metrics.trailing_edit_rect = Some(edit_btn_rect);
                        let edit_resp = ui.interact(
                            edit_btn_rect,
                            Id::unique((pane_id, "addr_edit_btn")),
                            Sense::click(),
                        );
                        if edit_resp.hovered() {
                            ui.painter().rect_filled(
                                edit_btn_rect,
                                CornerRadius::same(4),
                                p.row_hover,
                            );
                        }
                        let edit_fg = if edit_resp.hovered() {
                            p.text_primary
                        } else {
                            p.text_weak
                        };
                        if theme::has_icon_font(ui) {
                            ui.painter().text(
                                edit_btn_rect.center(),
                                egui::Align2::CENTER_CENTER,
                                icon::EDIT,
                                FontId::new(11.0, egui::FontFamily::Name(theme::ICON_FONT.into())),
                                edit_fg,
                            );
                        } else {
                            ui.painter().text(
                                edit_btn_rect.center(),
                                egui::Align2::CENTER_CENTER,
                                "✎",
                                FontId::proportional(11.5),
                                edit_fg,
                            );
                        }
                        if edit_resp
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text("Edit full path or enter network URI (Ctrl+L)")
                            .clicked()
                        {
                            actions.push(PaneAction::FocusThisPane);
                            pane.begin_address_edit();
                        }

                        // Breadcrumbs + Click-Blank-Space Band
                        let crumbs_left = (icon_rect.right() + 4.0).min(edit_btn_rect.left() - 8.0);
                        let crumbs_right = (edit_btn_rect.left() - 3.0).max(crumbs_left + 8.0);
                        let crumbs_rect = Rect::from_min_max(
                            Pos2::new(crumbs_left, addr_rect.top()),
                            Pos2::new(crumbs_right, addr_rect.bottom()),
                        );

                        let mut crumb_ui = ui.new_child(
                            egui::UiBuilder::new()
                                .max_rect(crumbs_rect)
                                .layout(Layout::left_to_right(Align::Center)),
                        );
                        crumb_ui.set_clip_rect(crumbs_rect);
                        crumb_ui.spacing_mut().item_spacing.x = 1.0;
                        crumb_ui.spacing_mut().interact_size.y = 22.0;

                        let first_crumb_cy =
                            render_breadcrumbs_crumbs(&mut crumb_ui, pane, p, actions);
                        metrics.content_center_y =
                            first_crumb_cy.unwrap_or_else(|| addr_rect.center().y);

                        let rem_w = crumb_ui.available_width().max(4.0);
                        let (_, blank_resp) = crumb_ui
                            .allocate_exact_size(Vec2::new(rem_w, 24.0), Sense::click());
                        if blank_resp
                            .on_hover_cursor(egui::CursorIcon::Text)
                            .on_hover_text(format!(
                                "{}\nClick to edit path or type sftp://, ftps://, ftp:// URI (Ctrl+L / Alt+D)",
                                pane.display_address()
                            ))
                            .clicked()
                        {
                            actions.push(PaneAction::FocusThisPane);
                            pane.begin_address_edit();
                        }
                    }

                    // Right-side Dual-Pane Transfer & Refresh controls (`30 px` height, flush with Address Box)
                    ui.add_space(4.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;

                        let ref_resp =
                            nav_icon_btn(ui, true, icon::REFRESH, "↻", "Refresh (F5)", p);
                        metrics.refresh_rect = ref_resp.rect;
                        if ref_resp.clicked() {
                            actions.push(PaneAction::Refresh);
                        }

                        if let Some(dc) = dual_ctx {
                            if let Some(mv_lbl) = &dc.move_label {
                                let mv_col = if dc.same_server_instant {
                                    GREEN
                                } else {
                                    p.text_secondary
                                };
                                let mv_resp = nav_pill_btn(ui, mv_lbl, mv_col, &dc.move_tip, p);
                                metrics.dual_move_rect = Some(mv_resp.rect);
                                if mv_resp.clicked() {
                                    actions.push(PaneAction::DualTransferMove);
                                }
                            }

                            let cp_col = if dc.same_server_instant {
                                ACCENT
                            } else {
                                p.accent_text
                            };
                            let cp_resp =
                                nav_pill_btn(ui, &dc.copy_label, cp_col, &dc.copy_tip, p);
                            metrics.dual_copy_rect = Some(cp_resp.rect);
                            if cp_resp.clicked() {
                                actions.push(PaneAction::DualTransferCopy);
                            }
                        }
                    });
                },
            );
        });

    metrics
}

fn draw_address_leading_icon(
    ui: &mut Ui,
    pane_id: &str,
    icon_rect: Rect,
    pane: &ExplorerPane,
    _p: &Palette,
) {
    let (glyph, fallback, size, color, tip): (char, &'static str, f32, Color32, Option<String>) =
        if pane.is_unencrypted_remote() {
            (
                icon::WARNING,
                "⚠",
                13.0,
                WARN,
                Some(
                    "WARNING: Unencrypted plain FTP connection.\nCredentials and transferred files are not encrypted in transit."
                        .into(),
                ),
            )
        } else if pane.is_remote() {
            (
                icon::LOCK,
                "🔒",
                12.5,
                GREEN,
                Some("Encrypted network connection (SSH2 / TLS)".into()),
            )
        } else if pane.is_veracrypt() {
            let hover = match &pane.location {
                PaneLocation::VeraCrypt { summary, .. } => Some(format!(
                    "Mounted ZipCat Encrypted Volume\nCipher: {}\nHeader KDF: {}\nFilesystem: {}",
                    summary.cipher.display_name(),
                    summary.kdf.display_name(),
                    summary.filesystem.short_badge()
                )),
                _ => None,
            };
            (icon::LOCK, "🔒", 12.5, PURPLE, hover)
        } else if pane.is_encrypted_archive() {
            (icon::LOCK, "🔒", 12.5, PURPLE, None)
        } else if pane.is_in_archive() {
            (icon::ARCHIVE, "📦", 12.5, ACCENT, None)
        } else {
            (
                icon::FOLDER,
                "📁",
                13.0,
                Color32::from_rgb(235, 179, 68),
                None,
            )
        };

    if theme::has_icon_font(ui) {
        ui.painter().text(
            icon_rect.center(),
            egui::Align2::CENTER_CENTER,
            glyph,
            FontId::new(size, egui::FontFamily::Name(theme::ICON_FONT.into())),
            color,
        );
    } else {
        ui.painter().text(
            icon_rect.center(),
            egui::Align2::CENTER_CENTER,
            fallback,
            FontId::proportional(size),
            color,
        );
    }

    if let Some(hover_txt) = tip {
        ui.interact(
            icon_rect,
            Id::unique((pane_id, "addr_leading_icon_tip")),
            Sense::hover(),
        )
        .on_hover_text(hover_txt);
    }
}

fn render_remote_connection_strip(
    ui: &mut Ui,
    pane: &ExplorerPane,
    is_dual_pane_mode: bool,
    same_server_both_panes: bool,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) {
    let (session_id, site, cur_dir, loading) = match &pane.location {
        PaneLocation::Remote {
            session_id,
            site,
            remote_dir,
            loading,
            ..
        } => (*session_id, site, remote_dir.as_str(), *loading),
        PaneLocation::RemoteArchive {
            session_id,
            site,
            parent_remote_dir,
            ..
        } => (*session_id, site, parent_remote_dir.as_str(), false),
        _ => return,
    };

    let is_encrypted = site.protocol.is_encrypted();
    let strip_bg = if is_encrypted {
        p.extreme_bg
    } else {
        WARN.gamma_multiply(0.11)
    };

    egui::Frame::new()
        .fill(strip_bg)
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 7.0;

                if is_encrypted {
                    theme::status_dot(ui, GREEN);
                    ui.label(
                        RichText::new(site.protocol.short_badge())
                            .size(11.3)
                            .strong()
                            .color(GREEN),
                    );
                } else {
                    ui.label(theme::icon_text(ui, icon::WARNING, "⚠", 12.0, WARN));
                    ui.label(
                        RichText::new("Unencrypted FTP (Cleartext)")
                            .size(11.4)
                            .strong()
                            .color(WARN),
                    )
                    .on_hover_text(
                        "This FTP session is not encrypted. Switch to SFTP or FTPS for encrypted transport.",
                    );
                }

                ui.label(RichText::new("·").color(p.text_weak));
                ui.add(
                    egui::Label::new(
                        RichText::new(site.display_title())
                            .size(11.5)
                            .strong()
                            .color(p.text_primary),
                    )
                    .truncate(),
                );

                if same_server_both_panes {
                    egui::Frame::new()
                        .fill(ACCENT.gamma_multiply(0.15))
                        .corner_radius(CornerRadius::same(3))
                        .inner_margin(Margin::symmetric(6, 1))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("⚡ Same-Server Instant Copy/Move")
                                    .size(10.8)
                                    .strong()
                                    .color(p.accent_text),
                            );
                        });
                } else if loading {
                    ui.label(RichText::new("Loading…").size(11.2).color(ACCENT));
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;

                    let disc_tip = if is_dual_pane_mode {
                        "Disconnect from remote server on both panes and return to local single-pane mode"
                    } else {
                        "Close this pane's remote view and return to local disk"
                    };
                    if ui
                        .small_button(RichText::new("Disconnect").size(11.0).color(theme::BAD))
                        .on_hover_text(disc_tip)
                        .clicked()
                    {
                        actions.push(PaneAction::DisconnectRemote);
                    }

                    if session_id > 0
                        && ui
                            .small_button(RichText::new("+ Folder").size(11.0))
                            .on_hover_text("Create a new directory on the remote server")
                            .clicked()
                    {
                        actions.push(PaneAction::PromptRemoteMkdir {
                            session_id,
                            parent_dir: cur_dir.to_owned(),
                        });
                    }

                    if session_id > 0 && (!is_dual_pane_mode || !same_server_both_panes)
                        && ui
                            .small_button(
                                RichText::new("⇄ Open in Both Panes")
                                    .size(11.0)
                                    .strong()
                                    .color(p.accent_text),
                            )
                            .on_hover_text(
                                "Mount this same remote server in the opposite pane for instant server-side Copy & Move",
                            )
                            .clicked()
                    {
                        actions.push(PaneAction::CloneRemoteToOtherPane);
                    }
                });
            });
        });
}

fn nav_icon_btn(
    ui: &mut Ui,
    enabled: bool,
    glyph: char,
    fallback: &'static str,
    tip: &str,
    p: &Palette,
) -> egui::Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(NAV_BTN_WIDTH, ADDR_BAR_HEIGHT), sense);
    if enabled {
        if resp.is_pointer_button_down_on() {
            ui.painter().rect(
                rect,
                theme::CONTROL_RADIUS,
                p.ctrl_active,
                Stroke::new(1.0_f32, ACCENT.gamma_multiply(0.6)),
                StrokeKind::Inside,
            );
        } else if resp.hovered() {
            ui.painter().rect(
                rect,
                theme::CONTROL_RADIUS,
                p.ctrl_hover,
                Stroke::new(1.0_f32, p.border_ctrl),
                StrokeKind::Inside,
            );
        }
    }
    let col = if !enabled {
        p.text_weak.gamma_multiply(0.55)
    } else if resp.hovered() {
        p.text_primary
    } else {
        p.text_secondary
    };
    if theme::has_icon_font(ui) {
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            glyph,
            FontId::new(12.2, egui::FontFamily::Name(theme::ICON_FONT.into())),
            col,
        );
    } else {
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            fallback,
            FontId::proportional(13.0),
            col,
        );
    }
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(tip)
    } else {
        resp.on_hover_text(tip)
    }
}

fn measure_nav_pill_width(ui: &mut Ui, label: &str) -> f32 {
    let font = FontId::proportional(11.6);
    let galley = ui.fonts_mut(|f| f.layout_no_wrap(label.to_owned(), font, Color32::WHITE));
    (galley.size().x + 18.0).ceil()
}

fn nav_pill_btn(
    ui: &mut Ui,
    label: &str,
    fg_color: Color32,
    tip: &str,
    p: &Palette,
) -> egui::Response {
    let font = FontId::proportional(11.6);
    let galley = ui.fonts_mut(|f| f.layout_no_wrap(label.to_owned(), font, fg_color));
    let w = (galley.size().x + 18.0).ceil();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, ADDR_BAR_HEIGHT), Sense::click());

    let fill = if resp.is_pointer_button_down_on() {
        p.ctrl_active
    } else if resp.hovered() {
        p.ctrl_hover
    } else {
        p.ctrl_bg
    };
    let border = if resp.hovered() {
        fg_color.gamma_multiply(0.65)
    } else {
        p.border_ctrl
    };
    ui.painter().rect(
        rect,
        theme::CONTROL_RADIUS,
        fill,
        Stroke::new(1.0_f32, border),
        StrokeKind::Inside,
    );
    ui.painter().galley(
        Pos2::new(
            rect.center().x - galley.size().x * 0.5,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        fg_color,
    );
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(tip)
}

fn crumb_chip(ui: &mut Ui, label: &str, color: Color32, p: &Palette) -> egui::Response {
    let font = FontId::proportional(12.2);
    let galley = ui.fonts_mut(|f| f.layout_no_wrap(label.to_owned(), font, color));
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(galley.size().x + 10.0, 22.0), Sense::click());
    if resp.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(4), p.row_hover);
    }
    ui.painter().galley(
        Pos2::new(
            rect.center().x - galley.size().x * 0.5,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        color,
    );
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn crumb_chevron(ui: &mut Ui, text: &str, p: &Palette) {
    let font = FontId::proportional(10.8);
    let galley = ui.fonts_mut(|f| f.layout_no_wrap(text.to_owned(), font, p.text_weak));
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(galley.size().x + 4.0, 22.0), Sense::hover());
    ui.painter().galley(
        Pos2::new(
            rect.center().x - galley.size().x * 0.5,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        p.text_weak,
    );
}

fn render_breadcrumbs_crumbs(
    ui: &mut Ui,
    pane: &ExplorerPane,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) -> Option<f32> {
    let mut first_cy = None;
    match &pane.location {
        PaneLocation::Local { dir, .. } => {
            let mut segments: Vec<(String, PathBuf)> = Vec::new();
            let mut cur = Some(dir.as_path());
            while let Some(path) = cur {
                let label = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| {
                        path.display().to_string().trim_end_matches('\\').to_owned()
                    });
                segments.push((label, path.to_path_buf()));
                cur = path.parent();
            }
            segments.reverse();

            let max_crumbs = if ui.available_width() < 360.0 { 3 } else { 5 };
            let start = segments.len().saturating_sub(max_crumbs);
            if start > 0 {
                crumb_chevron(ui, "… ▸", p);
            }
            for (idx, (label, target_path)) in segments.iter().enumerate().skip(start) {
                let is_last = idx + 1 == segments.len();
                let resp = crumb_chip(
                    ui,
                    label,
                    if is_last {
                        p.text_primary
                    } else {
                        p.text_secondary
                    },
                    p,
                );
                first_cy.get_or_insert(resp.rect.center().y);
                if resp.clicked() {
                    actions.push(PaneAction::FocusThisPane);
                    if !is_last {
                        actions.push(PaneAction::EnterLocalDir(target_path.clone()));
                    }
                }
                if !is_last {
                    crumb_chevron(ui, "▸", p);
                }
            }
        }
        PaneLocation::Archive {
            archive_path,
            subpath,
            ..
        } => {
            if let Some(parent_dir) = archive_path.parent() {
                let parent_name = parent_dir
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| parent_dir.display().to_string());
                let resp = crumb_chip(ui, &parent_name, p.text_weak, p)
                    .on_hover_text("Return to parent folder on disk");
                first_cy.get_or_insert(resp.rect.center().y);
                if resp.clicked() {
                    actions.push(PaneAction::FocusThisPane);
                    actions.push(PaneAction::EnterLocalDir(parent_dir.to_path_buf()));
                }
                crumb_chevron(ui, "▸", p);
            }

            let arch_name = archive_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Archive".into());
            let cy = render_subpath_crumbs(ui, &arch_name, subpath, p, actions);
            first_cy.get_or_insert(cy);
        }
        PaneLocation::Remote {
            session_id,
            site,
            remote_dir,
            ..
        } => {
            let host_root = format!("{}://{}", site.protocol.scheme(), site.host);
            let at_root = remote_dir == "/";
            let resp = crumb_chip(
                ui,
                &host_root,
                if at_root {
                    p.text_primary
                } else {
                    p.accent_text
                },
                p,
            );
            first_cy.get_or_insert(resp.rect.center().y);
            if resp.clicked() {
                actions.push(PaneAction::FocusThisPane);
                if !at_root && *session_id > 0 {
                    actions.push(PaneAction::EnterRemoteDir {
                        session_id: *session_id,
                        remote_dir: "/".into(),
                    });
                }
            }

            let parts: Vec<&str> = remote_dir.split('/').filter(|s| !s.is_empty()).collect();
            let max_crumbs = if ui.available_width() < 340.0 { 2 } else { 4 };
            let start = parts.len().saturating_sub(max_crumbs);
            if start > 0 {
                crumb_chevron(ui, "▸ …", p);
            }
            for (idx, seg) in parts.iter().enumerate().skip(start) {
                let is_last = idx + 1 == parts.len();
                let target_path = format!("/{}", parts[..=idx].join("/"));
                crumb_chevron(ui, "▸", p);
                let c_resp = crumb_chip(
                    ui,
                    seg,
                    if is_last {
                        p.text_primary
                    } else {
                        p.text_secondary
                    },
                    p,
                );
                if c_resp.clicked() && !is_last && *session_id > 0 {
                    actions.push(PaneAction::FocusThisPane);
                    actions.push(PaneAction::EnterRemoteDir {
                        session_id: *session_id,
                        remote_dir: target_path,
                    });
                }
            }
        }
        PaneLocation::RemoteArchive {
            session_id,
            site,
            parent_remote_dir,
            remote_zip_path,
            subpath,
            ..
        } => {
            let host_lbl = format!("{}://{}", site.protocol.scheme(), site.host);
            let h_resp = crumb_chip(ui, &host_lbl, p.text_weak, p)
                .on_hover_text("Return to parent remote directory");
            first_cy.get_or_insert(h_resp.rect.center().y);
            if h_resp.clicked() {
                actions.push(PaneAction::FocusThisPane);
                actions.push(PaneAction::EnterRemoteDir {
                    session_id: *session_id,
                    remote_dir: parent_remote_dir.clone(),
                });
            }
            crumb_chevron(ui, "▸", p);
            let zip_name = remote_zip_path.rsplit('/').next().unwrap_or("archive.zip");
            let cy = render_subpath_crumbs(ui, zip_name, subpath, p, actions);
            first_cy.get_or_insert(cy);
        }
        PaneLocation::VeraCrypt {
            mount_id,
            summary,
            vc_dir,
            ..
        } => {
            let root_lbl = if let Some(d) = summary.drive_letter {
                format!("{d}:\\ ({})", summary.container_name)
            } else {
                format!("vc://{}", summary.container_name)
            };
            let at_root = vc_dir.is_empty();
            let r_resp = crumb_chip(
                ui,
                &root_lbl,
                if at_root { PURPLE } else { p.text_secondary },
                p,
            );
            first_cy.get_or_insert(r_resp.rect.center().y);
            if r_resp.clicked() {
                actions.push(PaneAction::FocusThisPane);
                if !at_root {
                    actions.push(PaneAction::EnterVcDir {
                        mount_id: *mount_id,
                        vc_dir: String::new(),
                    });
                }
            }

            if !at_root {
                let parts: Vec<&str> = vc_dir.split('/').filter(|s| !s.is_empty()).collect();
                let mut acc = String::new();
                for (i, part) in parts.iter().enumerate() {
                    if !acc.is_empty() {
                        acc.push('/');
                    }
                    acc.push_str(part);
                    let is_last = i + 1 == parts.len();
                    crumb_chevron(ui, "▸", p);
                    let c_resp = crumb_chip(
                        ui,
                        part,
                        if is_last {
                            p.text_primary
                        } else {
                            p.text_secondary
                        },
                        p,
                    );
                    let target = acc.clone();
                    if c_resp.clicked() && !is_last {
                        actions.push(PaneAction::FocusThisPane);
                        actions.push(PaneAction::EnterVcDir {
                            mount_id: *mount_id,
                            vc_dir: target,
                        });
                    }
                }
            }
        }
    }
    first_cy
}

fn render_subpath_crumbs(
    ui: &mut Ui,
    arch_name: &str,
    subpath: &str,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) -> f32 {
    let at_root = subpath.is_empty();
    let root_resp = crumb_chip(
        ui,
        arch_name,
        if at_root { ACCENT } else { p.text_secondary },
        p,
    );
    let cy = root_resp.rect.center().y;
    if root_resp.clicked() {
        actions.push(PaneAction::FocusThisPane);
        if !at_root {
            actions.push(PaneAction::SetArchiveSubpath(String::new()));
        }
    }

    if !at_root {
        let parts: Vec<&str> = subpath.split('/').collect();
        let mut acc = String::new();
        for (i, part) in parts.iter().enumerate() {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(part);
            let is_last = i + 1 == parts.len();
            crumb_chevron(ui, "▸", p);
            let c_resp = crumb_chip(
                ui,
                part,
                if is_last {
                    p.text_primary
                } else {
                    p.text_secondary
                },
                p,
            );
            let target = acc.clone();
            if c_resp.clicked() && !is_last {
                actions.push(PaneAction::FocusThisPane);
                actions.push(PaneAction::SetArchiveSubpath(target));
            }
        }
    }
    cy
}

// ============================================================================
// Shared Pixel-Aligned Table Cell Helpers
// ============================================================================

fn header_cell(
    ui: &mut Ui,
    label: &str,
    right_aligned: bool,
    sortable: Option<(bool, bool)>,
    p: &Palette,
) -> egui::Response {
    let rect = ui.max_rect();
    ui.painter().line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        Stroke::new(1.0_f32, p.border_surf),
    );

    let sense = if sortable.is_some() {
        Sense::click()
    } else {
        Sense::hover()
    };
    let resp = ui.interact(rect, ui.scope_id().with(("hdr", label)), sense);

    let text = match sortable {
        Some((true, true)) => format!("{label} ▴"),
        Some((true, false)) => format!("{label} ▾"),
        _ => label.to_owned(),
    };
    let is_active = sortable.is_some_and(|(a, _)| a);
    let fg = if is_active || (sortable.is_some() && resp.hovered()) {
        p.text_primary
    } else {
        p.text_weak
    };

    let pad = f32::from(CELL_PAD_X);
    let pos = if right_aligned {
        Pos2::new((rect.right() - pad).max(rect.left()), rect.center().y)
    } else {
        Pos2::new((rect.left() + pad).min(rect.right()), rect.center().y)
    };
    let align = if right_aligned {
        egui::Align2::RIGHT_CENTER
    } else {
        egui::Align2::LEFT_CENTER
    };
    ui.painter()
        .text(pos, align, text, FontId::proportional(12.0), fg);

    if sortable.is_some() {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

fn body_cell(
    ui: &mut Ui,
    right_aligned: bool,
    show_grid: bool,
    p: &Palette,
    add: impl FnOnce(&mut Ui),
) {
    let full = ui.max_rect();
    if show_grid {
        ui.painter().line_segment(
            [full.left_bottom(), full.right_bottom()],
            Stroke::new(1.0_f32, p.border_surf.gamma_multiply(0.55)),
        );
    }

    egui::Frame::new()
        .inner_margin(Margin::symmetric(CELL_PAD_X, 0))
        .show(ui, |ui| {
            let h = full.height();
            ui.set_min_height(h);
            let layout = if right_aligned {
                Layout::right_to_left(Align::Center)
            } else {
                Layout::left_to_right(Align::Center)
            };
            ui.with_layout(layout, add);
        });
}

fn checkbox_cell(
    ui: &mut Ui,
    is_header: bool,
    show_grid: bool,
    p: &Palette,
    checked: &mut bool,
) -> bool {
    let full = ui.max_rect();
    if is_header {
        ui.painter().line_segment(
            [full.left_bottom(), full.right_bottom()],
            Stroke::new(1.0_f32, p.border_surf),
        );
    } else if show_grid {
        ui.painter().line_segment(
            [full.left_bottom(), full.right_bottom()],
            Stroke::new(1.0_f32, p.border_surf.gamma_multiply(0.55)),
        );
    }
    let mut changed = false;
    ui.with_layout(
        Layout::centered_and_justified(egui::Direction::LeftToRight),
        |ui| {
            if ui.checkbox(checked, "").changed() {
                changed = true;
            }
        },
    );
    changed
}

// ============================================================================
// 1. Local Filesystem Explorer Table
// ============================================================================

fn render_local_table(
    ui: &mut Ui,
    pane: &mut ExplorerPane,
    show_grid: bool,
    filter: &str,
    dual_ctx: Option<&DualTransferContext>,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) {
    let PaneLocation::Local { dir, items, error } = &pane.location else {
        return;
    };
    if let Some(err) = error {
        egui::Frame::new()
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.label(RichText::new(format!("Cannot read folder: {err}")).color(theme::BAD));
            });
        return;
    }

    let has_parent = dir.parent().is_some();
    let mut rows: Vec<_> = items
        .iter()
        .filter(|i| filter.is_empty() || i.name.to_ascii_lowercase().contains(filter))
        .cloned()
        .collect();

    let sort_col = pane.sort_col;
    let asc = pane.sort_asc;
    rows.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            let ord = match sort_col {
                SortCol::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
                SortCol::Size | SortCol::Packed | SortCol::Ratio => a.size.cmp(&b.size),
                SortCol::Modified => a.modified.cmp(&b.modified),
            };
            if asc { ord } else { ord.reverse() }
        })
    });

    let all_checked = !rows.is_empty() && rows.iter().all(|r| pane.checked.contains(&r.name));
    let visible_names: Vec<String> = rows.iter().map(|r| r.name.clone()).collect();
    let mut toggle_all = all_checked;
    let mut new_sort = None;
    let mut row_click: Option<RowClickEvent> = None;
    let mut toggled_check: Option<(String, bool)> = None;

    let avail_w = ui.available_width();
    let body_h = explorer_table_body_height(ui);
    let show_type = avail_w >= 560.0;
    let show_modified = avail_w >= 430.0;
    let scale = (avail_w / 960.0).clamp(0.88, 1.28);

    ui.push_id(("local_tbl", show_type, show_modified), |ui| {
        let mut builder = TableBuilder::new(ui)
            .striped(false)
            .auto_shrink([false, false])
            .cell_layout(Layout::left_to_right(Align::Center))
            .min_scrolled_height(body_h)
            .max_scroll_height(body_h)
            .column(Column::exact(38.0))
            .column(
                Column::remainder()
                    .at_least(180.0)
                    .clip(true)
                    .resizable(true),
            )
            .column(
                Column::initial((114.0 * scale).round())
                    .range(78.0..=260.0)
                    .clip(true)
                    .resizable(true),
            );

        if show_type {
            builder = builder.column(
                Column::initial((142.0 * scale).round())
                    .range(92.0..=280.0)
                    .clip(true)
                    .resizable(true),
            );
        }
        if show_modified {
            builder = builder.column(
                Column::initial((162.0 * scale).round())
                    .range(116.0..=280.0)
                    .clip(true)
                    .resizable(true),
            );
        }

        builder
            .header(HEADER_HEIGHT, |mut header| {
                header.col(|ui| {
                    if checkbox_cell(ui, true, show_grid, p, &mut toggle_all) {
                        pane.checked.clear();
                        if toggle_all {
                            for r in &rows {
                                pane.checked.insert(r.name.clone());
                            }
                        }
                        actions.push(PaneAction::FocusThisPane);
                    }
                });
                header.col(|ui| {
                    if header_cell(
                        ui,
                        "Name",
                        false,
                        Some((sort_col == SortCol::Name, asc)),
                        p,
                    )
                    .clicked()
                    {
                        new_sort = Some(SortCol::Name);
                    }
                });
                header.col(|ui| {
                    if header_cell(ui, "Size", true, Some((sort_col == SortCol::Size, asc)), p)
                        .clicked()
                    {
                        new_sort = Some(SortCol::Size);
                    }
                });
                if show_type {
                    header.col(|ui| {
                        header_cell(ui, "Type", false, None, p);
                    });
                }
                if show_modified {
                    header.col(|ui| {
                        if header_cell(
                            ui,
                            "Modified",
                            true,
                            Some((sort_col == SortCol::Modified, asc)),
                            p,
                        )
                        .clicked()
                        {
                            new_sort = Some(SortCol::Modified);
                        }
                    });
                }
            })
            .body(|mut body| {
                if has_parent {
                    body.row(ROW_HEIGHT, |mut row| {
                        row.col(|ui| body_cell(ui, false, show_grid, p, |_| {}));
                        row.col(|ui| {
                            let resp = draw_row_name(
                                ui,
                                icon::FOLDER_UP,
                                p.text_weak,
                                "..",
                                false,
                                show_grid,
                                p,
                            );
                            if resp.clicked() || resp.double_clicked() {
                                actions.push(PaneAction::FocusThisPane);
                                actions.push(PaneAction::GoUp);
                            }
                        });
                        row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        if show_type {
                            row.col(|ui| body_cell(ui, false, show_grid, p, |_| {}));
                        }
                        if show_modified {
                            row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        }
                    });
                }

                for item in &rows {
                    let is_sel = pane.focused.as_ref() == Some(&item.name)
                        || pane.checked.contains(&item.name);
                    let mut is_chk = pane.checked.contains(&item.name);

                    body.row(ROW_HEIGHT, |mut row| {
                        row.set_selected(is_sel);
                        row.col(|ui| {
                            if checkbox_cell(ui, false, show_grid, p, &mut is_chk) {
                                toggled_check = Some((item.name.clone(), is_chk));
                            }
                        });
                        row.col(|ui| {
                            let (g, col) = local_item_icon(item, p);
                            let resp = draw_row_name(ui, g, col, &item.name, is_sel, show_grid, p);
                            if resp.clicked() {
                                row_click = Some(classify_row_click(ui, item.name.clone()));
                            }
                            if drag_threshold_exceeded(&resp, ui) {
                                actions.push(PaneAction::StartOutboundDrag(item.name.clone()));
                            }
                            if resp.double_clicked() {
                                row_click = Some(RowClickEvent::ContextPreserve(item.name.clone()));
                                if item.is_dir {
                                    actions.push(PaneAction::EnterLocalDir(item.path.clone()));
                                } else if item.archive_format.is_some() {
                                    actions.push(PaneAction::EnterArchive(item.path.clone()));
                                } else if is_veracrypt_extension(&item.path) {
                                    actions.push(PaneAction::MountVeraCryptFile(
                                        item.path.clone(),
                                    ));
                                } else {
                                    actions.push(PaneAction::RevealOnDisk(item.path.clone()));
                                }
                            }
                            resp.context_menu(|ui| {
                                row_click = Some(RowClickEvent::ContextPreserve(item.name.clone()));
                                render_local_context_menu(ui, item, dual_ctx, actions);
                            });
                        });
                        row.col(|ui| {
                            body_cell(ui, true, show_grid, p, |ui| {
                                let lbl = if item.is_dir {
                                    "—".to_owned()
                                } else {
                                    format_bytes(item.size)
                                };
                                ui.label(RichText::new(lbl).size(12.5).color(p.text_secondary));
                            });
                        });
                        if show_type {
                            row.col(|ui| {
                                body_cell(ui, false, show_grid, p, |ui| {
                                    if let Some(fmt) = item.archive_format {
                                        egui::Frame::new()
                                            .fill(ACCENT.gamma_multiply(0.14))
                                            .corner_radius(CornerRadius::same(3))
                                            .inner_margin(Margin::symmetric(7, 2))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(fmt.short_badge())
                                                        .size(11.0)
                                                        .strong()
                                                        .color(p.accent_text),
                                                );
                                            });
                                    } else if !item.is_dir && is_veracrypt_extension(&item.path) {
                                        egui::Frame::new()
                                            .fill(PURPLE.gamma_multiply(0.16))
                                            .corner_radius(CornerRadius::same(3))
                                            .inner_margin(Margin::symmetric(7, 2))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new("ENCRYPTED")
                                                        .size(10.8)
                                                        .strong()
                                                        .color(PURPLE),
                                                );
                                            });
                                    } else {
                                        let kind = if item.is_dir {
                                            "Folder".to_owned()
                                        } else {
                                            item.path
                                                .extension()
                                                .and_then(|e| e.to_str())
                                                .map(|e| format!("{} file", e.to_ascii_uppercase()))
                                                .unwrap_or_else(|| "File".to_owned())
                                        };
                                        ui.label(RichText::new(kind).size(12.0).color(p.text_weak));
                                    }
                                });
                            });
                        }
                        if show_modified {
                            row.col(|ui| {
                                body_cell(ui, true, show_grid, p, |ui| {
                                    ui.label(
                                        RichText::new(&item.modified)
                                            .size(12.0)
                                            .color(p.text_weak),
                                    );
                                });
                            });
                        }
                    });
                }
                if !rows.is_empty() || has_parent {
                    body.row(TABLE_TRAILING_SPACER, |mut row| {
                        row.col(|_| {});
                    });
                }
            });
    });

    apply_table_state_mutations(
        pane,
        &visible_names,
        new_sort,
        toggled_check,
        row_click,
        actions,
    );
}

fn render_local_context_menu(
    ui: &mut Ui,
    item: &zipcat_core::fs_nav::LocalItem,
    dual_ctx: Option<&DualTransferContext>,
    actions: &mut Vec<PaneAction>,
) {
    ui.set_min_width(205.0);
    if item.archive_format.is_some() {
        if ui.button("Open Archive in ZipCat").clicked() {
            actions.push(PaneAction::EnterArchive(item.path.clone()));
            ui.close();
        }
        if ui.button("Extract Archive…").clicked() {
            actions.push(PaneAction::OpenExtract);
            ui.close();
        }
        if ui.button("Encrypt Archive (AES-256)…").clicked() {
            actions.push(PaneAction::OpenEncrypt);
            ui.close();
        }
        if ui.button("Test Integrity").clicked() {
            actions.push(PaneAction::TestArchive);
            ui.close();
        }
        ui.separator();
    } else if item.is_dir {
        if ui.button("Open Folder").clicked() {
            actions.push(PaneAction::EnterLocalDir(item.path.clone()));
            ui.close();
        }
        ui.separator();
    } else {
        if ui
            .button(
                RichText::new("🔒 Mount Encrypted Volume…")
                    .strong()
                    .color(PURPLE),
            )
            .clicked()
        {
            actions.push(PaneAction::MountVeraCryptFile(item.path.clone()));
            ui.close();
        }
        if is_veracrypt_extension(&item.path)
            && ui.button("Re-Key / Backup Volume Header…").clicked()
        {
            actions.push(PaneAction::OpenVcHeaderTools(item.path.clone()));
            ui.close();
        }
        ui.separator();
    }

    if let Some(dc) = dual_ctx {
        if ui
            .button(RichText::new(&dc.copy_label).strong().color(ACCENT))
            .clicked()
        {
            actions.push(PaneAction::DualTransferCopy);
            ui.close();
        }
        if let Some(mv) = &dc.move_label
            && ui.button(mv).clicked()
        {
            actions.push(PaneAction::DualTransferMove);
            ui.close();
        }
        ui.separator();
    }

    if ui.button("Add to Archive…").clicked() {
        actions.push(PaneAction::OpenCompress(false));
        ui.close();
    }
    if ui.button("Compress & Encrypt (AES-256)…").clicked() {
        actions.push(PaneAction::OpenCompress(true));
        ui.close();
    }
    ui.separator();
    if ui.button("Reveal in Windows Explorer").clicked() {
        actions.push(PaneAction::RevealOnDisk(item.path.clone()));
        ui.close();
    }
    if ui.button("Copy Full Path").clicked() {
        actions.push(PaneAction::CopyText(item.path.display().to_string()));
        ui.close();
    }
    ui.separator();
    if ui.button(RichText::new("Delete").color(theme::BAD)).clicked() {
        actions.push(PaneAction::DeleteSelected);
        ui.close();
    }
}

// ============================================================================
// 2. Remote Network Explorer Table (SFTP / SSH / FTPS / FTP)
// ============================================================================

fn render_remote_table(
    ui: &mut Ui,
    pane: &mut ExplorerPane,
    show_grid: bool,
    filter: &str,
    dual_ctx: Option<&DualTransferContext>,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) {
    let PaneLocation::Remote {
        session_id,
        site,
        remote_dir,
        items,
        loading,
        error,
    } = &pane.location
    else {
        return;
    };

    if *loading && items.is_empty() {
        egui::Frame::new()
            .inner_margin(Margin::same(20))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!(
                            "Connecting & listing {} on {}…",
                            remote_dir,
                            site.display_title()
                        ))
                        .color(p.text_secondary),
                    );
                });
            });
        return;
    }

    if let Some(err) = error {
        egui::Frame::new()
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(format!("Remote directory error: {err}")).color(theme::BAD),
                );
            });
        return;
    }

    let cur_sid = *session_id;
    let is_ssh = site.protocol.is_ssh_family();
    let has_parent = remote_dir != "/";
    let site_for_uri = site.clone();

    let mut rows: Vec<RemoteEntry> = items
        .iter()
        .filter(|i| filter.is_empty() || i.name.to_ascii_lowercase().contains(filter))
        .cloned()
        .collect();

    let sort_col = pane.sort_col;
    let asc = pane.sort_asc;
    rows.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            let ord = match sort_col {
                SortCol::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
                SortCol::Size | SortCol::Packed | SortCol::Ratio => a.size.cmp(&b.size),
                SortCol::Modified => a.modified_unix.cmp(&b.modified_unix),
            };
            if asc { ord } else { ord.reverse() }
        })
    });

    let all_checked = !rows.is_empty() && rows.iter().all(|r| pane.checked.contains(&r.name));
    let visible_names: Vec<String> = rows.iter().map(|r| r.name.clone()).collect();
    let mut toggle_all = all_checked;
    let mut new_sort = None;
    let mut row_click: Option<RowClickEvent> = None;
    let mut toggled_check: Option<(String, bool)> = None;

    let avail_w = ui.available_width();
    let body_h = explorer_table_body_height(ui);
    let show_perms = avail_w >= 540.0;
    let show_modified = avail_w >= 420.0;
    let scale = (avail_w / 960.0).clamp(0.88, 1.25);

    ui.push_id(("remote_tbl", show_perms, show_modified), |ui| {
        let mut builder = TableBuilder::new(ui)
            .striped(false)
            .auto_shrink([false, false])
            .cell_layout(Layout::left_to_right(Align::Center))
            .min_scrolled_height(body_h)
            .max_scroll_height(body_h)
            .column(Column::exact(38.0))
            .column(
                Column::remainder()
                    .at_least(170.0)
                    .clip(true)
                    .resizable(true),
            )
            .column(
                Column::initial((110.0 * scale).round())
                    .range(76.0..=240.0)
                    .clip(true)
                    .resizable(true),
            );

        if show_perms {
            builder = builder.column(
                Column::initial((124.0 * scale).round())
                    .range(92.0..=210.0)
                    .clip(true)
                    .resizable(true),
            );
        }
        if show_modified {
            builder = builder.column(
                Column::initial((158.0 * scale).round())
                    .range(116.0..=260.0)
                    .clip(true)
                    .resizable(true),
            );
        }

        builder
            .header(HEADER_HEIGHT, |mut header| {
                header.col(|ui| {
                    if checkbox_cell(ui, true, show_grid, p, &mut toggle_all) {
                        pane.checked.clear();
                        if toggle_all {
                            for r in &rows {
                                pane.checked.insert(r.name.clone());
                            }
                        }
                        actions.push(PaneAction::FocusThisPane);
                    }
                });
                header.col(|ui| {
                    if header_cell(
                        ui,
                        "Name",
                        false,
                        Some((sort_col == SortCol::Name, asc)),
                        p,
                    )
                    .clicked()
                    {
                        new_sort = Some(SortCol::Name);
                    }
                });
                header.col(|ui| {
                    if header_cell(ui, "Size", true, Some((sort_col == SortCol::Size, asc)), p)
                        .clicked()
                    {
                        new_sort = Some(SortCol::Size);
                    }
                });
                if show_perms {
                    header.col(|ui| {
                        header_cell(ui, "Permissions", false, None, p);
                    });
                }
                if show_modified {
                    header.col(|ui| {
                        if header_cell(
                            ui,
                            "Modified",
                            true,
                            Some((sort_col == SortCol::Modified, asc)),
                            p,
                        )
                        .clicked()
                        {
                            new_sort = Some(SortCol::Modified);
                        }
                    });
                }
            })
            .body(|mut body| {
                if has_parent {
                    body.row(ROW_HEIGHT, |mut row| {
                        row.col(|ui| body_cell(ui, false, show_grid, p, |_| {}));
                        row.col(|ui| {
                            let resp = draw_row_name(
                                ui,
                                icon::FOLDER_UP,
                                p.text_weak,
                                "..",
                                false,
                                show_grid,
                                p,
                            );
                            if resp.clicked() || resp.double_clicked() {
                                actions.push(PaneAction::FocusThisPane);
                                actions.push(PaneAction::GoUp);
                            }
                        });
                        row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        if show_perms {
                            row.col(|ui| body_cell(ui, false, show_grid, p, |_| {}));
                        }
                        if show_modified {
                            row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        }
                    });
                }

                for item in &rows {
                    let is_sel = pane.focused.as_ref() == Some(&item.name)
                        || pane.checked.contains(&item.name);
                    let mut is_chk = pane.checked.contains(&item.name);
                    let is_zip = !item.is_dir && item.name.to_ascii_lowercase().ends_with(".zip");
                    let is_arch =
                        !item.is_dir && ArchiveFormat::from_path(Path::new(&item.name)).is_some();

                    body.row(ROW_HEIGHT, |mut row| {
                        row.set_selected(is_sel);
                        row.col(|ui| {
                            if checkbox_cell(ui, false, show_grid, p, &mut is_chk) {
                                toggled_check = Some((item.name.clone(), is_chk));
                            }
                        });
                        row.col(|ui| {
                            let (g, col) = if item.is_dir {
                                (icon::FOLDER, Color32::from_rgb(235, 179, 68))
                            } else if is_arch {
                                (icon::ARCHIVE, ACCENT)
                            } else {
                                classify_filename_icon(&item.name, p)
                            };
                            let display_name = if item.is_symlink {
                                format!("{} →", item.name)
                            } else {
                                item.name.clone()
                            };
                            let resp = draw_row_name(ui, g, col, &display_name, is_sel, show_grid, p);
                            if resp.clicked() {
                                row_click = Some(classify_row_click(ui, item.name.clone()));
                            }
                            if drag_threshold_exceeded(&resp, ui) {
                                actions.push(PaneAction::StartOutboundDrag(item.name.clone()));
                            }
                            if resp.double_clicked() {
                                row_click = Some(RowClickEvent::ContextPreserve(item.name.clone()));
                                if item.is_dir {
                                    actions.push(PaneAction::EnterRemoteDir {
                                        session_id: cur_sid,
                                        remote_dir: item.full_path.clone(),
                                    });
                                } else if is_zip && is_ssh {
                                    actions.push(PaneAction::EnterRemoteZip {
                                        session_id: cur_sid,
                                        remote_zip_path: item.full_path.clone(),
                                        remote_zip_size: item.size,
                                    });
                                } else if dual_ctx.is_some() {
                                    actions.push(PaneAction::DualTransferCopy);
                                }
                            }
                            resp.context_menu(|ui| {
                                row_click = Some(RowClickEvent::ContextPreserve(item.name.clone()));
                                ui.set_min_width(225.0);
                                if item.is_dir && ui.button("Open Remote Folder").clicked() {
                                    actions.push(PaneAction::EnterRemoteDir {
                                        session_id: cur_sid,
                                        remote_dir: item.full_path.clone(),
                                    });
                                    ui.close();
                                }
                                if is_zip
                                    && is_ssh
                                    && ui
                                        .button("Browse Remote ZIP (Zero-Download Stream)")
                                        .clicked()
                                {
                                    actions.push(PaneAction::EnterRemoteZip {
                                        session_id: cur_sid,
                                        remote_zip_path: item.full_path.clone(),
                                        remote_zip_size: item.size,
                                    });
                                    ui.close();
                                }
                                if let Some(dc) = dual_ctx {
                                    if dc.same_server_instant {
                                        if ui
                                            .button(
                                                RichText::new("⚡ Instant Server-Side Copy to Other Pane")
                                                    .strong()
                                                    .color(ACCENT),
                                            )
                                            .clicked()
                                        {
                                            actions.push(PaneAction::DualTransferCopy);
                                            ui.close();
                                        }
                                        if ui
                                            .button(
                                                RichText::new("⚡ Instant Server-Side Move to Other Pane")
                                                    .strong()
                                                    .color(GREEN),
                                            )
                                            .clicked()
                                        {
                                            actions.push(PaneAction::DualTransferMove);
                                            ui.close();
                                        }
                                    } else if ui
                                        .button(RichText::new(&dc.copy_label).strong().color(ACCENT))
                                        .clicked()
                                    {
                                        actions.push(PaneAction::DualTransferCopy);
                                        ui.close();
                                    }
                                    ui.separator();
                                }
                                if ui.button("Open Same Server in Both Panes").clicked() {
                                    actions.push(PaneAction::CloneRemoteToOtherPane);
                                    ui.close();
                                }
                                if ui.button("Download & Compress to Local Archive…").clicked() {
                                    actions.push(PaneAction::OpenCompress(false));
                                    ui.close();
                                }
                                if ui.button("Copy Remote URI").clicked() {
                                    actions.push(PaneAction::CopyText(
                                        site_for_uri.format_uri(&item.full_path),
                                    ));
                                    ui.close();
                                }
                                ui.separator();
                                if ui
                                    .button(RichText::new("Delete from Server").color(theme::BAD))
                                    .clicked()
                                {
                                    actions.push(PaneAction::DeleteSelected);
                                    ui.close();
                                }
                            });
                        });
                        row.col(|ui| {
                            body_cell(ui, true, show_grid, p, |ui| {
                                let lbl = if item.is_dir {
                                    "—".to_owned()
                                } else {
                                    format_bytes(item.size)
                                };
                                ui.label(RichText::new(lbl).size(12.5).color(p.text_secondary));
                            });
                        });
                        if show_perms {
                            row.col(|ui| {
                                body_cell(ui, false, show_grid, p, |ui| {
                                    ui.label(
                                        RichText::new(item.format_permissions())
                                            .monospace()
                                            .size(11.3)
                                            .color(p.text_weak),
                                    );
                                });
                            });
                        }
                        if show_modified {
                            row.col(|ui| {
                                body_cell(ui, true, show_grid, p, |ui| {
                                    ui.label(
                                        RichText::new(&item.modified)
                                            .size(12.0)
                                            .color(p.text_weak),
                                    );
                                });
                            });
                        }
                    });
                }
                if !rows.is_empty() || has_parent {
                    body.row(TABLE_TRAILING_SPACER, |mut row| {
                        row.col(|_| {});
                    });
                }
            });
    });

    apply_table_state_mutations(
        pane,
        &visible_names,
        new_sort,
        toggled_check,
        row_click,
        actions,
    );
}

// ============================================================================
// 3. Virtual Archive Explorer Table (Local Archive & Remote Sparse-Streamed ZIP)
// ============================================================================

fn render_archive_table(
    ui: &mut Ui,
    pane: &mut ExplorerPane,
    show_grid: bool,
    filter: &str,
    dual_ctx: Option<&DualTransferContext>,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) {
    let (tree, subpath, is_remote_zip) = match &pane.location {
        PaneLocation::Archive { tree, subpath, .. } => (tree, subpath.as_str(), false),
        PaneLocation::RemoteArchive { tree, subpath, .. } => (tree, subpath.as_str(), true),
        _ => return,
    };

    let mut rows: Vec<_> = tree
        .list_dir(subpath)
        .iter()
        .filter(|i| {
            filter.is_empty()
                || i.name.to_ascii_lowercase().contains(filter)
                || i.crc32
                    .map(|c| format!("{c:08x}").contains(filter))
                    .unwrap_or(false)
        })
        .cloned()
        .collect();

    let sort_col = pane.sort_col;
    let asc = pane.sort_asc;
    rows.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            let ord = match sort_col {
                SortCol::Name | SortCol::Modified => {
                    a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase())
                }
                SortCol::Size => a.size.cmp(&b.size),
                SortCol::Packed => a.packed_size.cmp(&b.packed_size),
                SortCol::Ratio => a
                    .ratio_percent()
                    .partial_cmp(&b.ratio_percent())
                    .unwrap_or(std::cmp::Ordering::Equal),
            };
            if asc { ord } else { ord.reverse() }
        })
    });

    let all_checked = !rows.is_empty() && rows.iter().all(|r| pane.checked.contains(&r.name));
    let visible_names: Vec<String> = rows.iter().map(|r| r.name.clone()).collect();
    let mut toggle_all = all_checked;
    let mut new_sort = None;
    let mut row_click: Option<RowClickEvent> = None;
    let mut toggled_check: Option<(String, bool)> = None;

    let avail_w = ui.available_width();
    let body_h = explorer_table_body_height(ui);
    let show_packed = avail_w >= 530.0;
    let show_encrypted = avail_w >= 620.0;
    let show_method = avail_w >= 730.0;
    let show_crc = avail_w >= 840.0;
    let scale = (avail_w / 1040.0).clamp(0.90, 1.25);

    ui.push_id(
        ("arch_tbl", show_packed, show_encrypted, show_method, show_crc),
        |ui| {
            let mut builder = TableBuilder::new(ui)
                .striped(false)
                .auto_shrink([false, false])
                .cell_layout(Layout::left_to_right(Align::Center))
                .min_scrolled_height(body_h)
                .max_scroll_height(body_h)
                .column(Column::exact(38.0))
                .column(
                    Column::remainder()
                        .at_least(180.0)
                        .clip(true)
                        .resizable(true),
                )
                .column(
                    Column::initial((108.0 * scale).round())
                        .range(78.0..=240.0)
                        .clip(true)
                        .resizable(true),
                );

            if show_packed {
                builder = builder.column(
                    Column::initial((108.0 * scale).round())
                        .range(78.0..=240.0)
                        .clip(true)
                        .resizable(true),
                );
            }
            builder = builder.column(
                Column::initial((90.0 * scale).round())
                    .range(70.0..=170.0)
                    .clip(true)
                    .resizable(true),
            );
            if show_method {
                builder = builder.column(
                    Column::initial((106.0 * scale).round())
                        .range(78.0..=200.0)
                        .clip(true)
                        .resizable(true),
                );
            }
            if show_encrypted {
                builder = builder.column(
                    Column::initial((104.0 * scale).round())
                        .range(78.0..=180.0)
                        .clip(true)
                        .resizable(true),
                );
            }
            if show_crc {
                builder = builder.column(
                    Column::initial((102.0 * scale).round())
                        .range(80.0..=170.0)
                        .clip(true)
                        .resizable(true),
                );
            }

            builder
                .header(HEADER_HEIGHT, |mut header| {
                    header.col(|ui| {
                        if checkbox_cell(ui, true, show_grid, p, &mut toggle_all) {
                            pane.checked.clear();
                            if toggle_all {
                                for r in &rows {
                                    pane.checked.insert(r.name.clone());
                                }
                            }
                            actions.push(PaneAction::FocusThisPane);
                        }
                    });
                    header.col(|ui| {
                        if header_cell(
                            ui,
                            "Name",
                            false,
                            Some((sort_col == SortCol::Name, asc)),
                            p,
                        )
                        .clicked()
                        {
                            new_sort = Some(SortCol::Name);
                        }
                    });
                    header.col(|ui| {
                        if header_cell(
                            ui,
                            "Size",
                            true,
                            Some((sort_col == SortCol::Size, asc)),
                            p,
                        )
                        .clicked()
                        {
                            new_sort = Some(SortCol::Size);
                        }
                    });
                    if show_packed {
                        header.col(|ui| {
                            if header_cell(
                                ui,
                                "Packed",
                                true,
                                Some((sort_col == SortCol::Packed, asc)),
                                p,
                            )
                            .clicked()
                            {
                                new_sort = Some(SortCol::Packed);
                            }
                        });
                    }
                    header.col(|ui| {
                        if header_cell(
                            ui,
                            "Ratio",
                            true,
                            Some((sort_col == SortCol::Ratio, asc)),
                            p,
                        )
                        .clicked()
                        {
                            new_sort = Some(SortCol::Ratio);
                        }
                    });
                    if show_method {
                        header.col(|ui| {
                            header_cell(ui, "Method", false, None, p);
                        });
                    }
                    if show_encrypted {
                        header.col(|ui| {
                            header_cell(ui, "Security", false, None, p);
                        });
                    }
                    if show_crc {
                        header.col(|ui| {
                            header_cell(ui, "CRC32", true, None, p);
                        });
                    }
                })
                .body(|mut body| {
                    let up_label = if subpath.is_empty() {
                        "..  (Exit archive)"
                    } else {
                        ".."
                    };
                    body.row(ROW_HEIGHT, |mut row| {
                        row.col(|ui| body_cell(ui, false, show_grid, p, |_| {}));
                        row.col(|ui| {
                            let resp = draw_row_name(
                                ui,
                                icon::FOLDER_UP,
                                p.text_weak,
                                up_label,
                                false,
                                show_grid,
                                p,
                            );
                            if resp.clicked() || resp.double_clicked() {
                                actions.push(PaneAction::FocusThisPane);
                                actions.push(PaneAction::GoUp);
                            }
                        });
                        row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        if show_packed {
                            row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        }
                        row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        if show_method {
                            row.col(|ui| body_cell(ui, false, show_grid, p, |_| {}));
                        }
                        if show_encrypted {
                            row.col(|ui| body_cell(ui, false, show_grid, p, |_| {}));
                        }
                        if show_crc {
                            row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                        }
                    });

                    for item in &rows {
                        let is_sel = pane.focused.as_ref() == Some(&item.name)
                            || pane.checked.contains(&item.name);
                        let mut is_chk = pane.checked.contains(&item.name);

                        body.row(ROW_HEIGHT, |mut row| {
                            row.set_selected(is_sel);
                            row.col(|ui| {
                                if checkbox_cell(ui, false, show_grid, p, &mut is_chk) {
                                    toggled_check = Some((item.name.clone(), is_chk));
                                }
                            });
                            row.col(|ui| {
                                let (g, col) = virtual_item_icon(item, p);
                                let resp =
                                    draw_row_name(ui, g, col, &item.name, is_sel, show_grid, p);
                                if resp.clicked() {
                                    row_click = Some(classify_row_click(ui, item.name.clone()));
                                }
                                if !is_remote_zip && drag_threshold_exceeded(&resp, ui) {
                                    actions.push(PaneAction::StartOutboundDrag(item.name.clone()));
                                }
                                if resp.double_clicked() {
                                    row_click =
                                        Some(RowClickEvent::ContextPreserve(item.name.clone()));
                                    if item.is_dir {
                                        actions.push(PaneAction::SetArchiveSubpath(
                                            item.full_path.clone(),
                                        ));
                                    } else if !is_remote_zip {
                                        actions.push(PaneAction::OpenExtract);
                                    }
                                }
                                resp.context_menu(|ui| {
                                    row_click =
                                        Some(RowClickEvent::ContextPreserve(item.name.clone()));
                                    ui.set_min_width(195.0);
                                    if item.is_dir && ui.button("Open Folder").clicked() {
                                        actions.push(PaneAction::SetArchiveSubpath(
                                            item.full_path.clone(),
                                        ));
                                        ui.close();
                                    }
                                    if let Some(dc) = dual_ctx
                                        && ui
                                            .button(
                                                RichText::new(&dc.copy_label)
                                                    .strong()
                                                    .color(ACCENT),
                                            )
                                            .clicked()
                                    {
                                        actions.push(PaneAction::DualTransferCopy);
                                        ui.close();
                                    }
                                    if !is_remote_zip {
                                        if ui.button("Extract Selected…").clicked() {
                                            actions.push(PaneAction::OpenExtract);
                                            ui.close();
                                        }
                                        ui.separator();
                                        if ui.button("Encryption & Password…").clicked() {
                                            actions.push(PaneAction::OpenEncrypt);
                                            ui.close();
                                        }
                                        if ui.button("Test Integrity").clicked() {
                                            actions.push(PaneAction::TestArchive);
                                            ui.close();
                                        }
                                    }
                                    if ui.button("Copy Virtual Path").clicked() {
                                        actions.push(PaneAction::CopyText(format!(
                                            "/{}",
                                            item.full_path
                                        )));
                                        ui.close();
                                    }
                                    if !is_remote_zip {
                                        ui.separator();
                                        if ui
                                            .button(
                                                RichText::new("Delete from Archive")
                                                    .color(theme::BAD),
                                            )
                                            .clicked()
                                        {
                                            actions.push(PaneAction::DeleteSelected);
                                            ui.close();
                                        }
                                    }
                                });
                            });
                            row.col(|ui| {
                                body_cell(ui, true, show_grid, p, |ui| {
                                    ui.label(
                                        RichText::new(format_bytes(item.size))
                                            .size(12.5)
                                            .color(p.text_secondary),
                                    );
                                });
                            });
                            if show_packed {
                                row.col(|ui| {
                                    body_cell(ui, true, show_grid, p, |ui| {
                                        ui.label(
                                            RichText::new(format_bytes(item.packed_size))
                                                .size(12.5)
                                                .color(p.text_secondary),
                                        );
                                    });
                                });
                            }
                            row.col(|ui| {
                                body_cell(ui, true, show_grid, p, |ui| {
                                    egui::Frame::new()
                                        .fill(p.heat_bg)
                                        .corner_radius(CornerRadius::same(3))
                                        .inner_margin(Margin::symmetric(6, 2))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new(format!(
                                                    "{:.1}%",
                                                    item.ratio_percent()
                                                ))
                                                .size(11.5)
                                                .strong()
                                                .color(p.text_primary),
                                            );
                                        });
                                });
                            });
                            if show_method {
                                row.col(|ui| {
                                    body_cell(ui, false, show_grid, p, |ui| {
                                        egui::Frame::new()
                                            .fill(p.faint_bg)
                                            .stroke(Stroke::new(1.0_f32, p.border_surf))
                                            .corner_radius(CornerRadius::same(3))
                                            .inner_margin(Margin::symmetric(6, 2))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(&item.method)
                                                        .size(11.0)
                                                        .color(p.text_weak),
                                                );
                                            });
                                    });
                                });
                            }
                            if show_encrypted {
                                row.col(|ui| {
                                    body_cell(ui, false, show_grid, p, |ui| {
                                        if item.encrypted {
                                            egui::Frame::new()
                                                .fill(PURPLE.gamma_multiply(0.16))
                                                .corner_radius(CornerRadius::same(3))
                                                .inner_margin(Margin::symmetric(6, 2))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        RichText::new("AES-256")
                                                            .size(10.8)
                                                            .strong()
                                                            .color(PURPLE),
                                                    );
                                                });
                                        } else {
                                            ui.label(
                                                RichText::new("—").size(12.0).color(p.text_weak),
                                            );
                                        }
                                    });
                                });
                            }
                            if show_crc {
                                row.col(|ui| {
                                    body_cell(ui, true, show_grid, p, |ui| {
                                        let crc_txt = item
                                            .crc32
                                            .map(|c| format!("{c:08X}"))
                                            .unwrap_or_else(|| "—".into());
                                        ui.label(
                                            RichText::new(crc_txt)
                                                .monospace()
                                                .size(11.3)
                                                .color(p.text_weak),
                                        );
                                    });
                                });
                            }
                        });
                    }
                    body.row(TABLE_TRAILING_SPACER, |mut row| {
                        row.col(|_| {});
                    });
                });
        },
    );

    apply_table_state_mutations(
        pane,
        &visible_names,
        new_sort,
        toggled_check,
        row_click,
        actions,
    );
}

enum RowClickEvent {
    Plain(String),
    CtrlToggle(String),
    ShiftRange(String),
    ContextPreserve(String),
}

fn classify_row_click(ui: &Ui, name: String) -> RowClickEvent {
    let mods = ui.input(|i| i.modifiers);
    if mods.ctrl || mods.command {
        RowClickEvent::CtrlToggle(name)
    } else if mods.shift {
        RowClickEvent::ShiftRange(name)
    } else {
        RowClickEvent::Plain(name)
    }
}

fn apply_table_state_mutations(
    pane: &mut ExplorerPane,
    visible_names: &[String],
    new_sort: Option<SortCol>,
    toggled_check: Option<(String, bool)>,
    row_click: Option<RowClickEvent>,
    actions: &mut Vec<PaneAction>,
) {
    if let Some(col) = new_sort {
        if pane.sort_col == col {
            pane.sort_asc = !pane.sort_asc;
        } else {
            pane.sort_col = col;
            pane.sort_asc = true;
        }
    }
    if let Some((name, on)) = toggled_check {
        if on {
            pane.checked.insert(name.clone());
        } else {
            pane.checked.remove(&name);
        }
        pane.focused = Some(name);
        actions.push(PaneAction::FocusThisPane);
    }
    if let Some(ev) = row_click {
        match ev {
            RowClickEvent::Plain(name) => {
                pane.checked.clear();
                pane.focused = Some(name);
            }
            RowClickEvent::CtrlToggle(name) => {
                if pane.checked.is_empty()
                    && let Some(prev) = pane.focused.clone()
                    && prev != name
                {
                    pane.checked.insert(prev);
                }
                if !pane.checked.remove(&name) {
                    pane.checked.insert(name.clone());
                }
                pane.focused = Some(name);
            }
            RowClickEvent::ShiftRange(name) => {
                let target_idx = visible_names.iter().position(|n| n == &name);
                let anchor_idx = pane
                    .focused
                    .as_ref()
                    .and_then(|f| visible_names.iter().position(|n| n == f))
                    .or(target_idx);
                if let (Some(a), Some(b)) = (anchor_idx, target_idx) {
                    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                    pane.checked.clear();
                    for item_name in &visible_names[lo..=hi] {
                        pane.checked.insert(item_name.clone());
                    }
                } else {
                    pane.checked.insert(name.clone());
                }
                pane.focused = Some(name);
            }
            RowClickEvent::ContextPreserve(name) => {
                if !pane.checked.contains(&name) {
                    pane.focused = Some(name);
                }
            }
        }
        actions.push(PaneAction::FocusThisPane);
    }
}

fn drag_threshold_exceeded(resp: &egui::Response, ui: &Ui) -> bool {
    if !zipcat_sys::is_primary_mouse_down() {
        return false;
    }
    resp.dragged_by(egui::PointerButton::Primary)
        && ui.input(|i| {
            i.pointer
                .press_origin()
                .zip(i.pointer.interact_pos())
                .is_some_and(|(a, b)| a.distance(b) >= 6.0)
        })
}

fn draw_row_name(
    ui: &mut Ui,
    glyph: char,
    icon_color: Color32,
    name: &str,
    selected: bool,
    show_grid: bool,
    p: &Palette,
) -> egui::Response {
    let full = ui.max_rect();
    let resp = ui.interact(
        full,
        ui.scope_id().with(("row_name", name)),
        Sense::click_and_drag(),
    );

    if show_grid {
        ui.painter().line_segment(
            [full.left_bottom(), full.right_bottom()],
            Stroke::new(1.0_f32, p.border_surf.gamma_multiply(0.55)),
        );
    }

    if selected {
        let bar = Rect::from_min_max(
            Pos2::new(full.left(), full.top() + 3.0),
            Pos2::new(full.left() + 2.5, full.bottom() - 3.0),
        );
        ui.painter()
            .rect_filled(bar, CornerRadius::same(1), ACCENT);
    } else if resp.hovered() {
        ui.painter().rect_filled(
            full.shrink2(Vec2::new(2.0, 2.0)),
            CornerRadius::same(4),
            p.row_hover,
        );
    }

    let mut x = full.left() + f32::from(CELL_PAD_X);
    if theme::has_icon_font(ui) {
        ui.painter().text(
            Pos2::new(x + 7.0, full.center().y),
            egui::Align2::CENTER_CENTER,
            glyph,
            FontId::new(13.8, egui::FontFamily::Name(theme::ICON_FONT.into())),
            icon_color,
        );
        x += 23.0;
    }

    let fg = if selected {
        p.selection_text
    } else {
        p.text_primary
    };
    let mut job = egui::text::LayoutJob::single_section(
        name.to_owned(),
        egui::TextFormat {
            font_id: FontId::proportional(13.0),
            color: fg,
            ..Default::default()
        },
    );
    job.wrap = egui::text::TextWrapping {
        max_width: (full.right() - x - f32::from(CELL_PAD_X)).max(16.0),
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    let galley = ui.fonts_mut(|f| f.layout_job(job));
    ui.painter().galley(
        Pos2::new(x, full.center().y - galley.size().y * 0.5),
        galley,
        fg,
    );

    let _ = StrokeKind::Inside;
    resp
}

fn local_item_icon(item: &zipcat_core::fs_nav::LocalItem, p: &Palette) -> (char, Color32) {
    if item.is_dir {
        return (icon::FOLDER, Color32::from_rgb(235, 179, 68));
    }
    if item.archive_format.is_some() {
        return (icon::ARCHIVE, ACCENT);
    }
    if is_veracrypt_extension(&item.path) {
        return (icon::LOCK, PURPLE);
    }
    classify_filename_icon(&item.name, p)
}

fn virtual_item_icon(item: &zipcat_core::vfs::VirtualItem, p: &Palette) -> (char, Color32) {
    if item.is_dir {
        return (icon::FOLDER, Color32::from_rgb(235, 179, 68));
    }
    classify_filename_icon(&item.name, p)
}

fn classify_filename_icon(name: &str, p: &Palette) -> (char, Color32) {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".rs")
        || lower.ends_with(".toml")
        || lower.ends_with(".json")
        || lower.ends_with(".md")
        || lower.ends_with(".txt")
        || lower.ends_with(".yml")
        || lower.ends_with(".yaml")
        || lower.ends_with(".html")
        || lower.ends_with(".css")
        || lower.ends_with(".js")
        || lower.ends_with(".ts")
        || lower.ends_with(".py")
    {
        (icon::CODE, BLUE)
    } else if lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".svg")
        || lower.ends_with(".webp")
        || lower.ends_with(".mp4")
        || lower.ends_with(".ico")
    {
        (icon::IMAGE, GREEN)
    } else if lower.ends_with(".exe") || lower.ends_with(".dll") || lower.ends_with(".msi") {
        (icon::APP, PURPLE)
    } else {
        (icon::FILE, p.text_secondary)
    }
}

fn apply_pane_action(
    app: &mut ZipCatApp,
    is_secondary: bool,
    action: PaneAction,
    ctx: &egui::Context,
) {
    match action {
        PaneAction::FocusThisPane => {
            app.secondary_focused = is_secondary;
            app.sync_inspector();
        }
        PaneAction::SubmitAddress(raw) => {
            app.secondary_focused = is_secondary;
            app.navigate_from_address_bar(raw, is_secondary);
        }
        PaneAction::EnterLocalDir(dir) => {
            app.secondary_focused = is_secondary;
            let tab_idx = app.active_tab_index();
            let pane = if is_secondary {
                &mut app.secondary_pane
            } else {
                &mut app.tabs[tab_idx]
            };
            pane.navigate_local(dir, true);
            app.sync_inspector();
        }
        PaneAction::EnterArchive(arch) => {
            app.secondary_focused = is_secondary;
            app.try_enter_archive(arch, None, is_secondary);
        }
        PaneAction::SetArchiveSubpath(sub) => {
            app.secondary_focused = is_secondary;
            let tab_idx = app.active_tab_index();
            let pane = if is_secondary {
                &mut app.secondary_pane
            } else {
                &mut app.tabs[tab_idx]
            };
            pane.set_archive_subpath(sub, true);
            app.sync_inspector();
        }
        PaneAction::EnterRemoteDir {
            session_id,
            remote_dir,
        } => {
            app.secondary_focused = is_secondary;
            app.navigate_remote_dir(session_id, remote_dir, is_secondary, true);
        }
        PaneAction::EnterRemoteZip {
            session_id,
            remote_zip_path,
            remote_zip_size,
        } => {
            app.secondary_focused = is_secondary;
            app.show_toast("Streaming remote ZIP Central Directory…");
            app.net.open_remote_zip_async(
                session_id,
                remote_zip_path,
                remote_zip_size,
                is_secondary,
            );
        }
        PaneAction::CloneRemoteToOtherPane => {
            app.clone_remote_to_other_pane(is_secondary);
        }
        PaneAction::PromptRemoteMkdir {
            session_id,
            parent_dir,
        } => {
            app.remote_mkdir_modal = Some(RemoteMkdirModalState {
                session_id,
                parent_dir,
                folder_name: String::from("new_folder"),
            });
        }
        PaneAction::DisconnectRemote => {
            app.disconnect_pane_remote(is_secondary);
        }
        PaneAction::GoUp => {
            app.secondary_focused = is_secondary;
            app.navigate_pane_up(is_secondary);
        }
        PaneAction::GoBack => {
            app.secondary_focused = is_secondary;
            let tab_idx = app.active_tab_index();
            let hist = {
                let pane = if is_secondary {
                    &mut app.secondary_pane
                } else {
                    &mut app.tabs[tab_idx]
                };
                if let Some(prev) = pane.back_stack.pop() {
                    let cur = pane.current_history_entry();
                    pane.forward_stack.push(cur);
                    Some(prev)
                } else {
                    None
                }
            };
            if let Some(entry) = hist {
                restore_history_entry(app, is_secondary, entry);
            }
        }
        PaneAction::GoForward => {
            app.secondary_focused = is_secondary;
            let tab_idx = app.active_tab_index();
            let hist = {
                let pane = if is_secondary {
                    &mut app.secondary_pane
                } else {
                    &mut app.tabs[tab_idx]
                };
                if let Some(next) = pane.forward_stack.pop() {
                    let cur = pane.current_history_entry();
                    pane.back_stack.push(cur);
                    Some(next)
                } else {
                    None
                }
            };
            if let Some(entry) = hist {
                restore_history_entry(app, is_secondary, entry);
            }
        }
        PaneAction::Refresh => {
            app.refresh_pane(is_secondary);
            app.sync_inspector();
        }
        PaneAction::OpenExtract => {
            app.secondary_focused = is_secondary;
            app.open_extract_dialog();
        }
        PaneAction::OpenCompress(enc) => {
            app.secondary_focused = is_secondary;
            app.open_compress_dialog_for_selection(enc);
        }
        PaneAction::OpenEncrypt => {
            app.secondary_focused = is_secondary;
            app.open_encrypt_dialog();
        }
        PaneAction::TestArchive => {
            app.secondary_focused = is_secondary;
            app.start_test_integrity();
        }
        PaneAction::DeleteSelected => {
            app.secondary_focused = is_secondary;
            app.delete_selected_in_active_pane();
        }
        PaneAction::DualTransferCopy => {
            app.execute_dual_pane_transfer(is_secondary, false);
        }
        PaneAction::DualTransferMove => {
            app.execute_dual_pane_transfer(is_secondary, true);
        }
        PaneAction::RevealOnDisk(path) => {
            reveal_in_explorer(&path, true);
        }
        PaneAction::CopyText(txt) => {
            ctx.copy_text(txt);
            app.show_toast("Copied to clipboard");
        }
        PaneAction::StartOutboundDrag(name) => {
            app.begin_pane_drag(is_secondary, name);
        }
        PaneAction::MountVeraCryptFile(path) => {
            app.secondary_focused = is_secondary;
            app.open_vc_manager(VcModalTab::Mount, Some(path), is_secondary);
        }
        PaneAction::OpenVcHeaderTools(path) => {
            app.secondary_focused = is_secondary;
            app.open_vc_manager(VcModalTab::HeaderTools, Some(path), is_secondary);
        }
        PaneAction::EnterVcDir { mount_id, vc_dir } => {
            app.secondary_focused = is_secondary;
            app.navigate_vc_dir(mount_id, vc_dir, is_secondary, true);
        }
        PaneAction::CloneVcToOtherPane => {
            app.clone_vc_to_other_pane(is_secondary);
        }
        PaneAction::PromptVcMkdir {
            mount_id,
            parent_vc_dir,
        } => {
            app.vc_mkdir_modal = Some(VcMkdirModalState {
                mount_id,
                parent_vc_dir,
                folder_name: String::from("new_folder"),
            });
        }
        PaneAction::DismountVc(mount_id) => {
            app.dismount_vc_volume(mount_id);
        }
    }
}

fn restore_history_entry(app: &mut ZipCatApp, is_secondary: bool, entry: HistoryEntry) {
    let tab_idx = app.active_tab_index();
    match entry {
        HistoryEntry::Local(dir) => {
            let pane = if is_secondary {
                &mut app.secondary_pane
            } else {
                &mut app.tabs[tab_idx]
            };
            pane.navigate_local(dir, false);
            app.sync_inspector();
        }
        HistoryEntry::Archive {
            archive_path,
            subpath,
            passphrase,
        } => {
            if let Ok(summary) =
                zipcat_core::archive::list_archive(&archive_path, passphrase.as_ref())
            {
                let pane = if is_secondary {
                    &mut app.secondary_pane
                } else {
                    &mut app.tabs[tab_idx]
                };
                pane.open_archive_loaded(archive_path, summary, subpath, passphrase, false);
                app.sync_inspector();
            }
        }
        HistoryEntry::Remote {
            session_id,
            site,
            remote_dir,
        } => {
            if app.net.get_connection(session_id).is_some() {
                app.navigate_remote_dir(session_id, remote_dir, is_secondary, false);
            } else {
                app.connect_site(site, Some(remote_dir), is_secondary, false);
            }
        }
        HistoryEntry::VeraCrypt { mount_id, vc_dir } => {
            if app.vc.get_volume(mount_id).is_some() {
                app.navigate_vc_dir(mount_id, vc_dir, is_secondary, false);
            }
        }
    }
}

fn render_vc_connection_strip(
    ui: &mut Ui,
    pane: &ExplorerPane,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) {
    let PaneLocation::VeraCrypt {
        mount_id,
        summary,
        vc_dir,
        ..
    } = &pane.location
    else {
        return;
    };
    let mid = *mount_id;
    let cur_vc_dir = vc_dir.clone();

    egui::Frame::new()
        .fill(p.extreme_bg)
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;

                theme::status_dot(ui, PURPLE);
                ui.label(
                    RichText::new(format!(
                        "{} · {} · {}",
                        summary.cipher.short_badge(),
                        summary.kdf.short_badge(),
                        summary.filesystem.short_badge()
                    ))
                    .size(11.3)
                    .strong()
                    .color(PURPLE),
                );

                ui.label(RichText::new("·").color(p.text_weak));
                let mode_tag = summary
                    .drive_letter
                    .map(|d| format!("Drive {d}:\\"))
                    .unwrap_or_else(|| "Zero-Trace In-App".into());
                ui.label(
                    RichText::new(mode_tag)
                        .size(11.4)
                        .strong()
                        .color(GREEN),
                );

                if summary.is_hidden_volume {
                    egui::Frame::new()
                        .fill(PURPLE.gamma_multiply(0.18))
                        .corner_radius(CornerRadius::same(3))
                        .inner_margin(Margin::symmetric(6, 1))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("Hidden Vault")
                                    .size(10.6)
                                    .strong()
                                    .color(PURPLE),
                            );
                        });
                } else if summary.hidden_volume_protected {
                    egui::Frame::new()
                        .fill(GREEN.gamma_multiply(0.16))
                        .corner_radius(CornerRadius::same(3))
                        .inner_margin(Margin::symmetric(6, 1))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("Hidden Guard Active")
                                    .size(10.6)
                                    .strong()
                                    .color(GREEN),
                            );
                        });
                }

                if summary.read_only {
                    ui.label(RichText::new("(Read-Only)").size(11.0).color(WARN));
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;

                    if ui
                        .small_button(RichText::new("Dismount").size(11.0).color(theme::BAD))
                        .on_hover_text("Flush filesystem, unmount drive letter, and zeroize master keys")
                        .clicked()
                    {
                        actions.push(PaneAction::DismountVc(mid));
                    }

                    if let Some(d) = summary.drive_letter
                        && ui
                            .small_button(RichText::new("Explorer").size(11.0))
                            .on_hover_text(format!("Open mounted {d}:\\ drive in Windows Explorer"))
                            .clicked()
                    {
                        let p_open = if cur_vc_dir.is_empty() {
                            PathBuf::from(format!("{d}:\\"))
                        } else {
                            PathBuf::from(format!("{d}:\\{}", cur_vc_dir.replace('/', "\\")))
                        };
                        reveal_in_explorer(&p_open, false);
                    }

                    if !summary.read_only
                        && ui
                            .small_button(RichText::new("+ Folder").size(11.0))
                            .on_hover_text("Create a new encrypted folder inside this volume")
                            .clicked()
                    {
                        actions.push(PaneAction::PromptVcMkdir {
                            mount_id: mid,
                            parent_vc_dir: cur_vc_dir.clone(),
                        });
                    }

                    if ui
                        .small_button(
                            RichText::new("⇄ Both Panes")
                                .size(11.0)
                                .strong()
                                .color(p.accent_text),
                        )
                        .on_hover_text("Browse this mounted encrypted vault in both Dual-Pane views")
                        .clicked()
                    {
                        actions.push(PaneAction::CloneVcToOtherPane);
                    }
                });
            });
        });
}

fn render_vc_table(
    ui: &mut Ui,
    pane: &mut ExplorerPane,
    show_grid: bool,
    filter: &str,
    dual_ctx: Option<&DualTransferContext>,
    p: &Palette,
    actions: &mut Vec<PaneAction>,
) {
    let PaneLocation::VeraCrypt {
        mount_id,
        summary,
        vc_dir,
        items,
        error,
    } = &pane.location
    else {
        return;
    };

    if let Some(err) = error {
        egui::Frame::new()
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(format!("Encrypted volume error: {err}")).color(theme::BAD),
                );
            });
        return;
    }

    let cur_mid = *mount_id;
    let cipher_badge = summary.cipher.short_badge();
    let is_ro = summary.read_only;
    let drive_letter = summary.drive_letter;
    let container_name = summary.container_name.clone();
    let at_root = vc_dir.is_empty();

    let mut rows: Vec<_> = items
        .iter()
        .filter(|i| filter.is_empty() || i.name.to_ascii_lowercase().contains(filter))
        .cloned()
        .collect();

    let sort_col = pane.sort_col;
    let asc = pane.sort_asc;
    rows.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            let ord = match sort_col {
                SortCol::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
                SortCol::Size | SortCol::Packed | SortCol::Ratio => a.size.cmp(&b.size),
                SortCol::Modified => a.modified.cmp(&b.modified),
            };
            if asc { ord } else { ord.reverse() }
        })
    });

    let all_checked = !rows.is_empty() && rows.iter().all(|r| pane.checked.contains(&r.name));
    let visible_names: Vec<String> = rows.iter().map(|r| r.name.clone()).collect();
    let mut toggle_all = all_checked;
    let mut new_sort = None;
    let mut row_click: Option<RowClickEvent> = None;
    let mut toggled_check: Option<(String, bool)> = None;

    let avail_w = ui.available_width();
    let body_h = explorer_table_body_height(ui);
    let show_security = avail_w >= 560.0;
    let show_modified = avail_w >= 430.0;
    let scale = (avail_w / 960.0).clamp(0.88, 1.28);

    ui.push_id(("vc_tbl", show_security, show_modified), |ui| {
        let mut builder = TableBuilder::new(ui)
            .striped(false)
            .auto_shrink([false, false])
            .cell_layout(Layout::left_to_right(Align::Center))
            .min_scrolled_height(body_h)
            .max_scroll_height(body_h)
            .column(Column::exact(38.0))
            .column(
                Column::remainder()
                    .at_least(180.0)
                    .clip(true)
                    .resizable(true),
            )
            .column(
                Column::initial((114.0 * scale).round())
                    .range(78.0..=250.0)
                    .clip(true)
                    .resizable(true),
            );

        if show_security {
            builder = builder.column(
                Column::initial((148.0 * scale).round())
                    .range(100.0..=260.0)
                    .clip(true)
                    .resizable(true),
            );
        }
        if show_modified {
            builder = builder.column(
                Column::initial((160.0 * scale).round())
                    .range(116.0..=270.0)
                    .clip(true)
                    .resizable(true),
            );
        }

        builder
            .header(HEADER_HEIGHT, |mut header| {
                header.col(|ui| {
                    if checkbox_cell(ui, true, show_grid, p, &mut toggle_all) {
                        pane.checked.clear();
                        if toggle_all {
                            for r in &rows {
                                pane.checked.insert(r.name.clone());
                            }
                        }
                        actions.push(PaneAction::FocusThisPane);
                    }
                });
                header.col(|ui| {
                    if header_cell(
                        ui,
                        "Name",
                        false,
                        Some((sort_col == SortCol::Name, asc)),
                        p,
                    )
                    .clicked()
                    {
                        new_sort = Some(SortCol::Name);
                    }
                });
                header.col(|ui| {
                    if header_cell(ui, "Size", true, Some((sort_col == SortCol::Size, asc)), p)
                        .clicked()
                    {
                        new_sort = Some(SortCol::Size);
                    }
                });
                if show_security {
                    header.col(|ui| {
                        header_cell(ui, "XTS Cipher", false, None, p);
                    });
                }
                if show_modified {
                    header.col(|ui| {
                        if header_cell(
                            ui,
                            "Modified",
                            true,
                            Some((sort_col == SortCol::Modified, asc)),
                            p,
                        )
                        .clicked()
                        {
                            new_sort = Some(SortCol::Modified);
                        }
                    });
                }
            })
            .body(|mut body| {
                let up_lbl = if at_root {
                    "..  (Return to local disk — stays mounted)"
                } else {
                    ".."
                };
                body.row(ROW_HEIGHT, |mut row| {
                    row.col(|ui| body_cell(ui, false, show_grid, p, |_| {}));
                    row.col(|ui| {
                        let resp =
                            draw_row_name(ui, icon::FOLDER_UP, p.text_weak, up_lbl, false, show_grid, p);
                        if resp.clicked() || resp.double_clicked() {
                            actions.push(PaneAction::FocusThisPane);
                            actions.push(PaneAction::GoUp);
                        }
                    });
                    row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                    if show_security {
                        row.col(|ui| body_cell(ui, false, show_grid, p, |_| {}));
                    }
                    if show_modified {
                        row.col(|ui| body_cell(ui, true, show_grid, p, |_| {}));
                    }
                });

                for item in &rows {
                    let is_sel = pane.focused.as_ref() == Some(&item.name)
                        || pane.checked.contains(&item.name);
                    let mut is_chk = pane.checked.contains(&item.name);

                    body.row(ROW_HEIGHT, |mut row| {
                        row.set_selected(is_sel);
                        row.col(|ui| {
                            if checkbox_cell(ui, false, show_grid, p, &mut is_chk) {
                                toggled_check = Some((item.name.clone(), is_chk));
                            }
                        });
                        row.col(|ui| {
                            let (g, col) = if item.is_dir {
                                (icon::FOLDER, Color32::from_rgb(235, 179, 68))
                            } else {
                                classify_filename_icon(&item.name, p)
                            };
                            let resp = draw_row_name(ui, g, col, &item.name, is_sel, show_grid, p);
                            if resp.clicked() {
                                row_click = Some(classify_row_click(ui, item.name.clone()));
                            }
                            if drag_threshold_exceeded(&resp, ui) {
                                actions.push(PaneAction::StartOutboundDrag(item.name.clone()));
                            }
                            if resp.double_clicked() {
                                row_click = Some(RowClickEvent::ContextPreserve(item.name.clone()));
                                if item.is_dir {
                                    actions.push(PaneAction::EnterVcDir {
                                        mount_id: cur_mid,
                                        vc_dir: item.full_path.clone(),
                                    });
                                } else if let Some(d) = drive_letter {
                                    let disk_p = PathBuf::from(format!(
                                        "{d}:\\{}",
                                        item.full_path.replace('/', "\\")
                                    ));
                                    actions.push(PaneAction::RevealOnDisk(disk_p));
                                } else if dual_ctx.is_some() {
                                    actions.push(PaneAction::DualTransferCopy);
                                }
                            }
                            resp.context_menu(|ui| {
                                row_click = Some(RowClickEvent::ContextPreserve(item.name.clone()));
                                ui.set_min_width(210.0);
                                if item.is_dir && ui.button("Open Encrypted Folder").clicked() {
                                    actions.push(PaneAction::EnterVcDir {
                                        mount_id: cur_mid,
                                        vc_dir: item.full_path.clone(),
                                    });
                                    ui.close();
                                }
                                if let Some(dc) = dual_ctx {
                                    if ui
                                        .button(RichText::new(&dc.copy_label).strong().color(ACCENT))
                                        .clicked()
                                    {
                                        actions.push(PaneAction::DualTransferCopy);
                                        ui.close();
                                    }
                                    if let Some(mv) = &dc.move_label
                                        && ui.button(mv).clicked()
                                    {
                                        actions.push(PaneAction::DualTransferMove);
                                        ui.close();
                                    }
                                    ui.separator();
                                }
                                if let Some(d) = drive_letter
                                    && ui.button(format!("Reveal on {d}:\\ in Explorer")).clicked()
                                {
                                    actions.push(PaneAction::RevealOnDisk(PathBuf::from(
                                        format!("{d}:\\{}", item.full_path.replace('/', "\\")),
                                    )));
                                    ui.close();
                                }
                                if ui.button("Copy Vault Path").clicked() {
                                    let txt = if let Some(d) = drive_letter {
                                        format!("{d}:\\{}", item.full_path.replace('/', "\\"))
                                    } else {
                                        format!("vc://{container_name}/{}", item.full_path)
                                    };
                                    actions.push(PaneAction::CopyText(txt));
                                    ui.close();
                                }
                                if !is_ro {
                                    ui.separator();
                                    if ui
                                        .button(
                                            RichText::new("Delete from Vault").color(theme::BAD),
                                        )
                                        .clicked()
                                    {
                                        actions.push(PaneAction::DeleteSelected);
                                        ui.close();
                                    }
                                }
                            });
                        });
                        row.col(|ui| {
                            body_cell(ui, true, show_grid, p, |ui| {
                                let lbl = if item.is_dir {
                                    "—".to_owned()
                                } else {
                                    format_bytes(item.size)
                                };
                                ui.label(RichText::new(lbl).size(12.5).color(p.text_secondary));
                            });
                        });
                        if show_security {
                            row.col(|ui| {
                                body_cell(ui, false, show_grid, p, |ui| {
                                    egui::Frame::new()
                                        .fill(PURPLE.gamma_multiply(0.16))
                                        .corner_radius(CornerRadius::same(3))
                                        .inner_margin(Margin::symmetric(6, 2))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new(cipher_badge)
                                                    .size(10.6)
                                                    .strong()
                                                    .color(PURPLE),
                                            );
                                        });
                                });
                            });
                        }
                        if show_modified {
                            row.col(|ui| {
                                body_cell(ui, true, show_grid, p, |ui| {
                                    ui.label(
                                        RichText::new(&item.modified)
                                            .size(12.0)
                                            .color(p.text_weak),
                                    );
                                });
                            });
                        }
                    });
                }
                body.row(TABLE_TRAILING_SPACER, |mut row| {
                    row.col(|_| {});
                });
            });
    });

    apply_table_state_mutations(
        pane,
        &visible_names,
        new_sort,
        toggled_check,
        row_click,
        actions,
    );
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_bar_navigation_buttons_icon_and_text_are_vertically_aligned() {
        let ctx = egui::Context::default();
        theme::install_windows_fonts(&ctx);
        theme::AppTheme::Dark.apply(&ctx);
        let palette = theme::AppTheme::Dark.palette();

        let dual = DualTransferContext {
            copy_label: "⚡ Copy →".into(),
            copy_tip: "Copy".into(),
            move_label: Some("⚡ Move →".into()),
            move_tip: "Move".into(),
            same_server_instant: true,
        };

        // 1. Verify Breadcrumb Mode Alignment (left buttons, address box, leading icon, breadcrumb text, edit icon, right buttons)
        let mut pane = ExplorerPane::new_at_dir(std::env::temp_dir());
        let mut crumbs_metrics = AddressBarLayoutMetrics::default();
        let raw_input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 400.0))),
            ..Default::default()
        };
        let mut out1 = ctx.run_ui(raw_input.clone(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let mut acts = Vec::new();
                crumbs_metrics = render_explorer_address_bar(
                    ui,
                    "test_pane_crumbs",
                    &mut pane,
                    Some(&dual),
                    &palette,
                    &mut acts,
                );
            });
        });
        out1.textures_delta.clear();

        let addr = crumbs_metrics.addr_rect;
        assert!(
            (addr.height() - ADDR_BAR_HEIGHT).abs() < 0.01,
            "Address box height must equal {ADDR_BAR_HEIGHT}px, got {}",
            addr.height()
        );
        for (name, r) in [
            ("Back", crumbs_metrics.back_rect),
            ("Forward", crumbs_metrics.forward_rect),
            ("Up", crumbs_metrics.up_rect),
            ("Refresh", crumbs_metrics.refresh_rect),
            ("DualCopy", crumbs_metrics.dual_copy_rect.unwrap()),
            ("DualMove", crumbs_metrics.dual_move_rect.unwrap()),
        ] {
            assert!(
                (r.top() - addr.top()).abs() < 0.25 && (r.bottom() - addr.bottom()).abs() < 0.25,
                "{name} button ({r:?}) must align top & bottom flush with address bar ({addr:?})"
            );
            assert!(
                (r.center().y - addr.center().y).abs() < 0.25,
                "{name} button center_y ({}) must match address bar center_y ({})",
                r.center().y,
                addr.center().y
            );
        }
        assert!(
            (crumbs_metrics.icon_rect.center().y - addr.center().y).abs() < 0.25,
            "Leading icon center_y ({}) must match address bar center_y ({})",
            crumbs_metrics.icon_rect.center().y,
            addr.center().y
        );
        assert!(
            (crumbs_metrics.content_center_y - addr.center().y).abs() < 0.25,
            "Breadcrumb text center_y ({}) must match address bar center_y ({})",
            crumbs_metrics.content_center_y,
            addr.center().y
        );
        let edit_btn = crumbs_metrics.trailing_edit_rect.unwrap();
        assert!(
            (edit_btn.center().y - addr.center().y).abs() < 0.25,
            "Trailing edit button center_y ({}) must match address bar center_y ({})",
            edit_btn.center().y,
            addr.center().y
        );

        // 2. Verify Inline TextEdit Mode Alignment (`editing_address = true`)
        pane.begin_address_edit();
        let mut edit_metrics = AddressBarLayoutMetrics::default();
        let mut out2 = ctx.run_ui(raw_input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let mut acts = Vec::new();
                edit_metrics = render_explorer_address_bar(
                    ui,
                    "test_pane_edit",
                    &mut pane,
                    Some(&dual),
                    &palette,
                    &mut acts,
                );
            });
        });
        out2.textures_delta.clear();
        let edit_addr = edit_metrics.addr_rect;
        assert!(
            (edit_metrics.icon_rect.center().y - edit_addr.center().y).abs() < 0.25,
            "Edit-mode leading icon center_y ({}) must match address bar center_y ({})",
            edit_metrics.icon_rect.center().y,
            edit_addr.center().y
        );
        assert!(
            (edit_metrics.content_center_y - edit_addr.center().y).abs() < 0.25,
            "Edit-mode TextEdit center_y ({}) must match address bar center_y ({})",
            edit_metrics.content_center_y,
            edit_addr.center().y
        );
    }

    fn make_synthetic_local_pane(item_count: usize) -> ExplorerPane {
        let mut pane = ExplorerPane::new_at_dir(PathBuf::from(r"C:\TestWorkspace"));
        let items = (0..item_count)
            .map(|idx| zipcat_core::fs_nav::LocalItem {
                name: format!("file_{idx:02}.txt"),
                path: PathBuf::from(format!(r"C:\TestWorkspace\file_{idx:02}.txt")),
                is_dir: false,
                archive_format: None,
                size: 4096,
                modified: "2027-01-02 08:00".to_owned(),
                readonly: false,
            })
            .collect();
        pane.location = PaneLocation::Local {
            dir: PathBuf::from(r"C:\TestWorkspace"),
            items,
            error: None,
        };
        pane.focused = None;
        pane.checked.clear();
        pane
    }

    #[test]
    fn explorer_pane_table_fits_within_window_and_bottom_row_is_selectable() {
        let ctx = egui::Context::default();
        theme::install_windows_fonts(&ctx);
        theme::AppTheme::Dark.apply(&ctx);
        let palette = theme::AppTheme::Dark.palette();

        // 1. Verify zero vertical overflow across compact, minimum, and full window sizes.
        for win_size in [
            Vec2::new(640.0, 260.0),
            Vec2::new(840.0, 520.0),
            Vec2::new(1024.0, 506.0),
            Vec2::new(1240.0, 760.0),
        ] {
            let mut pane = make_synthetic_local_pane(40);
            for _pass in 0..2 {
                let mut panel_inner = Rect::NOTHING;
                let mut pane_rect = Rect::NOTHING;
                let raw = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, win_size)),
                    ..Default::default()
                };
                let mut out = ctx.run_ui(raw, |ui| {
                    egui::CentralPanel::default()
                        .frame(
                            egui::Frame::new()
                                .fill(palette.canvas_bg)
                                .inner_margin(Margin::symmetric(10, 10)),
                        )
                        .show(ui, |ui| {
                            panel_inner = ui.max_rect();
                            let avail_w = ui.available_width();
                            let avail_h = ui.available_height().max(0.0);
                            let mut actions = Vec::new();
                            let resp = ui.allocate_ui_with_layout(
                                Vec2::new(avail_w, avail_h),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    render_single_pane(
                                        ui,
                                        "fit_test_pane",
                                        &mut pane,
                                        true,
                                        false,
                                        false,
                                        false,
                                        "",
                                        None,
                                        &palette,
                                        &mut actions,
                                    );
                                },
                            );
                            pane_rect = resp.response.rect;
                        });
                });
                out.textures_delta.clear();
                assert!(
                    pane_rect.bottom() <= panel_inner.bottom() + 0.5,
                    "Pane bottom ({}) overflowed CentralPanel inner bottom ({}) at window size {win_size:?}",
                    pane_rect.bottom(),
                    panel_inner.bottom()
                );
                assert!(
                    pane_rect.right() <= panel_inner.right() + 0.5,
                    "Pane right ({}) overflowed CentralPanel inner right ({}) at window size {win_size:?}",
                    pane_rect.right(),
                    panel_inner.right()
                );
            }
        }

        // 2. Verify scrolling to the bottom and clicking the final item selects it cleanly inside the window,
        // both for a long 40-item list AND for a 13-item list that previously sat in the 32px header blind spot.
        let mut sim_time = 1.0_f64;
        for item_count in [13_usize, 40_usize] {
            let expected_last = format!("file_{:02}.txt", item_count - 1);
            let mut pane = make_synthetic_local_pane(item_count);
            let win_size = Vec2::new(840.0, 520.0);
            let screen = Rect::from_min_size(Pos2::ZERO, win_size);
            let pane_id = if item_count == 13 {
                "boundary_select_pane"
            } else {
                "long_select_pane"
            };

            let mut run_frame = |pane: &mut ExplorerPane, events: Vec<egui::Event>| -> Rect {
                sim_time += 0.1;
                let mut pane_rect = Rect::NOTHING;
                let raw = egui::RawInput {
                    screen_rect: Some(screen),
                    time: Some(sim_time),
                    events,
                    ..Default::default()
                };
                let mut out = ctx.run_ui(raw, |ui| {
                    egui::CentralPanel::default()
                        .frame(
                            egui::Frame::new()
                                .fill(palette.canvas_bg)
                                .inner_margin(Margin::symmetric(10, 10)),
                        )
                        .show(ui, |ui| {
                            let avail_w = ui.available_width();
                            let avail_h = ui.available_height().max(0.0);
                            let mut actions = Vec::new();
                            let resp = ui.allocate_ui_with_layout(
                                Vec2::new(avail_w, avail_h),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    render_single_pane(
                                        ui,
                                        pane_id,
                                        pane,
                                        true,
                                        false,
                                        false,
                                        false,
                                        "",
                                        None,
                                        &palette,
                                        &mut actions,
                                    );
                                },
                            );
                            pane_rect = resp.response.rect;
                        });
                });
                out.textures_delta.clear();
                pane_rect
            };

            // Warm-up sizing & layout passes
            let _ = run_frame(&mut pane, Vec::new());
            let last_pane_rect = run_frame(&mut pane, Vec::new());

            // Scroll all the way to the bottom of the file list and let smooth-scroll settle
            let hover_pt = last_pane_rect.center();
            let _ = run_frame(
                &mut pane,
                vec![
                    egui::Event::PointerMoved(hover_pt),
                    egui::Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Point,
                        delta: Vec2::new(0.0, -5000.0),
                        phase: egui::TouchPhase::Move,
                        source: egui::MouseWheelSource::Unknown,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            let mut last_pane_rect = last_pane_rect;
            for _ in 0..16 {
                last_pane_rect =
                    run_frame(&mut pane, vec![egui::Event::PointerMoved(hover_pt)]);
            }

            // Click the center of the bottom-most file row strictly inside the pane viewport
            let click_pt = Pos2::new(
                last_pane_rect.left() + 120.0,
                last_pane_rect.bottom()
                    - TABLE_BOTTOM_INSET
                    - TABLE_TRAILING_SPACER
                    - ROW_HEIGHT * 0.5,
            );
            assert!(
                last_pane_rect.contains(click_pt),
                "Bottom row click target {click_pt:?} must lie strictly inside pane {last_pane_rect:?}"
            );
            let _ = run_frame(&mut pane, vec![egui::Event::PointerMoved(click_pt)]);
            let _ = run_frame(
                &mut pane,
                vec![
                    egui::Event::PointerMoved(click_pt),
                    egui::Event::PointerButton {
                        pos: click_pt,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            let _ = run_frame(
                &mut pane,
                vec![
                    egui::Event::PointerMoved(click_pt),
                    egui::Event::PointerButton {
                        pos: click_pt,
                        button: egui::PointerButton::Primary,
                        pressed: false,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );

            assert_eq!(
                pane.focused.as_deref(),
                Some(expected_last.as_str()),
                "Bottom item {expected_last} (count={item_count}, pane_rect={last_pane_rect:?}, click_pt={click_pt:?}) must be visible and selectable inside the window"
            );
        }
    }
}
