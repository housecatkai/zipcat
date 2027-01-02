//! Real-time Multi-Threaded Download / Upload Transfer Manager Drawer:
//! - Collapsed `30 px` live telemetry bar whenever transfers are running
//! - Resizable (`160..=420 px`) bottom drawer showing:
//!   - Live concurrent Worker Thread Lanes (`T1` .. `TN`, default `4`, configurable `1..=8`)
//!   - 60-sample Housecat Orange throughput sparkline + aggregate `MiB/s` & `ETA`
//!   - Pause / Resume (`.zcpart`), Retry Failed, Clear Completed, Bandwidth Limiter,
//!     and Conflict Policy selector
//!   - Virtualized `TableBuilder` queue (strictly ephemeral in RAM — zero disk history).

use eframe::egui::{
    self, Align, CornerRadius, FontId, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke,
    StrokeKind, Ui, Vec2,
};
use egui_extras::{Column, TableBuilder};
use zipcat_core::fs_nav::format_bytes;
use zipcat_net::{
    MAX_CONCURRENT_TRANSFERS, TransferConflictPolicy, TransferItemStatus, TransferQueueSnapshot,
};

use crate::state::{TransferFilterTab, ZipCatApp};
use crate::theme::{self, ACCENT, ACCENT_BTN, BAD, BLUE, GREEN, Palette, WARN, icon};

pub fn render_transfer_drawer(ui: &mut Ui, app: &mut ZipCatApp, p: &Palette) {
    let snap = app.net.transfers.snapshot();
    let has_items = !snap.items.is_empty();
    let has_active = snap.active_count > 0 || snap.queued_count > 0;

    if !app.prefs.show_transfer_drawer && !has_active && !has_items {
        return;
    }

    if !app.prefs.transfer_drawer_expanded && !app.prefs.show_transfer_drawer && !has_active {
        return;
    }

    // Collapsed compact status bar (30px)
    if !app.prefs.transfer_drawer_expanded {
        egui::Panel::bottom("transfer_collapsed_strip")
            .exact_size(30.0)
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(p.window_bg)
                    .inner_margin(Margin::symmetric(14, 4)),
            )
            .show(ui, |ui| {
                let r = ui.max_rect();
                ui.painter().line_segment(
                    [
                        Pos2::new(r.left() - 14.0, r.top() - 4.0),
                        Pos2::new(r.right() + 14.0, r.top() - 4.0),
                    ],
                    Stroke::new(1.0_f32, p.border_surf),
                );
                render_collapsed_strip(ui, app, &snap, p);
            });
        return;
    }

    egui::Panel::bottom("transfer_manager_drawer")
        .resizable(true)
        .default_size(225.0)
        .size_range(155.0..=420.0)
        .show_separator_line(false)
        .frame(
            egui::Frame::new()
                .fill(p.panel_bg)
                .inner_margin(Margin::symmetric(14, 8)),
        )
        .show(ui, |ui| {
            let r = ui.max_rect();
            ui.painter().line_segment(
                [
                    Pos2::new(r.left() - 14.0, r.top() - 8.0),
                    Pos2::new(r.right() + 14.0, r.top() - 8.0),
                ],
                Stroke::new(1.0_f32, ACCENT.gamma_multiply(0.55)),
            );

            ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);

            // 1. Header Control Bar
            render_drawer_header(ui, app, &snap, p);

            // 2. Live Multi-Threaded Worker Lanes + Sparkline
            render_worker_lanes_and_sparkline(ui, &snap, p);

            // 3. Virtualized Transfer Queue Table
            render_queue_table(ui, app, &snap, p);
        });
}

fn render_collapsed_strip(
    ui: &mut Ui,
    app: &mut ZipCatApp,
    snap: &TransferQueueSnapshot,
    p: &Palette,
) {
    ui.horizontal_centered(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        let dot_col = if snap.paused {
            WARN
        } else if snap.active_count > 0 {
            ACCENT
        } else {
            GREEN
        };
        theme::status_dot(ui, dot_col);

        let pct = if snap.total_bytes_queued > 0 {
            ((snap.total_bytes_done as f64 / snap.total_bytes_queued as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            100.0
        };
        let eta_txt = snap
            .eta_seconds
            .map(format_eta)
            .unwrap_or_else(|| "—".into());

        ui.label(
            RichText::new(format!(
                "Transfers: {} active · {} queued · {} done ({} threads) · {:.1} MiB/s · {:.0}% · ETA {}",
                snap.active_count,
                snap.queued_count,
                snap.completed_count,
                snap.max_workers,
                snap.aggregate_mib_per_sec,
                pct,
                eta_txt
            ))
            .size(11.8)
            .strong()
            .color(p.text_primary),
        );

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.small_button("Expand ▲").clicked() {
                app.prefs.transfer_drawer_expanded = true;
                app.prefs.save();
            }
            let pause_lbl = if snap.paused { "Resume" } else { "Pause" };
            if ui.small_button(pause_lbl).clicked() {
                app.net.transfers.set_paused(!snap.paused);
            }
        });
    });
}

fn render_drawer_header(
    ui: &mut Ui,
    app: &mut ZipCatApp,
    snap: &TransferQueueSnapshot,
    p: &Palette,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;

        ui.label(theme::icon_text(ui, icon::TRANSFER, "⇅", 12.5, ACCENT));
        ui.label(
            RichText::new("Transfer Manager")
                .size(12.8)
                .strong()
                .color(p.text_primary),
        );

        ui.add_space(6.0);

        // Filter tabs
        for (tab, lbl) in [
            (
                TransferFilterTab::All,
                format!("All ({})", snap.items.len()),
            ),
            (
                TransferFilterTab::Active,
                format!("Active ({})", snap.active_count),
            ),
            (
                TransferFilterTab::Queued,
                format!("Queued ({})", snap.queued_count),
            ),
            (
                TransferFilterTab::Completed,
                format!("Done ({})", snap.completed_count),
            ),
            (
                TransferFilterTab::Failed,
                format!("Failed ({})", snap.failed_count),
            ),
        ] {
            let selected = app.transfer_filter == tab;
            if theme::segmented_option(ui, selected, &lbl, p).clicked() {
                app.transfer_filter = tab;
            }
        }

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;

            if ui
                .small_button("✕")
                .on_hover_text("Hide Transfer Drawer")
                .clicked()
            {
                app.prefs.show_transfer_drawer = false;
                app.prefs.save();
            }
            if ui
                .small_button("▼")
                .on_hover_text("Collapse to compact bar")
                .clicked()
            {
                app.prefs.transfer_drawer_expanded = false;
                app.prefs.save();
            }

            if snap.completed_count > 0 && ui.small_button("Clear Done").clicked() {
                app.net.transfers.clear_completed();
            }
            if snap.failed_count > 0 && ui.small_button("Retry Failed").clicked() {
                app.net.transfers.retry_failed();
            }

            let pause_txt = if snap.paused { "▶ Resume" } else { "⏸ Pause" };
            if ui.small_button(pause_txt).clicked() {
                app.net.transfers.set_paused(!snap.paused);
            }

            // Conflict policy selector
            egui::ComboBox::from_id_salt("transfer_conflict_combo")
                .width(126.0)
                .selected_text(app.prefs.transfer_conflict_policy.label())
                .show_ui(ui, |ui| {
                    for pol in TransferConflictPolicy::ALL {
                        if ui
                            .selectable_value(
                                &mut app.prefs.transfer_conflict_policy,
                                pol,
                                pol.label(),
                            )
                            .changed()
                        {
                            app.prefs.save();
                        }
                    }
                });

            // Speed limit selector
            let cur_kib = snap.speed_limit_kib;
            let limit_lbl = if cur_kib == 0 {
                "Speed: Unlimited".to_owned()
            } else {
                format!("Limit: {} MiB/s", cur_kib / 1024)
            };
            egui::ComboBox::from_id_salt("transfer_speed_combo")
                .width(124.0)
                .selected_text(limit_lbl)
                .show_ui(ui, |ui| {
                    for (kib, label) in [
                        (0u64, "Unlimited"),
                        (5 * 1024, "5 MiB/s"),
                        (10 * 1024, "10 MiB/s"),
                        (25 * 1024, "25 MiB/s"),
                        (50 * 1024, "50 MiB/s"),
                        (100 * 1024, "100 MiB/s"),
                    ] {
                        if ui.selectable_label(cur_kib == kib, label).clicked() {
                            app.net.transfers.set_speed_limit_kib(kib);
                        }
                    }
                });

            // Concurrent worker thread count (`1..=8`, default `4`)
            let mut workers = snap.max_workers;
            egui::ComboBox::from_id_salt("transfer_workers_combo")
                .width(96.0)
                .selected_text(format!("{workers} Threads"))
                .show_ui(ui, |ui| {
                    for n in 1..=MAX_CONCURRENT_TRANSFERS {
                        let lbl = if n == 4 {
                            "4 Threads (Default)".to_owned()
                        } else {
                            format!("{n} Thread{}", if n == 1 { "" } else { "s" })
                        };
                        if ui.selectable_value(&mut workers, n, lbl).changed() {
                            app.prefs.concurrent_transfers = workers;
                            app.prefs.save();
                            app.net.transfers.set_max_workers(workers);
                        }
                    }
                });
        });
    });
}

fn render_worker_lanes_and_sparkline(
    ui: &mut Ui,
    snap: &TransferQueueSnapshot,
    p: &Palette,
) {
    egui::Frame::new()
        .fill(p.window_bg)
        .stroke(Stroke::new(1.0_f32, p.border_surf))
        .corner_radius(theme::SURFACE_RADIUS)
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                // Left/Center: Individual Concurrent Worker Thread Lanes (`T1` .. `TN`)
                let spark_w = 185.0;
                let lanes_w = (ui.available_width() - spark_w - 12.0).max(200.0);

                ui.allocate_ui_with_layout(
                    Vec2::new(lanes_w, 28.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        let n = snap.workers.len().max(1);
                        let spacing = 6.0;
                        let card_w = ((lanes_w - spacing * ((n - 1) as f32)) / (n as f32)).max(64.0);
                        ui.spacing_mut().item_spacing.x = spacing;

                        for lane in &snap.workers {
                            let (rect, _) =
                                ui.allocate_exact_size(Vec2::new(card_w, 26.0), Sense::hover());
                            ui.painter().rect(
                                rect,
                                CornerRadius::same(4),
                                p.extreme_bg,
                                Stroke::new(
                                    1.0_f32,
                                    if lane.busy {
                                        ACCENT.gamma_multiply(0.65)
                                    } else {
                                        p.border_surf
                                    },
                                ),
                                StrokeKind::Inside,
                            );

                            if lane.busy {
                                let frac = if lane.bytes_total > 0 {
                                    (lane.bytes_done as f32 / lane.bytes_total as f32)
                                        .clamp(0.04, 1.0)
                                } else {
                                    1.0
                                };
                                let bar = Rect::from_min_max(
                                    Pos2::new(rect.left() + 1.0, rect.bottom() - 3.0),
                                    Pos2::new(
                                        rect.left() + 1.0 + (rect.width() - 2.0) * frac,
                                        rect.bottom() - 1.0,
                                    ),
                                );
                                ui.painter()
                                    .rect_filled(bar, CornerRadius::same(1), ACCENT);
                            }

                            let text = if lane.busy {
                                if card_w >= 145.0 {
                                    format!(
                                        "T{}: {} ({:.1}M/s)",
                                        lane.worker_id,
                                        truncate_str(&lane.label, 14),
                                        lane.mib_per_sec
                                    )
                                } else {
                                    format!("T{} · {:.1}M/s", lane.worker_id, lane.mib_per_sec)
                                }
                            } else {
                                format!("T{} · Idle", lane.worker_id)
                            };
                            ui.painter().text(
                                Pos2::new(rect.left() + 6.0, rect.center().y - 1.0),
                                egui::Align2::LEFT_CENTER,
                                text,
                                FontId::monospace(10.5),
                                if lane.busy {
                                    p.text_primary
                                } else {
                                    p.text_weak
                                },
                            );
                        }
                    },
                );

                // Right: Live Aggregate Speed + 60-Point Sparkline
                let (s_rect, _) = ui.allocate_exact_size(Vec2::new(spark_w, 26.0), Sense::hover());
                ui.painter().rect(
                    s_rect,
                    CornerRadius::same(4),
                    p.extreme_bg,
                    Stroke::new(1.0_f32, p.border_surf),
                    StrokeKind::Inside,
                );
                if snap.throughput_history.len() >= 2 {
                    let max_v = snap
                        .throughput_history
                        .iter()
                        .copied()
                        .fold(1.0_f32, f32::max);
                    let pts: Vec<Pos2> = snap
                        .throughput_history
                        .iter()
                        .enumerate()
                        .map(|(i, &v)| {
                            let x = s_rect.left()
                                + 3.0
                                + (i as f32 / (snap.throughput_history.len() - 1) as f32)
                                    * (s_rect.width() - 6.0);
                            let y = s_rect.bottom()
                                - 3.0
                                - (v / max_v).clamp(0.0, 1.0) * (s_rect.height() - 8.0);
                            Pos2::new(x, y)
                        })
                        .collect();
                    ui.painter()
                        .add(egui::Shape::line(pts, Stroke::new(1.4_f32, ACCENT)));
                }
                let speed_txt = match snap.eta_seconds {
                    Some(eta) => format!(
                        "{:.1} MiB/s · ETA {}",
                        snap.aggregate_mib_per_sec,
                        format_eta(eta)
                    ),
                    None => format!("{:.1} MiB/s", snap.aggregate_mib_per_sec),
                };
                ui.painter().text(
                    Pos2::new(s_rect.right() - 6.0, s_rect.top() + 8.0),
                    egui::Align2::RIGHT_CENTER,
                    speed_txt,
                    FontId::monospace(10.5),
                    p.accent_text,
                );
            });
        });
}

fn render_queue_table(
    ui: &mut Ui,
    app: &mut ZipCatApp,
    snap: &TransferQueueSnapshot,
    p: &Palette,
) {
    let filtered: Vec<_> = snap
        .items
        .iter()
        .filter(|item| match app.transfer_filter {
            TransferFilterTab::All => true,
            TransferFilterTab::Active => matches!(item.status, TransferItemStatus::Active { .. }),
            TransferFilterTab::Queued => matches!(
                item.status,
                TransferItemStatus::Queued | TransferItemStatus::Paused
            ),
            TransferFilterTab::Completed => matches!(
                item.status,
                TransferItemStatus::Completed | TransferItemStatus::Skipped
            ),
            TransferFilterTab::Failed => matches!(
                item.status,
                TransferItemStatus::Failed(_) | TransferItemStatus::Cancelled
            ),
        })
        .collect();

    if filtered.is_empty() {
        ui.vertical_centered(|ui| {
            ui.add_space(12.0);
            ui.label(
                RichText::new("No transfers in this view. Drag, F5-copy, or upload/download files in Dual-Pane mode.")
                    .size(11.8)
                    .color(p.text_weak),
            );
        });
        return;
    }

    let xfer_body_h = (ui.available_height() - 24.0 - ui.spacing().item_spacing.y - 4.0).max(0.0);
    let mut cancel_id = None;

    TableBuilder::new(ui)
        .striped(false)
        .auto_shrink([false, false])
        .cell_layout(Layout::left_to_right(Align::Center))
        .min_scrolled_height(xfer_body_h)
        .max_scroll_height(xfer_body_h)
        .column(Column::exact(84.0))
        .column(Column::initial(175.0).at_least(110.0).clip(true).resizable(true))
        .column(Column::remainder().at_least(180.0).clip(true).resizable(true))
        .column(Column::exact(86.0))
        .column(Column::exact(132.0))
        .column(Column::exact(128.0))
        .column(Column::exact(32.0))
        .header(24.0, |mut hdr| {
            for title in ["Op", "Item", "Source → Destination", "Size", "Progress", "Status", ""] {
                hdr.col(|ui| {
                    ui.label(RichText::new(title).size(11.2).strong().color(p.text_weak));
                });
            }
        })
        .body(|body| {
            body.rows(25.0, filtered.len(), |mut row| {
                let item = filtered[row.index()];
                row.col(|ui| {
                    ui.label(
                        RichText::new(item.direction.badge())
                            .monospace()
                            .size(10.8)
                            .strong()
                            .color(ACCENT),
                    );
                });
                row.col(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(&item.name).size(12.0).color(p.text_primary),
                        )
                        .truncate(),
                    );
                });
                row.col(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "{} → {}",
                                item.source_display, item.dest_display
                            ))
                            .size(11.3)
                            .color(p.text_weak),
                        )
                        .truncate(),
                    );
                });
                row.col(|ui| {
                    ui.label(
                        RichText::new(format_bytes(item.bytes_total))
                            .size(11.5)
                            .color(p.text_secondary),
                    );
                });
                row.col(|ui| {
                    let frac = if item.bytes_total > 0 {
                        (item.bytes_done as f32 / item.bytes_total as f32).clamp(0.0, 1.0)
                    } else if matches!(item.status, TransferItemStatus::Completed) {
                        1.0
                    } else {
                        0.0
                    };
                    let (bar_rect, _) =
                        ui.allocate_exact_size(Vec2::new(82.0, 7.0), Sense::hover());
                    ui.painter()
                        .rect_filled(bar_rect, CornerRadius::same(3), p.extreme_bg);
                    if frac > 0.0 {
                        let fill_col = match item.status {
                            TransferItemStatus::Completed => GREEN,
                            TransferItemStatus::Failed(_) => BAD,
                            _ => ACCENT,
                        };
                        let w = (bar_rect.width() * frac).max(3.0);
                        let fill = Rect::from_min_size(bar_rect.min, Vec2::new(w, 7.0));
                        ui.painter()
                            .rect_filled(fill, CornerRadius::same(3), fill_col);
                        if matches!(item.status, TransferItemStatus::Active { .. }) {
                            let grad =
                                Rect::from_min_size(bar_rect.min, Vec2::new(w * 0.4, 7.0));
                            ui.painter()
                                .rect_filled(grad, CornerRadius::same(3), ACCENT_BTN);
                        }
                    }
                    ui.label(
                        RichText::new(format!("{:>3.0}%", frac * 100.0))
                            .monospace()
                            .size(10.8)
                            .color(p.text_secondary),
                    );
                });
                row.col(|ui| {
                    let (txt, col) = match &item.status {
                        TransferItemStatus::Queued => ("Queued".into(), p.text_weak),
                        TransferItemStatus::Paused => ("Paused".into(), WARN),
                        TransferItemStatus::Active { worker_id } => (
                            format!("T{worker_id} · {:.1}M/s", item.mib_per_sec),
                            BLUE,
                        ),
                        TransferItemStatus::Completed => ("Completed".into(), GREEN),
                        TransferItemStatus::Skipped => ("Skipped".into(), p.text_weak),
                        TransferItemStatus::Cancelled => ("Cancelled".into(), WARN),
                        TransferItemStatus::Failed(err) => (format!("Error: {err}"), BAD),
                    };
                    ui.add(egui::Label::new(RichText::new(txt).size(11.3).color(col)).truncate());
                });
                row.col(|ui| {
                    if !item.status.is_terminal() && ui.small_button("✕").clicked() {
                        cancel_id = Some(item.id);
                    }
                });
            });
        });

    if let Some(id) = cancel_id {
        app.net.transfers.cancel_item(id);
    }
}

fn format_eta(secs: u64) -> String {
    if secs >= 3600 {
        format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
    } else {
        format!("{:02}:{:02}", secs / 60, secs % 60)
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_owned()
    } else {
        let head: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{head}…")
    }
}
