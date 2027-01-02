//! Obsidian Studio **ZipCat Encryption System** modals:
//! - Mount Encrypted Container / Drive (dual-mode: Windows Drive Letter via WinFsp OR Zero-Trace In-App)
//! - Create Encrypted Container Wizard (all 15 XTS cipher suites, live multi-core CPU benchmark,
//!   all 6 KDFs, keyfiles + mouse-movement entropy pool, and optional Hidden Volume)
//! - Instant Header Re-Keying & `.vhb` Backup / Restore
//! - New Encrypted Folder modal.

use std::path::PathBuf;

use eframe::egui::{
    self, Align, CornerRadius, Id, Layout, Margin, Rect, RichText, Sense, Stroke, Ui, Vec2,
};
use zeroize::Zeroize;
use zipcat_core::fs_nav::{default_start_dir, format_bytes};
use zipcat_sys::{
    PartitionCandidate, available_drive_letters, enumerate_candidate_partitions,
    is_winfsp_available,
};
use zipcat_vc::{
    CipherBenchRow, CreateContainerOptions, HiddenVolumeCreateSpec, VcCipherSuite, VcCredentials,
    VcFilesystemKind, VcKdf, VcMountId, VcMountOptions, backup_volume_header,
    benchmark_all_cipher_suites, generate_random_keyfile, rekey_volume_header,
    restore_volume_header,
};

use crate::state::{ZipCatApp, reveal_in_explorer};
use crate::theme::{self, ACCENT, GREEN, PURPLE, Palette, WARN, icon};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VcModalTab {
    #[default]
    Mount,
    Create,
    HeaderTools,
}

pub struct VcMkdirModalState {
    pub mount_id: VcMountId,
    pub parent_vc_dir: String,
    pub folder_name: String,
}

pub struct VcModalState {
    pub open: bool,
    pub tab: VcModalTab,

    // Mount Tab
    pub use_partition: bool,
    pub target_path_input: String,
    pub partitions: Vec<PartitionCandidate>,
    pub selected_partition_idx: usize,
    pub password: String,
    pub show_password: bool,
    pub keyfiles: Vec<PathBuf>,
    pub pim_input: String,
    /// `0` = Auto-Detect across all 6 KDFs, `1..=6` = `VcKdf::ALL[choice - 1]`.
    pub kdf_choice: usize,
    /// `0` = Auto-Detect across all 15 XTS cipher suites, `1..=15` = `VcCipherSuite::ALL[choice - 1]`.
    pub cipher_choice: usize,
    pub read_only: bool,
    pub truecrypt_legacy: bool,
    pub use_backup_header: bool,
    pub protect_hidden: bool,
    pub hidden_protect_password: String,
    pub hidden_protect_pim: String,
    pub winfsp_available: bool,
    pub mount_to_drive_letter: bool,
    pub chosen_drive_letter: char,
    pub target_secondary_pane: bool,
    pub focus_password_on_open: bool,

    // Create Container Wizard Tab
    pub create_target_path: String,
    pub create_size_value: u64,
    pub create_size_in_gib: bool,
    pub create_cipher: VcCipherSuite,
    pub create_kdf: VcKdf,
    pub create_filesystem: VcFilesystemKind,
    pub create_label: String,
    pub create_password: String,
    pub create_confirm: String,
    pub create_keyfiles: Vec<PathBuf>,
    pub create_pim_input: String,
    pub create_quick_format: bool,
    pub create_with_hidden: bool,
    pub hidden_size_mib: u64,
    pub hidden_cipher: VcCipherSuite,
    pub hidden_kdf: VcKdf,
    pub hidden_password: String,
    pub hidden_confirm: String,
    pub hidden_pim_input: String,
    pub mouse_entropy: Vec<u8>,
    pub bench_results: Vec<CipherBenchRow>,

    // Header Tools Tab (Instant Re-Key & .vhb Backup/Restore)
    pub header_volume_path: String,
    pub header_cur_password: String,
    pub header_cur_pim: String,
    pub header_cur_keyfiles: Vec<PathBuf>,
    pub header_new_password: String,
    pub header_new_confirm: String,
    /// `0` = Keep current KDF, `1..=6` = `VcKdf::ALL[choice - 1]`.
    pub header_new_kdf_choice: usize,
    pub header_new_pim: String,

    pub error: Option<String>,
    pub info_msg: Option<String>,
}

impl Default for VcModalState {
    fn default() -> Self {
        let winfsp = is_winfsp_available();
        let default_letter = available_drive_letters()
            .first()
            .copied()
            .unwrap_or('Z');
        let default_hc = default_start_dir().join("vault.hc");
        Self {
            open: false,
            tab: VcModalTab::Mount,
            use_partition: false,
            target_path_input: String::new(),
            partitions: Vec::new(),
            selected_partition_idx: 0,
            password: String::new(),
            show_password: false,
            keyfiles: Vec::new(),
            pim_input: String::new(),
            kdf_choice: 0,
            cipher_choice: 0,
            read_only: false,
            truecrypt_legacy: false,
            use_backup_header: false,
            protect_hidden: false,
            hidden_protect_password: String::new(),
            hidden_protect_pim: String::new(),
            winfsp_available: winfsp,
            mount_to_drive_letter: winfsp,
            chosen_drive_letter: default_letter,
            target_secondary_pane: false,
            focus_password_on_open: false,

            create_target_path: default_hc.display().to_string(),
            create_size_value: 128,
            create_size_in_gib: false,
            create_cipher: VcCipherSuite::Aes,
            create_kdf: VcKdf::Argon2id,
            create_filesystem: VcFilesystemKind::ExFat,
            create_label: String::from("ZCVAULT"),
            create_password: String::new(),
            create_confirm: String::new(),
            create_keyfiles: Vec::new(),
            create_pim_input: String::new(),
            create_quick_format: false,
            create_with_hidden: false,
            hidden_size_mib: 32,
            hidden_cipher: VcCipherSuite::SerpentTwofishAes,
            hidden_kdf: VcKdf::Argon2id,
            hidden_password: String::new(),
            hidden_confirm: String::new(),
            hidden_pim_input: String::new(),
            mouse_entropy: Vec::with_capacity(512),
            bench_results: Vec::new(),

            header_volume_path: String::new(),
            header_cur_password: String::new(),
            header_cur_pim: String::new(),
            header_cur_keyfiles: Vec::new(),
            header_new_password: String::new(),
            header_new_confirm: String::new(),
            header_new_kdf_choice: 0,
            header_new_pim: String::new(),

            error: None,
            info_msg: None,
        }
    }
}

impl VcModalState {
    pub fn zeroize_secrets(&mut self) {
        self.password.zeroize();
        self.password.clear();
        self.hidden_protect_password.zeroize();
        self.hidden_protect_password.clear();
        self.create_password.zeroize();
        self.create_password.clear();
        self.create_confirm.zeroize();
        self.create_confirm.clear();
        self.hidden_password.zeroize();
        self.hidden_password.clear();
        self.hidden_confirm.zeroize();
        self.hidden_confirm.clear();
        self.header_cur_password.zeroize();
        self.header_cur_password.clear();
        self.header_new_password.zeroize();
        self.header_new_password.clear();
        self.header_new_confirm.zeroize();
        self.header_new_confirm.clear();
    }

    pub fn refresh_system_probes(&mut self) {
        self.winfsp_available = is_winfsp_available();
        if !self.winfsp_available {
            self.mount_to_drive_letter = false;
        }
        let free = available_drive_letters();
        if !free.is_empty() && !free.contains(&self.chosen_drive_letter) {
            self.chosen_drive_letter = free[0];
        }
        self.partitions = enumerate_candidate_partitions();
        if self.selected_partition_idx >= self.partitions.len() {
            self.selected_partition_idx = 0;
        }
    }
}

impl Drop for VcModalState {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

fn parse_optional_pim(raw: &str) -> Result<Option<u32>, String> {
    let t = raw.trim();
    if t.is_empty() || t == "0" {
        return Ok(None);
    }
    let val: u32 = t
        .parse()
        .map_err(|_| "PIM must be a positive integer (or leave blank for default)".to_owned())?;
    if val > 20_000 {
        return Err("PIM value is unreasonably large (maximum 20,000)".into());
    }
    Ok(Some(val))
}

/// Render top-priority New Encrypted Folder modal if active. Returns `true` if a modal was shown.
pub fn render_top_priority_vc_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) -> bool {
    let Some(mut mkdir_state) = app.vc_mkdir_modal.take() else {
        return false;
    };

    let mut close = false;
    let mut create = false;
    let modal_w = theme::modal_width(ctx, 400.0);

    let modal = egui::Modal::new(Id::unique("vc_mkdir_modal"))
        .frame(theme::modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 10.0;

            if theme::modal_header(
                ui,
                Some((icon::NEW_FOLDER, PURPLE)),
                "New Encrypted Folder",
                p,
            ) {
                close = true;
            }

            let resp = ui.add_sized(
                [modal_w, 28.0],
                egui::TextEdit::singleline(&mut mkdir_state.folder_name)
                    .id(Id::unique("vc_mkdir_name_input"))
                    .hint_text("Folder name…"),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                create = true;
            }

            ui.separator();
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::primary_button(ui, true, Some(icon::NEW_FOLDER), "Create Folder")
                    .clicked()
                {
                    create = true;
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });

    if modal.should_close() {
        close = true;
    }

    if create {
        let clean = mkdir_state.folder_name.trim().trim_matches(['/', '\\']);
        if !clean.is_empty()
            && let Some(vol) = app.vc.get_volume(mkdir_state.mount_id)
        {
            let target = if mkdir_state.parent_vc_dir.is_empty() {
                clean.to_owned()
            } else {
                format!("{}/{clean}", mkdir_state.parent_vc_dir.trim_matches('/'))
            };
            match vol.mkdir_all(&target) {
                Ok(()) => {
                    app.refresh_pane(false);
                    if app.prefs.dual_pane {
                        app.refresh_pane(true);
                    }
                    app.show_toast(format!("Created folder '{clean}' in encrypted vault"));
                }
                Err(e) => {
                    app.show_toast(format!("Create folder failed: {e}"));
                }
            }
        }
    } else if !close {
        app.vc_mkdir_modal = Some(mkdir_state);
    }

    true
}

/// Main **ZipCat Encryption System** Modal (Mount, Create Container, Re-Key & Header Backup).
pub fn render_vc_manager_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    // Sample pointer movement entropy passively while the modal is open
    if let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) {
        let xb = pos.x.to_bits().to_le_bytes();
        let yb = pos.y.to_bits().to_le_bytes();
        let tb = (ctx.input(|i| i.time).to_bits() as u32).to_le_bytes();
        if app.vc_modal.mouse_entropy.len() < 2048 {
            let new_sample = [xb[0] ^ tb[0], yb[0] ^ tb[1], xb[1], yb[1]];
            if app.vc_modal.mouse_entropy.last().copied() != Some(new_sample[0]) {
                app.vc_modal.mouse_entropy.extend_from_slice(&new_sample);
            }
        }
    }

    let mut close_modal = false;
    let mut trigger_mount: Option<VcMountOptions> = None;
    let mut trigger_create: Option<CreateContainerOptions> = None;
    let mut open_mount_in_tab: Option<VcMountId> = None;
    let mut dismount_one: Option<VcMountId> = None;
    let mut dismount_all = false;
    let mut toast_after: Option<String> = None;

    let active_mounts = app.vc.list_mounts();
    let modal_w = theme::modal_width(ctx, 610.0);
    let label_w = (modal_w * 0.22).clamp(100.0, 126.0);
    let field_w = (modal_w - label_w - 14.0).max(180.0);
    let scroll_max_h = theme::modal_max_body_height(
        ctx,
        if active_mounts.is_empty() {
            195.0
        } else {
            255.0
        },
    );

    let modal = egui::Modal::new(Id::unique("zipcat_encryption_system_modal"))
        .frame(theme::modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 10.0;

            if theme::modal_header(
                ui,
                Some((icon::LOCK, PURPLE)),
                "ZipCat Encryption System",
                p,
            ) {
                close_modal = true;
            }

            // Active Mounted Volumes Strip (if any volumes are currently mounted)
            if !active_mounts.is_empty() {
                egui::Frame::new()
                    .fill(p.extreme_bg)
                    .stroke(Stroke::new(1.0_f32, PURPLE.gamma_multiply(0.45)))
                    .corner_radius(theme::CONTROL_RADIUS)
                    .inner_margin(Margin::symmetric(10, 7))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 5.0;
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "ACTIVE MOUNTED VOLUMES ({})",
                                    active_mounts.len()
                                ))
                                .size(10.5)
                                .strong()
                                .color(PURPLE),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .small_button(
                                        RichText::new("Dismount All (Ctrl+Shift+D)")
                                            .size(11.0)
                                            .strong()
                                            .color(theme::BAD),
                                    )
                                    .clicked()
                                {
                                    dismount_all = true;
                                }
                            });
                        });
                        for m in &active_mounts {
                            ui.horizontal(|ui| {
                                theme::status_dot(ui, GREEN);
                                let drive_tag = m
                                    .drive_letter
                                    .map(|d| format!("[{d}:\\] "))
                                    .unwrap_or_else(|| "[In-App] ".into());
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "{drive_tag}{} · {} · {} · {}",
                                            m.container_name,
                                            m.cipher.short_badge(),
                                            m.kdf.short_badge(),
                                            m.filesystem.short_badge()
                                        ))
                                        .size(11.6)
                                        .strong()
                                        .color(p.text_primary),
                                    )
                                    .truncate(),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui
                                        .small_button(
                                            RichText::new("Dismount").size(11.0).color(theme::BAD),
                                        )
                                        .clicked()
                                    {
                                        dismount_one = Some(m.id);
                                    }
                                    if let Some(d) = m.drive_letter
                                        && ui.small_button("Explorer").clicked()
                                    {
                                        reveal_in_explorer(
                                            &PathBuf::from(format!("{d}:\\")),
                                            false,
                                        );
                                    }
                                    if ui
                                        .small_button(
                                            RichText::new("Browse")
                                                .size(11.0)
                                                .strong()
                                                .color(p.accent_text),
                                        )
                                        .clicked()
                                    {
                                        open_mount_in_tab = Some(m.id);
                                    }
                                });
                            });
                        }
                    });
            }

            // Responsive 3-Tab Pill Switcher spanning exact `modal_w`
            let tab_w = ((modal_w - 12.0) / 3.0).floor().max(96.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                for (tab_val, lbl) in [
                    (VcModalTab::Mount, "Mount Volume"),
                    (VcModalTab::Create, "Create Container"),
                    (VcModalTab::HeaderTools, "Re-Key & Backup"),
                ] {
                    let active = app.vc_modal.tab == tab_val;
                    let fill = if active { p.ctrl_active } else { p.faint_bg };
                    let stroke = if active {
                        Stroke::new(1.0_f32, ACCENT)
                    } else {
                        Stroke::new(1.0_f32, p.border_surf)
                    };
                    let fg = if active { p.text_primary } else { p.text_secondary };
                    let btn = egui::Button::new(RichText::new(lbl).size(12.0).strong().color(fg))
                        .fill(fill)
                        .stroke(stroke)
                        .min_size(Vec2::new(tab_w, 28.0));
                    if ui.add(btn).clicked() {
                        app.vc_modal.tab = tab_val;
                        app.vc_modal.error = None;
                        app.vc_modal.info_msg = None;
                    }
                }
            });

            if let Some(err) = &app.vc_modal.error {
                egui::Frame::new()
                    .fill(theme::BAD.gamma_multiply(0.14))
                    .stroke(Stroke::new(1.0_f32, theme::BAD))
                    .corner_radius(theme::CONTROL_RADIUS)
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(err).size(12.0).color(theme::BAD));
                    });
            }
            if let Some(msg) = &app.vc_modal.info_msg {
                egui::Frame::new()
                    .fill(GREEN.gamma_multiply(0.14))
                    .stroke(Stroke::new(1.0_f32, GREEN))
                    .corner_radius(theme::CONTROL_RADIUS)
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(msg).size(12.0).color(GREEN));
                    });
            }

            egui::ScrollArea::vertical()
                .id_salt("vc_modal_body_scroll")
                .max_height(scroll_max_h)
                .show(ui, |ui| {
                    ui.set_width(modal_w);
                    ui.spacing_mut().item_spacing.y = 9.0;
                    match app.vc_modal.tab {
                        VcModalTab::Mount => {
                            render_mount_tab(
                                ui,
                                &mut app.vc_modal,
                                label_w,
                                field_w,
                                p,
                                &mut trigger_mount,
                                &mut close_modal,
                                &mut toast_after,
                            );
                        }
                        VcModalTab::Create => {
                            render_create_tab(
                                ui,
                                &mut app.vc_modal,
                                label_w,
                                field_w,
                                p,
                                &mut trigger_create,
                                &mut close_modal,
                                &mut toast_after,
                            );
                        }
                        VcModalTab::HeaderTools => {
                            render_header_tools_tab(
                                ui,
                                &mut app.vc_modal,
                                label_w,
                                field_w,
                                p,
                                &mut close_modal,
                                &mut toast_after,
                            );
                        }
                    }
                });
        });

    if modal.should_close() {
        close_modal = true;
    }

    if let Some(msg) = toast_after {
        app.show_toast(msg);
    }
    if let Some(id) = open_mount_in_tab {
        let to_sec = app.vc_modal.target_secondary_pane;
        app.vc_modal.zeroize_secrets();
        app.vc_modal.open = false;
        app.open_mounted_vc_in_pane(id, to_sec);
        return;
    }
    if let Some(id) = dismount_one {
        app.dismount_vc_volume(id);
    }
    if dismount_all {
        app.emergency_dismount_all_vc();
    }
    if let Some(opts) = trigger_mount {
        let to_sec = app.vc_modal.target_secondary_pane;
        app.vc_modal.zeroize_secrets();
        app.vc_modal.open = false;
        app.spawn_vc_mount_job(opts, to_sec);
        return;
    }
    if let Some(opts) = trigger_create {
        app.vc_modal.zeroize_secrets();
        app.vc_modal.open = false;
        app.spawn_vc_create_job(opts);
        return;
    }
    if close_modal {
        app.vc_modal.zeroize_secrets();
        app.vc_modal.open = false;
    }
}

#[allow(clippy::too_many_arguments)]
fn render_mount_tab(
    ui: &mut Ui,
    st: &mut VcModalState,
    label_w: f32,
    field_w: f32,
    p: &Palette,
    trigger_mount: &mut Option<VcMountOptions>,
    close_modal: &mut bool,
    toast_after: &mut Option<String>,
) {
    let mut submit = false;

    egui::Grid::new("vc_mount_grid")
        .num_columns(2)
        .spacing([12.0, 8.0])
        .min_col_width(label_w)
        .show(ui, |ui| {
            ui.label(RichText::new("Source").color(p.text_secondary));
            ui.horizontal_wrapped(|ui| {
                ui.radio_value(&mut st.use_partition, false, "Container File (.hc / .tc)");
                ui.radio_value(&mut st.use_partition, true, "Partition / Drive");
                if st.use_partition && ui.small_button("↻ Refresh").clicked() {
                    st.partitions = enumerate_candidate_partitions();
                }
            });
            ui.end_row();

            if st.use_partition {
                ui.label(RichText::new("Partition").color(p.text_secondary));
                let sel_lbl = st
                    .partitions
                    .get(st.selected_partition_idx)
                    .map(|c| c.display_label.as_str())
                    .unwrap_or("No non-system partitions detected");
                egui::ComboBox::from_id_salt("vc_partition_combo")
                    .width(field_w)
                    .selected_text(sel_lbl)
                    .show_ui(ui, |ui| {
                        for (idx, cand) in st.partitions.iter().enumerate() {
                            ui.selectable_value(
                                &mut st.selected_partition_idx,
                                idx,
                                &cand.display_label,
                            );
                        }
                    });
                ui.end_row();
            } else {
                ui.label(RichText::new("Container File").color(p.text_secondary));
                ui.horizontal(|ui| {
                    let path_w = (field_w - 78.0).max(120.0);
                    ui.add_sized(
                        [path_w, 28.0],
                        egui::TextEdit::singleline(&mut st.target_path_input)
                            .id(Id::unique("vc_mount_path_input"))
                            .hint_text("Path to .hc, .tc, or encrypted container file…"),
                    );
                    if ui
                        .add_sized([72.0, 28.0], egui::Button::new("Browse…"))
                        .clicked()
                        && let Some(file) = rfd::FileDialog::new()
                            .set_title("Select Encrypted Container")
                            .add_filter("Encrypted Containers / All Files", &["hc", "tc", "*"])
                            .pick_file()
                    {
                        st.target_path_input = file.display().to_string();
                        st.focus_password_on_open = true;
                    }
                });
                ui.end_row();
            }

            ui.label(RichText::new("Password").color(p.text_secondary));
            ui.horizontal(|ui| {
                let pw_w = (field_w - 60.0).max(120.0);
                let pw_resp = ui.add_sized(
                    [pw_w, 28.0],
                    egui::TextEdit::singleline(&mut st.password)
                        .id(Id::unique("vc_mount_pw_input"))
                        .password(!st.show_password)
                        .hint_text("Volume password (or empty if keyfiles only)…"),
                );
                if st.focus_password_on_open {
                    st.focus_password_on_open = false;
                    pw_resp.request_focus();
                }
                if pw_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    submit = true;
                }
                let eye = if st.show_password { "Hide" } else { "Show" };
                if ui.add_sized([54.0, 28.0], egui::Button::new(eye)).clicked() {
                    st.show_password = !st.show_password;
                }
            });
            ui.end_row();

            ui.label(RichText::new("Keyfiles").color(p.text_secondary));
            render_keyfiles_picker(ui, &mut st.keyfiles, &st.mouse_entropy, p, toast_after);
            ui.end_row();

            ui.label(RichText::new("Header KDF").color(p.text_secondary));
            let kdf_txt = if st.kdf_choice == 0 {
                "Auto-Detect (All 6 KDFs)"
            } else {
                VcKdf::ALL[st.kdf_choice - 1].display_name()
            };
            egui::ComboBox::from_id_salt("vc_mount_kdf_combo")
                .width(field_w)
                .selected_text(kdf_txt)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut st.kdf_choice, 0, "Auto-Detect (All 6 KDFs)");
                    for (idx, k) in VcKdf::ALL.iter().enumerate() {
                        ui.selectable_value(&mut st.kdf_choice, idx + 1, k.display_name());
                    }
                });
            ui.end_row();

            ui.label(RichText::new("Encryption").color(p.text_secondary));
            let cip_txt = if st.cipher_choice == 0 {
                "Auto-Detect (All 15 XTS Cipher Suites)"
            } else {
                VcCipherSuite::ALL[st.cipher_choice - 1].display_name()
            };
            egui::ComboBox::from_id_salt("vc_mount_cipher_combo")
                .width(field_w)
                .selected_text(cip_txt)
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut st.cipher_choice,
                        0,
                        "Auto-Detect (All 15 XTS Cipher Suites)",
                    );
                    for (idx, c) in VcCipherSuite::ALL.iter().enumerate() {
                        ui.selectable_value(&mut st.cipher_choice, idx + 1, c.display_name());
                    }
                });
            ui.end_row();

            ui.label(RichText::new("Options & PIM").color(p.text_secondary));
            ui.horizontal_wrapped(|ui| {
                ui.add_sized(
                    [86.0, 26.0],
                    egui::TextEdit::singleline(&mut st.pim_input)
                        .id(Id::unique("vc_mount_pim_input"))
                        .hint_text("Default PIM"),
                );
                ui.checkbox(&mut st.read_only, "Read-Only");
                ui.checkbox(&mut st.use_backup_header, "Backup Header");
                ui.checkbox(&mut st.truecrypt_legacy, "Legacy (.tc)");
            });
            ui.end_row();

            ui.label(RichText::new("Mount Mode").color(p.text_secondary));
            ui.horizontal_wrapped(|ui| {
                let free_letters = available_drive_letters();
                ui.add_enabled(
                    st.winfsp_available && !free_letters.is_empty(),
                    egui::Checkbox::new(
                        &mut st.mount_to_drive_letter,
                        "Windows Drive Letter:",
                    ),
                )
                .on_hover_text(if st.winfsp_available {
                    "Mounts as a real Windows drive letter AND opens inside ZipCat"
                } else {
                    "Mounts directly inside ZipCat with zero drivers required"
                });

                if st.winfsp_available && st.mount_to_drive_letter {
                    egui::ComboBox::from_id_salt("vc_drive_letter_combo")
                        .width(72.0)
                        .selected_text(format!("{}:\\", st.chosen_drive_letter))
                        .show_ui(ui, |ui| {
                            for ch in free_letters {
                                ui.selectable_value(
                                    &mut st.chosen_drive_letter,
                                    ch,
                                    format!("{ch}:\\"),
                                );
                            }
                        });
                } else {
                    ui.label(
                        RichText::new("Zero-Trace In-App Mode")
                            .size(11.5)
                            .color(GREEN),
                    );
                }
            });
            ui.end_row();
        });

    // Optional Hidden Volume Protection Box
    egui::Frame::new()
        .fill(p.faint_bg)
        .stroke(Stroke::new(1.0_f32, p.border_surf))
        .corner_radius(theme::CONTROL_RADIUS)
        .inner_margin(Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.checkbox(
                &mut st.protect_hidden,
                RichText::new("Protect Hidden Volume against outer-volume overwrites")
                    .size(12.0)
                    .color(p.text_primary),
            );
            if st.protect_hidden {
                let inner_w = ui.available_width();
                let h_pw_w = (inner_w - 195.0).max(120.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Hidden Password:").size(11.5).color(p.text_weak));
                    ui.add_sized(
                        [h_pw_w, 26.0],
                        egui::TextEdit::singleline(&mut st.hidden_protect_password)
                            .id(Id::unique("vc_mount_hid_prot_pw"))
                            .password(!st.show_password),
                    );
                    ui.label(RichText::new("PIM:").size(11.5).color(p.text_weak));
                    ui.add_sized(
                        [68.0, 26.0],
                        egui::TextEdit::singleline(&mut st.hidden_protect_pim)
                            .id(Id::unique("vc_mount_hid_prot_pim"))
                            .hint_text("Default"),
                    );
                });
            }
        });

    ui.separator();
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Zero container paths or passwords are ever logged to disk.")
                .size(11.0)
                .color(p.text_weak),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if theme::primary_button(ui, true, Some(icon::UNLOCK), "Unlock & Mount").clicked() {
                submit = true;
            }
            if ui.button("Cancel").clicked() {
                *close_modal = true;
            }
        });
    });

    if submit {
        let target_path = if st.use_partition {
            let Some(cand) = st.partitions.get(st.selected_partition_idx) else {
                st.error = Some("Select a valid partition or switch to Container File.".into());
                return;
            };
            PathBuf::from(&cand.device_path)
        } else {
            let raw = st.target_path_input.trim();
            if raw.is_empty() {
                st.error = Some("Select an encrypted container file (.hc / .tc).".into());
                return;
            }
            PathBuf::from(raw)
        };

        if st.password.is_empty() && st.keyfiles.is_empty() {
            st.error = Some("Enter a volume password or select at least one keyfile.".into());
            return;
        }
        let pim = match parse_optional_pim(&st.pim_input) {
            Ok(v) => v,
            Err(e) => {
                st.error = Some(e);
                return;
            }
        };

        let protect_hidden_credentials = if st.protect_hidden {
            if st.hidden_protect_password.is_empty() {
                st.error = Some(
                    "Enter the Hidden Volume password to enable Hidden Volume Protection.".into(),
                );
                return;
            }
            let hpim = match parse_optional_pim(&st.hidden_protect_pim) {
                Ok(v) => v,
                Err(e) => {
                    st.error = Some(e);
                    return;
                }
            };
            let mut hc = VcCredentials::with_password(st.hidden_protect_password.clone());
            hc.pim = hpim;
            Some(hc)
        } else {
            None
        };

        let mut creds = VcCredentials::with_password(st.password.clone());
        creds.keyfiles = st.keyfiles.clone();
        creds.pim = pim;
        creds.kdf = (st.kdf_choice > 0).then(|| VcKdf::ALL[st.kdf_choice - 1]);
        creds.cipher = (st.cipher_choice > 0).then(|| VcCipherSuite::ALL[st.cipher_choice - 1]);
        creds.truecrypt_legacy = st.truecrypt_legacy;

        *trigger_mount = Some(VcMountOptions {
            target_path,
            credentials: creds,
            protect_hidden_credentials,
            read_only: st.read_only || st.truecrypt_legacy,
            use_backup_header: st.use_backup_header,
            drive_letter: (st.winfsp_available && st.mount_to_drive_letter)
                .then_some(st.chosen_drive_letter),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn render_create_tab(
    ui: &mut Ui,
    st: &mut VcModalState,
    label_w: f32,
    field_w: f32,
    p: &Palette,
    trigger_create: &mut Option<CreateContainerOptions>,
    close_modal: &mut bool,
    toast_after: &mut Option<String>,
) {
    let mut submit = false;

    egui::Grid::new("vc_create_grid")
        .num_columns(2)
        .spacing([12.0, 8.0])
        .min_col_width(label_w)
        .show(ui, |ui| {
            ui.label(RichText::new("Container Path").color(p.text_secondary));
            ui.horizontal(|ui| {
                let path_w = (field_w - 78.0).max(120.0);
                ui.add_sized(
                    [path_w, 28.0],
                    egui::TextEdit::singleline(&mut st.create_target_path)
                        .id(Id::unique("vc_create_path_input")),
                );
                if ui
                    .add_sized([72.0, 28.0], egui::Button::new("Save As…"))
                    .clicked()
                    && let Some(file) = rfd::FileDialog::new()
                        .set_title("Create Encrypted Container")
                        .set_file_name("vault.hc")
                        .add_filter("Encrypted Container (.hc)", &["hc"])
                        .save_file()
                {
                    st.create_target_path = file.display().to_string();
                }
            });
            ui.end_row();

            ui.label(RichText::new("Size & Format").color(p.text_secondary));
            ui.horizontal_wrapped(|ui| {
                let max_val = if st.create_size_in_gib { 2048 } else { 65536 };
                ui.add(
                    egui::DragValue::new(&mut st.create_size_value)
                        .range(2..=max_val)
                        .speed(4.0),
                );
                ui.selectable_value(&mut st.create_size_in_gib, false, "MiB");
                ui.selectable_value(&mut st.create_size_in_gib, true, "GiB");
                ui.add_space(8.0);
                ui.label(RichText::new("Filesystem:").color(p.text_secondary));
                egui::ComboBox::from_id_salt("vc_create_fs_combo")
                    .width((field_w - 220.0).clamp(110.0, 175.0))
                    .selected_text(st.create_filesystem.short_badge())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut st.create_filesystem,
                            VcFilesystemKind::ExFat,
                            VcFilesystemKind::ExFat.label(),
                        );
                        ui.selectable_value(
                            &mut st.create_filesystem,
                            VcFilesystemKind::Fat32,
                            VcFilesystemKind::Fat32.label(),
                        );
                    });
            });
            ui.end_row();

            ui.label(RichText::new("Encryption").color(p.text_secondary));
            ui.horizontal(|ui| {
                let combo_w = (field_w - 116.0).max(150.0);
                egui::ComboBox::from_id_salt("vc_create_cipher_combo")
                    .width(combo_w)
                    .selected_text(st.create_cipher.display_name())
                    .show_ui(ui, |ui| {
                        for suite in VcCipherSuite::ALL {
                            ui.selectable_value(&mut st.create_cipher, suite, suite.display_name());
                        }
                    });
                if ui
                    .add_sized([110.0, 28.0], egui::Button::new("⚡ Benchmark"))
                    .on_hover_text(
                        "Measure real multi-core XTS throughput across all 15 cipher suites on your CPU",
                    )
                    .clicked()
                {
                    st.bench_results = benchmark_all_cipher_suites(2 * 1024 * 1024);
                }
            });
            ui.end_row();

            ui.label(RichText::new("Header KDF").color(p.text_secondary));
            egui::ComboBox::from_id_salt("vc_create_kdf_combo")
                .width(field_w)
                .selected_text(st.create_kdf.display_name())
                .show_ui(ui, |ui| {
                    for k in VcKdf::ALL {
                        ui.selectable_value(&mut st.create_kdf, k, k.display_name());
                    }
                });
            ui.end_row();

            ui.label(RichText::new("Password").color(p.text_secondary));
            ui.horizontal(|ui| {
                let half_w = ((field_w - 6.0) * 0.5).max(95.0);
                ui.add_sized(
                    [half_w, 28.0],
                    egui::TextEdit::singleline(&mut st.create_password)
                        .id(Id::unique("vc_create_pw_input"))
                        .password(!st.show_password)
                        .hint_text("Password…"),
                );
                ui.add_sized(
                    [half_w, 28.0],
                    egui::TextEdit::singleline(&mut st.create_confirm)
                        .id(Id::unique("vc_create_pw_confirm"))
                        .password(!st.show_password)
                        .hint_text("Confirm password…"),
                );
            });
            ui.end_row();

            ui.label(RichText::new("Keyfiles").color(p.text_secondary));
            render_keyfiles_picker(ui, &mut st.create_keyfiles, &st.mouse_entropy, p, toast_after);
            ui.end_row();

            ui.label(RichText::new("Label & PIM").color(p.text_secondary));
            ui.horizontal_wrapped(|ui| {
                ui.add_sized(
                    [116.0, 26.0],
                    egui::TextEdit::singleline(&mut st.create_label)
                        .id(Id::unique("vc_create_label_input"))
                        .hint_text("Volume label"),
                );
                ui.label(RichText::new("PIM:").size(11.5).color(p.text_weak));
                ui.add_sized(
                    [74.0, 26.0],
                    egui::TextEdit::singleline(&mut st.create_pim_input)
                        .id(Id::unique("vc_create_pim_input"))
                        .hint_text("Default"),
                );
                ui.add_enabled(
                    !st.create_with_hidden,
                    egui::Checkbox::new(&mut st.create_quick_format, "Quick Format"),
                )
                .on_hover_text(
                    "Unchecked (recommended): fills entire container with multi-threaded XTS ciphertext randomness",
                );
            });
            ui.end_row();
        });

    // Live Mouse-Movement + OS CSPRNG Entropy Pool Bar
    let entropy_frac = (st.mouse_entropy.len() as f32 / 512.0).clamp(0.08, 1.0);
    egui::Frame::new()
        .fill(p.extreme_bg)
        .stroke(Stroke::new(1.0_f32, p.border_surf))
        .corner_radius(theme::CONTROL_RADIUS)
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("CSPRNG + Pointer Entropy Pool")
                        .size(11.2)
                        .strong()
                        .color(p.text_secondary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "OS CSPRNG + {:.0}% pointer entropy",
                            entropy_frac * 100.0
                        ))
                        .monospace()
                        .size(10.8)
                        .color(GREEN),
                    );
                });
            });
            let (bar, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 4.0), Sense::hover());
            ui.painter()
                .rect_filled(bar, CornerRadius::same(2), p.faint_bg);
            let fill = Rect::from_min_size(bar.min, Vec2::new(bar.width() * entropy_frac, 4.0));
            ui.painter().rect_filled(fill, CornerRadius::same(2), GREEN);
        });

    // Optional Dual Outer + Hidden Plausible-Deniability Volume Section
    egui::Frame::new()
        .fill(p.faint_bg)
        .stroke(Stroke::new(1.0_f32, p.border_surf))
        .corner_radius(theme::CONTROL_RADIUS)
        .inner_margin(Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.checkbox(
                &mut st.create_with_hidden,
                RichText::new("Embed Hidden Volume inside free space")
                    .size(12.0)
                    .strong()
                    .color(p.text_primary),
            );
            if st.create_with_hidden {
                st.create_quick_format = false;
                let inner_w = ui.available_width();
                ui.spacing_mut().item_spacing.y = 6.0;
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Hidden Size (MiB):").size(11.5).color(p.text_weak));
                    ui.add(egui::DragValue::new(&mut st.hidden_size_mib).range(1..=32768));
                    egui::ComboBox::from_id_salt("vc_hid_cipher_combo")
                        .width((inner_w * 0.34).clamp(130.0, 195.0))
                        .selected_text(st.hidden_cipher.short_badge())
                        .show_ui(ui, |ui| {
                            for suite in VcCipherSuite::ALL {
                                ui.selectable_value(
                                    &mut st.hidden_cipher,
                                    suite,
                                    suite.display_name(),
                                );
                            }
                        });
                    egui::ComboBox::from_id_salt("vc_hid_kdf_combo")
                        .width(112.0)
                        .selected_text(st.hidden_kdf.short_badge())
                        .show_ui(ui, |ui| {
                            for k in VcKdf::ALL {
                                ui.selectable_value(&mut st.hidden_kdf, k, k.display_name());
                            }
                        });
                });
                let pw_part_w = ((inner_w - 86.0) * 0.5).max(95.0);
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [pw_part_w, 26.0],
                        egui::TextEdit::singleline(&mut st.hidden_password)
                            .id(Id::unique("vc_create_hid_pw"))
                            .password(!st.show_password)
                            .hint_text("Hidden volume password…"),
                    );
                    ui.add_sized(
                        [pw_part_w, 26.0],
                        egui::TextEdit::singleline(&mut st.hidden_confirm)
                            .id(Id::unique("vc_create_hid_confirm"))
                            .password(!st.show_password)
                            .hint_text("Confirm hidden password…"),
                    );
                    ui.add_sized(
                        [72.0, 26.0],
                        egui::TextEdit::singleline(&mut st.hidden_pim_input)
                            .id(Id::unique("vc_create_hid_pim"))
                            .hint_text("PIM"),
                    );
                });
            }
        });

    // Inline 15-Cipher Benchmark Table (when user clicks Benchmark)
    if !st.bench_results.is_empty() {
        egui::Frame::new()
            .fill(p.extreme_bg)
            .stroke(Stroke::new(1.0_f32, p.border_surf))
            .corner_radius(theme::CONTROL_RADIUS)
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("MULTI-CORE XTS CIPHER BENCHMARK (CLICK TO SELECT)")
                        .size(10.5)
                        .strong()
                        .color(p.accent_text),
                );
                egui::ScrollArea::vertical()
                    .id_salt("vc_bench_scroll")
                    .max_height(130.0)
                    .show(ui, |ui| {
                        for row in &st.bench_results {
                            let selected = st.create_cipher == row.suite;
                            let txt = format!(
                                "{:<38}  Enc {:>6.0} · Dec {:>6.0} MiB/s",
                                row.suite.short_badge(),
                                row.encrypt_mib_s,
                                row.decrypt_mib_s
                            );
                            if ui
                                .selectable_label(
                                    selected,
                                    RichText::new(txt).monospace().size(11.0),
                                )
                                .clicked()
                            {
                                st.create_cipher = row.suite;
                            }
                        }
                    });
            });
    }

    ui.separator();
    ui.horizontal(|ui| {
        let total_bytes = if st.create_size_in_gib {
            st.create_size_value.saturating_mul(1024 * 1024 * 1024)
        } else {
            st.create_size_value.saturating_mul(1024 * 1024)
        };
        ui.label(
            RichText::new(format!(
                "{} · {} · {}",
                format_bytes(total_bytes),
                st.create_cipher.short_badge(),
                st.create_kdf.short_badge()
            ))
            .size(11.3)
            .color(p.text_weak),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if theme::primary_button(ui, true, Some(icon::LOCK), "Create Container").clicked() {
                submit = true;
            }
            if ui.button("Cancel").clicked() {
                *close_modal = true;
            }
        });
    });

    if submit {
        let target_raw = st.create_target_path.trim();
        if target_raw.is_empty() {
            st.error = Some("Choose a destination file path for the .hc container.".into());
            return;
        }
        if st.create_password.is_empty() && st.create_keyfiles.is_empty() {
            st.error = Some("Enter a password or attach at least one keyfile.".into());
            return;
        }
        if st.create_password != st.create_confirm {
            st.error = Some("Outer volume passwords do not match.".into());
            return;
        }
        let pim = match parse_optional_pim(&st.create_pim_input) {
            Ok(v) => v,
            Err(e) => {
                st.error = Some(e);
                return;
            }
        };
        let total_size_bytes = if st.create_size_in_gib {
            st.create_size_value.saturating_mul(1024 * 1024 * 1024)
        } else {
            st.create_size_value.saturating_mul(1024 * 1024)
        };

        let hidden = if st.create_with_hidden {
            if st.hidden_password.is_empty() {
                st.error = Some("Enter a distinct password for the Hidden Volume.".into());
                return;
            }
            if st.hidden_password != st.hidden_confirm {
                st.error = Some("Hidden Volume passwords do not match.".into());
                return;
            }
            if st.hidden_password == st.create_password {
                st.error = Some(
                    "Hidden Volume password must differ from the Outer Volume password!".into(),
                );
                return;
            }
            let hpim = match parse_optional_pim(&st.hidden_pim_input) {
                Ok(v) => v,
                Err(e) => {
                    st.error = Some(e);
                    return;
                }
            };
            Some(HiddenVolumeCreateSpec {
                size_bytes: st.hidden_size_mib.saturating_mul(1024 * 1024),
                cipher: st.hidden_cipher,
                kdf: st.hidden_kdf,
                password: st.hidden_password.clone(),
                keyfiles: Vec::new(),
                pim: hpim,
                filesystem: st.create_filesystem,
                volume_label: String::from("SECUREVAULT"),
            })
        } else {
            None
        };

        *trigger_create = Some(CreateContainerOptions {
            target_path: PathBuf::from(target_raw),
            total_size_bytes,
            cipher: st.create_cipher,
            kdf: st.create_kdf,
            password: st.create_password.clone(),
            keyfiles: st.create_keyfiles.clone(),
            pim,
            filesystem: st.create_filesystem,
            volume_label: st.create_label.trim().to_owned(),
            quick_format: st.create_quick_format && hidden.is_none(),
            hidden,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn render_header_tools_tab(
    ui: &mut Ui,
    st: &mut VcModalState,
    label_w: f32,
    field_w: f32,
    p: &Palette,
    close_modal: &mut bool,
    toast_after: &mut Option<String>,
) {
    ui.label(
        RichText::new(
            "Instantly change a dismounted container's Password, KDF, or PIM without re-encrypting volume sectors, or export/restore a 128 KiB .vhb Volume Header Backup.",
        )
        .size(11.6)
        .color(p.text_weak),
    );

    egui::Grid::new("vc_header_tools_grid")
        .num_columns(2)
        .spacing([12.0, 8.0])
        .min_col_width(label_w)
        .show(ui, |ui| {
            ui.label(RichText::new("Container File").color(p.text_secondary));
            ui.horizontal(|ui| {
                let path_w = (field_w - 78.0).max(120.0);
                ui.add_sized(
                    [path_w, 28.0],
                    egui::TextEdit::singleline(&mut st.header_volume_path)
                        .id(Id::unique("vc_hdr_vol_path")),
                );
                if ui
                    .add_sized([72.0, 28.0], egui::Button::new("Browse…"))
                    .clicked()
                    && let Some(f) = rfd::FileDialog::new()
                        .add_filter("Encrypted Containers / All", &["hc", "tc", "*"])
                        .pick_file()
                {
                    st.header_volume_path = f.display().to_string();
                }
            });
            ui.end_row();

            ui.label(RichText::new("Current Password").color(p.text_secondary));
            ui.horizontal(|ui| {
                let pw_w = (field_w - 110.0).max(120.0);
                ui.add_sized(
                    [pw_w, 28.0],
                    egui::TextEdit::singleline(&mut st.header_cur_password)
                        .id(Id::unique("vc_hdr_cur_pw"))
                        .password(!st.show_password),
                );
                ui.label(RichText::new("PIM:").size(11.5).color(p.text_weak));
                ui.add_sized(
                    [68.0, 28.0],
                    egui::TextEdit::singleline(&mut st.header_cur_pim)
                        .id(Id::unique("vc_hdr_cur_pim"))
                        .hint_text("Default"),
                );
            });
            ui.end_row();

            ui.label(RichText::new("Current Keyfiles").color(p.text_secondary));
            render_keyfiles_picker(
                ui,
                &mut st.header_cur_keyfiles,
                &st.mouse_entropy,
                p,
                toast_after,
            );
            ui.end_row();

            ui.label(RichText::new("New Password").color(p.text_secondary));
            ui.horizontal(|ui| {
                let half_w = ((field_w - 6.0) * 0.5).max(95.0);
                ui.add_sized(
                    [half_w, 28.0],
                    egui::TextEdit::singleline(&mut st.header_new_password)
                        .id(Id::unique("vc_hdr_new_pw"))
                        .password(!st.show_password)
                        .hint_text("New password…"),
                );
                ui.add_sized(
                    [half_w, 28.0],
                    egui::TextEdit::singleline(&mut st.header_new_confirm)
                        .id(Id::unique("vc_hdr_new_confirm"))
                        .password(!st.show_password)
                        .hint_text("Confirm new password…"),
                );
            });
            ui.end_row();

            ui.label(RichText::new("New Header KDF").color(p.text_secondary));
            ui.horizontal(|ui| {
                let ktxt = if st.header_new_kdf_choice == 0 {
                    "Keep Current KDF"
                } else {
                    VcKdf::ALL[st.header_new_kdf_choice - 1].short_badge()
                };
                let combo_w = (field_w - 135.0).max(130.0);
                egui::ComboBox::from_id_salt("vc_hdr_new_kdf_combo")
                    .width(combo_w)
                    .selected_text(ktxt)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut st.header_new_kdf_choice, 0, "Keep Current KDF");
                        for (i, k) in VcKdf::ALL.iter().enumerate() {
                            ui.selectable_value(
                                &mut st.header_new_kdf_choice,
                                i + 1,
                                k.display_name(),
                            );
                        }
                    });
                ui.label(RichText::new("New PIM:").size(11.5).color(p.text_weak));
                ui.add_sized(
                    [68.0, 26.0],
                    egui::TextEdit::singleline(&mut st.header_new_pim)
                        .id(Id::unique("vc_hdr_new_pim"))
                        .hint_text("Default"),
                );
            });
            ui.end_row();
        });

    ui.separator();
    ui.horizontal_wrapped(|ui| {
        if ui.button("Export Backup (.vhb)…").clicked() {
            let vol_p = PathBuf::from(st.header_volume_path.trim());
            if !vol_p.exists() {
                st.error = Some("Select an existing encrypted container file first.".into());
            } else if let Some(out_vhb) = rfd::FileDialog::new()
                .set_title("Save 128 KiB Volume Header Backup (.vhb)")
                .set_file_name("header-backup.vhb")
                .add_filter("Volume Header Backup (.vhb)", &["vhb"])
                .save_file()
            {
                let mut cur = VcCredentials::with_password(st.header_cur_password.clone());
                cur.keyfiles = st.header_cur_keyfiles.clone();
                cur.pim = parse_optional_pim(&st.header_cur_pim).ok().flatten();
                match backup_volume_header(&vol_p, &cur, &out_vhb) {
                    Ok(()) => {
                        st.error = None;
                        st.info_msg = Some(format!(
                            "Exported re-salted 128 KiB header backup to {}",
                            out_vhb.display()
                        ));
                    }
                    Err(e) => st.error = Some(e.to_string()),
                }
            }
        }

        if ui.button("Restore (.vhb)…").clicked() {
            let vol_p = PathBuf::from(st.header_volume_path.trim());
            if !vol_p.exists() {
                st.error = Some("Select the target encrypted container file first.".into());
            } else if let Some(in_vhb) = rfd::FileDialog::new()
                .set_title("Select Volume Header Backup (.vhb)")
                .add_filter("Volume Header Backup", &["vhb", "*"])
                .pick_file()
            {
                let mut cur = VcCredentials::with_password(st.header_cur_password.clone());
                cur.keyfiles = st.header_cur_keyfiles.clone();
                cur.pim = parse_optional_pim(&st.header_cur_pim).ok().flatten();
                match restore_volume_header(&vol_p, &in_vhb, &cur) {
                    Ok(()) => {
                        st.error = None;
                        st.info_msg = Some("Restored Primary and Backup volume headers.".into());
                    }
                    Err(e) => st.error = Some(e.to_string()),
                }
            }
        }

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if theme::primary_button(ui, true, Some(icon::LOCK), "Re-Key Headers").clicked() {
                let vol_p = PathBuf::from(st.header_volume_path.trim());
                if !vol_p.exists() {
                    st.error = Some("Select an existing encrypted container file.".into());
                    return;
                }
                if st.header_new_password.is_empty() {
                    st.error = Some("Enter a new password to re-key the volume headers.".into());
                    return;
                }
                if st.header_new_password != st.header_new_confirm {
                    st.error = Some("New passwords do not match.".into());
                    return;
                }
                let mut cur = VcCredentials::with_password(st.header_cur_password.clone());
                cur.keyfiles = st.header_cur_keyfiles.clone();
                cur.pim = parse_optional_pim(&st.header_cur_pim).ok().flatten();

                let mut next = VcCredentials::with_password(st.header_new_password.clone());
                next.kdf = (st.header_new_kdf_choice > 0)
                    .then(|| VcKdf::ALL[st.header_new_kdf_choice - 1]);
                next.pim = parse_optional_pim(&st.header_new_pim).ok().flatten();

                match rekey_volume_header(&vol_p, &cur, &next) {
                    Ok(()) => {
                        st.error = None;
                        st.info_msg = Some(
                            "Successfully re-keyed Primary & Backup volume headers!".into(),
                        );
                        *toast_after = Some("Re-keyed encrypted volume headers".into());
                    }
                    Err(e) => st.error = Some(e.to_string()),
                }
            }
            if ui.button("Close").clicked() {
                *close_modal = true;
            }
        });
    });
}

fn render_keyfiles_picker(
    ui: &mut Ui,
    keyfiles: &mut Vec<PathBuf>,
    mouse_entropy: &[u8],
    p: &Palette,
    toast_after: &mut Option<String>,
) {
    ui.horizontal_wrapped(|ui| {
        let summary = if keyfiles.is_empty() {
            "None".to_owned()
        } else if keyfiles.len() == 1 {
            keyfiles[0]
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "1 keyfile".into())
        } else {
            format!("{} keyfiles", keyfiles.len())
        };
        ui.label(RichText::new(summary).size(11.8).color(if keyfiles.is_empty() {
            p.text_weak
        } else {
            WARN
        }));

        if ui.small_button("+ File").clicked()
            && let Some(files) = rfd::FileDialog::new()
                .set_title("Select Container Keyfile(s)")
                .pick_files()
        {
            keyfiles.extend(files);
        }
        if ui
            .small_button("+ Folder")
            .on_hover_text("Mix all files in the top level of a directory into the 64-byte CRC-32 pool")
            .clicked()
            && let Some(dir) = rfd::FileDialog::new()
                .set_title("Select Keyfile Folder")
                .pick_folder()
        {
            keyfiles.push(dir);
        }
        if ui
            .small_button("Generate…")
            .on_hover_text("Create a 1,024-byte CSPRNG + pointer-entropy keyfile and attach it")
            .clicked()
            && let Some(dest) = rfd::FileDialog::new()
                .set_title("Generate 1,024-byte CSPRNG Keyfile")
                .set_file_name("zipcat.keyfile")
                .save_file()
        {
            match generate_random_keyfile(&dest, mouse_entropy) {
                Ok(()) => {
                    keyfiles.push(dest.clone());
                    *toast_after = Some(format!("Generated CSPRNG keyfile: {}", dest.display()));
                }
                Err(e) => {
                    *toast_after = Some(format!("Keyfile generation failed: {e}"));
                }
            }
        }
        if !keyfiles.is_empty() && ui.small_button("Clear").clicked() {
            keyfiles.clear();
        }
    });
}
