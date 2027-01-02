//! Network & Vault Security Modals:
//! - **Site Manager & Quick-Connect Modal** (`SFTP`, `SFTP + SSH Shell`, `FTPS Explicit`,
//!   `FTPS Implicit`, `FTP Unencrypted` with clear warning icon, saved encrypted sites,
//!   *Connect Active Pane* & *Connect Both Panes*)
//! - **SSH Host-Key Verification Modal** (TOFU fingerprint prompt & MITM changed-key alert)
//! - **Vault Master Passphrase Unlock / Opt-In Modal** (Argon2id + AES-256-GCM vs. default DPAPI)
//! - **New Remote Folder Modal**

use eframe::egui::{
    self, Align, Color32, CornerRadius, Id, Layout, Margin, RichText, Stroke, Ui,
};
use zipcat_net::{ProtocolKind, SiteProfile, VaultProtection, join_remote_path};

use crate::state::{VaultModalMode, ZipCatApp};
use crate::theme::{self, ACCENT, BAD, GREEN, Palette, WARN, icon};

/// Renders at most ONE high-priority blocking network modal (`host_key_modal`, `vault_modal`,
/// or `remote_mkdir_modal`) so two `egui::Modal` layers never stack on top of `site_modal`
/// or `settings_modal` and fight over keyboard focus!
pub fn render_top_priority_network_modal(
    ctx: &egui::Context,
    app: &mut ZipCatApp,
    p: &Palette,
) -> bool {
    if app.host_key_modal.is_some() {
        render_host_key_modal(ctx, app, p);
        return true;
    }
    if app.vault_modal.open {
        render_vault_passphrase_modal(ctx, app, p);
        return true;
    }
    if app.remote_mkdir_modal.is_some() {
        render_remote_mkdir_modal(ctx, app, p);
        return true;
    }
    false
}

fn net_modal_frame(p: &Palette) -> egui::Frame {
    theme::modal_frame(p)
}

fn net_modal_header(ui: &mut Ui, leading_icon: Option<(char, Color32)>, title: &str, p: &Palette) -> bool {
    theme::modal_header(ui, leading_icon, title, p)
}

// ============================================================================
// 1. Site Manager & Quick-Connect Modal
// ============================================================================

pub fn render_site_manager_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let mut connect_single = false;
    let mut connect_both = false;
    let mut save_to_vault = false;
    let mut delete_site_id: Option<String> = None;
    let mut select_site: Option<SiteProfile> = None;
    let mut open_unlock_vault = false;
    let mut open_set_master = false;
    let mut switch_to_dpapi = false;

    let saved_sites: Vec<SiteProfile> = app.vault.sites().to_vec();
    let vault_locked = app.vault.is_locked();
    let vault_mode = app.vault.protection();
    // Cached once when opening the modal (never block the UI thread calling WaitNamedPipeW at 60 Hz!).
    let agent_live = app.site_modal.ssh_agent_available;

    let modal_w = theme::modal_width(ctx, 720.0);
    let left_outer_w = (modal_w * 0.28).clamp(155.0, 205.0);
    let left_inner_w = (left_outer_w - 18.0).max(135.0);
    let right_col_w = (modal_w - left_outer_w - 14.0).max(240.0);
    let label_w = (right_col_w * 0.24).clamp(92.0, 114.0);
    let field_w = (right_col_w - label_w - 14.0).max(140.0);
    let body_max_h = theme::modal_max_body_height(ctx, 210.0);

    let modal = egui::Modal::new(Id::unique("site_manager_modal"))
        .frame(net_modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 10.0;

            if net_modal_header(
                ui,
                Some((icon::GLOBE, GREEN)),
                "Remote Connections — SFTP / SSH / FTPS / FTP",
                p,
            ) {
                app.site_modal.open = false;
            }

            // Vault Protection Status Strip
            egui::Frame::new()
                .fill(p.faint_bg)
                .stroke(Stroke::new(1.0_f32, p.border_surf))
                .corner_radius(theme::CONTROL_RADIUS)
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(theme::icon_text(ui, icon::LOCK, "🔒", 11.5, GREEN));
                        let desc = match (vault_mode, vault_locked) {
                            (VaultProtection::Dpapi, _) => {
                                "Credential Vault: Windows DPAPI (Default · User-Bound AES-256-GCM)"
                            }
                            (VaultProtection::MasterPassphrase, true) => {
                                "Credential Vault: LOCKED (Master Passphrase · Argon2id + AES-256-GCM)"
                            }
                            (VaultProtection::MasterPassphrase, false) => {
                                "Credential Vault: Unlocked (Master Passphrase · Argon2id + AES-256-GCM)"
                            }
                        };
                        ui.label(RichText::new(desc).size(11.6).color(p.text_secondary));

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            match (vault_mode, vault_locked) {
                                (VaultProtection::Dpapi, _) => {
                                    if ui
                                        .small_button("Set Master Passphrase…")
                                        .on_hover_text(
                                            "Opt in to Argon2id + AES-256-GCM Master Passphrase protection",
                                        )
                                        .clicked()
                                    {
                                        open_set_master = true;
                                    }
                                }
                                (VaultProtection::MasterPassphrase, true) => {
                                    if ui.small_button("Unlock Vault…").clicked() {
                                        open_unlock_vault = true;
                                    }
                                }
                                (VaultProtection::MasterPassphrase, false) => {
                                    if ui.small_button("Lock Now").clicked() {
                                        app.vault.lock();
                                    }
                                    if ui
                                        .small_button("Use Windows DPAPI")
                                        .on_hover_text(
                                            "Switch back to automatic Windows DPAPI user-bound encryption",
                                        )
                                        .clicked()
                                    {
                                        switch_to_dpapi = true;
                                    }
                                }
                            }
                        });
                    });
                });

            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;

                // Left Column: Saved Sites List
                egui::Frame::new()
                    .fill(p.extreme_bg)
                    .stroke(Stroke::new(1.0_f32, p.border_surf))
                    .corner_radius(theme::SURFACE_RADIUS)
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        ui.set_width(left_inner_w);
                        ui.set_min_height(body_max_h.min(315.0));
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("SAVED SITES")
                                    .size(10.8)
                                    .strong()
                                    .color(p.text_weak),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("+ New").clicked() {
                                    app.site_modal.selected_site_id = None;
                                    app.site_modal.draft = SiteProfile::default();
                                    app.site_modal.password_input.clear();
                                    app.site_modal.inline_key_input.clear();
                                    app.site_modal.error = None;
                                    app.site_modal.focus_host_on_open = true;
                                }
                            });
                        });
                        ui.add_space(4.0);

                        if vault_locked {
                            ui.label(
                                RichText::new("Vault is locked.\nUnlock to view saved sites, or use Quick-Connect on the right.")
                                    .size(11.3)
                                    .color(p.text_weak),
                            );
                        } else if saved_sites.is_empty() {
                            ui.label(
                                RichText::new("No saved sites yet.\nAd-hoc Quick-Connect sessions are never logged to disk.")
                                    .size(11.3)
                                    .color(p.text_weak),
                            );
                        } else {
                            egui::ScrollArea::vertical()
                                .id_salt("saved_sites_scroll")
                                .max_height((body_max_h - 40.0).max(140.0))
                                .show(ui, |ui| {
                                    for site in &saved_sites {
                                        let is_sel = app.site_modal.selected_site_id.as_deref()
                                            == Some(site.id.as_str());
                                        let prefix = if site.protocol.is_encrypted() {
                                            site.protocol.scheme().to_ascii_uppercase()
                                        } else {
                                            "⚠ FTP".to_owned()
                                        };
                                        let row_lbl =
                                            format!("[{prefix}] {}", site.display_title());
                                        ui.horizontal(|ui| {
                                            if ui
                                                .selectable_label(is_sel, row_lbl)
                                                .clicked()
                                            {
                                                select_site = Some(site.clone());
                                            }
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    if ui
                                                        .small_button("✕")
                                                        .on_hover_text("Delete saved site from vault")
                                                        .clicked()
                                                    {
                                                        delete_site_id = Some(site.id.clone());
                                                    }
                                                },
                                            );
                                        });
                                    }
                                });
                        }
                    });

                // Right Column: Connection Profile Form
                ui.vertical(|ui| {
                    ui.set_width(right_col_w);
                    ui.spacing_mut().item_spacing.y = 8.0;

                    // Unencrypted plain FTP warning banner
                    if !app.site_modal.draft.protocol.is_encrypted() {
                        egui::Frame::new()
                            .fill(WARN.gamma_multiply(0.14))
                            .stroke(Stroke::new(1.0_f32, WARN))
                            .corner_radius(theme::CONTROL_RADIUS)
                            .inner_margin(Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.label(theme::icon_text(
                                        ui,
                                        icon::WARNING,
                                        "⚠",
                                        13.0,
                                        WARN,
                                    ));
                                    ui.label(
                                        RichText::new(
                                            "Unencrypted FTP: Passwords and files are transmitted in cleartext. Prefer SFTP or FTPS.",
                                        )
                                        .size(11.4)
                                        .strong()
                                        .color(WARN),
                                    );
                                });
                            });
                    }

                    let mut enter_submit = false;
                    egui::ScrollArea::vertical()
                        .id_salt("site_form_scroll")
                        .max_height(body_max_h)
                        .show(ui, |ui| {
                    egui::Grid::new("site_form_grid")
                        .num_columns(2)
                        .spacing([12.0, 8.0])
                        .min_col_width(label_w)
                        .show(ui, |ui| {
                            ui.label(RichText::new("Protocol").color(p.text_secondary));
                            let prev_proto = app.site_modal.draft.protocol;
                            egui::ComboBox::from_id_salt("site_proto_combo")
                                .width(field_w)
                                .selected_text(app.site_modal.draft.protocol.display_name())
                                .show_ui(ui, |ui| {
                                    for proto in ProtocolKind::ALL {
                                        ui.selectable_value(
                                            &mut app.site_modal.draft.protocol,
                                            proto,
                                            proto.display_name(),
                                        );
                                    }
                                });
                            if app.site_modal.draft.protocol != prev_proto {
                                app.site_modal.draft.port =
                                    app.site_modal.draft.protocol.default_port();
                                if !app.site_modal.draft.protocol.is_ssh_family()
                                    && matches!(app.site_modal.auth_choice, 1..=3)
                                {
                                    app.site_modal.auth_choice = 0;
                                }
                            }
                            ui.end_row();

                            ui.label(RichText::new("Site Label").color(p.text_secondary));
                            ui.add_sized(
                                [field_w, 26.0],
                                egui::TextEdit::singleline(&mut app.site_modal.draft.label)
                                    .id(Id::unique("site_label_input"))
                                    .hint_text("Optional bookmark name (e.g. Prod NAS)"),
                            );
                            ui.end_row();

                            ui.label(RichText::new("Host & Port").color(p.text_secondary));
                            ui.horizontal(|ui| {
                                let host_w = (field_w - 82.0).max(110.0);
                                let host_resp = ui.add_sized(
                                    [host_w, 26.0],
                                    egui::TextEdit::singleline(&mut app.site_modal.draft.host)
                                        .id(Id::unique("site_host_input"))
                                        .hint_text("hostname, IP, or sftp://user@host"),
                                );
                                if app.site_modal.focus_host_on_open {
                                    host_resp.request_focus();
                                    app.site_modal.focus_host_on_open = false;
                                }
                                if host_resp.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                {
                                    enter_submit = true;
                                }
                                ui.add_sized(
                                    [74.0, 26.0],
                                    egui::DragValue::new(&mut app.site_modal.draft.port)
                                        .range(1..=65535)
                                        .prefix("Port "),
                                );
                            });
                            ui.end_row();

                            ui.label(RichText::new("Username").color(p.text_secondary));
                            let user_resp = ui.add_sized(
                                [field_w, 26.0],
                                egui::TextEdit::singleline(&mut app.site_modal.draft.username)
                                    .id(Id::unique("site_user_input"))
                                    .hint_text("root / deploy / anonymous"),
                            );
                            if user_resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            {
                                enter_submit = true;
                            }
                            ui.end_row();

                            ui.label(RichText::new("Authentication").color(p.text_secondary));
                            let is_ssh = app.site_modal.draft.protocol.is_ssh_family();
                            let auth_labels = [
                                "Password / Keyboard-Interactive",
                                if agent_live {
                                    "Windows OpenSSH Agent (Active)"
                                } else {
                                    "Windows OpenSSH Agent / Pageant"
                                },
                                "SSH Private Key File (.pem / id_ed25519)",
                                "Paste SSH Private Key into Encrypted Vault",
                                "Anonymous",
                            ];
                            egui::ComboBox::from_id_salt("site_auth_combo")
                                .width(field_w)
                                .selected_text(auth_labels[app.site_modal.auth_choice.min(4)])
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut app.site_modal.auth_choice,
                                        0,
                                        auth_labels[0],
                                    );
                                    if is_ssh {
                                        ui.selectable_value(
                                            &mut app.site_modal.auth_choice,
                                            1,
                                            auth_labels[1],
                                        );
                                        ui.selectable_value(
                                            &mut app.site_modal.auth_choice,
                                            2,
                                            auth_labels[2],
                                        );
                                        ui.selectable_value(
                                            &mut app.site_modal.auth_choice,
                                            3,
                                            auth_labels[3],
                                        );
                                    }
                                    ui.selectable_value(
                                        &mut app.site_modal.auth_choice,
                                        4,
                                        auth_labels[4],
                                    );
                                });
                            ui.end_row();

                            if app.site_modal.auth_choice == 2 {
                                ui.label(RichText::new("Key File").color(p.text_secondary));
                                ui.horizontal(|ui| {
                                    let kf_w = (field_w - 78.0).max(100.0);
                                    ui.add_sized(
                                        [kf_w, 26.0],
                                        egui::TextEdit::singleline(
                                            &mut app.site_modal.key_file_input,
                                        )
                                        .id(Id::unique("site_keyfile_input"))
                                        .hint_text("C:\\Users\\...\\.ssh\\id_ed25519"),
                                    );
                                    if ui
                                        .add_sized([72.0, 26.0], egui::Button::new("Browse…"))
                                        .clicked()
                                        && let Some(f) = rfd::FileDialog::new()
                                            .set_title("Select SSH Private Key")
                                            .pick_file()
                                    {
                                        app.site_modal.key_file_input = f.display().to_string();
                                    }
                                });
                                ui.end_row();
                            }

                            if app.site_modal.auth_choice == 3 {
                                ui.label(RichText::new("Private Key").color(p.text_secondary));
                                ui.add_sized(
                                    [field_w, 56.0],
                                    egui::TextEdit::multiline(&mut app.site_modal.inline_key_input)
                                        .id(Id::unique("site_inlinekey_input"))
                                        .font(egui::TextStyle::Monospace)
                                        .hint_text("-----BEGIN OPENSSH PRIVATE KEY-----"),
                                );
                                ui.end_row();
                            }

                            if matches!(app.site_modal.auth_choice, 0 | 2 | 3) {
                                let pw_lbl = if app.site_modal.auth_choice == 0 {
                                    "Password"
                                } else {
                                    "Key Passphrase"
                                };
                                ui.label(RichText::new(pw_lbl).color(p.text_secondary));
                                ui.horizontal(|ui| {
                                    let pw_w = (field_w - 60.0).max(100.0);
                                    let pw_resp = ui.add_sized(
                                        [pw_w, 26.0],
                                        egui::TextEdit::singleline(
                                            &mut app.site_modal.password_input,
                                        )
                                        .id(Id::unique("site_pw_input"))
                                        .password(!app.site_modal.show_secret)
                                        .hint_text(if app.site_modal.auth_choice == 0 {
                                            "Server password"
                                        } else {
                                            "Optional key passphrase"
                                        }),
                                    );
                                    if pw_resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                    {
                                        enter_submit = true;
                                    }
                                    let eye = if app.site_modal.show_secret {
                                        "Hide"
                                    } else {
                                        "Show"
                                    };
                                    if ui
                                        .add_sized([52.0, 26.0], egui::Button::new(eye))
                                        .clicked()
                                    {
                                        app.site_modal.show_secret = !app.site_modal.show_secret;
                                    }
                                });
                                ui.end_row();
                            }

                            ui.label(RichText::new("Remote Folder").color(p.text_secondary));
                            let dir_resp = ui.add_sized(
                                [field_w, 26.0],
                                egui::TextEdit::singleline(
                                    &mut app.site_modal.draft.default_remote_dir,
                                )
                                .id(Id::unique("site_dir_input"))
                                .hint_text("/"),
                            );
                            if dir_resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            {
                                enter_submit = true;
                            }
                            ui.end_row();

                            if matches!(
                                app.site_modal.draft.protocol,
                                ProtocolKind::FtpsExplicit | ProtocolKind::FtpsImplicit
                            ) {
                                ui.label(RichText::new("TLS Certs").color(p.text_secondary));
                                ui.checkbox(
                                    &mut app.site_modal.draft.accept_invalid_tls_certs,
                                    "Accept self-signed FTPS certificate (LAN / NAS)",
                                );
                                ui.end_row();
                            }
                        });
                    });

                    if enter_submit {
                        connect_single = true;
                    }

                    if let Some(err) = &app.site_modal.error {
                        ui.label(RichText::new(err).size(11.8).color(BAD));
                    }
                });
            });

            ui.separator();
            ui.horizontal(|ui| {
                if !vault_locked && ui.button("Save Site to Encrypted Vault").clicked() {
                    save_to_vault = true;
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if theme::primary_button(ui, true, Some(icon::GLOBE), "Connect Active Pane")
                        .clicked()
                    {
                        connect_single = true;
                    }
                    if ui
                        .button(
                            RichText::new("⇄ Connect Both Panes")
                                .strong()
                                .color(p.accent_text),
                        )
                        .on_hover_text(
                            "Open this remote server in both Dual-Pane views for instant server-side Copy & Move",
                        )
                        .clicked()
                    {
                        connect_both = true;
                    }
                    if ui.button("Cancel").clicked() {
                        app.site_modal.open = false;
                    }
                });
            });
        });

    if modal.should_close() {
        app.site_modal.open = false;
    }

    if let Some(site) = select_site {
        app.site_modal.load_site(&site);
    }
    if let Some(del_id) = delete_site_id {
        let _ = app.vault.remove_site(&del_id);
        if app.site_modal.selected_site_id.as_deref() == Some(del_id.as_str()) {
            app.site_modal.selected_site_id = None;
        }
    }
    if open_unlock_vault {
        app.vault_modal = crate::state::VaultPassphraseModalState {
            open: true,
            mode: VaultModalMode::Unlock,
            passphrase: String::new(),
            confirm: String::new(),
            error: None,
        };
    }
    if open_set_master {
        app.vault_modal = crate::state::VaultPassphraseModalState {
            open: true,
            mode: VaultModalMode::EnableMasterPassphrase,
            passphrase: String::new(),
            confirm: String::new(),
            error: None,
        };
    }
    if switch_to_dpapi {
        match app.vault.switch_to_dpapi() {
            Ok(()) => app.show_toast("Switched Vault to Windows DPAPI automatic encryption"),
            Err(e) => app.site_modal.error = Some(e.to_string()),
        }
    }
    if save_to_vault {
        match app.site_modal.build_profile() {
            Ok(profile) => match app.vault.upsert_site(profile.clone()) {
                Ok(()) => {
                    app.site_modal.load_site(&profile);
                    app.show_toast("Saved site to encrypted Vault");
                }
                Err(e) => app.site_modal.error = Some(e.to_string()),
            },
            Err(msg) => app.site_modal.error = Some(msg),
        }
    }
    if connect_single || connect_both {
        match app.site_modal.build_profile() {
            Ok(profile) => {
                app.site_modal.draft.protocol = profile.protocol;
                app.site_modal.draft.host = profile.host.clone();
                app.site_modal.draft.port = profile.port;
                app.site_modal.draft.username = profile.username.clone();
                app.site_modal.draft.default_remote_dir = profile.default_remote_dir.clone();
                app.site_modal.error = None;
                let is_sec = app.prefs.dual_pane && app.secondary_focused;
                let dir = Some(profile.default_remote_dir.clone());
                app.connect_site(profile, dir, is_sec, connect_both);
            }
            Err(msg) => app.site_modal.error = Some(msg),
        }
    }
}

// ============================================================================
// 2. SSH Host-Key Verification Modal (TOFU & MITM Detection)
// ============================================================================

fn render_host_key_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let Some(prompt) = &app.host_key_modal else {
        return;
    };
    let is_mismatch = prompt.challenge.previous_fingerprint.is_some();
    let host_port = format!("{}:{}", prompt.challenge.host, prompt.challenge.port);
    let alg = prompt.challenge.algorithm.clone();
    let fp = prompt.challenge.fingerprint_sha256.clone();
    let prev_fp = prompt.challenge.previous_fingerprint.clone();

    let mut trust_clicked = false;
    let mut abort_clicked = false;

    let modal_w = theme::modal_width(ctx, 480.0);

    let modal = egui::Modal::new(Id::unique("ssh_host_key_modal"))
        .frame(net_modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 10.0;

            let title = if is_mismatch {
                "WARNING: SSH Host Key Has Changed!"
            } else {
                "Verify SSH Server Host Fingerprint"
            };
            let hdr_icon = if is_mismatch {
                Some((icon::WARNING, BAD))
            } else {
                Some((icon::LOCK, GREEN))
            };
            if net_modal_header(ui, hdr_icon, title, p) {
                abort_clicked = true;
            }

            if let Some(old) = &prev_fp {
                egui::Frame::new()
                    .fill(BAD.gamma_multiply(0.16))
                    .stroke(Stroke::new(1.0_f32, BAD))
                    .corner_radius(theme::CONTROL_RADIUS)
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "The server key presented by {host_port} does NOT match its previously trusted fingerprint ({old}). This could indicate a Man-in-the-Middle attack or a reinstalled server."
                            ))
                            .size(11.8)
                            .color(BAD),
                        );
                    });
            } else {
                ui.label(
                    RichText::new(format!(
                        "First connection to {host_port}. Verify the server's public key fingerprint before transmitting credentials:"
                    ))
                    .size(12.2)
                    .color(p.text_secondary),
                );
            }

            egui::Frame::new()
                .fill(p.extreme_bg)
                .stroke(Stroke::new(1.0_f32, p.border_surf))
                .corner_radius(theme::CONTROL_RADIUS)
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    theme::kv_row(ui, "Server", &host_port, None, p);
                    theme::kv_row(ui, "Algorithm", &alg, None, p);
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(&fp)
                            .monospace()
                            .size(11.5)
                            .strong()
                            .color(ACCENT),
                    );
                });

            ui.label(
                RichText::new(
                    "Privacy note: Trusted host records are blinded on disk using HMAC-SHA256 so server hostnames are never stored in cleartext.",
                )
                .size(11.0)
                .color(p.text_weak),
            );

            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let btn_lbl = if is_mismatch {
                        "Accept New Key & Connect"
                    } else {
                        "Trust Key & Connect"
                    };
                    if theme::primary_button(ui, true, Some(icon::CHECK), btn_lbl).clicked() {
                        trust_clicked = true;
                    }
                    if ui.button("Abort Connection").clicked() {
                        abort_clicked = true;
                    }
                });
            });
        });

    if modal.should_close() {
        abort_clicked = true;
    }

    if trust_clicked {
        if let Some(st) = app.host_key_modal.take() {
            let _ = app.net.known_hosts.trust_host(
                &st.challenge.host,
                st.challenge.port,
                &st.challenge.algorithm,
                &st.challenge.fingerprint_sha256,
            );
            app.connect_site(
                st.pending_site,
                st.explicit_dir,
                st.target_secondary_pane,
                st.connect_both_panes,
            );
        }
    } else if abort_clicked {
        if let Some(st) = app.host_key_modal.take() {
            let tab_idx = app.active_tab_index();
            let pane = if st.target_secondary_pane {
                &mut app.secondary_pane
            } else {
                &mut app.tabs[tab_idx]
            };
            pane.navigate_local(zipcat_core::fs_nav::default_start_dir(), false);
        }
        app.show_toast("Aborted untrusted SSH connection");
    }
}

// ============================================================================
// 3. Vault Master Passphrase Modal (Unlock / Opt-In)
// ============================================================================

fn render_vault_passphrase_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let mut submit = false;
    let is_enable = app.vault_modal.mode == VaultModalMode::EnableMasterPassphrase;

    let modal_w = theme::modal_width(ctx, 430.0);

    let modal = egui::Modal::new(Id::unique("vault_passphrase_modal"))
        .frame(net_modal_frame(p))
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing.y = 10.0;

            let title = if is_enable {
                "Enable Vault Master Passphrase"
            } else {
                "Unlock Encrypted Credential Vault"
            };
            if net_modal_header(ui, Some((icon::LOCK, GREEN)), title, p) {
                app.vault_modal.open = false;
            }

            ui.label(
                RichText::new(if is_enable {
                    "Encrypts saved site credentials with Argon2id (64 MiB, 3 iterations, 4 lanes) + AES-256-GCM instead of Windows DPAPI."
                } else {
                    "Enter your Master Passphrase to decrypt saved servers into zeroized RAM:"
                })
                .size(12.0)
                .color(p.text_secondary),
            );

            let resp = ui.add_sized(
                [ui.available_width(), 28.0],
                egui::TextEdit::singleline(&mut app.vault_modal.passphrase)
                    .id(Id::unique("vault_master_pw_input"))
                    .password(true)
                    .hint_text("Master Passphrase"),
            );
            if ui.memory(|m| m.focused().is_none()) && !resp.lost_focus() {
                resp.request_focus();
            }
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !is_enable {
                submit = true;
            }

            if is_enable {
                let c_resp = ui.add_sized(
                    [ui.available_width(), 28.0],
                    egui::TextEdit::singleline(&mut app.vault_modal.confirm)
                        .id(Id::unique("vault_master_confirm_input"))
                        .password(true)
                        .hint_text("Confirm Master Passphrase"),
                );
                if c_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    submit = true;
                }
            }

            if let Some(err) = &app.vault_modal.error {
                ui.label(RichText::new(err).size(11.8).color(BAD));
            }

            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let lbl = if is_enable {
                        "Encrypt Vault"
                    } else {
                        "Unlock"
                    };
                    if theme::primary_button(ui, true, Some(icon::LOCK), lbl).clicked() {
                        submit = true;
                    }
                    if ui.button("Cancel").clicked() {
                        app.vault_modal.open = false;
                    }
                });
            });
        });

    if modal.should_close() {
        app.vault_modal.open = false;
    }

    if submit {
        if app.vault_modal.passphrase.is_empty() {
            app.vault_modal.error = Some("Enter a passphrase.".into());
            return;
        }
        if is_enable {
            if app.vault_modal.passphrase != app.vault_modal.confirm {
                app.vault_modal.error = Some("Passphrases do not match.".into());
                return;
            }
            match app
                .vault
                .enable_master_passphrase(&app.vault_modal.passphrase)
            {
                Ok(()) => {
                    app.vault_modal = Default::default();
                    app.show_toast("Enabled Argon2id + AES-256-GCM Master Passphrase on Vault");
                }
                Err(e) => app.vault_modal.error = Some(e.to_string()),
            }
        } else {
            match app
                .vault
                .unlock_with_passphrase(&app.vault_modal.passphrase)
            {
                Ok(()) => {
                    app.vault_modal = Default::default();
                    if app.site_modal.open && app.site_modal.draft.host.is_empty() {
                        if let Some(first) = app.vault.sites().first().cloned() {
                            app.site_modal.load_site(&first);
                        }
                        app.site_modal.focus_host_on_open = true;
                    }
                    app.show_toast("Credential Vault unlocked");
                }
                Err(e) => app.vault_modal.error = Some(e.to_string()),
            }
        }
    }
}

// ============================================================================
// 4. Create Remote Folder Modal
// ============================================================================

fn render_remote_mkdir_modal(ctx: &egui::Context, app: &mut ZipCatApp, p: &Palette) {
    let mut create = false;
    let mut close = false;

    if let Some(st) = &mut app.remote_mkdir_modal {
        let modal_w = theme::modal_width(ctx, 390.0);
        let modal = egui::Modal::new(Id::unique("remote_mkdir_modal"))
            .frame(net_modal_frame(p))
            .show(ctx, |ui| {
                ui.set_width(modal_w);
                ui.spacing_mut().item_spacing.y = 10.0;
                if net_modal_header(ui, Some((icon::NEW_FOLDER, ACCENT)), "New Remote Folder", p) {
                    close = true;
                }
                ui.label(
                    RichText::new(format!("Create inside {}", st.parent_dir))
                        .size(12.0)
                        .color(p.text_weak),
                );
                let resp = ui.add_sized(
                    [ui.available_width(), 28.0],
                    egui::TextEdit::singleline(&mut st.folder_name)
                        .id(Id::unique("remote_mkdir_name_input")),
                );
                if ui.memory(|m| m.focused().is_none()) && !resp.lost_focus() {
                    resp.request_focus();
                }
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    create = true;
                }
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::primary_button(ui, true, Some(icon::NEW_FOLDER), "Create")
                            .clicked()
                        {
                            create = true;
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                });
            });
        if modal.should_close() {
            close = true;
        }
    }

    if create {
        if let Some(st) = app.remote_mkdir_modal.take()
            && !st.folder_name.trim().is_empty()
        {
            let full = join_remote_path(&st.parent_dir, st.folder_name.trim());
            app.net.mkdir_async(st.session_id, full);
        }
    } else if close {
        app.remote_mkdir_modal = None;
    }

    let _ = Color32::WHITE;
    let _ = CornerRadius::ZERO;
}
