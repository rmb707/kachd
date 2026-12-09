//! Settings: grouped inset cards.

use eframe::egui::{self, Align, Layout, RichText, Ui};
use kachd_protocol::auth::{AccountSettings, UpdateProfileRequest};
use uuid::Uuid;

use crate::{actions::Action, config::normalize_server_url, crypto::MlsDeviceStatus, format, state::Load, theme, views::Cx, widgets};

pub const STATUSES: [(&str, &str); 4] = [("online", "Online"), ("idle", "Idle"), ("dnd", "Do not disturb"), ("offline", "Appear offline")];

pub struct SettingsView {
    profile_for: Option<Uuid>,
    display_name: String,
    bio: String,
    status: String,
    custom_status: String,
    current_pw: String,
    new_pw: String,
    new_pw2: String,
    draft: Option<AccountSettings>,
    quiet_start: String,
    quiet_end: String,
    server_input: String,
    server_error: Option<String>,
    confirm_sign_out: bool,
    confirm_switch: Option<String>,
    loaded: bool,
    jump_section: Option<usize>,
}

/// `HH:MM` 24-hour clock validation for quiet hours.
pub fn valid_hhmm(s: &str) -> bool {
    let Some((h, m)) = s.trim().split_once(':') else {
        return false;
    };
    (1..=2).contains(&h.len())
        && m.len() == 2
        && h.chars().all(|c| c.is_ascii_digit())
        && m.chars().all(|c| c.is_ascii_digit())
        && h.parse::<u8>().is_ok_and(|h| h < 24)
        && m.parse::<u8>().is_ok_and(|m| m < 60)
}

pub fn mls_status_copy(status: &MlsDeviceStatus) -> (&'static str, &'static str) {
    match status {
        MlsDeviceStatus::EngineUnavailable => {
            ("Unavailable", "This device's encrypted storage couldn't be opened, so it can't open or send OpenMLS private DMs.")
        }
        MlsDeviceStatus::NotEnrolled => ("Not set up", "Set up this device to use OpenMLS private DMs."),
        MlsDeviceStatus::Ready { .. } => ("Ready", "OpenMLS private DMs are ready."),
    }
}

fn time_picker(ui: &mut Ui, id: &str, value: &mut String) -> bool {
    let mut parts = value.split(':').map(|s| s.parse::<u32>().unwrap_or(0));
    let mut hour = parts.next().unwrap_or(0).min(23);
    let mut minute = parts.next().unwrap_or(0).min(59);
    let mut changed = false;
    ui.push_id(id, |ui| {
        ui.style_mut().override_font_id = Some(theme::tabular_font(13.0));
        changed |= ui.add(egui::DragValue::new(&mut hour).range(0..=23).speed(1).min_decimals(0)).changed();
        ui.label(":");
        egui::ComboBox::from_id_salt("minute").selected_text(format!("{minute:02}")).show_ui(ui, |ui| {
            for m in [0, 15, 30, 45] {
                changed |= ui.selectable_value(&mut minute, m, format!("{m:02}")).changed();
            }
        });
    });
    if changed {
        *value = format!("{hour:02}:{minute:02}");
    }
    changed
}

impl SettingsView {
    pub fn new(server_url: &str) -> Self {
        Self {
            profile_for: None,
            display_name: String::new(),
            bio: String::new(),
            status: "online".into(),
            custom_status: String::new(),
            current_pw: String::new(),
            new_pw: String::new(),
            new_pw2: String::new(),
            draft: None,
            quiet_start: "22:00".into(),
            quiet_end: "07:00".into(),
            server_input: server_url.to_string(),
            server_error: None,
            confirm_sign_out: false,
            confirm_switch: None,
            loaded: false,
            jump_section: None,
        }
    }

    pub fn reset(&mut self) {
        self.profile_for = None;
        self.draft = None;
        self.loaded = false;
        self.current_pw.clear();
        self.new_pw.clear();
        self.new_pw2.clear();
        self.confirm_sign_out = false;
    }

    fn sync(&mut self, cx: &Cx) {
        if let Some(me) = cx.state.me() {
            if self.profile_for != Some(me.id) {
                self.profile_for = Some(me.id);
                self.display_name = me.display_name.clone();
                self.bio = me.bio.clone().unwrap_or_default();
                self.status = me.status.clone();
                self.custom_status = me.custom_status.clone().unwrap_or_default();
            }
        }
        if self.draft.is_none() {
            if let Some(s) = cx.state.settings.data() {
                self.quiet_start = s.quiet_hours_start.clone().unwrap_or_else(|| "22:00".into());
                self.quiet_end = s.quiet_hours_end.clone().unwrap_or_else(|| "07:00".into());
                self.draft = Some(s.clone());
            }
        }
    }

    pub fn sidebar(&mut self, ui: &mut Ui) {
        ui.label(theme::section_label("Preferences"));
        for (index, (label, icon)) in [
            ("Account", crate::icons::Icon::People),
            ("Privacy & security", crate::icons::Icon::Lock),
            ("Active sessions", crate::icons::Icon::Shield),
            ("Notifications", crate::icons::Icon::Bell),
            ("Server", crate::icons::Icon::Link),
            ("Sign out", crate::icons::Icon::ChevronRight),
        ]
        .into_iter()
        .enumerate()
        {
            if widgets::sidebar_row(ui, label, icon, self.jump_section == Some(index), 0).clicked() {
                self.jump_section = Some(index);
            }
        }
    }

    pub fn show(&mut self, ui: &mut Ui, cx: &mut Cx) {
        self.sync(cx);
        if !self.loaded {
            self.loaded = true;
            cx.act(Action::LoadAccount);
        }
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add_space(8.0);
            ui.label(theme::heading("Settings"));
            ui.add_space(6.0);
            let section = ui.scope(|ui| self.account_card(ui, cx)).response.rect;
            if self.jump_section == Some(0) {
                ui.scroll_to_rect(section, Some(Align::Min));
                self.jump_section = None;
            }
            ui.add_space(12.0);
            let section = ui.scope(|ui| self.privacy_card(ui, cx)).response.rect;
            if self.jump_section == Some(1) {
                ui.scroll_to_rect(section, Some(Align::Min));
                self.jump_section = None;
            }
            ui.add_space(12.0);
            let section = ui.scope(|ui| self.notifications_card(ui, cx)).response.rect;
            if self.jump_section == Some(3) {
                ui.scroll_to_rect(section, Some(Align::Min));
                self.jump_section = None;
            }
            ui.add_space(12.0);
            let section = ui.scope(|ui| self.server_card(ui, cx)).response.rect;
            if self.jump_section == Some(4) {
                ui.scroll_to_rect(section, Some(Align::Min));
                self.jump_section = None;
            }
            ui.add_space(12.0);
            if self.jump_section == Some(5) {
                ui.scroll_to_cursor(Some(Align::Min));
                self.jump_section = None;
            }
            widgets::card(ui, |ui| {
                ui.label(theme::section_label("Sign out"));
                ui.label(theme::muted("Removes this computer's access to your account."));
                ui.add_space(4.0);
                if widgets::danger_button(ui, "Sign Out").clicked() {
                    self.confirm_sign_out = true;
                }
            });
            ui.add_space(24.0);
        });
        self.dialogs(ui.ctx(), cx);
    }

    fn account_card(&mut self, ui: &mut Ui, cx: &mut Cx) {
        widgets::card(ui, |ui| {
            ui.label(theme::section_label("Account"));
            if let Some(me) = cx.state.me() {
                ui.horizontal(|ui| {
                    widgets::avatar(ui, &me.display_name, 48.0, Some(&me.status));
                    ui.vertical(|ui| {
                        ui.label(theme::subheading(&me.display_name));
                        ui.label(theme::faint(format!(
                            "@{}{}",
                            me.username,
                            me.email.as_ref().map(|e| format!(" · {e}")).unwrap_or_default()
                        )));
                    });
                });
            }
            widgets::field(ui, "Display name", |ui| widgets::text_input(ui, &mut self.display_name, "Your name"));
            widgets::field(ui, "Bio", |ui| widgets::multiline_input(ui, &mut self.bio, "A line about you", 3));
            ui.label(theme::muted("Status").size(12.5));
            ui.horizontal_wrapped(|ui| {
                for (value, label) in STATUSES {
                    if widgets::chip(ui, label, self.status == value).clicked() {
                        self.status = value.to_string();
                    }
                }
            });
            widgets::field(ui, "Custom status", |ui| widgets::text_input(ui, &mut self.custom_status, "What are you up to?"));
            ui.add_space(4.0);
            if widgets::primary_button(ui, "Save Profile").clicked() && !self.display_name.trim().is_empty() {
                cx.act(Action::SaveProfile(UpdateProfileRequest {
                    display_name: Some(self.display_name.trim().to_string()),
                    bio: Some(self.bio.trim().to_string()),
                    avatar_url: None,
                    banner_url: None,
                    status: Some(self.status.clone()),
                    custom_status: Some(self.custom_status.trim().to_string()),
                }));
            }
            ui.add_space(8.0);
            widgets::separator(ui);
            ui.label(theme::section_label("Password"));
            widgets::password_input(ui, &mut self.current_pw, "Current password");
            widgets::password_input(ui, &mut self.new_pw, "New password");
            widgets::password_input(ui, &mut self.new_pw2, "Repeat new password");
            let mismatch = !self.new_pw2.is_empty() && self.new_pw != self.new_pw2;
            if mismatch {
                ui.label(RichText::new("The new passwords don't match.").color(theme::DANGER));
            }
            let ready = !self.current_pw.is_empty() && self.new_pw.len() >= 8 && self.new_pw == self.new_pw2;
            if self.new_pw.len() < 8 && !self.new_pw.is_empty() {
                ui.label(theme::faint("Use at least 8 characters."));
            }
            if ui
                .add_enabled(
                    ready,
                    egui::Button::new("Change Password").corner_radius(theme::radius(theme::R_CONTROL)).min_size(egui::vec2(0.0, 38.0)),
                )
                .clicked()
            {
                cx.act(Action::ChangePassword { current: std::mem::take(&mut self.current_pw), new: std::mem::take(&mut self.new_pw) });
                self.new_pw2.clear();
            }
        });
    }

    fn privacy_card(&mut self, ui: &mut Ui, cx: &mut Cx) {
        widgets::card(ui, |ui| {
            ui.label(theme::section_label("Privacy & security"));
            let (label, detail) = mls_status_copy(&cx.crypto.status());
            ui.horizontal(|ui| {
                ui.label(theme::subheading("Private messaging on this device"));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    widgets::label_pill(ui, label, Some(crate::icons::Icon::Lock));
                });
            });
            ui.label(theme::muted(detail));
            if cx.crypto.status() == MlsDeviceStatus::NotEnrolled {
                ui.add_space(6.0);
                crate::views::mls_setup::setup_button(ui, cx);
            }
            ui.add_space(4.0);
            ui.label(theme::faint("Community channels are stored on your server and are not end-to-end encrypted."));
            ui.add_space(8.0);
            widgets::separator(ui);
            ui.label(theme::section_label("OpenMLS devices"));
            match &cx.state.trusted_devices {
                Load::Ready(list) => {
                    for device in list.devices.iter().filter(|device| device.status == "active") {
                        ui.horizontal(|ui| {
                            crate::icons::icon(ui, crate::icons::Icon::Lock, 12.0, theme::STATUS_ENCRYPTED);
                            ui.label(theme::row_title(&device.device_name));
                        });
                        ui.label(theme::faint(format!("{} · {}", device.platform, device.device_id)));
                    }
                    if list.devices.iter().all(|device| device.status != "active") {
                        ui.label(theme::muted("No OpenMLS devices"));
                    }
                }
                Load::Failed(message) => {
                    if widgets::failed(ui, message) {
                        cx.act(Action::LoadAccount);
                    }
                }
                _ => widgets::loading(ui, "Loading OpenMLS devices"),
            }
            widgets::separator(ui);
            if self.jump_section == Some(2) {
                ui.scroll_to_cursor(Some(Align::Min));
                self.jump_section = None;
            }
            ui.label(theme::section_label("Active sessions"));
            match &cx.state.devices {
                Load::Idle | Load::Loading => widgets::loading(ui, "Loading devices"),
                Load::Failed(m) => {
                    if widgets::failed(ui, m) {
                        cx.act(Action::LoadAccount);
                    }
                }
                Load::Ready(list) if list.is_empty() => {
                    ui.label(theme::muted("No other devices."));
                }
                Load::Ready(list) => {
                    for d in list {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(theme::row_title(&d.device_name));
                                    if d.current {
                                        widgets::label_pill(ui, "This device", None);
                                    }
                                });
                                ui.horizontal(|ui| {
                                    ui.label(theme::faint(&d.platform));
                                    ui.label(theme::faint("· last active"));
                                    ui.label(theme::tabular(format::relative(d.last_seen_at, cx.now)));
                                });
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if !d.current && widgets::secondary_button(ui, "Revoke").clicked() {
                                    cx.act(Action::RevokeDevice(d.id));
                                }
                            });
                        });
                        ui.add_space(2.0);
                    }
                }
            }
        });
    }

    fn notifications_card(&mut self, ui: &mut Ui, cx: &mut Cx) {
        widgets::card(ui, |ui| {
            ui.label(theme::section_label("Notifications"));
            let Some(draft) = self.draft.as_mut() else {
                match &cx.state.settings {
                    Load::Failed(m) => {
                        if widgets::failed(ui, m) {
                            cx.act(Action::LoadAccount);
                        }
                    }
                    _ => widgets::loading(ui, "Loading preferences"),
                }
                return;
            };
            let mut changed = false;
            let mut row = |ui: &mut Ui, label: &str, _hint: &str, value: &mut bool| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(label);
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        changed |= widgets::toggle_switch(ui, value);
                    });
                });
            };
            row(ui, "Direct messages", "New DMs from friends and groups", &mut draft.notify_dms);
            row(ui, "Mentions", "When someone mentions you", &mut draft.notify_mentions);
            row(ui, "Replies", "When someone replies to you", &mut draft.notify_replies);
            row(ui, "Invites", "Community and group invites", &mut draft.notify_invites);
            row(ui, "Friend requests", "When someone wants to connect", &mut draft.notify_friend_requests);
            row(ui, "Calls", "Incoming voice and video calls", &mut draft.notify_calls);
            widgets::separator(ui);
            row(ui, "Quiet hours", "Pause notifications on a schedule", &mut draft.quiet_hours_enabled);
            if draft.quiet_hours_enabled {
                ui.horizontal(|ui| {
                    ui.label(theme::muted("From"));
                    changed |= time_picker(ui, "quiet_start", &mut self.quiet_start);
                    ui.label(theme::muted("to"));
                    changed |= time_picker(ui, "quiet_end", &mut self.quiet_end);
                });
            }
            if changed {
                draft.quiet_hours_start = draft.quiet_hours_enabled.then(|| self.quiet_start.trim().to_string());
                draft.quiet_hours_end = draft.quiet_hours_enabled.then(|| self.quiet_end.trim().to_string());
                cx.act(Action::SaveSettings(draft.clone()));
            }
        });
    }

    fn server_card(&mut self, ui: &mut Ui, cx: &mut Cx) {
        widgets::card(ui, |ui| {
            ui.label(theme::section_label("Server"));
            let name = cx.state.session.as_ref().map(|s| s.instance_name.clone()).unwrap_or_default();
            ui.horizontal(|ui| {
                ui.label(theme::subheading(if name.is_empty() { "Connected server".to_string() } else { name }));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let live = matches!(cx.state.realtime, crate::realtime::RtStatus::Live);
                    ui.label(theme::faint(if live { "Live updates on" } else { "Reconnecting" }));
                });
            });
            ui.label(theme::tabular(cx.server_url));
            if let Some(d) = cx.state.descriptor.data() {
                ui.label(theme::faint(format!("Server version {}", d.server_version)));
            }
            ui.add_space(8.0);
            ui.label(theme::muted("Use a different server").size(12.5));
            ui.horizontal(|ui| {
                let w = ui.available_width() - 100.0;
                ui.add(
                    egui::TextEdit::singleline(&mut self.server_input)
                        .hint_text("chat.example.com")
                        .desired_width(w)
                        .margin(egui::Margin::symmetric(12, 10)),
                );
                if widgets::secondary_button(ui, "Switch").clicked() {
                    match normalize_server_url(&self.server_input) {
                        Ok(url) if url == cx.server_url => self.server_error = Some("You're already connected to that server.".into()),
                        Ok(url) => {
                            self.server_error = None;
                            self.confirm_switch = Some(url);
                        }
                        Err(e) => self.server_error = Some(e.to_string()),
                    }
                }
            });
            if let Some(e) = &self.server_error {
                ui.label(RichText::new(e).color(theme::DANGER));
            }
        });
    }

    fn dialogs(&mut self, ctx: &egui::Context, cx: &mut Cx) {
        if self.confirm_sign_out {
            let mut close = false;
            let dismissed = widgets::dialog(ctx, "confirm_sign_out", "Sign Out", 440.0, |ui| {
                ui.label(theme::muted("This computer will lose access to your account and you'll return to the sign-in screen."));
                ui.add_space(4.0);
                ui.label(theme::muted(
                    "Your messages and files stay on the server. Anything still being uploaded or downloaded will stop.",
                ));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if widgets::danger_button(ui, "Sign Out").clicked() {
                        cx.act(Action::SignOut);
                        close = true;
                    }
                    if widgets::secondary_button(ui, "Stay Signed in").clicked() {
                        close = true;
                    }
                });
            });
            if close || dismissed {
                self.confirm_sign_out = false;
            }
        }
        if let Some(url) = self.confirm_switch.clone() {
            let mut close = false;
            let dismissed = widgets::dialog(ctx, "confirm_switch_server", "Switch Server", 440.0, |ui| {
                ui.label(theme::muted(format!(
                    "You'll be signed out of {} on this computer and taken to the sign-in screen for {url}.",
                    cx.server_url
                )));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if widgets::primary_button(ui, "Switch Server").clicked() {
                        cx.act(Action::SwitchServer { url: url.clone() });
                        close = true;
                    }
                    if widgets::secondary_button(ui, "Cancel").clicked() {
                        close = true;
                    }
                });
            });
            if close || dismissed {
                self.confirm_switch = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_hours_validation() {
        assert!(valid_hhmm("22:00"));
        assert!(valid_hhmm("7:05"));
        assert!(valid_hhmm("00:00"));
        assert!(!valid_hhmm("24:00"));
        assert!(!valid_hhmm("12:60"));
        assert!(!valid_hhmm("1200"));
        assert!(!valid_hhmm("12:5"));
        assert!(!valid_hhmm("ab:cd"));
    }

    #[test]
    fn mls_copy_is_honest_without_an_engine() {
        let (label, detail) = mls_status_copy(&MlsDeviceStatus::EngineUnavailable);
        assert_eq!(label, "Unavailable");
        assert!(detail.contains("can't open or send"));
        assert_eq!(mls_status_copy(&MlsDeviceStatus::Ready { device_id: "d".into() }).0, "Ready");
    }

    #[test]
    fn four_statuses_cover_the_protocol_values() {
        let values: Vec<&str> = STATUSES.iter().map(|(v, _)| *v).collect();
        assert_eq!(values, ["online", "idle", "dnd", "offline"]);
    }
}
