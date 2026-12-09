//! Sign-in & server picker.

use eframe::egui::{self, vec2, Align, Layout, RichText, TextureHandle, Ui};
use kachd_protocol::discovery::InstanceDescriptor;

use crate::{
    actions::Action,
    backend::ApiError,
    config::{default_server_url, normalize_server_url},
    state::Load,
    theme,
    views::Cx,
    widgets,
};

/// Honest, single-line scope of end-to-end encryption.
pub const PRIVACY_FOOTER: &str = "OpenMLS E2EE private DMs · Self-hostable Rust servers.";

/// `https://chat.example.com:8443` -> `chat.example.com:8443`.
pub fn host_label(url: &str) -> String {
    url.trim().trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/').to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    SignIn,
    Register,
}

pub struct AuthView {
    pub server_input: String,
    pub mode: Mode,
    identifier: String,
    email: String,
    username: String,
    display_name: String,
    password: String,
    invite_code: String,
    url_error: Option<String>,
    /// Normalised URL the current descriptor belongs to.
    probed: Option<String>,
    /// A sign-in / registration / browser handoff is in flight.
    pub busy: bool,
    pub waiting_for_browser: bool,
    started: bool,
    /// The "Switch server" section is expanded.
    server_open: bool,
}

/// Human wording for auth failures (401 here means bad credentials, not an expired session).
pub fn auth_error_text(e: &ApiError) -> String {
    match (e.status, e.code.as_str()) {
        (401, _) => "That email, username or password didn't match.".into(),
        (409, _) => "That email or username is already taken.".into(),
        (400 | 422, _) if !e.message.is_empty() => e.message.clone(),
        (403, _) if !e.message.is_empty() => e.message.clone(),
        (0, "oidc") => e.message.clone(),
        _ => e.user_message(),
    }
}

/// What the server lets you do, in plain words.
pub fn auth_modes(d: &InstanceDescriptor) -> Vec<&'static str> {
    let mut modes = Vec::new();
    if d.local_auth_enabled {
        modes.push("Email & password");
    }
    if d.oidc_enabled {
        modes.push("Single sign-on");
    }
    modes
}

pub fn registration_open(d: &InstanceDescriptor) -> bool {
    d.local_auth_enabled && !matches!(d.registration_mode.as_str(), "closed" | "disabled" | "none")
}

pub fn invite_required(d: &InstanceDescriptor) -> bool {
    matches!(d.registration_mode.as_str(), "invite_only" | "invite" | "invite-only")
}

impl AuthView {
    pub fn new(server_url: &str) -> Self {
        Self {
            server_input: if server_url.is_empty() { default_server_url() } else { server_url.into() },
            mode: Mode::SignIn,
            identifier: String::new(),
            email: String::new(),
            username: String::new(),
            display_name: String::new(),
            password: String::new(),
            invite_code: String::new(),
            url_error: None,
            probed: None,
            busy: false,
            waiting_for_browser: false,
            started: false,
            server_open: false,
        }
    }

    pub fn set_server(&mut self, url: &str) {
        self.server_input = url.to_string();
        self.probed = None;
        self.started = false;
    }

    pub fn clear_secrets(&mut self) {
        self.password.clear();
    }

    fn connect(&mut self, cx: &mut Cx) {
        match normalize_server_url(&self.server_input) {
            Ok(url) => {
                self.url_error = None;
                self.server_input = url.clone();
                self.probed = Some(url.clone());
                cx.act(Action::ProbeServer { url });
            }
            Err(e) => self.url_error = Some(e.to_string()),
        }
    }

    pub fn show(&mut self, ui: &mut Ui, cx: &mut Cx, logo: Option<&TextureHandle>, recent: &[String]) {
        if !self.started {
            self.started = true;
            self.connect(cx);
        }
        let width = ui.available_width().min(400.0);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() * 0.04).max(24.0));
                ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(width);
                    self.body(ui, cx, logo, recent);
                });
                ui.add_space(24.0);
            });
        });
    }

    fn body(&mut self, ui: &mut Ui, cx: &mut Cx, logo: Option<&TextureHandle>, recent: &[String]) {
        widgets::monolith_card(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(tex) = logo {
                    ui.add(egui::Image::new(tex).fit_to_exact_size(vec2(44.0, 44.0)));
                }
                ui.label(RichText::new("Kachd").font(theme::display_font(24.0)).color(theme::INK));
            });
            ui.add_space(8.0);
            self.server_section(ui, cx, recent);
            ui.add_space(8.0);
            widgets::separator(ui);
            ui.add_space(8.0);
            self.credentials(ui, cx);
            ui.add_space(12.0);
            widgets::separator(ui);
            ui.add_space(8.0);
            ui.horizontal_top(|ui| {
                crate::icons::icon(ui, crate::icons::Icon::Lock, 14.0, theme::STATUS_ENCRYPTED);
                ui.add(egui::Label::new(theme::faint(PRIVACY_FOOTER).size(11.0)).wrap());
            });
        });
    }

    /// `Server: <name> · Switch server` toggle, with the URL field and recent servers beneath.
    fn server_section(&mut self, ui: &mut Ui, cx: &mut Cx, recent: &[String]) {
        let name = host_label(self.probed.as_deref().unwrap_or(&self.server_input));
        let failed = matches!(cx.state.descriptor, Load::Failed(_)) || self.url_error.is_some();
        let open = self.server_open || failed;
        egui::Frame::new().fill(theme::SURFACE_3).corner_radius(theme::radius(theme::R_CONTROL)).inner_margin(8).show(ui, |ui| {
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(vec2(10.0, 16.0), egui::Sense::hover());
                widgets::status_dot(
                    ui.painter(),
                    rect.center(),
                    3.0,
                    if matches!(cx.state.descriptor, Load::Ready(_)) { "online" } else { "offline" },
                    theme::SURFACE_3,
                );
                ui.label(theme::tabular(name));
                if widgets::ghost_button(ui, "Switch").clicked() {
                    self.server_open = !open;
                }
            });
        });
        if !open {
            return;
        }
        ui.add_space(4.0);
        let mut submit = false;
        ui.horizontal(|ui| {
            let button_w = 96.0;
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.server_input)
                    .hint_text("chat.example.com")
                    .desired_width(ui.available_width() - button_w - 8.0)
                    .margin(egui::Margin::symmetric(12, 10)),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit = true;
            }
            if widgets::secondary_button(ui, "Connect").clicked() {
                submit = true;
            }
        });
        if submit {
            self.connect(cx);
        }
        if let Some(err) = &self.url_error {
            ui.label(RichText::new(err).color(theme::DANGER));
        }
        if !recent.is_empty() {
            ui.horizontal_wrapped(|ui| {
                for url in recent.iter().take(4) {
                    let selected = self.probed.as_deref() == Some(url.as_str());
                    if widgets::chip(ui, &host_label(url), selected).clicked() {
                        self.server_input = url.clone();
                        self.connect(cx);
                    }
                }
            });
        }
        match &cx.state.descriptor {
            Load::Idle => {}
            Load::Loading => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(theme::muted("Checking server"));
                });
            }
            Load::Failed(msg) => {
                widgets::error_banner(ui, msg, None);
            }
            Load::Ready(_) => {}
        }
    }

    /// Sign in / Create account for the connected server.
    fn credentials(&mut self, ui: &mut Ui, cx: &mut Cx) {
        let Some(d) = cx.state.descriptor.data().cloned() else {
            match &cx.state.descriptor {
                Load::Failed(_) => {
                    ui.label(theme::subheading("Can't reach this server"));
                    ui.label(theme::muted("Check the address below, or switch to another server."));
                }
                _ => {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(theme::muted("Connecting to your server"));
                    });
                    ui.add_space(8.0);
                }
            }
            return;
        };
        let can_register = registration_open(&d);
        if d.local_auth_enabled && can_register {
            let mut index = usize::from(self.mode == Mode::Register);
            widgets::segmented(ui, &["Sign In", "Create Account"], &mut index);
            self.mode = if index == 0 { Mode::SignIn } else { Mode::Register };
            ui.add_space(6.0);
        }
        if !can_register {
            self.mode = Mode::SignIn;
        }
        if let Some(e) = &cx.state.auth_failure {
            widgets::error_banner(ui, &auth_error_text(e), None);
            ui.add_space(6.0);
        }

        if d.local_auth_enabled {
            self.local_form(ui, cx, &d);
        }
        if d.oidc_enabled {
            if d.local_auth_enabled {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(theme::faint("or"));
                });
            }
            if self.waiting_for_browser {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(theme::muted("Finish signing in in your browser"));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::ghost_button(ui, "Cancel").clicked() {
                            self.waiting_for_browser = false;
                            self.busy = false;
                            cx.act(Action::CancelOidc);
                        }
                    });
                });
            } else if ui
                .add_enabled(
                    !self.busy,
                    egui::Button::new(RichText::new("Continue with single sign-on").color(theme::TEXT))
                        .fill(theme::INPUT)
                        .stroke(egui::Stroke::new(1.0_f32, theme::BORDER))
                        .corner_radius(theme::radius(theme::R_CONTROL))
                        .min_size(vec2(ui.available_width(), 42.0)),
                )
                .clicked()
            {
                self.busy = true;
                self.waiting_for_browser = true;
                if let Some(url) = &self.probed {
                    cx.act(Action::StartOidc { url: url.clone() });
                }
            }
        }
        if !d.local_auth_enabled && !d.oidc_enabled {
            widgets::info_banner(ui, "This server has no sign-in method enabled. Ask its operator.");
        }
        if d.local_auth_enabled && !can_register {
            ui.add_space(4.0);
            ui.label(theme::faint("This server isn't accepting new accounts."));
        }
    }

    fn local_form(&mut self, ui: &mut Ui, cx: &mut Cx, d: &InstanceDescriptor) {
        let registering = self.mode == Mode::Register && registration_open(d);
        let mut submit = false;
        if registering {
            widgets::field(ui, "Email", |ui| widgets::text_input(ui, &mut self.email, "you@example.com"));
            widgets::field(ui, "Username", |ui| widgets::text_input(ui, &mut self.username, "ada"));
            widgets::field(ui, "Display name (optional)", |ui| widgets::text_input(ui, &mut self.display_name, "Ada Lovelace"));
        } else {
            widgets::field(ui, "Username or email", |ui| widgets::text_input(ui, &mut self.identifier, "you@example.com"));
        }
        let pw = widgets::field(ui, "Password", |ui| widgets::password_input(ui, &mut self.password, "Password"));
        if pw.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            submit = true;
        }
        if registering && invite_required(d) {
            widgets::field(ui, "Invite code", |ui| widgets::text_input(ui, &mut self.invite_code, "Required on this server"));
        }
        ui.add_space(6.0);
        let ready = !self.busy
            && !self.password.is_empty()
            && if registering {
                !self.email.trim().is_empty() && !self.username.trim().is_empty() && self.password.len() >= 8
            } else {
                !self.identifier.trim().is_empty()
            };
        if registering && !self.password.is_empty() && self.password.len() < 8 {
            ui.label(theme::faint("Use at least 8 characters."));
        }
        let label = if self.busy && !self.waiting_for_browser {
            "Working…"
        } else if registering {
            "Create Account"
        } else {
            "Sign In"
        };
        if widgets::inverse_button(ui, label, ready, true).clicked() {
            submit = true;
        }
        if submit && ready {
            if let Some(url) = self.probed.clone() {
                self.busy = true;
                if registering {
                    cx.act(Action::Register {
                        url,
                        email: self.email.trim().to_string(),
                        username: self.username.trim().to_string(),
                        display_name: self.display_name.clone(),
                        password: self.password.clone(),
                        invite_code: Some(self.invite_code.clone()).filter(|c| !c.trim().is_empty()),
                    });
                } else {
                    cx.act(Action::SignIn { url, identifier: self.identifier.trim().to_string(), password: self.password.clone() });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kachd_protocol::discovery::ServerCapabilities;

    fn descriptor(local: bool, oidc: bool, reg: &str) -> InstanceDescriptor {
        InstanceDescriptor {
            product: "kachd".into(),
            protocol_version: 1,
            server_version: "0.8.0".into(),
            instance_name: "Test".into(),
            canonical_origin: "http://x".into(),
            auth_mode: "local".into(),
            local_auth_enabled: local,
            registration_mode: reg.into(),
            oidc_enabled: oidc,
            private_instance_native_login: false,
            websocket_path: "/api/v1/ws".into(),
            features: ServerCapabilities::default(),
        }
    }

    #[test]
    fn auth_modes_reflect_the_server() {
        assert_eq!(auth_modes(&descriptor(true, true, "open")), ["Email & password", "Single sign-on"]);
        assert_eq!(auth_modes(&descriptor(false, true, "open")), ["Single sign-on"]);
        assert!(auth_modes(&descriptor(false, false, "open")).is_empty());
    }

    #[test]
    fn registration_gates() {
        assert!(registration_open(&descriptor(true, false, "open")));
        assert!(!registration_open(&descriptor(true, false, "closed")));
        assert!(!registration_open(&descriptor(false, true, "open")));
        assert!(invite_required(&descriptor(true, false, "invite_only")));
        assert!(!invite_required(&descriptor(true, false, "open")));
    }

    #[test]
    fn login_failures_read_like_login_failures() {
        let e = ApiError { status: 401, code: "invalid_credentials".into(), message: "x".into() };
        assert!(auth_error_text(&e).contains("didn't match"));
        let e = ApiError { status: 409, code: "taken".into(), message: String::new() };
        assert!(auth_error_text(&e).contains("already taken"));
        assert!(auth_error_text(&ApiError::network("down")).contains("Can't reach"));
    }

    #[test]
    fn privacy_footer_scopes_encryption_to_private_conversations() {
        assert_eq!(PRIVACY_FOOTER, "OpenMLS E2EE private DMs · Self-hostable Rust servers.");
        assert!(!PRIVACY_FOOTER.to_lowercase().contains("all messages"));
        assert!(PRIVACY_FOOTER.contains("private DMs"));
    }

    #[test]
    fn server_labels_drop_scheme_and_slashes() {
        assert_eq!(host_label("https://chat.example.com/"), "chat.example.com");
        assert_eq!(host_label("http://127.0.0.1:8080"), "127.0.0.1:8080");
    }
}
