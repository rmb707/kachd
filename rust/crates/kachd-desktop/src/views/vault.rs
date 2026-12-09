//! Vault: files, sales and purchases.

use eframe::egui::{self, Align, Layout, RichText, Ui};
use kachd_protocol::vault::VaultFileItem;
use uuid::Uuid;

use crate::{
    actions::Action,
    format,
    icons::{self, Icon},
    state::{AppState, Load, PickTarget, PickedFile},
    theme,
    views::Cx,
    widgets,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Files,
    MyFiles,
    Sales,
    Purchases,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Modal {
    None,
    Upload,
    Share { file: Uuid, name: String },
    Report { file: Uuid, name: String },
    Delete { file: Uuid, name: String },
}

pub const REPORT_REASONS: [&str; 4] = ["Spam", "Copyright", "Harmful content", "Something else"];

pub struct VaultView {
    tab: Tab,
    modal: Modal,
    upload: Option<PickedFile>,
    title: String,
    description: String,
    community: Option<Uuid>,
    share_channel: Option<Uuid>,
    share_caption: String,
    report_reason: usize,
    report_details: String,
}

/// Fixed-width, right-aligned table cell (`allocate_ui` alone shrinks to its content).
fn cell<R>(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui) -> R) {
    ui.allocate_ui_with_layout(egui::vec2(width, 22.0), Layout::right_to_left(Align::Center), |ui| {
        ui.set_min_size(egui::vec2(width, 22.0));
        add(ui);
    });
}

/// Short type label for the file row.
pub fn type_label(content_type: &str, filename: &str) -> &'static str {
    let ct = content_type.to_ascii_lowercase();
    let ext = filename.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    if ct == "application/pdf" || ext == "pdf" {
        "PDF"
    } else if ct.starts_with("image/") {
        "Image"
    } else if ct.starts_with("audio/") {
        "Audio"
    } else if ct.starts_with("video/") {
        "Video"
    } else if ct.contains("zip") || matches!(ext.as_str(), "zip" | "tar" | "gz" | "7z" | "rar") {
        "Archive"
    } else if ct.starts_with("text/") || matches!(ext.as_str(), "txt" | "md" | "csv" | "json") {
        "Text"
    } else {
        "File"
    }
}

/// `1999, "usd"` -> `"$19.99"`. Unknown currencies fall back to the ISO code.
pub fn money(cents: i64, currency: &str) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let code = currency.to_ascii_uppercase();
    let digits = match code.as_str() {
        "BIF" | "CLP" | "DJF" | "GNF" | "ISK" | "JPY" | "KMF" | "KRW" | "PYG" | "RWF" | "UGX" | "VND" | "VUV" | "XAF" | "XOF" | "XPF" => 0,
        "BHD" | "IQD" | "JOD" | "KWD" | "LYD" | "OMR" | "TND" => 3,
        "CLF" | "UYW" => 4,
        _ => 2,
    };
    let divisor = 10_u64.pow(digits);
    let abs = cents.unsigned_abs();
    let whole = (abs / divisor).to_string();
    let grouped = whole.chars().enumerate().fold(String::new(), |mut out, (i, c)| {
        if i > 0 && (whole.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
        out
    });
    let amount = if digits == 0 { grouped } else { format!("{grouped}.{:0width$}", abs % divisor, width = digits as usize) };
    let symbol = match code.as_str() {
        "USD" => "$",
        "EUR" => "€",
        "GBP" => "£",
        "JPY" | "CNY" => "¥",
        "KRW" => "₩",
        "INR" => "₹",
        "" => "",
        _ => return format!("{sign}{code} {amount}"),
    };
    format!("{sign}{symbol}{amount}")
}

impl VaultView {
    pub fn new() -> Self {
        Self {
            tab: Tab::Files,
            modal: Modal::None,
            upload: None,
            title: String::new(),
            description: String::new(),
            community: None,
            share_channel: None,
            share_caption: String::new(),
            report_reason: 0,
            report_details: String::new(),
        }
    }

    pub fn accept_files(&mut self, files: Vec<PickedFile>) {
        if let Some(f) = files.into_iter().next() {
            self.title = f.name.rsplit_once('.').map(|(n, _)| n.to_string()).unwrap_or_else(|| f.name.clone());
            self.upload = Some(f);
            self.description.clear();
            self.community = None;
            self.modal = Modal::Upload;
        }
    }

    pub fn sidebar(&mut self, ui: &mut Ui, _cx: &mut Cx) {
        ui.label(theme::section_label("Library"));
        for (tab, label, icon) in [
            (Tab::Files, "Files", Icon::File),
            (Tab::MyFiles, "My Files", Icon::File),
            (Tab::Purchases, "Purchases", Icon::Download),
            (Tab::Sales, "Sales", Icon::Vault),
        ] {
            if widgets::sidebar_row(ui, label, icon, self.tab == tab, 0).clicked() {
                self.tab = tab;
            }
        }
    }

    pub fn show(&mut self, ui: &mut Ui, cx: &mut Cx) {
        let state = cx.state;
        if self.tab == Tab::MyFiles && state.my_files.is_idle() {
            cx.act(Action::LoadMyFiles);
        }
        let commerce = state.capabilities().vault_commerce;

        ui.add_space(8.0);
        widgets::pane_header(ui, "Vault", |ui| {
            if widgets::primary_button(ui, "Upload to Vault").clicked() {
                cx.act(Action::PickFiles { target: PickTarget::Vault, multiple: false });
            }
        });
        if cx.compact {
            ui.horizontal(|ui| {
                for (t, l) in [(Tab::Files, "Files"), (Tab::MyFiles, "My Files"), (Tab::Purchases, "Purchases"), (Tab::Sales, "Sales")] {
                    if widgets::chip(ui, l, self.tab == t).clicked() {
                        self.tab = t;
                    }
                }
            });
        }
        widgets::separator(ui);
        ui.add_space(12.0);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.tab {
            Tab::Files | Tab::MyFiles => self.files_tab(ui, cx, state, commerce),
            Tab::Sales => self.sales_tab(ui, cx, state, commerce),
            Tab::Purchases => self.purchases_tab(ui, cx, state, commerce),
        });
        self.show_modal(ui.ctx(), cx, commerce);
    }

    fn files_tab(&mut self, ui: &mut Ui, cx: &mut Cx, state: &AppState, commerce: bool) {
        match if self.tab == Tab::MyFiles { &state.my_files } else { &state.vault_files } {
            Load::Idle | Load::Loading => widgets::loading(ui, "Loading your files"),
            Load::Failed(m) => {
                if widgets::failed(ui, m) {
                    cx.act(if self.tab == Tab::MyFiles { Action::LoadMyFiles } else { Action::LoadVault { commerce } });
                }
            }
            Load::Ready(list) if list.is_empty() => {
                widgets::empty_state(
                    ui,
                    if self.tab == Tab::MyFiles { "No uploads yet" } else { "No files yet" },
                    "",
                    None,
                );
            }
            Load::Ready(list) => {
                ui.horizontal(|ui| {
                    ui.add_space(46.0);
                    ui.label(theme::section_label("Name"));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_space(82.0); // download + more buttons, plus the row's inner margin
                        cell(ui, 70.0, |ui| ui.label(theme::section_label("Downloads")));
                        cell(ui, 90.0, |ui| ui.label(theme::section_label("Size")));
                        cell(ui, 80.0, |ui| ui.label(theme::section_label("Type")));
                    });
                });
                for f in list {
                    self.file_row(ui, cx, state, f);
                }
            }
        }
    }

    fn file_row(&mut self, ui: &mut Ui, cx: &mut Cx, state: &AppState, f: &VaultFileItem) {
        let mine = Some(f.owner_id) == state.my_id();
        widgets::list_row(ui, false, |ui| {
            ui.horizontal(|ui| {
                icons::icon(ui, Icon::File, 22.0, theme::TEXT_MUTED);
                ui.vertical(|ui| {
                    ui.label(theme::row_title(&f.title));
                    let place = match (&f.community_name, &f.channel_name) {
                        (Some(c), Some(ch)) => format!("{c} · #{ch}"),
                        (Some(c), None) => c.clone(),
                        _ => {
                            if mine {
                                "Only you".to_string()
                            } else {
                                format!("From {}", f.owner_username)
                            }
                        }
                    };
                    ui.label(theme::faint(place));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let more = widgets::icon_button(ui, Icon::More, "More");
                    widgets::popup_menu(ui, &more, |ui| {
                        ui.set_min_width(170.0);
                        if f.can_share && state.capabilities().vault_share && ui.button("Share to Channel…").clicked() {
                            self.share_channel = None;
                            self.share_caption.clear();
                            self.modal = Modal::Share { file: f.id, name: f.title.clone() };
                            for c in state.communities.data().into_iter().flatten().filter(|c| c.joined) {
                                if !state.channels.contains_key(&c.id) {
                                    cx.act(Action::LoadChannels(c.id));
                                }
                            }
                        }
                        if !mine && state.capabilities().file_reports && ui.button("Report…").clicked() {
                            self.report_reason = 0;
                            self.report_details.clear();
                            self.modal = Modal::Report { file: f.id, name: f.title.clone() };
                        }
                        if mine && ui.add(egui::Button::new(RichText::new("Delete…").color(theme::DANGER))).clicked() {
                            self.modal = Modal::Delete { file: f.id, name: f.title.clone() };
                        }
                    });
                    if f.can_download {
                        if widgets::icon_button(ui, Icon::Download, "Download").clicked() {
                            cx.act(Action::DownloadVault { id: f.id, name: f.filename.clone() });
                        }
                    } else {
                        ui.allocate_space(egui::vec2(32.0, 32.0));
                    }
                    cell(ui, 70.0, |ui| ui.label(theme::tabular(f.download_count.to_string())));
                    cell(ui, 90.0, |ui| ui.label(theme::tabular(format::human_size(f.size_bytes))));
                    cell(ui, 80.0, |ui| ui.label(theme::muted(type_label(&f.content_type, &f.filename))));
                });
            });
        });
    }

    fn sales_tab(&mut self, ui: &mut Ui, cx: &mut Cx, state: &AppState, commerce: bool) {
        if !commerce {
            widgets::empty_state(ui, "Sales aren't enabled", "This server hasn't set up payments, so files can't be sold here.", None);
            return;
        }
        match &state.sales {
            Load::Idle | Load::Loading => widgets::loading(ui, "Loading sales"),
            Load::Failed(m) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadVault { commerce });
                }
            }
            Load::Ready(list) if list.is_empty() => {
                widgets::empty_state(ui, "No sales yet", "When someone buys one of your files it appears here.", None);
            }
            Load::Ready(list) => {
                for s in list {
                    widgets::list_row(ui, false, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(theme::row_title(&s.file_title));
                                ui.label(theme::faint(format!("Bought by {} · {}", s.buyer_username, s.status)));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(RichText::new(money(s.amount_cents, &s.currency)).font(theme::tabular_font(14.0)));
                                ui.label(theme::tabular(format::relative(s.created_at, cx.now)));
                            });
                        });
                    });
                }
            }
        }
    }

    fn purchases_tab(&mut self, ui: &mut Ui, cx: &mut Cx, state: &AppState, commerce: bool) {
        if !commerce {
            widgets::empty_state(ui, "Purchases aren't enabled", "This server hasn't set up payments.", None);
            return;
        }
        match &state.purchases {
            Load::Idle | Load::Loading => widgets::loading(ui, "Loading purchases"),
            Load::Failed(m) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadVault { commerce });
                }
            }
            Load::Ready(list) if list.is_empty() => {
                widgets::empty_state(ui, "No purchases yet", "Files you buy are kept here for you to download.", None);
            }
            Load::Ready(list) => {
                for p in list {
                    widgets::list_row(ui, false, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(theme::row_title(&p.file_title));
                                ui.label(theme::faint(format!("From {} · {}", p.seller_username, p.status)));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if p.can_download && widgets::icon_button(ui, Icon::Download, "Download").clicked() {
                                    cx.act(Action::DownloadVault { id: p.file_id, name: p.file_title.clone() });
                                }
                                ui.label(RichText::new(money(p.amount_cents, &p.currency)).font(theme::tabular_font(14.0)));
                            });
                        });
                    });
                }
            }
        }
    }

    fn show_modal(&mut self, ctx: &egui::Context, cx: &mut Cx, commerce: bool) {
        let state = cx.state;
        let mut done = false;
        let dismissed = match self.modal.clone() {
            Modal::None => return,
            Modal::Upload => widgets::dialog(ctx, "vault_upload", "Upload to Vault", 460.0, |ui| {
                let Some(file) = self.upload.clone() else {
                    done = true;
                    return;
                };
                ui.horizontal(|ui| {
                    icons::icon(ui, Icon::File, 20.0, theme::TEXT_MUTED);
                    ui.label(&file.name);
                    ui.label(theme::tabular(format::human_size(file.size as i64)));
                });
                widgets::field(ui, "Title", |ui| widgets::text_input(ui, &mut self.title, "Title"));
                widgets::field(ui, "Description (optional)", |ui| {
                    widgets::multiline_input(ui, &mut self.description, "What is this file?", 3)
                });
                ui.label(theme::muted("Where does it live?").size(12.5));
                ui.horizontal_wrapped(|ui| {
                    if widgets::chip(ui, "Just me", self.community.is_none()).clicked() {
                        self.community = None;
                    }
                    for c in state.communities.data().into_iter().flatten().filter(|c| c.joined) {
                        if widgets::chip(ui, &c.name, self.community == Some(c.id)).clicked() {
                            self.community = Some(c.id);
                        }
                    }
                });
                ui.add_space(8.0);
                if widgets::primary_wide(ui, "Upload to Vault", !self.title.trim().is_empty()).clicked() {
                    cx.act(Action::UploadVault {
                        file,
                        title: self.title.trim().to_string(),
                        description: Some(self.description.trim().to_string()).filter(|d| !d.is_empty()),
                        community: self.community,
                        channel: None,
                        commerce,
                    });
                    done = true;
                }
            }),
            Modal::Share { file, name } => widgets::dialog(ctx, "vault_share", &format!("Share {name}"), 460.0, |ui| {
                egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                    let mut any = false;
                    for c in state.communities.data().into_iter().flatten().filter(|c| c.joined) {
                        let Some(Load::Ready(channels)) = state.channels.get(&c.id) else {
                            continue;
                        };
                        for ch in channels.iter().filter(|ch| !super::communities::is_voice(&ch.kind)) {
                            any = true;
                            let selected = self.share_channel == Some(ch.id);
                            if widgets::list_row(ui, selected, |ui| {
                                ui.horizontal(|ui| {
                                    icons::icon(ui, super::communities::channel_icon(&ch.kind), 15.0, theme::TEXT_MUTED);
                                    ui.label(format!("{} · {}", c.name, ch.name));
                                });
                            })
                            .clicked()
                            {
                                self.share_channel = Some(ch.id);
                            }
                        }
                    }
                    if !any {
                        ui.label(theme::muted("Join a community with a text channel to share files there."));
                    }
                });
                widgets::field(ui, "Caption (optional)", |ui| widgets::text_input(ui, &mut self.share_caption, "Say something about it"));
                ui.add_space(6.0);
                if widgets::primary_wide(ui, "Share", self.share_channel.is_some()).clicked() {
                    if let Some(channel) = self.share_channel {
                        cx.act(Action::ShareVault { id: file, channel, caption: Some(self.share_caption.clone()) });
                        done = true;
                    }
                }
            }),
            Modal::Report { file, name } => widgets::dialog(ctx, "vault_report", &format!("Report {name}"), 440.0, |ui| {
                ui.label(theme::muted("Tell the moderators what's wrong. Reports are reviewed by people, not shown to the uploader."));
                ui.horizontal_wrapped(|ui| {
                    for (i, r) in REPORT_REASONS.iter().enumerate() {
                        if widgets::chip(ui, r, self.report_reason == i).clicked() {
                            self.report_reason = i;
                        }
                    }
                });
                widgets::field(ui, "Details (optional)", |ui| {
                    widgets::multiline_input(ui, &mut self.report_details, "What should we know?", 3)
                });
                ui.add_space(6.0);
                if widgets::primary_wide(ui, "Send Report", true).clicked() {
                    cx.act(Action::ReportFile {
                        id: file,
                        reason: REPORT_REASONS[self.report_reason].to_string(),
                        details: Some(self.report_details.clone()),
                    });
                    done = true;
                }
            }),
            Modal::Delete { file, name } => widgets::dialog(ctx, "vault_delete", &format!("Delete {name}?"), 420.0, |ui| {
                ui.label(theme::muted("The file is removed for everyone, including from channels it was shared to. This can't be undone."));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if widgets::danger_button(ui, "Delete File").clicked() {
                        cx.act(Action::DeleteVault { id: file, commerce });
                        done = true;
                    }
                    if widgets::secondary_button(ui, "Keep It").clicked() {
                        done = true;
                    }
                });
            }),
        };
        if dismissed || done {
            self.modal = Modal::None;
        }
    }
}

impl Default for VaultView {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_labels() {
        assert_eq!(type_label("application/pdf", "a.bin"), "PDF");
        assert_eq!(type_label("image/png", "a.png"), "Image");
        assert_eq!(type_label("application/octet-stream", "notes.md"), "Text");
        assert_eq!(type_label("application/x-zip-compressed", "x"), "Archive");
        assert_eq!(type_label("application/octet-stream", "blob"), "File");
    }

    #[test]
    fn money_formatting() {
        assert_eq!(money(1999, "usd"), "$19.99");
        assert_eq!(money(5, "USD"), "$0.05");
        assert_eq!(money(-250, "usd"), "-$2.50");
        assert_eq!(money(1000, "jpy"), "¥1,000");
        assert_eq!(money(1000, "eur"), "€10.00");
        assert_eq!(money(1234, "kwd"), "KWD 1.234");
        assert_eq!(money(12345, "clf"), "CLF 1.2345");
    }

    #[test]
    fn accepting_a_file_opens_the_upload_dialog_with_a_title() {
        let mut v = VaultView::new();
        v.accept_files(vec![PickedFile { path: "/tmp/Report Q3.pdf".into(), name: "Report Q3.pdf".into(), size: 10 }]);
        assert_eq!(v.title, "Report Q3");
        assert_eq!(v.modal, Modal::Upload);
    }
}
