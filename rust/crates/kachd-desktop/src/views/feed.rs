//! Message rendering shared by community channels, threads and DMs.

use chrono::{DateTime, Utc};
use eframe::egui::{self, text::LayoutJob, Align, Color32, FontId, Frame, Layout, Margin, Rect, RichText, Sense, Stroke, TextFormat, Ui};
use kachd_protocol::messaging::{AttachmentRef, PollInfo, ReactionSummary};
use uuid::Uuid;

use crate::{
    emoji::QUICK_REACTIONS,
    format,
    icons::Icon,
    theme::{self, radius},
    widgets,
};

/// Render-ready message, built from either a channel or a DM message.
pub struct Bubble<'a> {
    pub id: Uuid,
    pub author_name: &'a str,
    pub author_status: Option<&'a str>,
    pub content: &'a str,
    /// Ciphertext this device cannot open.
    pub locked: bool,
    pub created_at: DateTime<Utc>,
    pub edited: bool,
    pub deleted: bool,
    pub pinned: bool,
    pub mine: bool,
    pub reply: Option<(String, String)>,
    pub attachments: &'a [AttachmentRef],
    pub reactions: &'a [ReactionSummary],
    pub poll: Option<&'a PollInfo>,
}

#[derive(Default, Clone, Copy)]
pub struct BubbleOpts {
    pub can_react: bool,
    pub can_reply: bool,
    pub can_thread: bool,
    pub can_pin: bool,
    pub can_edit: bool,
    pub can_delete: bool,
}

#[derive(Debug, Clone)]
pub enum BubbleEvent {
    Reply(Uuid),
    React { id: Uuid, emoji: String, on: bool },
    Edit(Uuid),
    Delete(Uuid),
    Pin(Uuid, bool),
    Thread(Uuid),
    Download { url: String, name: String },
    Vote { poll: Uuid, options: Vec<Uuid> },
    Copy(String),
    OpenUrl(String),
}

/// Date divider: hairlines either side of a centred pill (`Today`, `Yesterday`, `Dec 6`).
pub fn day_separator(ui: &mut Ui, label: &str) {
    ui.add_space(10.0);
    let galley = ui.painter().layout_no_wrap(label.to_string(), theme::tabular_font(12.0), theme::TEXT_MUTED);
    let pill_w = galley.size().x + 26.0;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 26.0), Sense::hover());
    let pill = Rect::from_center_size(rect.center(), egui::vec2(pill_w, 26.0));
    let line = theme::BORDER.gamma_multiply(0.4);
    let y = rect.center().y;
    let gap = 12.0;
    if pill.min.x - gap > rect.min.x {
        ui.painter().hline(rect.min.x..=pill.min.x - gap, y, Stroke::new(1.0_f32, line));
    }
    if pill.max.x + gap < rect.max.x {
        ui.painter().hline(pill.max.x + gap..=rect.max.x, y, Stroke::new(1.0_f32, line));
    }
    ui.painter().rect_filled(pill, radius(theme::R_PILL), theme::SURFACE);
    ui.painter().rect_stroke(
        pill,
        radius(theme::R_PILL),
        Stroke::new(1.0_f32, theme::BORDER.gamma_multiply(0.6)),
        egui::StrokeKind::Inside,
    );
    ui.painter().galley(pill.center() - galley.size() / 2.0, galley, theme::TEXT_MUTED);
    ui.add_space(4.0);
}

pub fn is_url(token: &str) -> bool {
    (token.starts_with("https://") || token.starts_with("http://")) && token.len() > 8 && !token.contains('"')
}

/// Message text with clickable http(s) links. No Markdown; plain and honest.
fn body_text(ui: &mut Ui, content: &str, events: &mut Vec<BubbleEvent>) {
    for line in content.split('\n') {
        if !line.contains("http") {
            ui.add(egui::Label::new(RichText::new(line).color(theme::TEXT)).wrap());
            continue;
        }
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            for token in line.split(' ') {
                if is_url(token) {
                    let r = ui.add(egui::Label::new(RichText::new(token).color(theme::ACCENT).underline()).sense(Sense::click()));
                    if r.clicked() {
                        events.push(BubbleEvent::OpenUrl(token.to_string()));
                    }
                    r.on_hover_cursor(egui::CursorIcon::PointingHand);
                } else {
                    ui.label(RichText::new(token).color(theme::TEXT));
                }
            }
        });
    }
}

/// Inline poll: elevated card, one tappable row per option with a proportional bar.
pub fn poll_card(ui: &mut Ui, poll: &PollInfo) -> Option<Vec<Uuid>> {
    let mut vote = None;
    widgets::monolith_card(ui, |ui| {
        ui.set_width(ui.available_width().min(460.0));
        ui.horizontal(|ui| {
            crate::icons::icon(ui, Icon::Poll, 16.0, theme::TEXT_MUTED);
            ui.label(theme::subheading(&poll.question));
        });
        ui.add_space(4.0);
        let total = poll.total_votes.max(poll.options.iter().map(|o| o.votes).sum::<i64>());
        for opt in &poll.options {
            let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 38.0), Sense::click());
            let pct = if total > 0 { opt.votes as f32 / total as f32 } else { 0.0 };
            let hover = resp.hovered() && !poll.closed;
            ui.painter().rect_filled(rect, radius(theme::R_CONTROL), if hover { theme::HOVER } else { theme::INPUT });
            if pct > 0.0 {
                let bar = Rect::from_min_size(rect.min, egui::vec2((rect.width() * pct).max(2.0), rect.height()));
                ui.painter().rect_filled(bar, radius(theme::R_ROW), theme::PRIMARY_TINT);
                let progress = Rect::from_min_size(rect.left_bottom() - egui::vec2(0.0, 2.0), egui::vec2(bar.width(), 2.0));
                ui.painter().rect_filled(progress, radius(theme::R_KEYCAP), theme::PRIMARY);
            }
            if opt.voted_by_me {
                ui.painter().rect_stroke(rect, radius(theme::R_CONTROL), Stroke::new(1.0_f32, theme::ACCENT), egui::StrokeKind::Inside);
            }
            ui.painter().text(
                rect.left_center() + egui::vec2(12.0, 0.0),
                egui::Align2::LEFT_CENTER,
                &opt.label,
                egui::FontId::proportional(14.0),
                theme::TEXT,
            );
            ui.painter().text(
                rect.right_center() - egui::vec2(12.0, 0.0),
                egui::Align2::RIGHT_CENTER,
                format!("{} · {:.0}%", opt.votes, pct * 100.0),
                theme::tabular_font(12.5),
                theme::TEXT_MUTED,
            );
            if resp.clicked() && !poll.closed {
                let mut chosen: Vec<Uuid> =
                    if poll.allow_multiple { poll.options.iter().filter(|o| o.voted_by_me).map(|o| o.id).collect() } else { vec![] };
                if let Some(pos) = chosen.iter().position(|id| *id == opt.id) {
                    chosen.remove(pos);
                } else {
                    chosen.push(opt.id);
                }
                vote = Some(chosen);
            }
            resp.on_hover_cursor(if poll.closed { egui::CursorIcon::Default } else { egui::CursorIcon::PointingHand });
        }
        ui.label(theme::tabular(format!(
            "{} {}{}",
            total,
            if total == 1 { "vote" } else { "votes" },
            if poll.closed {
                " · closed"
            } else if poll.allow_multiple {
                " · choose any"
            } else {
                ""
            }
        )));
    });
    vote
}

/// Emoji + tabular count as one text run (so the count's digits line up across pills).
fn reaction_label(emoji: &str, count: i64, mine: bool) -> LayoutJob {
    let mut job = LayoutJob::default();
    job.append(emoji, 0.0, TextFormat { font_id: FontId::proportional(14.0), color: theme::TEXT, ..Default::default() });
    let tint = if mine { theme::ACCENT } else { theme::TEXT_MUTED };
    job.append(&count.to_string(), 6.0, TextFormat { font_id: theme::tabular_font(12.5), color: tint, ..Default::default() });
    job
}

fn reaction_row(ui: &mut Ui, id: Uuid, reactions: &[ReactionSummary], events: &mut Vec<BubbleEvent>, can_react: bool) {
    if reactions.is_empty() {
        return;
    }
    ui.add_space(2.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
        for r in reactions {
            let (fill, stroke) = if r.reacted_by_me {
                (theme::ACCENT.gamma_multiply(0.12), Stroke::new(1.0_f32, theme::ACCENT.gamma_multiply(0.6)))
            } else {
                (theme::SURFACE, Stroke::new(1.0_f32, theme::BORDER.gamma_multiply(0.5)))
            };
            let resp = ui.add_enabled(
                can_react,
                egui::Button::new(reaction_label(&r.emoji, r.count, r.reacted_by_me))
                    .fill(fill)
                    .stroke(stroke)
                    .corner_radius(radius(theme::R_ROW))
                    .min_size(egui::vec2(0.0, 26.0)),
            );
            if resp.clicked() {
                events.push(BubbleEvent::React { id, emoji: r.emoji.clone(), on: !r.reacted_by_me });
            }
        }
    });
}

/// Draws one message. `grouped` hides the avatar/name for consecutive messages.
pub fn draw(ui: &mut Ui, b: &Bubble, opts: BubbleOpts, grouped: bool) -> Vec<BubbleEvent> {
    let mut events = Vec::new();
    let row_id = ui.id().with(("msg", b.id));
    let prev: Option<Rect> = ui.data(|d| d.get_temp(row_id));
    let hovered = prev.is_some_and(|r| ui.rect_contains_pointer(r));
    let fill = if hovered { theme::SURFACE } else { Color32::TRANSPARENT };

    let out = Frame::new().fill(fill).corner_radius(radius(theme::R_CONTROL)).inner_margin(Margin::symmetric(10, 4)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_top(|ui| {
            if grouped {
                ui.add_space(40.0);
            } else {
                widgets::avatar_on(ui, b.author_name, 34.0, b.author_status, if hovered { theme::SURFACE } else { theme::CANVAS });
            }
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.set_max_width(ui.available_width().min(576.0));
                if !grouped {
                    ui.horizontal(|ui| {
                        ui.set_min_height(28.0);
                        let name_color = theme::INK;
                        ui.label(theme::row_title(b.author_name).color(name_color));
                        ui.label(theme::tabular(format::clock(b.created_at)));
                        if b.pinned {
                            widgets::label_pill(ui, "Pinned", Some(Icon::Pin));
                        }
                        if hovered && !b.deleted {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                actions_menu(ui, b, opts, &mut events);
                            });
                        }
                    });
                } else if hovered && !b.deleted {
                    ui.horizontal(|ui| {
                        ui.set_min_height(28.0);
                        ui.label(theme::tabular(format::clock(b.created_at)));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            actions_menu(ui, b, opts, &mut events);
                        });
                    });
                }
                if let Some((who, text)) = &b.reply {
                    reply_quote(ui, who, text);
                }
                if b.deleted {
                    ui.label(RichText::new("Message deleted").italics().color(theme::TEXT_FAINT));
                } else if b.locked {
                    widgets::label_pill(ui, "Encrypted message", Some(Icon::Lock));
                } else if !b.content.is_empty() {
                    body_text(ui, b.content, &mut events);
                    if b.edited {
                        ui.label(theme::faint("edited"));
                    }
                }
                for a in b.attachments {
                    widgets::surface(ui, |ui| {
                        ui.set_width(ui.available_width().min(380.0));
                        ui.horizontal(|ui| {
                            crate::icons::icon(ui, Icon::File, 18.0, theme::TEXT_MUTED);
                            ui.vertical(|ui| {
                                ui.label(RichText::new(&a.filename).color(theme::TEXT));
                                ui.label(theme::tabular(format::human_size(a.size_bytes)));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if widgets::icon_button(ui, Icon::Download, "Download").clicked() {
                                    events.push(BubbleEvent::Download { url: a.download_url.clone(), name: a.filename.clone() });
                                }
                            });
                        });
                    });
                }
                if let Some(p) = b.poll {
                    if let Some(options) = poll_card(ui, p) {
                        events.push(BubbleEvent::Vote { poll: p.id, options });
                    }
                }
                reaction_row(ui, b.id, b.reactions, &mut events, opts.can_react);
            });
        });
    });
    ui.data_mut(|d| d.insert_temp(row_id, out.response.rect));
    events
}

/// Quoted parent message: a 3 px accent bar, the author, a one-line excerpt.
fn reply_quote(ui: &mut Ui, who: &str, text: &str) {
    let quote = Frame::new().inner_margin(Margin { left: 12, right: 0, top: 1, bottom: 1 }).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        ui.label(RichText::new(who).font(theme::display_font(12.5)).color(theme::TEXT_MUTED));
        let excerpt: String = text.chars().take(100).collect();
        ui.add(egui::Label::new(theme::faint(excerpt)).truncate());
    });
    let r = quote.response.rect;
    let bar = Rect::from_min_size(r.left_top(), egui::vec2(3.0, r.height()));
    ui.painter().rect_filled(bar, radius(theme::R_PILL), theme::ACCENT);
    ui.add_space(2.0);
}

fn actions_menu(ui: &mut Ui, b: &Bubble, opts: BubbleOpts, events: &mut Vec<BubbleEvent>) {
    let more = widgets::icon_button(ui, Icon::More, "More");
    widgets::popup_menu(ui, &more, |ui| {
        ui.set_min_width(170.0);
        if opts.can_reply && ui.button("Reply").clicked() {
            events.push(BubbleEvent::Reply(b.id));
        }
        if !b.content.is_empty() && !b.locked && ui.button("Copy Text").clicked() {
            events.push(BubbleEvent::Copy(b.content.to_string()));
        }
        if opts.can_thread && ui.button("Start Thread").clicked() {
            events.push(BubbleEvent::Thread(b.id));
        }
        if opts.can_pin && ui.button(if b.pinned { "Unpin Message" } else { "Pin Message" }).clicked() {
            events.push(BubbleEvent::Pin(b.id, !b.pinned));
        }
        if opts.can_edit && b.mine && ui.button("Edit Message").clicked() {
            events.push(BubbleEvent::Edit(b.id));
        }
        if opts.can_delete && ui.add(egui::Button::new(RichText::new("Delete Message").color(theme::DANGER))).clicked() {
            events.push(BubbleEvent::Delete(b.id));
        }
    });
    if opts.can_react {
        let react = widgets::icon_button(ui, Icon::Smile, "Add reaction");
        widgets::popup_menu(ui, &react, |ui| {
            ui.horizontal(|ui| {
                for e in QUICK_REACTIONS {
                    let already = b.reactions.iter().find(|r| r.emoji == e).is_some_and(|r| r.reacted_by_me);
                    if ui.add(egui::Button::new(RichText::new(e).size(18.0)).fill(Color32::TRANSPARENT)).clicked() {
                        events.push(BubbleEvent::React { id: b.id, emoji: e.to_string(), on: !already });
                    }
                }
            });
        });
    }
}

/// True when `next` continues `prev`'s run (same author within five minutes).
pub fn continues(prev_author: Option<Uuid>, prev_at: Option<DateTime<Utc>>, author: Uuid, at: DateTime<Utc>) -> bool {
    match (prev_author, prev_at) {
        (Some(pa), Some(pt)) => {
            pa == author && (at - pt) < chrono::Duration::minutes(5) && format::local_date(at) == format::local_date(pt)
        }
        _ => false,
    }
}

/// One rounded composer bar: leading tools, the text box and a circular send button live
/// inside a single `INPUT` surface with a hairline border.
pub fn composer_frame<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(theme::SURFACE_2)
        .stroke(Stroke::new(1.0_f32, theme::HAIRLINE_STRONG))
        .corner_radius(radius(theme::R_CARD))
        .inner_margin(Margin { left: 6, right: 6, top: 4, bottom: 4 })
        .show(ui, add)
        .inner
}

/// Composer text box. Returns `Some(text)` when the user pressed Enter (without Shift).
/// Standalone (edit and thread replies); inside [`composer_frame`] use [`composer_input_bare`].
pub fn composer_input(ui: &mut Ui, text: &mut String, hint: &str, enabled: bool) -> (egui::Response, Option<String>) {
    input(ui, text, hint, enabled, true)
}

/// Same, without its own frame (the surrounding [`composer_frame`] provides it).
pub fn composer_input_bare(ui: &mut Ui, text: &mut String, hint: &str, enabled: bool) -> (egui::Response, Option<String>) {
    input(ui, text, hint, enabled, false)
}

fn input(ui: &mut Ui, text: &mut String, hint: &str, enabled: bool, framed: bool) -> (egui::Response, Option<String>) {
    let mut sent = None;
    let resp = ui.add_enabled(
        enabled,
        egui::TextEdit::multiline(text)
            .hint_text(hint)
            .desired_rows(1)
            .desired_width(f32::INFINITY)
            .frame(framed)
            .margin(Margin::symmetric(if framed { 12 } else { 6 }, 8))
            .return_key(Some(egui::KeyboardShortcut::new(egui::Modifiers::SHIFT, egui::Key::Enter))),
    );
    if resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter) && !i.modifiers.shift) {
        let t = text.trim().to_string();
        if !t.is_empty() {
            sent = Some(t);
            text.clear();
        }
        resp.request_focus();
    }
    (resp, sent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn url_detection_is_conservative() {
        assert!(is_url("https://kachd.example/x?y=1"));
        assert!(is_url("http://localhost:8080"));
        assert!(!is_url("javascript:alert(1)"));
        assert!(!is_url("http://"));
        assert!(!is_url("ftp://files.example"));
        assert!(!is_url("see https://x.y"));
    }

    #[test]
    fn runs_group_by_author_and_time() {
        let a = Uuid::new_v4();
        let t0 = Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();
        assert!(continues(Some(a), Some(t0), a, t0 + chrono::Duration::minutes(2)));
        assert!(!continues(Some(a), Some(t0), a, t0 + chrono::Duration::minutes(9)));
        assert!(!continues(Some(a), Some(t0), Uuid::new_v4(), t0 + chrono::Duration::minutes(1)));
        assert!(!continues(None, None, a, t0));
    }
}
