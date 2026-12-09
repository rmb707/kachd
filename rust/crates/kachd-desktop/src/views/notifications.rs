//! Notification inbox: All / Mentions, grouped by day.

use chrono::NaiveDate;
use eframe::egui::{self, Align, Layout, Ui};
use kachd_protocol::notifications::NotificationItem;

use crate::{actions::Action, format, state::Load, theme, views::Cx, widgets};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Filter {
    #[default]
    All,
    Mentions,
    Unread,
}

#[derive(Default)]
pub struct NotificationsView {
    filter: Filter,
}

pub fn matches_filter(n: &NotificationItem, f: Filter) -> bool {
    match f {
        Filter::All => true,
        Filter::Unread => !n.read,
        Filter::Mentions => matches!(n.kind.as_str(), "mention" | "reply"),
    }
}

/// Groups (already newest-first) notifications by local day, preserving order.
pub fn group_by_day<'a>(items: &[&'a NotificationItem]) -> Vec<(NaiveDate, Vec<&'a NotificationItem>)> {
    let mut groups: Vec<(NaiveDate, Vec<&NotificationItem>)> = Vec::new();
    for n in items {
        let day = format::local_date(n.created_at);
        match groups.last_mut() {
            Some((d, list)) if *d == day => list.push(n),
            _ => groups.push((day, vec![n])),
        }
    }
    groups
}

pub fn kind_label(kind: &str) -> &'static str {
    match kind {
        "mention" => "Mention",
        "reply" => "Reply",
        "dm" => "Message",
        "invite" => "Invite",
        "friend_request" => "Friend request",
        "call" => "Call",
        "moderation" => "Moderation",
        _ => "Update",
    }
}

impl NotificationsView {
    pub fn sidebar(&mut self, ui: &mut Ui) {
        ui.label(theme::section_label("Inbox"));
        for (filter, label, icon) in [
            (Filter::All, "All", crate::icons::Icon::Bell),
            (Filter::Mentions, "Mentions", crate::icons::Icon::Chat),
            (Filter::Unread, "Unread", crate::icons::Icon::Bell),
        ] {
            if widgets::sidebar_row(ui, label, icon, self.filter == filter, 0).clicked() {
                self.filter = filter;
            }
        }
    }

    pub fn show(&mut self, ui: &mut Ui, cx: &mut Cx) {
        ui.add_space(8.0);
        widgets::pane_header(ui, "Alerts", |ui| {
            let any_unread = cx.state.unread_notifications > 0;
            if ui.add_enabled(any_unread, egui::Button::new("Mark All Read").corner_radius(theme::radius(theme::R_CONTROL))).clicked() {
                cx.act(Action::MarkAllNotificationsRead);
                // Optimistic: the reducer helper is applied by the shell on this action.
            }
        });
        if cx.compact {
            ui.horizontal(|ui| {
                for (filter, label) in [(Filter::All, "All"), (Filter::Mentions, "Mentions"), (Filter::Unread, "Unread")] {
                    if widgets::chip(ui, label, self.filter == filter).clicked() { self.filter = filter; }
                }
            });
        }
        widgets::separator(ui);
        ui.add_space(12.0);
        match &cx.state.notifications {
            Load::Idle | Load::Loading => widgets::loading(ui, "Loading notifications"),
            Load::Failed(m) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadNotifications);
                }
            }
            Load::Ready(list) => {
                let shown: Vec<&NotificationItem> = list.iter().filter(|n| matches_filter(n, self.filter)).collect();
                if shown.is_empty() {
                    let (title, body) = match self.filter {
                        Filter::Unread => ("You're caught up", ""),
                        Filter::All => ("You're caught up", "New mentions, replies, invites and calls will appear here."),
                        Filter::Mentions => ("No mentions", "When someone mentions you or replies to you, it appears here."),
                    };
                    widgets::empty_state(ui, title, body, None);
                    return;
                }
                let today = format::local_date(cx.now);
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    for (day, group) in group_by_day(&shown) {
                        ui.add_space(8.0);
                        ui.label(theme::section_label(format::day_label(day, today)));
                        for n in group {
                            let resp = widgets::list_row(ui, false, |ui| {
                                ui.horizontal_top(|ui| {
                                    // Unread marker: accent dot (not teal; teal is presence only).
                                    let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 22.0), egui::Sense::hover());
                                    if !n.read {
                                        ui.painter().circle_filled(r.center(), 4.0, theme::ACCENT);
                                    }
                                    ui.vertical(|ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(theme::row_title(&n.title).color(if n.read {
                                                theme::TEXT_MUTED
                                            } else {
                                                theme::TEXT
                                            }));
                                            ui.label(theme::faint(kind_label(&n.kind)));
                                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                ui.label(theme::tabular(format::relative(n.created_at, cx.now)));
                                            });
                                        });
                                        ui.add(egui::Label::new(theme::muted(&n.body)).wrap());
                                    });
                                });
                            });
                            widgets::separator(ui);
                            if resp.clicked() {
                                if !n.read {
                                    cx.act(Action::MarkNotificationRead(n.id));
                                }
                                if n.kind == "friend_request" {
                                    cx.act(Action::OpenRequests);
                                    continue;
                                }
                                match (n.community_id, n.channel_id, n.conversation_id) {
                                    (Some(community), Some(channel), _) => cx.act(Action::OpenChannel { community, channel }),
                                    (_, _, Some(conv)) => cx.act(Action::OpenConversation(conv)),
                                    _ => {}
                                }
                            }
                        }
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use uuid::Uuid;

    fn n(kind: &str, ago_hours: i64) -> NotificationItem {
        NotificationItem {
            id: Uuid::new_v4(),
            kind: kind.into(),
            title: "t".into(),
            body: "b".into(),
            community_id: None,
            channel_id: None,
            conversation_id: None,
            message_id: None,
            read: false,
            created_at: Utc::now() - Duration::hours(ago_hours),
        }
    }

    #[test]
    fn mentions_filter_includes_replies_only() {
        assert!(matches_filter(&n("mention", 0), Filter::Mentions));
        assert!(matches_filter(&n("reply", 0), Filter::Mentions));
        assert!(!matches_filter(&n("dm", 0), Filter::Mentions));
        assert!(matches_filter(&n("dm", 0), Filter::All));
    }

    #[test]
    fn grouping_preserves_order_and_splits_days() {
        let items = [n("mention", 0), n("dm", 1), n("invite", 80), n("call", 81)];
        let refs: Vec<&NotificationItem> = items.iter().collect();
        let groups = group_by_day(&refs);
        assert!(groups.len() >= 2);
        assert_eq!(groups.iter().map(|(_, g)| g.len()).sum::<usize>(), 4);
        let days: Vec<_> = groups.iter().map(|(d, _)| *d).collect();
        let mut sorted = days.clone();
        sorted.sort_by(|a, b| b.cmp(a));
        assert_eq!(days, sorted, "newest day first");
    }
}
