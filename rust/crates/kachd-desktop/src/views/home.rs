//! Home: a warm welcome, three quick actions and tappable activity from your communities.

use eframe::egui::{self, vec2, RichText, Ui};

use crate::{
    actions::{Action, Intent},
    format,
    icons::Icon,
    state::Load,
    theme,
    views::Cx,
    widgets,
};

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    #[default]
    All,
    Mentions,
    Unread,
}
#[derive(Default)]
pub struct HomeView {
    pub filter: Filter,
}

/// `"Welcome back, @ada"`. Falls back to a plain greeting without a username.
pub fn greeting(username: &str) -> String {
    let name = username.trim().trim_start_matches('@');
    if name.is_empty() {
        "Welcome back".into()
    } else {
        format!("Welcome back, @{name}")
    }
}

/// The three tonal cards under the hero: (icon, title, one-line description, intent).
pub const QUICK_ACTIONS: [(Icon, &str, &str, Intent); 3] = [
    (Icon::Compass, "Explore Communities", "Find a place for what you're into.", Intent::Discover),
    (Icon::Plus, "Create Community", "Start your own space and invite people.", Intent::CreateCommunity),
    (Icon::Chat, "New DM", "Message a friend one-to-one.", Intent::NewMessage),
];

impl HomeView {
    pub fn show(&mut self, ui: &mut Ui, cx: &mut Cx) {
        let username = cx.state.me().map(|u| u.username.as_str()).unwrap_or_default();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            let width = ui.available_width().min(1120.0);
            let left = (ui.available_width() - width) / 2.0;
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(egui::Rect::from_min_size(ui.cursor().min + vec2(left, 0.0), vec2(width, ui.available_height()))),
                |ui| {
                    ui.set_width(width);
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(greeting(username)).font(theme::display_font(32.0)).extra_letter_spacing(-0.96).color(theme::INK),
                    );
                    ui.horizontal(|ui| {
                        let live = matches!(cx.state.realtime, crate::realtime::RtStatus::Live);
                        widgets::label_pill(
                            ui,
                            &format!("{} · {}", super::auth::host_label(cx.server_url), if live { "Live" } else { "Connecting" }),
                            Some(Icon::Link),
                        );
                    });
                    ui.add_space(12.0);
                    ui.horizontal_wrapped(|ui| {
                        if widgets::primary_button(ui, "New DM").clicked() {
                            cx.act(Action::Intent(Intent::NewMessage));
                        }
                        if widgets::secondary_button(ui, "Create Community").clicked() {
                            cx.act(Action::Intent(Intent::CreateCommunity));
                        }
                        if widgets::secondary_button(ui, "Explore Communities").clicked() {
                            cx.act(Action::Intent(Intent::Discover));
                        }
                        if widgets::ghost_button(ui, "Join by Invite").clicked() {
                            cx.act(Action::Intent(Intent::JoinInvite));
                        }
                    });
                    ui.add_space(20.0);
                    if ui.available_width() >= 680.0 {
                        let gap = 24.0;
                        let col_total = ui.available_width() - gap;
                        let left_w = col_total * 1.6 / 2.6;
                        let right_w = col_total / 2.6;
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = gap;
                            ui.allocate_ui_with_layout(
                                vec2(left_w, 0.0),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.set_width(left_w);
                                    self.activity(ui, cx);
                                },
                            );
                            ui.allocate_ui_with_layout(
                                vec2(right_w, 0.0),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.set_width(right_w);
                                    self.dashboard(ui, cx);
                                },
                            );
                        });
                    } else {
                        self.activity(ui, cx);
                        ui.add_space(16.0);
                        self.dashboard(ui, cx);
                    }
                },
            );
        });
    }

    fn activity(&self, ui: &mut Ui, cx: &mut Cx) {
        widgets::monolith_card(ui, |ui| {
            ui.label(theme::subheading("Recent activity"));
            ui.add_space(12.0);
            widgets::separator(ui);
            match &cx.state.home {
                Load::Idle | Load::Loading => widgets::loading(ui, "Loading activity"),
                Load::Failed(message) => {
                    if widgets::failed(ui, message) {
                        cx.act(Action::LoadHome);
                    }
                }
                Load::Ready(items) if items.is_empty() => {
                    if widgets::empty_state(
                        ui,
                        "No activity yet",
                        "Join a community to see recent conversations.",
                        Some("Explore Communities"),
                    ) {
                        cx.act(Action::Intent(Intent::Discover));
                    }
                }
                Load::Ready(items) => {
                    for item in items.iter().filter(|item| match self.filter {
                        Filter::All => true,
                        Filter::Mentions => cx
                            .state
                            .notifications
                            .data()
                            .is_some_and(|list| list.iter().any(|n| n.kind == "mention" && n.message_id == Some(item.id))),
                        Filter::Unread => cx.state.find_channel(item.channel_id).is_some_and(|ch| ch.unread_count > 0),
                    }) {
                        let row = widgets::list_row(ui, false, |ui| {
                            ui.horizontal_top(|ui| {
                                widgets::avatar(ui, &item.author_name, 32.0, None);
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(&item.author_name).size(14.0).strong().color(theme::INK));
                                    ui.add(egui::Label::new(RichText::new(&item.excerpt).color(theme::INK)).wrap());
                                    ui.add(
                                        egui::Label::new(theme::faint(format!("#{} · {}", item.channel_name, item.community_name)))
                                            .truncate(),
                                    );
                                    ui.label(theme::tabular(format::relative(item.created_at, cx.now)));
                                });
                            });
                        });
                        if row.clicked() {
                            cx.act(Action::OpenChannel { community: item.community_id, channel: item.channel_id });
                        }
                        widgets::separator(ui);
                    }
                }
            }
            ui.add_space(12.0);
            if widgets::ghost_button(ui, "Refresh Activity").clicked() {
                cx.act(Action::LoadHome);
            }
        });
    }

    fn dashboard(&self, ui: &mut Ui, cx: &mut Cx) {
        widgets::monolith_card(ui, |ui| {
            ui.label(theme::subheading("Your communities"));
            ui.add_space(8.0);
            let joined = cx.state.communities.data().map(|list| list.iter().filter(|c| c.joined).collect::<Vec<_>>()).unwrap_or_default();
            if joined.is_empty() {
                ui.label(theme::muted("No communities yet"));
                if widgets::secondary_button(ui, "Explore Communities").clicked() {
                    cx.act(Action::Intent(Intent::Discover));
                }
            }
            for community in joined {
                let row = widgets::list_row(ui, false, |ui| {
                    ui.horizontal(|ui| {
                        widgets::community_squircle(ui, &community.name, false, community.unread_count);
                        ui.vertical(|ui| {
                            ui.add(egui::Label::new(theme::muted(&community.name)).truncate());
                            ui.label(theme::tabular(format::count_noun(community.member_count, "member")));
                        });
                    });
                });
                if row.clicked() {
                    if let Some(channel) = cx
                        .state
                        .channels
                        .get(&community.id)
                        .and_then(Load::data)
                        .and_then(|channels| channels.iter().find(|c| !super::communities::is_voice(&c.kind)))
                    {
                        cx.act(Action::OpenChannel { community: community.id, channel: channel.id });
                    } else {
                        cx.act(Action::OpenCommunity(community.id));
                    }
                }
            }
        });
        ui.add_space(16.0);
        widgets::monolith_card(ui, |ui| {
            ui.label(theme::subheading("Online friends"));
            ui.add_space(8.0);
            let friends = cx
                .state
                .friends
                .data()
                .map(|list| {
                    list.iter()
                        .filter(|friend| format::is_active_status(cx.state.status_of(friend.user_id, &friend.status)))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if friends.is_empty() {
                ui.label(theme::muted("No one online"));
                if widgets::ghost_button(ui, "Start a Conversation").clicked() {
                    cx.act(Action::Intent(Intent::NewMessage));
                }
            }
            for friend in friends {
                if widgets::list_row(ui, false, |ui| {
                    ui.horizontal(|ui| {
                        widgets::avatar(ui, &friend.display_name, 28.0, Some("online"));
                        ui.label(theme::muted(&friend.display_name));
                        crate::icons::icon(ui, Icon::Chat, 14.0, theme::INK_MUTED);
                    });
                })
                .clicked()
                {
                    cx.act(Action::CreateDm(friend.user_id));
                }
            }
        });
        ui.add_space(16.0);
        widgets::monolith_card(ui, |ui| {
            ui.label(theme::section_label("Security & server"));
            let (status, _) = super::settings::mls_status_copy(&cx.crypto.status());
            ui.horizontal(|ui| {
                crate::icons::icon(ui, Icon::Lock, 14.0, theme::STATUS_ENCRYPTED);
                ui.label(theme::muted(format!("Private DMs · {status}")));
            });
            ui.label(theme::tabular(super::auth::host_label(cx.server_url)));
            ui.label(theme::faint(if matches!(cx.state.realtime, crate::realtime::RtStatus::Live) {
                "Realtime connected"
            } else {
                "Waiting for realtime connection"
            }));
            if widgets::ghost_button(ui, "Connection Settings").clicked() {
                cx.act(Action::Navigate(crate::state::Route::Settings));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greeting_uses_the_username() {
        assert_eq!(greeting("ada"), "Welcome back, @ada");
        assert_eq!(greeting("@ada"), "Welcome back, @ada");
        assert_eq!(greeting("  "), "Welcome back");
    }

    #[test]
    fn quick_actions_are_discover_create_and_a_private_dm() {
        let titles: Vec<&str> = QUICK_ACTIONS.iter().map(|a| a.1).collect();
        assert_eq!(titles, ["Explore Communities", "Create Community", "New DM"]);
        assert_eq!(QUICK_ACTIONS[2].3, Intent::NewMessage);
    }
}
