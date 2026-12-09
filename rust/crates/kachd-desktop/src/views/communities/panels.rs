//! Right-hand drawer: threads, search, members & moderation.

use eframe::egui::{self, Align, Layout, RichText, Ui};
use kachd_protocol::{community::*, messaging::CreateThreadRequest, permissions::Permission};
use uuid::Uuid;

use super::{CommunitiesView, Modal, Panel, Perms};
use crate::{
    actions::Action,
    backend::ModAction,
    format,
    icons::Icon,
    state::Load,
    theme,
    views::{
        feed::{self, Bubble, BubbleEvent, BubbleOpts},
        Cx,
    },
    widgets,
};

pub const PERMISSION_NAMES: [(u64, &str); 16] = [
    (Permission::MANAGE_COMMUNITY, "Manage community"),
    (Permission::MANAGE_CHANNELS, "Manage channels"),
    (Permission::MANAGE_ROLES, "Manage roles"),
    (Permission::KICK_MEMBERS, "Remove members"),
    (Permission::BAN_MEMBERS, "Ban members"),
    (Permission::DELETE_FILES, "Delete files"),
    (Permission::UPLOAD_FILES, "Upload to Vaults"),
    (Permission::DOWNLOAD_FILES, "Download files"),
    (Permission::CREATE_INVITES, "Create invites"),
    (Permission::DELETE_MESSAGES, "Delete messages"),
    (Permission::SELL_CONTENT, "Sell content"),
    (Permission::MANAGE_SALES, "Manage sales"),
    (Permission::VIEW_ANALYTICS, "View analytics"),
    (Permission::USE_MUSIC, "Use music"),
    (Permission::MANAGE_MUSIC, "Manage music"),
    (Permission::CREATE_CLIPS, "Create clips"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberTab {
    Members,
    Banned,
    Roles,
    Audit,
    Reports,
    AutoMod,
    Webhooks,
    Emojis,
}

pub struct PanelState {
    pub open_thread: Option<Uuid>,
    pub thread_draft: String,
    pub new_thread_title: String,
    pub new_thread_root: Option<Uuid>,
    pub search_query: String,
    pub member_tab: MemberTab,
    pub member_filter: String,
    pub admin_name: String,
    pub admin_value: String,
    pub admin_channel: Option<Uuid>,
    pub admin_action: usize,
}

impl Default for PanelState {
    fn default() -> Self {
        Self {
            open_thread: None,
            thread_draft: String::new(),
            new_thread_title: String::new(),
            new_thread_root: None,
            search_query: String::new(),
            member_tab: MemberTab::Members,
            member_filter: String::new(),
            admin_name: String::new(),
            admin_value: String::new(),
            admin_channel: None,
            admin_action: 0,
        }
    }
}

pub fn permission_count(mask: u64) -> usize {
    PERMISSION_NAMES.iter().filter(|(bit, _)| Permission::has(mask, *bit)).count()
}

/// Roles a moderator may hand out through the quick "Change role" menu.
pub const ASSIGNABLE_ROLES: [&str; 4] = ["admin", "moderator", "member", "viewer"];

pub fn can_moderate(perms: &Perms, target_role: &str, target_is_me: bool) -> bool {
    !target_is_me && target_role != "owner" && (perms.has(Permission::KICK_MEMBERS) || perms.has(Permission::BAN_MEMBERS))
}

impl CommunitiesView {
    pub(super) fn right_panel(&mut self, ui: &mut Ui, cx: &mut Cx) {
        let title = match self.panel {
            Panel::Threads => "Threads",
            Panel::Search => "Search",
            Panel::Members => "Members",
            Panel::Pins => "Pinned messages",
            Panel::None => "",
        };
        ui.horizontal(|ui| {
            if cx.compact && widgets::icon_button(ui, Icon::ChevronLeft, "Back").clicked() {
                self.panel = Panel::None;
            }
            ui.label(theme::heading(title));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::icon_button(ui, Icon::Close, "Close panel").clicked() {
                    self.panel = Panel::None;
                }
            });
        });
        ui.add_space(4.0);
        match self.panel {
            Panel::Threads => self.threads_panel(ui, cx),
            Panel::Search => self.search_panel(ui, cx),
            Panel::Members => self.members_panel(ui, cx),
            Panel::Pins => self.pins_panel(ui, cx),
            Panel::None => {}
        }
    }

    fn pins_panel(&mut self, ui: &mut Ui, cx: &mut Cx) {
        let Some(channel) = self.channel(cx.state).cloned() else {
            return;
        };
        let permissions = Perms(self.community(cx.state).map_or(0, |community| community.my_permissions));
        match cx.state.messages.get(&channel.id) {
            Some(Load::Ready(messages)) => {
                let pinned: Vec<_> = messages.iter().filter(|message| message.pinned && message.deleted_at.is_none()).collect();
                if pinned.is_empty() {
                    widgets::empty_state(ui, "No pins yet", "Pin a message to keep it close.", None);
                    return;
                }
                let mut events = Vec::new();
                egui::ScrollArea::vertical().id_salt("pins").show(ui, |ui| {
                    for message in pinned {
                        let bubble = Bubble {
                            id: message.id,
                            author_name: &message.author_display_name,
                            author_status: None,
                            content: &message.content,
                            locked: false,
                            created_at: message.created_at,
                            edited: message.edited_at.is_some(),
                            deleted: false,
                            pinned: true,
                            mine: Some(message.author_id) == cx.state.my_id(),
                            reply: None,
                            attachments: &message.attachments,
                            reactions: &message.reactions,
                            poll: message.poll.as_ref(),
                        };
                        events.extend(feed::draw(
                            ui,
                            &bubble,
                            BubbleOpts {
                                can_reply: true,
                                can_pin: permissions.has(Permission::MANAGE_CHANNELS) || permissions.has(Permission::DELETE_MESSAGES),
                                ..Default::default()
                            },
                            false,
                        ));
                        widgets::separator(ui);
                    }
                });
                self.handle_events(cx, &channel, messages, events);
            }
            Some(Load::Failed(message)) => {
                if widgets::failed(ui, message) {
                    cx.act(Action::LoadMessages(channel.id));
                }
            }
            _ => widgets::loading(ui, "Loading pins"),
        }
    }

    fn threads_panel(&mut self, ui: &mut Ui, cx: &mut Cx) {
        let state = cx.state;
        let Some(channel) = self.selected_channel else {
            return;
        };
        if let Some(tid) = self.p.open_thread {
            let title = state
                .threads
                .get(&channel)
                .and_then(Load::data)
                .and_then(|l| l.iter().find(|t| t.id == tid))
                .map(|t| t.title.clone())
                .unwrap_or_else(|| "Thread".into());
            ui.horizontal(|ui| {
                if widgets::icon_button(ui, Icon::ChevronLeft, "All threads").clicked() {
                    self.p.open_thread = None;
                }
                ui.label(theme::subheading(title));
            });
            widgets::separator(ui);
            egui::TopBottomPanel::bottom("thread_composer").show_separator_line(false).show_inside(ui, |ui| {
                ui.add_space(6.0);
                let (_, sent) = feed::composer_input(ui, &mut self.p.thread_draft, "Reply in thread", true);
                if let Some(content) = sent {
                    cx.act(Action::SendThreadMessage { channel, thread: tid, content });
                }
            });
            match state.thread_messages.get(&tid) {
                None | Some(Load::Idle) | Some(Load::Loading) => widgets::loading(ui, "Loading thread"),
                Some(Load::Failed(m)) => {
                    if widgets::failed(ui, m) {
                        cx.act(Action::LoadThread(tid));
                    }
                }
                Some(Load::Ready(list)) if list.is_empty() => {
                    widgets::empty_state(ui, "No replies yet", "Start the conversation.", None);
                }
                Some(Load::Ready(list)) => {
                    let mut events = Vec::new();
                    egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
                        for m in list {
                            let bubble = Bubble {
                                id: m.id,
                                author_name: &m.author_display_name,
                                author_status: None,
                                content: &m.content,
                                locked: false,
                                created_at: m.created_at,
                                edited: m.edited_at.is_some(),
                                deleted: m.deleted_at.is_some(),
                                pinned: false,
                                mine: Some(m.author_id) == state.my_id(),
                                reply: None,
                                attachments: &m.attachments,
                                reactions: &m.reactions,
                                poll: None,
                            };
                            events.extend(feed::draw(ui, &bubble, BubbleOpts::default(), false));
                        }
                    });
                    for ev in events {
                        match ev {
                            BubbleEvent::Download { url, name } => cx.act(Action::DownloadUrl { url, name }),
                            BubbleEvent::OpenUrl(u) => cx.act(Action::OpenUrl(u)),
                            _ => {}
                        }
                    }
                }
            }
            return;
        }

        if state.capabilities().threads {
            widgets::surface(ui, |ui| {
                ui.label(theme::section_label("Start Thread"));
                if self.p.new_thread_root.is_some() {
                    ui.label(theme::faint("Starting from the message you chose."));
                }
                widgets::text_input(ui, &mut self.p.new_thread_title, "Thread title");
                let ready = !self.p.new_thread_title.trim().is_empty();
                if ui
                    .add_enabled(
                        ready,
                        egui::Button::new(RichText::new("Start Thread").color(theme::ON_ACCENT).strong())
                            .fill(theme::ACCENT)
                            .corner_radius(theme::radius(theme::R_CONTROL)),
                    )
                    .clicked()
                {
                    cx.act(Action::CreateThread {
                        channel,
                        req: CreateThreadRequest {
                            title: self.p.new_thread_title.trim().to_string(),
                            root_message_id: self.p.new_thread_root.take(),
                            initial_content: None,
                        },
                    });
                    self.p.new_thread_title.clear();
                }
            });
        }
        ui.add_space(6.0);
        match state.threads.get(&channel) {
            None | Some(Load::Idle) | Some(Load::Loading) => widgets::loading(ui, "Loading threads"),
            Some(Load::Failed(m)) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadThreads(channel));
                }
            }
            Some(Load::Ready(list)) if list.is_empty() => {
                widgets::empty_state(ui, "No threads yet", "Threads keep side conversations out of the main feed.", None);
            }
            Some(Load::Ready(list)) => {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    for t in list {
                        let resp = widgets::list_row(ui, false, |ui| {
                            ui.vertical(|ui| {
                                ui.label(theme::row_title(&t.title));
                                ui.horizontal(|ui| {
                                    ui.label(theme::tabular(format!(
                                        "{} {}",
                                        t.message_count,
                                        if t.message_count == 1 { "reply" } else { "replies" }
                                    )));
                                    if let Some(at) = t.last_message_at {
                                        ui.label(theme::faint(format!("· {}", format::relative(at, cx.now))));
                                    }
                                    if t.archived {
                                        widgets::label_pill(ui, "Archived", None);
                                    }
                                });
                            });
                        });
                        if resp.clicked() {
                            self.p.open_thread = Some(t.id);
                            cx.act(Action::LoadThread(t.id));
                        }
                    }
                });
            }
        }
    }

    fn search_panel(&mut self, ui: &mut Ui, cx: &mut Cx) {
        let state = cx.state;
        let resp = widgets::search_bar(ui, &mut self.p.search_query, "Search channels and messages");
        let go = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if go && !self.p.search_query.trim().is_empty() {
            cx.act(Action::Search { query: self.p.search_query.trim().to_string(), community: self.selected_community });
        }
        if !state.capabilities().community_search {
            widgets::info_banner(ui, "Search isn't enabled on this server.");
            return;
        }
        ui.add_space(4.0);
        match &state.search {
            Load::Idle => {
                widgets::empty_state(
                    ui,
                    "Search this server",
                    "Find channels and messages you have access to. Press Enter to search.",
                    None,
                );
            }
            Load::Loading => widgets::loading(ui, "Searching"),
            Load::Failed(m) => {
                widgets::error_banner(ui, m, None);
            }
            Load::Ready(r) if r.messages.is_empty() && r.channels.is_empty() => {
                widgets::empty_state(ui, "No results", "Try different words.", None);
            }
            Load::Ready(r) => {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    if !r.channels.is_empty() {
                        ui.label(theme::section_label("Channels"));
                        for c in &r.channels {
                            let resp = widgets::list_row(ui, false, |ui| {
                                ui.horizontal(|ui| {
                                    crate::icons::icon(ui, super::channel_icon(&c.kind), 16.0, theme::TEXT_MUTED);
                                    ui.label(&c.name);
                                });
                            });
                            if resp.clicked() {
                                cx.act(Action::OpenChannel { community: c.community_id, channel: c.id });
                            }
                        }
                    }
                    if !r.messages.is_empty() {
                        ui.label(theme::section_label("Messages"));
                        for m in &r.messages {
                            let found = state.find_channel(m.channel_id);
                            let resp = widgets::list_row(ui, false, |ui| {
                                ui.vertical(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(&m.author_display_name).font(theme::display_font(14.0)));
                                        if let Some(c) = found {
                                            ui.label(theme::faint(format!("#{}", c.name)));
                                        }
                                        ui.label(theme::tabular(format::relative(m.created_at, cx.now)));
                                    });
                                    ui.add(egui::Label::new(theme::muted(m.content.chars().take(160).collect::<String>())).wrap());
                                });
                            });
                            if resp.clicked() {
                                if let Some(c) = found {
                                    cx.act(Action::OpenChannel { community: c.community_id, channel: c.id });
                                }
                            }
                        }
                    }
                });
            }
        }
    }

    fn members_panel(&mut self, ui: &mut Ui, cx: &mut Cx) {
        let state = cx.state;
        let Some(community) = self.community(state).cloned() else {
            return;
        };
        let perms = Perms(community.my_permissions);
        let cap = state.capabilities();
        let is_mod = perms.has(Permission::KICK_MEMBERS) || perms.has(Permission::BAN_MEMBERS);

        ui.horizontal_wrapped(|ui| {
            let mut tab = |ui: &mut Ui, label: &str, t: MemberTab, cx: &mut Cx, load: Option<Action>| {
                if widgets::chip(ui, label, self.p.member_tab == t).clicked() {
                    self.p.member_tab = t;
                    if let Some(a) = load {
                        cx.act(a);
                    }
                }
            };
            tab(ui, "Members", MemberTab::Members, cx, Some(Action::LoadMembers(community.id)));
            if is_mod && cap.community_member_bans {
                tab(ui, "Banned", MemberTab::Banned, cx, Some(Action::LoadBans(community.id)));
            }
            if cap.community_member_roles {
                tab(ui, "Roles", MemberTab::Roles, cx, Some(Action::LoadRoles(community.id)));
            }
            if is_mod && cap.audit_log {
                tab(ui, "Audit log", MemberTab::Audit, cx, Some(Action::LoadAudit(community.id)));
            }
            if is_mod || perms.has(Permission::DELETE_MESSAGES) || perms.has(Permission::MANAGE_COMMUNITY) {
                tab(ui, "Reports", MemberTab::Reports, cx, Some(Action::LoadAdmin { community: community.id, section: "reports".into() }));
            }
            if perms.has(Permission::MANAGE_COMMUNITY) {
                for (label, target, section) in [("AutoMod", MemberTab::AutoMod, "automod"), ("Custom Emojis", MemberTab::Emojis, "emojis")]
                {
                    tab(ui, label, target, cx, Some(Action::LoadAdmin { community: community.id, section: section.into() }));
                }
            }
            if perms.has(Permission::MANAGE_CHANNELS) {
                tab(
                    ui,
                    "Webhooks",
                    MemberTab::Webhooks,
                    cx,
                    Some(Action::LoadAdmin { community: community.id, section: "webhooks".into() }),
                );
            }
        });
        ui.add_space(4.0);
        match self.p.member_tab {
            MemberTab::Members => self.members_tab(ui, cx, &community, &perms),
            MemberTab::Banned => self.bans_tab(ui, cx, &community),
            MemberTab::Roles => self.roles_tab(ui, cx, &community, &perms),
            MemberTab::Audit => self.audit_tab(ui, cx, &community),
            MemberTab::Reports | MemberTab::AutoMod | MemberTab::Webhooks | MemberTab::Emojis => self.admin_tab(ui, cx, &community),
        }
    }

    fn admin_tab(&mut self, ui: &mut Ui, cx: &mut Cx, community: &CommunitySummary) {
        let (section, singular) = match self.p.member_tab {
            MemberTab::Reports => ("reports", "Report"),
            MemberTab::AutoMod => ("automod", "Rule"),
            MemberTab::Webhooks => ("webhooks", "Webhook"),
            _ => ("emojis", "Emoji"),
        };
        if section == "webhooks" {
            if let Some((owner, url)) = &cx.state.webhook_created {
                if *owner == community.id {
                    ui.label(theme::muted("Copy the webhook URL before leaving this screen."));
                    if widgets::secondary_button(ui, "Copy Webhook URL").clicked() {
                        cx.act(Action::CopyText(url.clone()));
                    }
                }
            }
        }
        let key = (community.id, section.to_string());
        if !cx.state.admin.contains_key(&key) {
            cx.act(Action::LoadAdmin { community: community.id, section: section.into() });
        }
        if section != "reports" {
            ui.label(theme::section_label(format!("Create {singular}")));
            ui.label("Name");
            widgets::text_input(ui, &mut self.p.admin_name, "");
            if section == "automod" {
                ui.label("Keywords");
                widgets::text_input(ui, &mut self.p.admin_value, "");
                widgets::segmented(ui, &["Block", "Flag", "Timeout"], &mut self.p.admin_action);
            } else if section == "emojis" {
                ui.label("Image URL");
                widgets::text_input(ui, &mut self.p.admin_value, "https://");
            } else {
                egui::ComboBox::from_id_salt("webhook_channel")
                    .selected_text(
                        cx.state
                            .channels
                            .get(&community.id)
                            .and_then(Load::data)
                            .and_then(|v| v.iter().find(|ch| Some(ch.id) == self.p.admin_channel))
                            .map(|ch| ch.name.as_str())
                            .unwrap_or("Select channel"),
                    )
                    .show_ui(ui, |ui| {
                        for ch in cx
                            .state
                            .channels
                            .get(&community.id)
                            .and_then(Load::data)
                            .into_iter()
                            .flatten()
                            .filter(|ch| !super::is_voice(&ch.kind))
                        {
                            ui.selectable_value(&mut self.p.admin_channel, Some(ch.id), &ch.name);
                        }
                    });
            }
            let valid = !self.p.admin_name.trim().is_empty()
                && (section != "webhooks" || self.p.admin_channel.is_some())
                && (section == "webhooks" || !self.p.admin_value.trim().is_empty());
            if widgets::primary_wide(ui, &format!("Create {singular}"), valid).clicked() {
                let body = match section {
                    "automod" => {
                        serde_json::json!({"name": self.p.admin_name.trim(), "pattern": self.p.admin_value.trim(), "action": (["block", "flag", "timeout"][self.p.admin_action]), "enabled": true})
                    }
                    "webhooks" => {
                        serde_json::json!({"name": self.p.admin_name.trim(), "channelId": self.p.admin_channel})
                    }
                    _ => {
                        serde_json::json!({"name": self.p.admin_name.trim(), "imageUrl": self.p.admin_value.trim()})
                    }
                };
                cx.act(Action::AdminMutation { community: community.id, section: section.into(), id: None, body: Some(body) });
            }
            widgets::separator(ui);
        }
        match cx.state.admin.get(&key) {
            Some(Load::Failed(message)) => {
                if widgets::failed(ui, message) {
                    cx.act(Action::LoadAdmin { community: community.id, section: section.into() });
                }
            }
            Some(Load::Ready(items)) if items.is_empty() => {
                widgets::empty_state(ui, &format!("No {} yet", section), "", None);
            }
            Some(Load::Ready(items)) => {
                egui::ScrollArea::vertical().id_salt("admin_rows").show(ui, |ui| {
                    for item in items {
                        let Some(id) = item["id"].as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
                            continue;
                        };
                        ui.label(theme::row_title(item["name"].as_str().or(item["reason"].as_str()).unwrap_or(singular)));
                        if section == "reports" {
                            ui.label(theme::muted(item["details"].as_str().unwrap_or("")));
                            ui.label(theme::faint(item["status"].as_str().unwrap_or("open")));
                            ui.horizontal_wrapped(|ui| {
                                for (label, status) in [("Resolve", "resolved"), ("Dismiss", "dismissed"), ("Reopen", "open")] {
                                    if widgets::secondary_button(ui, label).clicked() {
                                        cx.act(Action::AdminMutation {
                                            community: community.id,
                                            section: section.into(),
                                            id: Some(id),
                                            body: Some(serde_json::json!({"status": status})),
                                        });
                                    }
                                }
                            });
                        } else {
                            if section == "automod" {
                                ui.label(theme::muted(item["pattern"].as_str().unwrap_or("")));
                                ui.label(theme::faint(item["action"].as_str().unwrap_or("")));
                            }
                            if section == "emojis" {
                                if let Some(url) = item["imageUrl"].as_str() {
                                    if widgets::ghost_button(ui, "View Image").clicked() {
                                        cx.act(Action::OpenUrl(url.into()));
                                    }
                                }
                            }
                            if widgets::danger_button(ui, &format!("Delete {singular}")).clicked() {
                                cx.act(Action::AdminMutation {
                                    community: community.id,
                                    section: section.into(),
                                    id: Some(id),
                                    body: None,
                                });
                            }
                        }
                        widgets::separator(ui);
                    }
                });
            }
            _ => widgets::loading(ui, "Loading"),
        }
    }

    fn members_tab(&mut self, ui: &mut Ui, cx: &mut Cx, community: &CommunitySummary, perms: &Perms) {
        let state = cx.state;
        widgets::search_bar(ui, &mut self.p.member_filter, "Find a member");
        let q = self.p.member_filter.trim().to_lowercase();
        match state.members.get(&community.id) {
            None | Some(Load::Idle) | Some(Load::Loading) => widgets::loading(ui, "Loading members"),
            Some(Load::Failed(m)) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadMembers(community.id));
                }
            }
            Some(Load::Ready(list)) => {
                let me = state.my_id();
                let cap = state.capabilities();
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    ui.label(theme::faint(format::count_noun(list.len() as i64, "member")));
                    for m in list.iter().filter(|m| {
                        !m.banned && (q.is_empty() || m.display_name.to_lowercase().contains(&q) || m.username.to_lowercase().contains(&q))
                    }) {
                        widgets::list_row(ui, false, |ui| {
                            ui.horizontal(|ui| {
                                widgets::avatar_on(ui, &m.display_name, 32.0, Some(state.status_of(m.user_id, &m.status)), theme::CANVAS);
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(&m.display_name).font(theme::display_font(14.5)));
                                    ui.horizontal(|ui| {
                                        ui.label(theme::faint(&m.role));
                                        if let Some(until) = m.timed_out_until.filter(|t| *t > cx.now) {
                                            ui.label(theme::faint("· timed out until"));
                                            ui.label(theme::tabular(format::clock(until)));
                                        }
                                    });
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if can_moderate(perms, &m.role, Some(m.user_id) == me) {
                                        let more = widgets::icon_button(ui, Icon::More, "Moderate");
                                        widgets::popup_menu(ui, &more, |ui| {
                                            ui.set_min_width(180.0);
                                            if perms.has(Permission::MANAGE_ROLES) && cap.community_member_roles {
                                                ui.label(theme::section_label("Set role"));
                                                for role in ASSIGNABLE_ROLES {
                                                    if role != m.role
                                                        && ui.button(format!("{}{}", role[..1].to_uppercase(), &role[1..])).clicked()
                                                    {
                                                        cx.act(Action::SetMemberRole {
                                                            community: community.id,
                                                            member: m.user_id,
                                                            role: role.to_string(),
                                                        });
                                                    }
                                                }
                                                ui.separator();
                                            }
                                            let mut open = |action: ModAction| {
                                                self.modal = Modal::Moderate { member: m.user_id, name: m.display_name.clone(), action };
                                            };
                                            if cap.community_member_timeouts && ui.button("Time Out…").clicked() {
                                                open(ModAction::Timeout);
                                            }
                                            if perms.has(Permission::KICK_MEMBERS)
                                                && cap.community_member_kicks
                                                && ui.button("Remove from Community").clicked()
                                            {
                                                open(ModAction::Kick);
                                            }
                                            if perms.has(Permission::BAN_MEMBERS)
                                                && cap.community_member_bans
                                                && ui.add(egui::Button::new(RichText::new("Ban…").color(theme::DANGER))).clicked()
                                            {
                                                open(ModAction::Ban);
                                            }
                                        });
                                    }
                                });
                            });
                        });
                    }
                });
            }
        }
    }

    fn bans_tab(&mut self, ui: &mut Ui, cx: &mut Cx, community: &CommunitySummary) {
        match cx.state.bans.get(&community.id) {
            None | Some(Load::Idle) | Some(Load::Loading) => widgets::loading(ui, "Loading bans"),
            Some(Load::Failed(m)) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadBans(community.id));
                }
            }
            Some(Load::Ready(list)) if list.is_empty() => {
                widgets::empty_state(ui, "No one is banned", "Banned members appear here so you can reverse a ban.", None);
            }
            Some(Load::Ready(list)) => {
                for b in list {
                    widgets::list_row(ui, false, |ui| {
                        ui.horizontal(|ui| {
                            widgets::avatar_on(ui, &b.display_name, 30.0, None, theme::CANVAS);
                            ui.vertical(|ui| {
                                ui.label(&b.display_name);
                                if let Some(r) = &b.reason {
                                    ui.label(theme::faint(r));
                                }
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if widgets::secondary_button(ui, "Unban").clicked() {
                                    cx.act(Action::Moderate {
                                        community: community.id,
                                        member: b.user_id,
                                        action: ModAction::Unban,
                                        reason: None,
                                        duration_seconds: None,
                                    });
                                }
                            });
                        });
                    });
                }
            }
        }
    }

    fn roles_tab(&mut self, ui: &mut Ui, cx: &mut Cx, community: &CommunitySummary, perms: &Perms) {
        let can_edit = perms.has(Permission::MANAGE_ROLES);
        if can_edit && widgets::secondary_button(ui, "New Role").clicked() {
            self.f.role_name.clear();
            self.f.role_perms = 0;
            self.modal = Modal::EditRole { role: None };
        }
        match cx.state.roles.get(&community.id) {
            None | Some(Load::Idle) | Some(Load::Loading) => widgets::loading(ui, "Loading roles"),
            Some(Load::Failed(m)) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadRoles(community.id));
                }
            }
            Some(Load::Ready(list)) => {
                let mut sorted: Vec<&CommunityRole> = list.iter().collect();
                sorted.sort_by_key(|r| std::cmp::Reverse(r.position));
                for r in sorted {
                    widgets::list_row(ui, false, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(theme::row_title(&r.name));
                                ui.label(theme::tabular(format!(
                                    "{} of {} permissions",
                                    permission_count(r.permissions),
                                    PERMISSION_NAMES.len()
                                )));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if can_edit && widgets::icon_button(ui, Icon::Pencil, "Edit role").clicked() {
                                    self.f.role_name = r.name.clone();
                                    self.f.role_perms = r.permissions;
                                    self.modal = Modal::EditRole { role: Some(r.id) };
                                }
                                if r.is_default {
                                    widgets::label_pill(ui, "Default", None);
                                }
                            });
                        });
                    });
                }
            }
        }
    }

    fn audit_tab(&mut self, ui: &mut Ui, cx: &mut Cx, community: &CommunitySummary) {
        match cx.state.audit.get(&community.id) {
            None | Some(Load::Idle) | Some(Load::Loading) => widgets::loading(ui, "Loading audit log"),
            Some(Load::Failed(m)) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadAudit(community.id));
                }
            }
            Some(Load::Ready(list)) if list.is_empty() => {
                widgets::empty_state(ui, "Nothing logged yet", "Moderation actions are recorded here.", None);
            }
            Some(Load::Ready(list)) => {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    for e in list {
                        widgets::list_row(ui, false, |ui| {
                            ui.vertical(|ui| {
                                ui.label(format!("{} · {} {}", e.actor_username, e.action.replace('_', " "), e.target_type));
                                if let Some(r) = &e.reason {
                                    ui.label(theme::faint(r));
                                }
                                ui.label(theme::tabular(format!(
                                    "{} {}",
                                    format::day_label(format::local_date(e.created_at), format::local_date(cx.now)),
                                    format::clock(e.created_at)
                                )));
                            });
                        });
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_names_cover_every_defined_bit_exactly_once() {
        let mut all = 0u64;
        for (bit, _) in PERMISSION_NAMES {
            assert_eq!(bit.count_ones(), 1);
            assert_eq!(all & bit, 0, "duplicate bit");
            all |= bit;
        }
        assert_eq!(all, Permission::ALL);
    }

    #[test]
    fn permission_counts() {
        assert_eq!(permission_count(0), 0);
        assert_eq!(permission_count(crate::views::communities::Perms(0).0 | Permission::ALL), 16);
        assert_eq!(permission_count(kachd_protocol::permissions::RolePermissions::VIEWER), 1);
    }

    #[test]
    fn moderation_rules() {
        let moderator = Perms(kachd_protocol::permissions::RolePermissions::MODERATOR);
        assert!(can_moderate(&moderator, "member", false));
        assert!(!can_moderate(&moderator, "owner", false), "owners can't be moderated");
        assert!(!can_moderate(&moderator, "member", true), "can't moderate yourself");
        assert!(!can_moderate(&Perms(kachd_protocol::permissions::RolePermissions::MEMBER), "member", false));
    }
}
