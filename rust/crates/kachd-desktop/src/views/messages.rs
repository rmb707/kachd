//! Messages: 1:1 DMs, group DMs, friends, requests and blocked users.

use std::{collections::BTreeSet, time::Instant};

use eframe::egui::{self, Align, Frame, Layout, Margin, RichText, Ui};
use kachd_protocol::dm::{DmConversationSummary, DmMessageItem, FriendUser, SendDmMessageRequest};
use uuid::Uuid;

use crate::{
    actions::Action,
    crypto::{self, Composer, DmBody, DmPolicy, MlsDeviceStatus, MODE_MLS, MODE_PENDING, PRIVATE_LABEL},
    format,
    icons::{self, Icon},
    state::{AppState, Load, PickTarget, PickedFile},
    theme,
    views::{
        feed::{self, Bubble, BubbleEvent, BubbleOpts},
        mls_setup, Cx,
    },
    widgets,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Chats,
    Friends,
    Requests,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Modal {
    None,
    New,
    Rename,
    AddMembers,
    Members,
    Leave,
}

pub struct MessagesView {
    tab: Tab,
    filter: String,
    selected: Option<Uuid>,
    loaded: Option<Uuid>,
    draft: String,
    reply_to: Option<Uuid>,
    editing: Option<(Uuid, String)>,
    attachments: Vec<PickedFile>,
    last_typing: Option<Instant>,
    modal: Modal,
    new_group: bool,
    new_group_name: String,
    picked_users: BTreeSet<Uuid>,
    friend_username: String,
    rename_text: String,
}

/// Display title: group name, or the other participants' names.
pub fn conversation_title(conv: &DmConversationSummary, me: Option<Uuid>) -> String {
    if let Some(name) = conv.name.as_ref().filter(|n| !n.trim().is_empty()) {
        return name.clone();
    }
    let names: Vec<&str> = conv.participants.iter().filter(|p| Some(p.user_id) != me).map(|p| p.display_name.as_str()).collect();
    match names.len() {
        0 => "Conversation".into(),
        1..=3 => names.join(", "),
        n => format!("{}, {} and {} others", names[0], names[1], n - 2),
    }
}

pub fn peer(conv: &DmConversationSummary, me: Option<Uuid>) -> Option<&FriendUser> {
    conv.participants.iter().find(|p| Some(p.user_id) != me)
}

pub fn matches_filter(conv: &DmConversationSummary, me: Option<Uuid>, q: &str) -> bool {
    let q = q.trim().to_lowercase();
    q.is_empty()
        || conversation_title(conv, me).to_lowercase().contains(&q)
        || conv.participants.iter().any(|p| p.username.to_lowercase().contains(&q))
}

impl MessagesView {
    pub fn new() -> Self {
        Self {
            tab: Tab::Chats,
            filter: String::new(),
            selected: None,
            loaded: None,
            draft: String::new(),
            reply_to: None,
            editing: None,
            attachments: Vec::new(),
            last_typing: None,
            modal: Modal::None,
            new_group: false,
            new_group_name: String::new(),
            picked_users: BTreeSet::new(),
            friend_username: String::new(),
            rename_text: String::new(),
        }
    }

    pub fn selected(&self) -> Option<Uuid> {
        self.selected
    }

    pub fn open(&mut self, conversation: Uuid) {
        self.tab = Tab::Chats;
        self.select(conversation);
    }

    /// Opens the "New DM" dialog (used by Home's quick action).
    pub fn start_new_message(&mut self) {
        self.tab = Tab::Chats;
        self.modal = Modal::New;
        self.new_group = false;
        self.picked_users.clear();
        self.new_group_name.clear();
    }

    pub fn accept_files(&mut self, files: Vec<PickedFile>) {
        for f in files {
            if !self.attachments.contains(&f) {
                self.attachments.push(f);
            }
        }
    }

    fn select(&mut self, id: Uuid) {
        if self.selected != Some(id) {
            self.selected = Some(id);
            self.draft.clear();
            self.reply_to = None;
            self.editing = None;
            self.attachments.clear();
        }
    }

    fn conv<'a>(&self, state: &'a AppState) -> Option<&'a DmConversationSummary> {
        let id = self.selected?;
        state.conversations.data()?.iter().find(|c| c.id == id)
    }

    pub fn open_requests(&mut self) {
        self.tab = Tab::Requests;
        self.selected = None;
    }

    pub fn show(&mut self, ui: &mut Ui, cx: &mut Cx) {
        if self.selected.is_some_and(|id| cx.state.conversations.data().is_some_and(|list| !list.iter().any(|conv| conv.id == id))) {
            self.selected = None;
        }
        if self.selected.is_none() && self.tab == Tab::Chats {
            if let Some(conv) = cx.state.conversations.data().and_then(|v| v.first()) {
                self.open(conv.id);
            }
        }
        if self.loaded != self.selected {
            self.loaded = self.selected;
            if let (Some(id), Some(conv)) = (self.selected, self.conv(cx.state)) {
                cx.act(Action::LoadDmMessages { kind: conv.kind.clone(), id });
                cx.act(Action::MarkDmRead(id));
            }
        }
        if cx.compact {
            if self.selected.is_some() {
                self.thread_pane(ui, cx);
            } else {
                self.list_pane(ui, cx);
            }
        } else {
            egui::CentralPanel::default().frame(Frame::new().inner_margin(Margin::ZERO)).show_inside(ui, |ui| self.thread_pane(ui, cx));
        }
        self.show_modal(ui.ctx(), cx);
    }

    // ── List pane ──────────────────────────────────────────────────────────

    pub fn list_pane(&mut self, ui: &mut Ui, cx: &mut Cx) {
        let state = cx.state;
        ui.label(theme::section_label("Direct messages"));
        if widgets::primary_wide(ui, "New DM", true).clicked() {
            self.modal = Modal::New;
            self.new_group = false;
            self.picked_users.clear();
            self.new_group_name.clear();
            if state.friends.is_idle() {
                cx.act(Action::LoadFriends);
            }
        }
        if cx.crypto.status() == MlsDeviceStatus::NotEnrolled {
            ui.add_space(2.0);
            widgets::card(ui, |ui| {
                ui.label(theme::subheading("Private messaging"));
                ui.add(egui::Label::new(theme::muted("One-time setup so this device can read and send private conversations.")).wrap());
                ui.add_space(4.0);
                mls_setup::setup_button(ui, cx);
            });
        }
        widgets::search_bar(ui, &mut self.filter, "Search messages and people");
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().button_padding.x = 8.0;
            ui.spacing_mut().item_spacing.x = 6.0;
            let incoming = state.friend_requests.data().map(|r| r.iter().filter(|r| r.direction == "incoming").count()).unwrap_or(0);
            for (tab, label) in [
                (Tab::Chats, "Chats".to_string()),
                (Tab::Friends, "Friends".into()),
                (Tab::Requests, if incoming > 0 { format!("Requests ({incoming})") } else { "Requests".into() }),
                (Tab::Blocked, "Blocked".into()),
            ] {
                if widgets::chip(ui, &label, self.tab == tab).clicked() {
                    self.tab = tab;
                    if tab != Tab::Chats {
                        cx.act(Action::LoadFriends);
                    }
                }
            }
        });
        ui.add_space(4.0);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.tab {
            Tab::Chats => self.chats(ui, cx, state),
            Tab::Friends => self.friends(ui, cx, state),
            Tab::Requests => self.requests(ui, cx, state),
            Tab::Blocked => self.blocked(ui, cx, state),
        });
    }

    fn chats(&mut self, ui: &mut Ui, cx: &mut Cx, state: &AppState) {
        let me = state.my_id();
        match &state.conversations {
            Load::Idle | Load::Loading => widgets::loading(ui, "Loading conversations"),
            Load::Failed(m) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadConversations);
                }
            }
            Load::Ready(list) => {
                let shown: Vec<&DmConversationSummary> = list.iter().filter(|c| matches_filter(c, me, &self.filter)).collect();
                if shown.is_empty() {
                    let none = list.is_empty();
                    if widgets::empty_state(
                        ui,
                        if none { "No conversations yet" } else { "No matches" },
                        if none { "Start a conversation with a friend or create a group." } else { "Nothing matches that search." },
                        none.then_some("New DM"),
                    ) {
                        self.modal = Modal::New;
                        cx.act(Action::LoadFriends);
                    }
                    return;
                }
                for c in shown {
                    let selected = self.selected == Some(c.id);
                    let title = conversation_title(c, me);
                    let pol = crypto::policy(c, cx.crypto);
                    let status = peer(c, me).filter(|_| c.kind != "group").map(|p| state.status_of(p.user_id, &p.status).to_string());
                    let resp = widgets::list_row(ui, selected, |ui| {
                        ui.horizontal(|ui| {
                            widgets::avatar_on(ui, &title, 32.0, status.as_deref(), theme::SURFACE);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                ui.horizontal(|ui| {
                                    ui.label(theme::row_title(&title));
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if c.unread_count > 0 && !selected {
                                            widgets::count_pill(ui, c.unread_count);
                                        } else if let Some(at) = c.last_message_at {
                                            ui.label(theme::tabular(format::relative(at, cx.now)));
                                        }
                                    });
                                });
                                if pol.badge.is_some() {
                                    ui.horizontal(|ui| {
                                        icons::icon(ui, Icon::Lock, 12.0, theme::STATUS_ENCRYPTED);
                                        ui.label(theme::faint(PRIVATE_LABEL));
                                    });
                                }
                                if let Some(p) = &c.last_message_preview {
                                    ui.add(egui::Label::new(theme::muted(p.chars().take(60).collect::<String>())).truncate());
                                }
                            });
                        });
                    });
                    if resp.clicked() {
                        self.select(c.id);
                    }
                }
            }
        }
    }

    fn friends(&mut self, ui: &mut Ui, cx: &mut Cx, state: &AppState) {
        ui.horizontal(|ui| {
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.friend_username)
                    .hint_text("Add by username")
                    .desired_width(ui.available_width() - 90.0)
                    .margin(Margin::symmetric(12, 10)),
            );
            let go = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (widgets::secondary_button(ui, "Send Request").clicked() || go) && !self.friend_username.trim().is_empty() {
                cx.act(Action::SendFriendRequest { username: std::mem::take(&mut self.friend_username) });
            }
        });
        match &state.friends {
            Load::Idle | Load::Loading => widgets::loading(ui, "Loading friends"),
            Load::Failed(m) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadFriends);
                }
            }
            Load::Ready(list) if list.is_empty() => {
                widgets::empty_state(ui, "No friends yet", "Add someone by username to message them directly.", None);
            }
            Load::Ready(list) => {
                let q = self.filter.trim().to_lowercase();
                for f in list
                    .iter()
                    .filter(|f| q.is_empty() || f.display_name.to_lowercase().contains(&q) || f.username.to_lowercase().contains(&q))
                {
                    widgets::list_row(ui, false, |ui| {
                        ui.horizontal(|ui| {
                            widgets::avatar_on(ui, &f.display_name, 34.0, Some(state.status_of(f.user_id, &f.status)), theme::SURFACE);
                            ui.vertical(|ui| {
                                ui.label(theme::row_title(&f.display_name));
                                ui.label(theme::faint(
                                    f.custom_status
                                        .clone()
                                        .unwrap_or_else(|| format::status_label(state.status_of(f.user_id, &f.status)).to_string()),
                                ));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let more = widgets::icon_button(ui, Icon::More, "More");
                                widgets::popup_menu(ui, &more, |ui| {
                                    if ui.button("Remove Friend").clicked() {
                                        cx.act(Action::RemoveFriend(f.user_id));
                                    }
                                    if ui.add(egui::Button::new(RichText::new("Block User").color(theme::DANGER))).clicked() {
                                        cx.act(Action::BlockUser(f.user_id));
                                    }
                                });
                                if widgets::icon_button(ui, Icon::Chat, "Message").clicked() {
                                    cx.act(Action::CreateDm(f.user_id));
                                }
                            });
                        });
                    });
                }
            }
        }
    }

    fn requests(&mut self, ui: &mut Ui, cx: &mut Cx, state: &AppState) {
        match &state.friend_requests {
            Load::Idle | Load::Loading => widgets::loading(ui, "Loading requests"),
            Load::Failed(m) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadFriends);
                }
            }
            Load::Ready(list) => {
                let pending: Vec<_> = list.iter().filter(|r| r.status == "pending").collect();
                if pending.is_empty() {
                    widgets::empty_state(ui, "No pending requests", "Friend requests you send or receive show up here.", None);
                    return;
                }
                for r in pending {
                    widgets::list_row(ui, false, |ui| {
                        ui.horizontal(|ui| {
                            widgets::avatar_on(ui, &r.peer_display_name, 34.0, None, theme::SURFACE);
                            ui.vertical(|ui| {
                                ui.label(theme::row_title(&r.peer_display_name));
                                ui.label(theme::faint(if r.direction == "incoming" { "Wants to be friends" } else { "Request sent" }));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if r.direction == "incoming" {
                                    if widgets::primary_button(ui, "Accept").clicked() {
                                        cx.act(Action::AcceptFriendRequest(r.id));
                                    }
                                    if widgets::secondary_button(ui, "Decline").clicked() {
                                        cx.act(Action::DeclineFriendRequest(r.id));
                                    }
                                } else if widgets::secondary_button(ui, "Cancel").clicked() {
                                    cx.act(Action::DeclineFriendRequest(r.id));
                                }
                            });
                        });
                    });
                }
            }
        }
    }

    fn blocked(&mut self, ui: &mut Ui, cx: &mut Cx, state: &AppState) {
        match &state.blocks {
            Load::Idle | Load::Loading => widgets::loading(ui, "Loading blocked users"),
            Load::Failed(m) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadFriends);
                }
            }
            Load::Ready(list) if list.is_empty() => {
                widgets::empty_state(ui, "No blocked users", "People you block can't message you or send friend requests.", None);
            }
            Load::Ready(list) => {
                for u in list {
                    widgets::list_row(ui, false, |ui| {
                        ui.horizontal(|ui| {
                            widgets::avatar_on(ui, &u.display_name, 32.0, None, theme::SURFACE);
                            ui.label(&u.display_name);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if widgets::secondary_button(ui, "Unblock").clicked() {
                                    cx.act(Action::UnblockUser(u.user_id));
                                }
                            });
                        });
                    });
                }
            }
        }
    }

    // ── Thread pane ────────────────────────────────────────────────────────

    fn thread_pane(&mut self, ui: &mut Ui, cx: &mut Cx) {
        let state = cx.state;
        let Some(conv) = self.conv(state).cloned() else {
            if self.selected.is_some() {
                widgets::loading(ui, "Opening conversation");
            } else {
                widgets::empty_state(
                    ui,
                    "No messages yet",
                    "OpenMLS private DMs carry a lock badge. Community messages are stored on your server.",
                    None,
                );
            }
            return;
        };
        let me = state.my_id();
        let title = conversation_title(&conv, me);
        let pol = crypto::policy(&conv, cx.crypto);

        ui.horizontal(|ui| {
            ui.set_min_height(51.0);
            if cx.compact && widgets::icon_button(ui, Icon::ChevronLeft, "Back").clicked() {
                self.selected = None;
                self.loaded = None;
            }
            let status = peer(&conv, me).filter(|_| conv.kind != "group").map(|p| state.status_of(p.user_id, &p.status).to_string());
            widgets::avatar_on(ui, &title, 32.0, status.as_deref(), theme::CANVAS);
            ui.vertical(|ui| {
                ui.label(theme::subheading(&title));
                if let Some(label) = pol.badge {
                    ui.horizontal(|ui| {
                        widgets::encryption_badge(ui);
                        ui.label(theme::faint(label));
                    });
                } else if conv.kind == "group" {
                    ui.label(theme::faint(format::count_noun(conv.participants.len() as i64, "member")));
                }
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if conv.kind == "group" {
                    let more = widgets::icon_button(ui, Icon::More, "Group DM");
                    widgets::popup_menu(ui, &more, |ui| {
                        ui.set_min_width(190.0);
                        if ui.button("Members").clicked() {
                            self.modal = Modal::Members;
                        }
                        if conv.owner_id == state.my_id() && ui.button("Rename Group").clicked() {
                            self.rename_text = conv.name.clone().unwrap_or_default();
                            self.modal = Modal::Rename;
                        }
                        if ui.button("Add Members").clicked() {
                            self.picked_users.clear();
                            self.modal = Modal::AddMembers;
                            cx.act(Action::LoadFriends);
                        }
                        if ui.add(egui::Button::new(RichText::new("Leave Group").color(theme::DANGER))).clicked() {
                            self.modal = Modal::Leave;
                        }
                    });
                }
                if conv.encryption_mode == MODE_MLS && cx.crypto.can_send_private() {
                    let button = if cx.compact {
                        widgets::icon_button(ui, Icon::Download, "Transfer history")
                    } else {
                        widgets::secondary_button(ui, "Transfer history")
                    };
                    if button.clicked() {
                        cx.act(Action::OpenHistory(conv.id));
                    }
                }
                if state.capabilities().dm_calls && state.capabilities().livekit_configured && !state.media_busy && state.incoming.is_none() {
                    for (video, icon, label) in [(true, Icon::Video, "Start video call · camera turns on when answered"), (false, Icon::Phone, "Start voice call · join muted")] {
                        if widgets::icon_button(ui, icon, label).clicked() {
                            cx.act(Action::Media(crate::media::Request::Dial { conversation: conv.id, name: title.clone(), video }));
                        }
                    }
                }
            });
        });
        widgets::separator(ui);
        if let Some(n) = pol.notice {
            widgets::info_banner(ui, n);
        }

        egui::TopBottomPanel::bottom("dm_composer")
            .show_separator_line(false)
            .frame(Frame::new().inner_margin(Margin { left: 0, right: 0, top: 12, bottom: 12 }))
            .show_inside(ui, |ui| self.composer(ui, cx, &conv, &pol));
        self.message_list(ui, cx, &conv, &pol);
    }

    fn message_list(&mut self, ui: &mut Ui, cx: &mut Cx, conv: &DmConversationSummary, pol: &DmPolicy) {
        let composer = &pol.composer;
        let state = cx.state;
        let merged = state.conversation_messages(conv.id).filter(|l| !l.is_empty());
        match (state.dm_messages.get(&conv.id), &merged) {
            (_, Some(_)) => {}
            (None | Some(Load::Idle) | Some(Load::Loading), None) if !pol.needs_setup => {
                widgets::loading(ui, "Loading messages");
                return;
            }
            (Some(Load::Failed(m)), None) if !pol.needs_setup => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadDmMessages { kind: conv.kind.clone(), id: conv.id });
                }
                return;
            }
            _ => {
                if pol.needs_setup {
                    if widgets::empty_state(
                        ui,
                        PRIVATE_LABEL,
                        "Messages here are end-to-end encrypted, so this device needs to be set up before it can read or send them.",
                        Some(mls_setup::SETUP_LABEL),
                    ) {
                        cx.act(Action::MlsBeginSetup);
                    }
                } else {
                    widgets::empty_state(ui, "No messages yet", "Say hello.", None);
                }
                return;
            }
        }
        match merged.as_ref() {
            None => {}
            Some(list) => {
                let me = state.my_id();
                let today = format::local_date(cx.now);
                // Decrypt/shape first so Bubble can borrow plain strings.
                let bodies: Vec<(String, bool)> = list
                    .iter()
                    .map(|m| match crypto::display_body(m, cx.crypto) {
                        DmBody::Text(t) => (t, false),
                        DmBody::Locked => (String::new(), true),
                    })
                    .collect();
                let can_write = !matches!(composer, Composer::Disabled(_));
                let private = conv.encryption_mode == MODE_MLS;
                let mut events = Vec::new();
                egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
                    if private && cx.crypto.can_send_private() && list.len() >= 50 {
                        match state.private_pages.get(&conv.id) {
                            Some(Load::Ready(false)) => {}
                            Some(Load::Loading) => widgets::loading(ui, "Loading earlier messages…"),
                            _ => {
                                if widgets::secondary_button(ui, "Load earlier messages").clicked() {
                                    cx.act(Action::OlderPrivate { conversation: conv.id, before: list[0].id });
                                }
                            }
                        }
                    }
                    let mut prev: Option<&DmMessageItem> = None;
                    let mut prev_day = None;
                    for (m, (text, locked)) in list.iter().zip(&bodies) {
                        let day = format::local_date(m.created_at);
                        if prev_day != Some(day) {
                            feed::day_separator(ui, &format::day_label(day, today));
                            prev_day = Some(day);
                        }
                        let grouped = m.reply_to_id.is_none()
                            && feed::continues(prev.map(|p| p.sender_id), prev.map(|p| p.created_at), m.sender_id, m.created_at);
                        let reply = m.reply_to_id.and_then(|rid| {
                            list.iter().position(|x| x.id == rid).map(|i| (list[i].sender_display_name.clone(), bodies[i].0.clone()))
                        });
                        let mine = Some(m.sender_id) == me;
                        let bubble = Bubble {
                            id: m.id,
                            author_name: &m.sender_display_name,
                            author_status: None,
                            content: text,
                            locked: *locked,
                            created_at: m.created_at,
                            edited: m.edited_at.is_some(),
                            deleted: m.deleted_at.is_some(),
                            pinned: false,
                            mine,
                            reply,
                            attachments: &m.attachments,
                            reactions: &m.reactions,
                            poll: None,
                        };
                        let opts = BubbleOpts {
                            // Reactions/edits/deletes are server-side operations; they don't exist
                            // for end-to-end encrypted messages yet.
                            can_react: state.capabilities().dm_reactions && !private,
                            can_reply: can_write,
                            can_thread: false,
                            can_pin: false,
                            can_edit: mine && can_write && !*locked && !private && state.capabilities().channel_message_mutations,
                            can_delete: mine && !private && state.capabilities().channel_message_mutations,
                        };
                        events.extend(feed::draw(ui, &bubble, opts, grouped));
                        prev = Some(m);
                    }
                });
                for ev in events {
                    match ev {
                        BubbleEvent::Reply(id) => self.reply_to = Some(id),
                        BubbleEvent::React { id, emoji, on } => {
                            cx.act(Action::ReactDm { kind: conv.kind.clone(), id: conv.id, message: id, emoji, on })
                        }
                        BubbleEvent::Edit(id) => {
                            if let Some(m) = list.iter().find(|m| m.id == id) {
                                self.editing = Some((id, m.content.clone()));
                            }
                        }
                        BubbleEvent::Delete(id) => cx.act(Action::DeleteDm { kind: conv.kind.clone(), id: conv.id, message: id }),
                        BubbleEvent::Download { url, name } => cx.act(Action::DownloadUrl { url, name }),
                        BubbleEvent::Copy(t) => cx.act(Action::CopyText(t)),
                        BubbleEvent::OpenUrl(u) => cx.act(Action::OpenUrl(u)),
                        BubbleEvent::Pin(..) | BubbleEvent::Thread(_) | BubbleEvent::Vote { .. } => {}
                    }
                }
            }
        }
    }

    fn composer(&mut self, ui: &mut Ui, cx: &mut Cx, conv: &DmConversationSummary, pol: &DmPolicy) {
        let composer = &pol.composer;
        let state = cx.state;
        if let Composer::Disabled(reason) = composer {
            if pol.needs_setup {
                ui.horizontal(|ui| {
                    mls_setup::setup_button(ui, cx);
                    ui.label(theme::muted(*reason));
                });
            } else {
                ui.label(theme::muted(*reason));
            }
            return;
        }
        let private = matches!(composer, Composer::Enabled);
        let typing = state.typing_names(conv.id, cx.instant);
        ui.label(theme::faint(match typing.len() {
            0 => String::new(),
            1 => format!("{} is typing…", typing[0]),
            _ => "Several people are typing…".into(),
        }));
        if let Some(rid) = self.reply_to {
            let who = state
                .dm_messages
                .get(&conv.id)
                .and_then(Load::data)
                .and_then(|l| l.iter().find(|m| m.id == rid))
                .map(|m| m.sender_display_name.clone())
                .unwrap_or_else(|| "message".into());
            ui.horizontal(|ui| {
                icons::icon(ui, Icon::Reply, 14.0, theme::TEXT_MUTED);
                ui.label(theme::muted(format!("Replying to {who}")));
                if widgets::icon_button(ui, Icon::Close, "Cancel reply").clicked() {
                    self.reply_to = None;
                }
            });
        }
        if let Some((id, text)) = &mut self.editing {
            let id = *id;
            ui.label(theme::muted("Editing message. Enter to save, Esc to cancel."));
            let (resp, sent) = feed::composer_input(ui, text, "Edit message", true);
            let mut done = false;
            if let Some(t) = sent {
                cx.act(Action::EditDm { id: conv.id, message: id, content: t });
                done = true;
            }
            if resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                done = true;
            }
            if done {
                self.editing = None;
            }
            return;
        }
        if !self.attachments.is_empty() {
            ui.horizontal_wrapped(|ui| {
                let mut remove = None;
                for (i, f) in self.attachments.iter().enumerate() {
                    widgets::label_pill(ui, &format!("{} · {}", f.name, format::human_size(f.size as i64)), Some(Icon::File));
                    if widgets::icon_button(ui, Icon::Close, "Remove").clicked() {
                        remove = Some(i);
                    }
                }
                if let Some(i) = remove {
                    self.attachments.remove(i);
                }
            });
        }
        let mut send: Option<String> = None;
        feed::composer_frame(ui, |ui| {
            ui.horizontal(|ui| {
                // Private conversations are text-only for now: attachments would go to the server unencrypted.
                if !private && state.capabilities().channel_attachments && widgets::icon_button(ui, Icon::Clip, "Attach files").clicked() {
                    cx.act(Action::PickFiles { target: PickTarget::DmComposer, multiple: true });
                }
                ui.allocate_ui_with_layout(egui::vec2((ui.available_width() - 44.0).max(60.0), 0.0), Layout::top_down(Align::Min), |ui| {
                    let hint = if private && conv.kind != "group" {
                        let peer = conv.participants.iter().find(|p| Some(p.user_id) != state.my_id());
                        format!("Encrypted message to @{}…", peer.map(|p| p.username.as_str()).unwrap_or("user"))
                    } else {
                        format!("Message {}…", conversation_title(conv, state.my_id()))
                    };
                    let (resp, sent) = feed::composer_input_bare(ui, &mut self.draft, &hint, true);
                    send = sent;
                    if resp.changed() && !self.draft.is_empty() && self.last_typing.is_none_or(|t| t.elapsed().as_secs() >= 3) {
                        self.last_typing = Some(Instant::now());
                        cx.act(Action::SendTyping { channel: None, conversation: Some(conv.id) });
                    }
                });
                let can_send = !self.draft.trim().is_empty() || !self.attachments.is_empty();
                if widgets::send_button(ui, can_send).clicked() && can_send {
                    send = Some(std::mem::take(&mut self.draft).trim().to_string());
                }
            });
        });
        if let Some(content) = send.clone().filter(|c| private && !c.is_empty()) {
            // Private conversations only ever leave through the OpenMLS engine, never `SendDm`.
            cx.act(Action::MlsSend { conversation: conv.clone(), content, reply_to: self.reply_to.take() });
            return;
        }
        if let Some(content) = send.filter(|_| !private) {
            if !content.is_empty() || !self.attachments.is_empty() {
                // Plaintext only ever leaves this composer for conversations that aren't
                // MLS (policy gate above); it is tagged with the conversation's real mode.
                let req = SendDmMessageRequest {
                    content: Some(content),
                    ciphertext_b64: None,
                    encryption_mode: matches!(composer, Composer::EnabledNotPrivate).then(|| MODE_PENDING.to_string()),
                    epoch: None,
                    reply_to_id: self.reply_to.take(),
                    attachment_ids: None,
                    client_nonce: Some(Uuid::new_v4().to_string()),
                };
                cx.act(Action::SendDm { kind: conv.kind.clone(), id: conv.id, req, files: std::mem::take(&mut self.attachments) });
            }
        }
    }

    // ── Dialogs ────────────────────────────────────────────────────────────

    fn show_modal(&mut self, ctx: &egui::Context, cx: &mut Cx) {
        let close = match self.modal {
            Modal::None => return,
            Modal::New => self.new_dialog(ctx, cx),
            Modal::Rename => self.rename_dialog(ctx, cx),
            Modal::AddMembers => self.add_members_dialog(ctx, cx),
            Modal::Members => self.members_dialog(ctx, cx),
            Modal::Leave => self.leave_dialog(ctx, cx),
        };
        if close {
            self.modal = Modal::None;
        }
    }

    fn friend_picker(&mut self, ui: &mut Ui, friends: &[FriendUser], exclude: &[Uuid], multi: bool, cx: &mut Cx) -> Option<Uuid> {
        let mut chosen = None;
        egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
            let candidates: Vec<&FriendUser> = friends.iter().filter(|f| !exclude.contains(&f.user_id)).collect();
            if candidates.is_empty() {
                ui.label(theme::muted("No friends to choose from. Add friends first."));
            }
            for f in candidates {
                let selected = self.picked_users.contains(&f.user_id);
                let resp = widgets::list_row(ui, selected, |ui| {
                    ui.horizontal(|ui| {
                        widgets::avatar_on(ui, &f.display_name, 30.0, Some(cx.state.status_of(f.user_id, &f.status)), theme::CARD);
                        ui.label(&f.display_name);
                        if multi && selected {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                icons::icon(ui, Icon::Check, 16.0, theme::ACCENT);
                            });
                        }
                    });
                });
                if resp.clicked() {
                    if multi {
                        if !self.picked_users.remove(&f.user_id) {
                            self.picked_users.insert(f.user_id);
                        }
                    } else {
                        chosen = Some(f.user_id);
                    }
                }
            }
        });
        chosen
    }

    fn new_dialog(&mut self, ctx: &egui::Context, cx: &mut Cx) -> bool {
        let state = cx.state;
        let mut done = false;
        let group_ok = state.capabilities().group_dms;
        let dismissed = widgets::dialog(ctx, "new_message", "New DM", 440.0, |ui| {
            if group_ok {
                ui.horizontal(|ui| {
                    if widgets::chip(ui, "Direct Message", !self.new_group).clicked() {
                        self.new_group = false;
                    }
                    if widgets::chip(ui, "Group DM", self.new_group).clicked() {
                        self.new_group = true;
                    }
                });
            }
            if self.new_group {
                widgets::field(ui, "Group name (optional)", |ui| widgets::text_input(ui, &mut self.new_group_name, "Weekend plans"));
            }
            ui.label(theme::muted(if self.new_group { "Choose at least two friends" } else { "Choose a friend" }).size(12.5));
            match &state.friends {
                Load::Ready(friends) => {
                    let multi = self.new_group;
                    if let Some(user) = self.friend_picker(ui, friends, &[], multi, cx) {
                        cx.act(Action::CreateDm(user));
                        done = true;
                    }
                }
                Load::Failed(m) => {
                    widgets::error_banner(ui, m, None);
                }
                _ => widgets::loading(ui, "Loading friends"),
            }
            if self.new_group {
                ui.add_space(6.0);
                if widgets::primary_wide(ui, "Start Conversation", self.picked_users.len() >= 2).clicked() {
                    cx.act(Action::CreateGroup(kachd_protocol::dm::CreateGroupDmRequest {
                        name: Some(self.new_group_name.trim().to_string()).filter(|n| !n.is_empty()),
                        member_user_ids: self.picked_users.iter().copied().collect(),
                    }));
                    done = true;
                }
            }
        });
        dismissed || done
    }

    fn rename_dialog(&mut self, ctx: &egui::Context, cx: &mut Cx) -> bool {
        let Some(id) = self.selected else { return true };
        let mut done = false;
        let dismissed = widgets::dialog(ctx, "rename_group", "Rename Group", 420.0, |ui| {
            widgets::text_input(ui, &mut self.rename_text, "Group name");
            if widgets::primary_wide(ui, "Save", !self.rename_text.trim().is_empty()).clicked() {
                cx.act(Action::RenameGroup { id, name: self.rename_text.trim().to_string() });
                done = true;
            }
        });
        dismissed || done
    }

    fn add_members_dialog(&mut self, ctx: &egui::Context, cx: &mut Cx) -> bool {
        let Some(conv) = self.conv(cx.state).cloned() else {
            return true;
        };
        let state = cx.state;
        let existing: Vec<Uuid> = conv.participants.iter().map(|p| p.user_id).collect();
        let mut done = false;
        let dismissed = widgets::dialog(ctx, "add_members", "Add Members", 440.0, |ui| {
            match &state.friends {
                Load::Ready(friends) => {
                    self.friend_picker(ui, friends, &existing, true, cx);
                }
                Load::Failed(m) => {
                    widgets::error_banner(ui, m, None);
                }
                _ => widgets::loading(ui, "Loading friends"),
            }
            ui.add_space(6.0);
            if widgets::primary_wide(ui, "Add to Group", !self.picked_users.is_empty()).clicked() {
                cx.act(Action::AddGroupMembers { id: conv.id, users: self.picked_users.iter().copied().collect() });
                done = true;
            }
        });
        dismissed || done
    }

    fn members_dialog(&mut self, ctx: &egui::Context, cx: &mut Cx) -> bool {
        let Some(conv) = self.conv(cx.state).cloned() else {
            return true;
        };
        let me = cx.state.my_id();
        let is_owner = conv.owner_id.is_some() && conv.owner_id == me;
        widgets::dialog(ctx, "group_members", "Group Members", 440.0, |ui| {
            for p in &conv.participants {
                ui.horizontal(|ui| {
                    widgets::avatar_on(ui, &p.display_name, 30.0, Some(cx.state.status_of(p.user_id, &p.status)), theme::CARD);
                    ui.label(&p.display_name);
                    if conv.owner_id == Some(p.user_id) {
                        widgets::label_pill(ui, "Owner", None);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if is_owner && Some(p.user_id) != me {
                            if widgets::secondary_button(ui, "Remove Member").clicked() {
                                cx.act(Action::RemoveGroupMember { id: conv.id, user: p.user_id });
                            }
                            if widgets::secondary_button(ui, "Make Owner").clicked() {
                                cx.act(Action::TransferGroup { id: conv.id, new_owner: p.user_id });
                            }
                        }
                    });
                });
            }
            if !is_owner {
                ui.label(theme::faint("Only the group owner can remove people or transfer ownership."));
            }
        })
    }

    fn leave_dialog(&mut self, ctx: &egui::Context, cx: &mut Cx) -> bool {
        let Some(conv) = self.conv(cx.state).cloned() else {
            return true;
        };
        let me = cx.state.my_id();
        let owner = conv.owner_id.is_some() && conv.owner_id == me;
        let mut done = false;
        let mut left = false;
        let dismissed = widgets::dialog(ctx, "leave_group", "Leave Group", 420.0, |ui| {
            ui.label(theme::muted("You'll stop receiving messages from this group and it will disappear from your list."));
            if owner {
                ui.label(theme::muted("You own this group. Make someone else the owner first so it keeps working for everyone."));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if widgets::danger_button(ui, "Leave Group").clicked() {
                    cx.act(Action::LeaveGroup(conv.id));
                    left = true;
                    done = true;
                }
                if widgets::secondary_button(ui, "Stay").clicked() {
                    done = true;
                }
            });
        });
        if left {
            self.selected = None;
            self.loaded = None;
        }
        dismissed || done
    }
}

impl Default for MessagesView {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn user(id: Uuid, name: &str) -> FriendUser {
        FriendUser {
            user_id: id,
            username: name.to_lowercase(),
            display_name: name.into(),
            avatar_url: None,
            status: "offline".into(),
            custom_status: None,
        }
    }

    fn conv(kind: &str, name: Option<&str>, people: Vec<FriendUser>) -> DmConversationSummary {
        DmConversationSummary {
            id: Uuid::new_v4(),
            kind: kind.into(),
            name: name.map(String::from),
            owner_id: None,
            participants: people,
            mls_group_id: None,
            encryption_mode: "openmls-v1".into(),
            unread_count: 0,
            last_message_preview: None,
            last_message_at: None,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn titles_exclude_me_and_prefer_group_names() {
        let me = Uuid::new_v4();
        let c = conv("direct", None, vec![user(me, "Me"), user(Uuid::new_v4(), "Bo")]);
        assert_eq!(conversation_title(&c, Some(me)), "Bo");
        let g = conv("group", Some("Climbers"), vec![]);
        assert_eq!(conversation_title(&g, Some(me)), "Climbers");
        let many = conv("group", None, ["A", "B", "C", "D", "E"].map(|n| user(Uuid::new_v4(), n)).to_vec());
        assert_eq!(conversation_title(&many, None), "A, B and 3 others");
        assert_eq!(conversation_title(&conv("direct", None, vec![]), None), "Conversation");
    }

    #[test]
    fn filter_matches_title_or_username() {
        let me = Uuid::new_v4();
        let c = conv("direct", None, vec![user(me, "Me"), user(Uuid::new_v4(), "Bo Peep")]);
        assert!(matches_filter(&c, Some(me), "peep"));
        assert!(matches_filter(&c, Some(me), "  "));
        assert!(!matches_filter(&c, Some(me), "zzz"));
    }
}
