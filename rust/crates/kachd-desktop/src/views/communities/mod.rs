//! Communities: directory, channel list, message feed, threads, search and moderation.

use std::time::Instant;

use eframe::egui::{self, Align, Frame, Layout, Margin, RichText, Ui};
use kachd_protocol::{
    community::{ChannelInfo, CommunitySummary},
    messaging::MessageItem,
    permissions::Permission,
};
use uuid::Uuid;

use crate::{
    actions::{Action, Intent},
    format,
    icons::{self, Icon},
    state::{Load, PickTarget, PickedFile},
    theme,
    views::{
        feed::{self, Bubble, BubbleEvent, BubbleOpts},
        Cx,
    },
    widgets,
};

mod modals;
mod panels;

pub use panels::PERMISSION_NAMES;

pub const TOPICS: [&str; 8] = ["Gaming", "Music", "Technology", "Art", "Education", "Science", "Community", "Business"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Joined,
    Discover,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Panel {
    None,
    Threads,
    Search,
    Members,
    Pins,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modal {
    None,
    CreateCommunity,
    CreateChannel,
    EditCommunity,
    EditChannel,
    JoinInvite,
    CreateInvite,
    CreatePoll,
    LeaveCommunity,
    Moderate { member: Uuid, name: String, action: crate::backend::ModAction },
    EditRole { role: Option<Uuid> },
}

pub struct CommunitiesView {
    pub(super) tab: Tab,
    pub(super) filter: String,
    pub(super) selected_community: Option<Uuid>,
    pub(super) selected_channel: Option<Uuid>,
    /// Channel whose messages we've requested (detects selection changes).
    loaded_channel: Option<Uuid>,
    pub(super) topic: Option<String>,
    pub(super) panel: Panel,

    draft: String,
    reply_to: Option<Uuid>,
    editing: Option<(Uuid, String)>,
    attachments: Vec<PickedFile>,
    last_typing: Option<Instant>,
    stick_bottom: bool,

    pub(super) modal: Modal,
    pub(super) f: modals::Forms,
    pub(super) p: panels::PanelState,
}

pub struct Perms(pub u64);

impl Perms {
    pub fn has(&self, bit: u64) -> bool {
        Permission::has(self.0, bit)
    }
}

/// Channels grouped by category, ordered by position. Uncategorised channels go first.
pub fn group_channels(channels: &[ChannelInfo]) -> Vec<(String, Vec<&ChannelInfo>)> {
    let mut sorted: Vec<&ChannelInfo> = channels.iter().collect();
    sorted.sort_by(|a, b| a.position.cmp(&b.position).then(a.name.cmp(&b.name)));
    let mut groups: Vec<(String, Vec<&ChannelInfo>)> = Vec::new();
    for c in sorted {
        let cat = c.category_name.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "Channels".into());
        match groups.iter_mut().find(|(n, _)| *n == cat) {
            Some((_, list)) => list.push(c),
            None => groups.push((cat, vec![c])),
        }
    }
    groups
}

pub fn channel_icon(kind: &str) -> Icon {
    match kind {
        "announcement" => Icon::Megaphone,
        "file" | "media" => Icon::File,
        "voice" | "stage" => Icon::Speaker,
        "forum" => Icon::Thread,
        _ => Icon::Hash,
    }
}

pub fn is_voice(kind: &str) -> bool {
    matches!(kind, "voice" | "stage")
}

pub fn filter_communities<'a>(list: &'a [CommunitySummary], query: &str) -> Vec<&'a CommunitySummary> {
    let q = query.trim().to_lowercase();
    list.iter().filter(|c| c.joined && (q.is_empty() || c.name.to_lowercase().contains(&q))).collect()
}

impl CommunitiesView {
    pub fn new() -> Self {
        Self {
            tab: Tab::Joined,
            filter: String::new(),
            selected_community: None,
            selected_channel: None,
            loaded_channel: None,
            topic: None,
            panel: Panel::None,
            draft: String::new(),
            reply_to: None,
            editing: None,
            attachments: Vec::new(),
            last_typing: None,
            stick_bottom: true,
            modal: Modal::None,
            f: modals::Forms::default(),
            p: panels::PanelState::default(),
        }
    }

    pub fn selected_channel(&self) -> Option<Uuid> {
        self.selected_channel
    }

    pub fn selected_community(&self) -> Option<Uuid> {
        self.selected_community
    }

    pub fn open_channel(&mut self, community: Uuid, channel: Uuid) {
        self.tab = Tab::Joined;
        self.selected_community = Some(community);
        self.selected_channel = Some(channel);
    }

    pub fn apply_intent(&mut self, intent: Intent) {
        match intent {
            Intent::Discover => self.tab = Tab::Discover,
            Intent::JoinInvite => self.modal = Modal::JoinInvite,
            Intent::CreateCommunity => self.modal = Modal::CreateCommunity,
            // Handled by the shell (it opens Messages), never routed here.
            Intent::NewMessage => {}
        }
    }

    pub fn accept_files(&mut self, files: Vec<PickedFile>) {
        for f in files {
            if !self.attachments.contains(&f) {
                self.attachments.push(f);
            }
        }
    }

    fn community<'a>(&self, state: &'a crate::state::AppState) -> Option<&'a CommunitySummary> {
        let id = self.selected_community?;
        state.communities.data()?.iter().find(|c| c.id == id)
    }

    fn channel<'a>(&self, state: &'a crate::state::AppState) -> Option<&'a ChannelInfo> {
        let ch = self.selected_channel?;
        state.channels.get(&self.selected_community?)?.data()?.iter().find(|c| c.id == ch)
    }

    pub fn select_community(&mut self, cx: &mut Cx, id: Uuid) {
        self.tab = Tab::Joined;
        if self.selected_community != Some(id) {
            self.selected_community = Some(id);
            self.selected_channel = None;
            self.panel = Panel::None;
            self.reset_composer();
        }
        if !cx.state.channels.contains_key(&id) {
            cx.act(Action::LoadChannels(id));
        }
    }

    fn select_channel(&mut self, id: Uuid) {
        if self.selected_channel != Some(id) {
            self.selected_channel = Some(id);
            self.reset_composer();
            self.p.open_thread = None;
            self.stick_bottom = true;
        }
    }

    fn reset_composer(&mut self) {
        self.draft.clear();
        self.reply_to = None;
        self.editing = None;
        self.attachments.clear();
    }

    pub fn show(&mut self, ui: &mut Ui, cx: &mut Cx) {
        if self.selected_community.is_none() && self.tab == Tab::Joined {
            if let Some(community) = cx.state.communities.data().and_then(|list| list.iter().find(|c| c.joined)) {
                self.select_community(cx, community.id);
            }
        }
        // Keep per-community channel data flowing and detect channel changes.
        if let Some(cid) = self.selected_community {
            if self
                .selected_channel
                .is_some_and(|id| cx.state.channels.get(&cid).and_then(Load::data).is_some_and(|list| !list.iter().any(|ch| ch.id == id)))
            {
                self.selected_channel = None;
            }
            if self.selected_channel.is_none() {
                if let Some(ch) = cx
                    .state
                    .channels
                    .get(&cid)
                    .and_then(Load::data)
                    .and_then(|v| v.iter().find(|ch| ch.kind == "text").or_else(|| v.iter().find(|ch| !is_voice(&ch.kind))))
                {
                    self.select_channel(ch.id);
                }
            }
            if !cx.state.channels.contains_key(&cid) {
                cx.act(Action::LoadChannels(cid));
            }
        }
        if self.loaded_channel != self.selected_channel {
            self.loaded_channel = self.selected_channel;
            if let Some(ch) = self.selected_channel {
                cx.act(Action::LoadMessages(ch));
                cx.act(Action::MarkChannelRead(ch));
                cx.act(Action::LoadThreads(ch));
                cx.act(Action::LoadVoice(ch));
            }
        }
        if self.tab == Tab::Discover && cx.state.discover.is_idle() {
            cx.act(Action::LoadDiscover { query: self.filter.clone(), topic: self.topic.clone() });
        }

        let width = ui.available_width();
        let panel_open = self.panel != Panel::None && self.selected_channel.is_some();
        let compact = cx.compact;

        if compact {
            if panel_open {
                self.right_panel(ui, cx);
            } else if self.selected_channel.is_some() {
                self.feed_pane(ui, cx);
            } else {
                self.list_pane(ui, cx);
            }
        } else {
            if panel_open && width > 720.0 {
                egui::SidePanel::right("communities_panel")
                    .exact_width(260.0)
                    .resizable(false)
                    .frame(Frame::new().fill(theme::SURFACE).inner_margin(Margin::same(14)))
                    .show_inside(ui, |ui| {
                        ui.painter().vline(
                            ui.max_rect().left() - 14.5,
                            ui.max_rect().y_range(),
                            egui::Stroke::new(1.0_f32, theme::HAIRLINE),
                        );
                        self.right_panel(ui, cx);
                    });
            }
            egui::CentralPanel::default().frame(Frame::new().inner_margin(Margin::ZERO)).show_inside(ui, |ui| {
                if panel_open && width <= 720.0 {
                    self.right_panel(ui, cx);
                } else {
                    self.feed_pane(ui, cx);
                }
            });
        }
        self.show_modal(ui.ctx(), cx);
    }

    // ── Left pane ──────────────────────────────────────────────────────────

    pub fn list_pane(&mut self, ui: &mut Ui, cx: &mut Cx) {
        let state = cx.state;
        ui.horizontal(|ui| {
            ui.label(theme::section_label("Communities"));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let plus = widgets::icon_button(ui, Icon::Plus, "Create or join");
                widgets::popup_menu(ui, &plus, |ui| {
                    ui.set_min_width(180.0);
                    if ui.button("Create Community").clicked() {
                        self.modal = Modal::CreateCommunity;
                    }
                    if ui.button("Join by Invite").clicked() {
                        self.modal = Modal::JoinInvite;
                    }
                });
            });
        });
        let search = widgets::search_bar(
            ui,
            &mut self.filter,
            if self.tab == Tab::Discover { "Search the directory" } else { "Search your communities" },
        );
        if self.tab == Tab::Discover && search.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            cx.act(Action::LoadDiscover { query: self.filter.clone(), topic: self.topic.clone() });
        }
        ui.horizontal(|ui| {
            if widgets::chip(ui, "Joined", self.tab == Tab::Joined).clicked() {
                self.tab = Tab::Joined;
            }
            if widgets::chip(ui, "Explore", self.tab == Tab::Discover).clicked() {
                self.tab = Tab::Discover;
                cx.act(Action::LoadDiscover { query: self.filter.clone(), topic: self.topic.clone() });
            }
        });
        ui.add_space(4.0);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.tab {
            Tab::Joined => self.joined_list(ui, cx, state),
            Tab::Discover => self.discover_list(ui, cx, state),
        });
    }

    fn joined_list(&mut self, ui: &mut Ui, cx: &mut Cx, state: &crate::state::AppState) {
        match &state.communities {
            Load::Idle | Load::Loading => widgets::loading(ui, "Loading communities"),
            Load::Failed(m) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadCommunities);
                }
            }
            Load::Ready(list) => {
                let shown = filter_communities(list, &self.filter);
                if shown.is_empty() {
                    let (t, b) = if self.filter.trim().is_empty() {
                        ("No communities yet", "Join one from the directory or create your own.")
                    } else {
                        ("No matches", "Nothing you've joined matches that search.")
                    };
                    if widgets::empty_state(ui, t, b, Some("Explore Communities")) {
                        self.tab = Tab::Discover;
                        cx.act(Action::LoadDiscover { query: String::new(), topic: None });
                    }
                    return;
                }
                for c in shown {
                    let selected = self.selected_community == Some(c.id);
                    let resp = widgets::list_row(ui, selected && self.selected_channel.is_none(), |ui| {
                        ui.horizontal(|ui| {
                            widgets::community_avatar(ui, &c.name);
                            ui.vertical(|ui| {
                                ui.label(theme::row_title(&c.name));
                                ui.label(theme::faint(format::count_noun(c.member_count, "member")));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if c.unread_count > 0 && !selected {
                                    widgets::count_pill(ui, c.unread_count);
                                }
                            });
                        });
                    });
                    if resp.clicked() {
                        self.select_community(cx, c.id);
                    }
                    if selected {
                        self.channel_list(ui, cx, state, c);
                    }
                }
            }
        }
    }

    fn channel_list(&mut self, ui: &mut Ui, cx: &mut Cx, state: &crate::state::AppState, c: &CommunitySummary) {
        let perms = Perms(c.my_permissions);
        let menu = widgets::icon_button(ui, Icon::Gear, "Community Settings");
        widgets::popup_menu(ui, &menu, |ui| {
            if perms.has(Permission::MANAGE_COMMUNITY) && ui.button("Edit Community").clicked() {
                self.f.c_name = c.name.clone();
                self.f.c_desc = c.description.clone().unwrap_or_default();
                self.f.c_topic = c.topic.clone().unwrap_or_default();
                self.f.c_vis = modals::VISIBILITIES.iter().position(|(value, _)| *value == c.visibility).unwrap_or(0);
                self.modal = Modal::EditCommunity;
            }
            if Some(c.owner_id) == state.my_id() && widgets::danger_button(ui, "Delete Community").clicked() {
                cx.act(Action::DeleteCommunity(c.id));
            }
        });
        ui.indent(("channels", c.id), |ui| match state.channels.get(&c.id) {
            None | Some(Load::Idle) | Some(Load::Loading) => widgets::loading(ui, "Loading channels"),
            Some(Load::Failed(m)) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadChannels(c.id));
                }
            }
            Some(Load::Ready(channels)) => {
                if channels.is_empty() {
                    ui.label(theme::muted("No channels yet."));
                }
                for voice in [false, true] {
                    let group: Vec<_> = channels.iter().filter(|channel| is_voice(&channel.kind) == voice).collect();
                    if group.is_empty() {
                        continue;
                    }
                    ui.add_space(8.0);
                    ui.label(theme::section_label(if voice { "Voice channels" } else { "Text channels" }));
                    for channel in group {
                        let selected = self.selected_channel == Some(channel.id);
                        let participants = state.voice.get(&channel.id).map_or(0, |members| members.len());
                        let label = if voice && participants > 0 {
                            format!("{} · {}", channel.name, participants)
                        } else {
                            channel.name.clone()
                        };
                        let row = widgets::sidebar_row(
                            ui,
                            &label,
                            channel_icon(&channel.kind),
                            selected,
                            if selected { 0 } else { channel.unread_count },
                        );
                        if row.clicked() {
                            self.select_channel(channel.id);
                            cx.act(Action::MarkChannelRead(channel.id));
                        }
                    }
                }
                if perms.has(Permission::MANAGE_CHANNELS) && widgets::ghost_button(ui, "Create Channel").clicked() {
                    self.modal = Modal::CreateChannel;
                }
            }
        });
    }

    fn discover_list(&mut self, ui: &mut Ui, cx: &mut Cx, state: &crate::state::AppState) {
        ui.horizontal_wrapped(|ui| {
            if widgets::chip(ui, "All", self.topic.is_none()).clicked() {
                self.topic = None;
                cx.act(Action::LoadDiscover { query: self.filter.clone(), topic: None });
            }
            for t in TOPICS {
                if widgets::chip(ui, t, self.topic.as_deref() == Some(t)).clicked() {
                    self.topic = Some(t.to_string());
                    cx.act(Action::LoadDiscover { query: self.filter.clone(), topic: Some(t.to_string()) });
                }
            }
        });
        ui.add_space(6.0);
        match &state.discover {
            Load::Idle | Load::Loading => widgets::loading(ui, "Searching the directory"),
            Load::Failed(m) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadDiscover { query: self.filter.clone(), topic: self.topic.clone() });
                }
            }
            Load::Ready(list) if list.is_empty() => {
                widgets::empty_state(ui, "No communities found", "Try another topic or a different search.", None);
            }
            Load::Ready(list) => {
                for c in list {
                    widgets::card(ui, |ui| {
                        ui.horizontal(|ui| {
                            widgets::community_avatar(ui, &c.name);
                            ui.vertical(|ui| {
                                ui.label(theme::row_title(&c.name));
                                ui.label(theme::faint(format::count_noun(c.member_count, "member")));
                            });
                        });
                        if let Some(d) = c.description.as_ref().filter(|d| !d.is_empty()) {
                            ui.add(egui::Label::new(theme::muted(d.chars().take(140).collect::<String>())).wrap());
                        }
                        ui.horizontal(|ui| {
                            if let Some(t) = &c.topic {
                                widgets::label_pill(ui, t, None);
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if c.joined {
                                    ui.label(theme::faint("Joined"));
                                } else if widgets::primary_button(ui, "Join Community").clicked() {
                                    cx.act(Action::JoinCommunity(c.id));
                                }
                            });
                        });
                    });
                    ui.add_space(4.0);
                }
            }
        }
    }

    // ── Feed ───────────────────────────────────────────────────────────────

    fn feed_pane(&mut self, ui: &mut Ui, cx: &mut Cx) {
        let state = cx.state;
        let (Some(community), Some(channel)) = (self.community(state), self.channel(state)) else {
            if self.selected_channel.is_some() {
                widgets::loading(ui, "Opening channel");
            } else {
                widgets::empty_state(
                    ui,
                    "No channels yet",
                    "Choose a community, then a channel, to read and post. Messages in communities are stored on your server and are not end-to-end encrypted.",
                    None,
                );
            }
            return;
        };
        let (community, channel) = (community.clone(), channel.clone());
        let perms = Perms(community.my_permissions);

        // Header
        ui.horizontal(|ui| {
            ui.set_min_height(51.0);
            ui.allocate_ui_with_layout(
                egui::vec2((ui.available_width() - 212.0).max(80.0), 51.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    if cx.compact && widgets::icon_button(ui, Icon::ChevronLeft, "Back").clicked() {
                        self.selected_channel = None;
                        self.loaded_channel = None;
                    }
                    icons::icon(ui, channel_icon(&channel.kind), 18.0, theme::INK_MUTED);
                    let title_width = (channel.name.chars().count() as f32 * 9.0).min(ui.available_width() * 0.65);
                    ui.add_sized(egui::vec2(title_width, 24.0), egui::Label::new(theme::subheading(&channel.name)).truncate());
                    if let Some(topic) = channel.topic.as_ref().filter(|topic| !topic.is_empty()) {
                        ui.add(egui::Label::new(theme::muted(topic).size(12.0)).truncate());
                    }
                },
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 3.0;
                if state.capabilities().channel_polls && widgets::icon_button(ui, Icon::Poll, "Create Poll").clicked() {
                    self.f.poll_reset();
                    self.modal = Modal::CreatePoll;
                }
                if state.capabilities().pins
                    && widgets::icon_button_colored(
                        ui,
                        Icon::Pin,
                        "Pins",
                        if self.panel == Panel::Pins { theme::PRIMARY } else { theme::INK_SECONDARY },
                    )
                    .clicked()
                {
                    self.panel = if self.panel == Panel::Pins { Panel::None } else { Panel::Pins };
                }
                let more = widgets::icon_button(ui, Icon::More, "Community");
                widgets::popup_menu(ui, &more, |ui| {
                    ui.set_min_width(190.0);
                    if perms.has(Permission::MANAGE_COMMUNITY) && ui.button("Edit Community").clicked() {
                        self.f.c_name = community.name.clone();
                        self.f.c_desc = community.description.clone().unwrap_or_default();
                        self.f.c_topic = community.topic.clone().unwrap_or_default();
                        self.f.c_vis = modals::VISIBILITIES.iter().position(|(value, _)| *value == community.visibility).unwrap_or(0);
                        self.modal = Modal::EditCommunity;
                    }
                    if Some(community.owner_id) == state.my_id() && widgets::danger_button(ui, "Delete Community").clicked() {
                        cx.act(Action::DeleteCommunity(community.id));
                    }
                    if perms.has(Permission::MANAGE_CHANNELS) {
                        if ui.button("Edit Channel").clicked() {
                            self.f.ch_name = channel.name.clone();
                            self.f.ch_topic = channel.topic.clone().unwrap_or_default();
                            self.f.ch_category = channel.category_name.clone().unwrap_or_default();
                            self.modal = Modal::EditChannel;
                        }
                        if widgets::danger_button(ui, "Delete Channel").clicked() {
                            cx.act(Action::DeleteChannel { community: community.id, id: channel.id });
                        }
                    }
                    if perms.has(Permission::CREATE_INVITES) && ui.button("Invite People").clicked() {
                        self.f.invite_reset();
                        self.modal = Modal::CreateInvite;
                    }
                    if perms.has(Permission::MANAGE_CHANNELS) && ui.button("Create Channel").clicked() {
                        self.modal = Modal::CreateChannel;
                    }
                    if ui.add(egui::Button::new(RichText::new("Leave Community").color(theme::DANGER))).clicked() {
                        self.modal = Modal::LeaveCommunity;
                    }
                });
                for (icon, tip, panel) in [
                    (Icon::People, "Members & moderation", Panel::Members),
                    (Icon::Search, "Search", Panel::Search),
                    (Icon::Thread, "Threads", Panel::Threads),
                ] {
                    let active = self.panel == panel;
                    if widgets::icon_button_colored(ui, icon, tip, if active { theme::ACCENT } else { theme::TEXT_MUTED }).clicked() {
                        self.panel = if active { Panel::None } else { panel };
                        if !active {
                            self.on_open_panel(cx, community.id, channel.id);
                        }
                    }
                }
            });
        });
        widgets::separator(ui);

        if is_voice(&channel.kind) {
            self.voice_body(ui, cx, &channel);
            return;
        }

        // Composer (bottom), then feed fills the rest.
        egui::TopBottomPanel::bottom("channel_composer")
            .show_separator_line(false)
            .frame(Frame::new().inner_margin(Margin { left: 0, right: 0, top: 12, bottom: 12 }))
            .show_inside(ui, |ui| self.composer(ui, cx, &channel, &perms));
        self.message_list(ui, cx, &channel, &perms);
    }

    fn on_open_panel(&mut self, cx: &mut Cx, community: Uuid, channel: Uuid) {
        match self.panel {
            Panel::Threads => cx.act(Action::LoadThreads(channel)),
            Panel::Members => {
                cx.act(Action::LoadMembers(community));
                cx.act(Action::LoadRoles(community));
            }
            _ => {}
        }
    }

    fn voice_body(&mut self, ui: &mut Ui, cx: &mut Cx, channel: &ChannelInfo) {
        let state = cx.state;
        let in_this = matches!(&state.active_call, Some(c) if matches!(&c.kind, crate::state::CallKind::Voice { channel_id, .. } if *channel_id == channel.id));
        widgets::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(theme::subheading("Voice"));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !cx.state.capabilities().voice_channels {
                        ui.label(theme::faint("Voice isn't enabled on this server."));
                    } else if in_this {
                        if widgets::danger_button(ui, "Leave Voice").clicked() {
                            if let Some(c) = &state.active_call {
                                cx.act(Action::LeaveCall(c.kind.clone()));
                            }
                        }
                    } else if widgets::primary_button(ui, "Join Voice").clicked() {
                        cx.act(Action::JoinVoice { channel: channel.id, name: channel.name.clone() });
                    }
                });
            });
            ui.add_space(6.0);
            let parts = state.voice.get(&channel.id).map(Vec::as_slice).unwrap_or(&[]);
            if parts.is_empty() {
                ui.label(theme::muted("No one is in this channel."));
            }
            for p in parts {
                ui.horizontal(|ui| {
                    widgets::avatar_on(ui, &p.display_name, 30.0, Some(state.status_of(p.user_id, "online")), theme::CARD);
                    ui.label(&p.display_name);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if p.muted {
                            icons::icon(ui, Icon::MicOff, 16.0, theme::TEXT_FAINT);
                        }
                    });
                });
            }
            ui.add_space(6.0);
            ui.label(theme::faint("Audio and video aren't available in this desktop build yet. Joining shows you in the room and lets others see you're here."));
        });
    }

    fn message_list(&mut self, ui: &mut Ui, cx: &mut Cx, channel: &ChannelInfo, perms: &Perms) {
        let state = cx.state;
        match state.messages.get(&channel.id) {
            None | Some(Load::Idle) | Some(Load::Loading) => widgets::loading(ui, "Loading messages"),
            Some(Load::Failed(m)) => {
                if widgets::failed(ui, m) {
                    cx.act(Action::LoadMessages(channel.id));
                }
            }
            Some(Load::Ready(list)) if list.is_empty() => {
                widgets::empty_state(ui, &format!("Welcome to #{}", channel.name), "No messages yet. Say hello.", None);
            }
            Some(Load::Ready(list)) => {
                let me = state.my_id();
                let today = format::local_date(cx.now);
                let mut events: Vec<BubbleEvent> = Vec::new();
                egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(self.stick_bottom).show(ui, |ui| {
                    let mut prev: Option<&MessageItem> = None;
                    let mut prev_day = None;
                    for m in list {
                        let day = format::local_date(m.created_at);
                        if prev_day != Some(day) {
                            feed::day_separator(ui, &format::day_label(day, today));
                            prev_day = Some(day);
                        }
                        let grouped = m.reply_to_id.is_none()
                            && feed::continues(prev.map(|p| p.author_id), prev.map(|p| p.created_at), m.author_id, m.created_at)
                            && m.poll.is_none();
                        let reply = m
                            .reply_to_id
                            .and_then(|rid| list.iter().find(|x| x.id == rid).map(|x| (x.author_display_name.clone(), x.content.clone())));
                        let mine = Some(m.author_id) == me;
                        let bubble = Bubble {
                            id: m.id,
                            author_name: &m.author_display_name,
                            author_status: Some(state.status_of(m.author_id, "offline")),
                            content: &m.content,
                            locked: false,
                            created_at: m.created_at,
                            edited: m.edited_at.is_some(),
                            deleted: m.deleted_at.is_some(),
                            pinned: m.pinned,
                            mine,
                            reply,
                            attachments: &m.attachments,
                            reactions: &m.reactions,
                            poll: m.poll.as_ref(),
                        };
                        let opts = BubbleOpts {
                            can_react: state.capabilities().channel_reactions,
                            can_reply: true,
                            can_thread: state.capabilities().threads,
                            can_pin: state.capabilities().pins
                                && (perms.has(Permission::MANAGE_CHANNELS) || perms.has(Permission::DELETE_MESSAGES)),
                            can_edit: state.capabilities().channel_message_mutations,
                            can_delete: state.capabilities().channel_message_mutations && (mine || perms.has(Permission::DELETE_MESSAGES)),
                        };
                        events.extend(feed::draw(ui, &bubble, opts, grouped));
                        prev = Some(m);
                    }
                });
                self.handle_events(cx, channel, list, events);
            }
        }
    }

    fn handle_events(&mut self, cx: &mut Cx, channel: &ChannelInfo, list: &[MessageItem], events: Vec<BubbleEvent>) {
        for ev in events {
            match ev {
                BubbleEvent::Reply(id) => self.reply_to = Some(id),
                BubbleEvent::React { id, emoji, on } => cx.act(Action::React { channel: channel.id, message: id, emoji, on }),
                BubbleEvent::Edit(id) => {
                    if let Some(m) = list.iter().find(|m| m.id == id) {
                        self.editing = Some((id, m.content.clone()));
                    }
                }
                BubbleEvent::Delete(id) => cx.act(Action::DeleteMessage { channel: channel.id, message: id }),
                BubbleEvent::Pin(id, pinned) => cx.act(Action::Pin { channel: channel.id, message: id, pinned }),
                BubbleEvent::Thread(id) => {
                    self.p.new_thread_root = Some(id);
                    self.p.new_thread_title =
                        list.iter().find(|m| m.id == id).map(|m| m.content.chars().take(60).collect()).unwrap_or_default();
                    self.panel = Panel::Threads;
                    self.p.open_thread = None;
                    cx.act(Action::LoadThreads(channel.id));
                }
                BubbleEvent::Download { url, name } => cx.act(Action::DownloadUrl { url, name }),
                BubbleEvent::Vote { poll, options } => cx.act(Action::VotePoll { channel: channel.id, poll, options }),
                BubbleEvent::Copy(text) => cx.act(Action::CopyText(text)),
                BubbleEvent::OpenUrl(url) => cx.act(Action::OpenUrl(url)),
            }
        }
    }

    fn composer(&mut self, ui: &mut Ui, cx: &mut Cx, channel: &ChannelInfo, perms: &Perms) {
        let state = cx.state;
        let typing = state.typing_names(channel.id, cx.instant);
        ui.label(theme::faint(match typing.len() {
            0 => String::new(),
            1 => format!("{} is typing…", typing[0]),
            2 => format!("{} and {} are typing…", typing[0], typing[1]),
            _ => "Several people are typing…".into(),
        }));
        // Replying / editing banners
        if let Some(rid) = self.reply_to {
            let who = state
                .messages
                .get(&channel.id)
                .and_then(Load::data)
                .and_then(|l| l.iter().find(|m| m.id == rid))
                .map(|m| m.author_display_name.clone())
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
            let mut done = false;
            ui.label(theme::muted("Editing message. Enter to save, Esc to cancel."));
            let (resp, sent) = feed::composer_input(ui, text, "Edit message", true);
            if let Some(new_text) = sent {
                cx.act(Action::EditMessage { channel: channel.id, message: id, content: new_text });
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
        // Attachment chips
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
        let can_attach = state.capabilities().channel_attachments && perms.has(Permission::UPLOAD_FILES);
        let mut send: Option<String> = None;
        feed::composer_frame(ui, |ui| {
            ui.horizontal(|ui| {
                if can_attach && widgets::icon_button(ui, Icon::Clip, "Attach files").clicked() {
                    cx.act(Action::PickFiles { target: PickTarget::ChannelComposer, multiple: true });
                }
                if state.capabilities().channel_polls && widgets::icon_button(ui, Icon::Poll, "Create Poll").clicked() {
                    self.f.poll_reset();
                    self.modal = Modal::CreatePoll;
                }
                ui.allocate_ui_with_layout(egui::vec2((ui.available_width() - 44.0).max(60.0), 0.0), Layout::top_down(Align::Min), |ui| {
                    let (resp, sent) = feed::composer_input_bare(ui, &mut self.draft, &format!("Message #{}", channel.name), true);
                    if let Some(t) = sent {
                        send = Some(t);
                    }
                    if resp.changed() && !self.draft.is_empty() && self.last_typing.is_none_or(|t| t.elapsed().as_secs() >= 3) {
                        self.last_typing = Some(Instant::now());
                        cx.act(Action::SendTyping { channel: Some(channel.id), conversation: None });
                    }
                });
                let can_send = !self.draft.trim().is_empty() || !self.attachments.is_empty();
                if widgets::send_button(ui, can_send).clicked() && can_send {
                    send = Some(std::mem::take(&mut self.draft).trim().to_string());
                }
            });
        });
        if let Some(content) = send {
            if !content.is_empty() || !self.attachments.is_empty() {
                cx.act(Action::SendMessage {
                    channel: channel.id,
                    content,
                    reply_to: self.reply_to.take(),
                    files: std::mem::take(&mut self.attachments),
                });
                self.stick_bottom = true;
            }
        }
    }
}

impl Default for CommunitiesView {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn ch(name: &str, cat: Option<&str>, pos: i32, kind: &str) -> ChannelInfo {
        ChannelInfo {
            id: Uuid::new_v4(),
            community_id: Uuid::nil(),
            category_name: cat.map(String::from),
            name: name.into(),
            topic: None,
            kind: kind.into(),
            position: pos,
            nsfw: false,
            slowmode_seconds: 0,
            unread_count: 0,
            last_message_at: None,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn channels_group_by_category_in_position_order() {
        let list = vec![
            ch("voice-1", Some("Hangout"), 5, "voice"),
            ch("general", None, 0, "text"),
            ch("news", None, 1, "announcement"),
            ch("lounge", Some("Hangout"), 4, "voice"),
        ];
        let groups = group_channels(&list);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].0, "Channels");
        assert_eq!(groups[0].1.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["general", "news"]);
        assert_eq!(groups[1].0, "Hangout");
        assert_eq!(groups[1].1[0].name, "lounge");
    }

    #[test]
    fn every_channel_kind_has_an_icon_and_voice_is_detected() {
        for k in ["text", "announcement", "file", "voice", "stage", "forum", "media"] {
            let _ = channel_icon(k);
        }
        assert!(is_voice("voice") && is_voice("stage") && !is_voice("text"));
    }

    #[test]
    fn joined_filter_ignores_unjoined_and_matches_case_insensitively() {
        let mk = |name: &str, joined: bool| CommunitySummary {
            id: Uuid::new_v4(),
            slug: name.into(),
            name: name.into(),
            description: None,
            icon_url: None,
            banner_url: None,
            owner_id: Uuid::nil(),
            visibility: "public".into(),
            topic: None,
            member_count: 1,
            unread_count: 0,
            joined,
            my_role: None,
            my_permissions: 0,
            created_at: Utc::now(),
        };
        let list = vec![mk("Rustaceans", true), mk("Gardeners", true), mk("Rust Hidden", false)];
        assert_eq!(filter_communities(&list, "RUST").len(), 1);
        assert_eq!(filter_communities(&list, "").len(), 2);
    }

    #[test]
    fn permission_helper_matches_bitfield() {
        let p = Perms(Permission::KICK_MEMBERS | Permission::BAN_MEMBERS);
        assert!(p.has(Permission::KICK_MEMBERS));
        assert!(!p.has(Permission::MANAGE_ROLES));
    }
}
