//! Application shell: session lifecycle, async plumbing, navigation rail and toasts.

use std::{
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

use chrono::Utc;
use eframe::egui::{self, vec2, Align, Align2, Color32, Frame, Layout, Margin, RichText, Sense, Stroke, TextureHandle};
use kachd_protocol::realtime::WsClientFrame;
use tokio::task::JoinHandle;

use crate::{
    actions::{self, Action, Intent},
    backend::Backend,
    config::{self, Config},
    crypto::{DmCrypto, NoEngine, MODE_MLS},
    icons::Icon,
    mls::ClientMlsCrypto,
    realtime::{Realtime, RtEvent, RtStatus, Subscriptions},
    state::{AppState, CallKind, Load, MlsSetup, Msg, Phase, PickTarget, PickedFile, Route, ToastKind},
    theme::{self, radius},
    views::{self, Cx},
    widgets,
};

/// Below this width panes collapse to one at a time.
pub const COMPACT_WIDTH: f32 = 820.0;

pub struct KachdApp {
    rt: Arc<tokio::runtime::Runtime>,
    ctx: egui::Context,
    config: Config,
    backend: Option<Backend>,
    pub state: AppState,
    tx: mpsc::Sender<Msg>,
    rx: mpsc::Receiver<Msg>,
    realtime: Option<Realtime>,
    subscribed: Subscriptions,
    crypto: Arc<dyn DmCrypto>,
    /// The real OpenMLS engine (same object as `crypto`), when its encrypted store opened.
    mls: Option<Arc<ClientMlsCrypto>>,
    mls_form: views::mls_setup::SetupForm,
    mls_sync_due: bool,
    last_mls_sync: Instant,
    pub route: Route,

    auth: views::auth::AuthView,
    home: views::home::HomeView,
    communities: views::communities::CommunitiesView,
    messages: views::messages::MessagesView,
    vault: views::vault::VaultView,
    notifications: views::notifications::NotificationsView,
    settings: views::settings::SettingsView,

    logo: Option<TextureHandle>,
    oidc_task: Option<JoinHandle<()>>,
    pending_server: Option<String>,
    session_started: Instant,
    network: bool,
    jump_open: bool,
    jump_query: String,
    jump_focus: bool,
    jump_selected: usize,
    pending_confirmation: Option<Action>,
    confirmation_granted: bool,
}

/// Decodes the embedded brand logo to RGBA.
pub fn logo_rgba() -> Option<(Vec<u8>, u32, u32)> {
    let img = image::load_from_memory(theme::logo_png()).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    Some((img.into_raw(), w, h))
}

pub fn window_icon() -> Option<egui::IconData> {
    logo_rgba().map(|(rgba, width, height)| egui::IconData { rgba, width, height })
}

impl KachdApp {
    pub fn new(cc: &eframe::CreationContext<'_>, rt: tokio::runtime::Runtime) -> Self {
        Self::build(cc.egui_ctx.clone(), Arc::new(rt), Config::load(), true)
    }

    /// Headless constructor for tests: no network, defaults for config.
    pub fn for_test(ctx: egui::Context, rt: Arc<tokio::runtime::Runtime>) -> Self {
        Self::build(ctx, rt, Config::default(), false)
    }

    fn build(ctx: egui::Context, rt: Arc<tokio::runtime::Runtime>, config: Config, network: bool) -> Self {
        theme::install_fonts(&ctx);
        theme::install_style(&ctx);
        let logo = logo_rgba().map(|(rgba, w, h)| {
            let image = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
            ctx.load_texture("kachd-logo", image, egui::TextureOptions::LINEAR)
        });
        let (tx, rx) = mpsc::channel();
        let server = config.server_url.clone();
        // Only the real app opens the encrypted store; headless tests use the cheap fallback.
        let mls = if network {
            match ClientMlsCrypto::open_default() {
                Ok(m) => Some(Arc::new(m)),
                Err(err) => {
                    tracing::warn!(%err, "private messaging disabled: could not open its encrypted store");
                    None
                }
            }
        } else {
            None
        };
        let crypto: Arc<dyn DmCrypto> = match &mls {
            Some(m) => m.clone(),
            None => Arc::new(NoEngine),
        };
        let mut app = Self {
            rt,
            ctx,
            backend: None,
            state: AppState::new(),
            tx,
            rx,
            realtime: None,
            subscribed: Subscriptions::default(),
            crypto,
            mls,
            mls_form: views::mls_setup::SetupForm::default(),
            mls_sync_due: false,
            last_mls_sync: Instant::now(),
            route: Route::Home,
            auth: views::auth::AuthView::new(&server),
            home: views::home::HomeView::default(),
            communities: views::communities::CommunitiesView::new(),
            messages: views::messages::MessagesView::new(),
            vault: views::vault::VaultView::new(),
            notifications: views::notifications::NotificationsView::default(),
            settings: views::settings::SettingsView::new(&server),
            logo,
            oidc_task: None,
            pending_server: None,
            session_started: Instant::now(),
            network,
            jump_open: false,
            jump_query: String::new(),
            jump_focus: false,
            jump_selected: 0,
            pending_confirmation: None,
            confirmation_granted: false,
            config,
        };
        app.restore_session();
        app
    }

    /// Swap in a different DM crypto (tests use this to simulate an enrolled device).
    pub fn set_crypto(&mut self, engine: Box<dyn DmCrypto>) {
        self.crypto = Arc::from(engine);
        self.mls = None;
    }

    // ── Async plumbing ─────────────────────────────────────────────────────

    fn spawn_task<F>(&self, fut: F) -> Option<JoinHandle<()>>
    where
        F: std::future::Future<Output = Vec<Msg>> + Send + 'static,
    {
        if !self.network {
            return None;
        }
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        Some(self.rt.spawn(async move {
            for m in fut.await {
                let _ = tx.send(m);
            }
            ctx.request_repaint();
        }))
    }

    fn restore_session(&mut self) {
        let Some(token) = self.config.token.clone() else {
            return;
        };
        let Ok(be) = Backend::new(&self.config.server_url, Some(token)) else {
            return;
        };
        self.state.phase = Phase::Restoring;
        self.backend = Some(be.clone());
        let origin = self.config.server_url.clone();
        self.spawn_task(async move {
            let mut out = vec![Msg::Restored(be.bootstrap().await)];
            if let Ok(anon) = Backend::new(&origin, None) {
                out.push(Msg::Descriptor(anon.descriptor().await));
            }
            out
        });
        if !self.network {
            self.state.phase = Phase::SignedOut;
        }
    }

    fn pump(&mut self) {
        let mut handled = 0;
        while let Ok(msg) = self.rx.try_recv() {
            self.handle(msg);
            handled += 1;
            if handled > 256 {
                self.ctx.request_repaint();
                break;
            }
        }
    }

    pub fn handle(&mut self, msg: Msg) {
        match &msg {
            Msg::AuthSession(Ok(r)) => {
                self.auth.busy = false;
                self.auth.waiting_for_browser = false;
                self.begin_session(r.token.clone());
            }
            Msg::AuthSession(Err(_)) => {
                self.auth.busy = false;
                self.auth.waiting_for_browser = false;
            }
            Msg::Restored(Err(e)) if e.is_unauthorized() => {
                self.config.token = None;
                self.config.save();
                self.backend = None;
            }
            Msg::Conversations(Ok(_)) | Msg::MlsStatusChanged => self.mls_sync_due = true,
            Msg::MlsSetup(MlsSetup::Done) => {
                self.mls_form = views::mls_setup::SetupForm::default();
                self.mls_sync_due = true;
            }
            Msg::OpenConversation(id) => {
                self.route = Route::Messages;
                self.messages.open(*id);
            }
            Msg::OpenChannel { community, channel } => {
                self.route = Route::Communities;
                self.communities.open_channel(*community, *channel);
            }
            _ => {}
        }
        self.state.apply(msg);
        if self.state.phase == Phase::SignedIn && self.realtime.is_none() && self.backend.is_some() {
            self.start_session();
        }
        for (target, files) in std::mem::take(&mut self.state.picked) {
            self.route_files(target, files);
        }
    }

    fn route_files(&mut self, target: PickTarget, files: Vec<PickedFile>) {
        match target {
            PickTarget::Vault => {
                self.route = Route::Vault;
                self.vault.accept_files(files);
            }
            PickTarget::ChannelComposer => self.communities.accept_files(files),
            PickTarget::DmComposer => self.messages.accept_files(files),
        }
    }

    fn begin_session(&mut self, token: String) {
        let origin = self.pending_server.take().unwrap_or_else(|| self.config.server_url.clone());
        self.config.server_url = origin.clone();
        self.config.token = Some(token.clone());
        self.config.remember_server(&origin);
        self.config.save();
        self.backend = Backend::new(&origin, Some(token)).ok();
        self.auth.clear_secrets();
        self.session_started = Instant::now();
    }

    fn start_session(&mut self) {
        let Some(be) = self.backend.clone() else {
            return;
        };
        self.route = Route::Home;
        if let Some(token) = be.token() {
            self.dispatch(Action::MlsAttach { origin: be.origin().to_string(), token: token.to_string() });
        }
        for a in [Action::LoadHome, Action::LoadCommunities, Action::LoadConversations, Action::LoadNotifications, Action::LoadFriends] {
            self.dispatch(a);
        }
        if self.network {
            let path = self.state.descriptor.data().map(|d| d.websocket_path.clone()).unwrap_or_else(|| "/api/v1/ws".into());
            if let (Ok(url), Some(token)) = (config::websocket_url(be.origin(), &path), be.token()) {
                let tx = self.tx.clone();
                let ctx = self.ctx.clone();
                self.realtime = Some(Realtime::spawn(self.rt.handle(), url, token.to_string(), move |ev| {
                    let _ = tx.send(match ev {
                        RtEvent::Status(s) => Msg::RealtimeStatus(s),
                        RtEvent::Event(e) => Msg::Realtime(e),
                    });
                    ctx.request_repaint();
                }));
            }
        }
    }

    fn sign_out_local(&mut self) {
        if let Some(mls) = self.mls.clone() {
            // Drops the in-memory session and every decrypted body; the sealed store stays on disk.
            if let Some(task) = self.spawn_task(async move {
                mls.detach().await;
                vec![]
            }) {
                drop(task);
            }
        }
        self.mls_form = views::mls_setup::SetupForm::default();
        self.realtime = None;
        self.subscribed = Subscriptions::default();
        self.backend = None;
        self.config.token = None;
        self.config.save();
        if let Some(t) = self.oidc_task.take() {
            t.abort();
        }
        self.state.apply(Msg::SignedOut);
        self.communities = views::communities::CommunitiesView::new();
        self.messages = views::messages::MessagesView::new();
        self.vault = views::vault::VaultView::new();
        self.notifications = views::notifications::NotificationsView::default();
        self.settings.reset();
        self.auth.busy = false;
        self.auth.waiting_for_browser = false;
        self.auth.set_server(&self.config.server_url.clone());
        self.route = Route::Home;
        self.jump_open = false;
        self.jump_query.clear();
    }

    /// Marks loads as in-flight immediately so views don't re-dispatch every frame.
    fn mark_loading(&mut self, action: &Action) {
        let s = &mut self.state;
        match action {
            Action::LoadMyFiles => s.my_files.begin(),
            Action::LoadAdmin { community, section } => s.admin.entry((*community, section.clone())).or_default().begin(),
            Action::LoadHome => s.home.begin(),
            Action::LoadCommunities => s.communities.begin(),
            Action::LoadDiscover { .. } => s.discover.begin(),
            Action::LoadChannels(c) => s.channels.entry(*c).or_default().begin(),
            Action::LoadMessages(c) => s.messages.entry(*c).or_default().begin(),
            Action::LoadMembers(c) => s.members.entry(*c).or_default().begin(),
            Action::LoadRoles(c) => s.roles.entry(*c).or_default().begin(),
            Action::LoadBans(c) => s.bans.entry(*c).or_default().begin(),
            Action::LoadAudit(c) => s.audit.entry(*c).or_default().begin(),
            Action::LoadThreads(c) => s.threads.entry(*c).or_default().begin(),
            Action::LoadThread(t) => s.thread_messages.entry(*t).or_default().begin(),
            Action::Search { .. } => s.search = Load::Loading,
            Action::LoadConversations => s.conversations.begin(),
            Action::LoadDmMessages { id, .. } => s.dm_messages.entry(*id).or_default().begin(),
            Action::LoadFriends => {
                s.friends.begin();
                s.friend_requests.begin();
                s.blocks.begin();
            }
            Action::LoadVault { commerce } => {
                s.vault_files.begin();
                if *commerce {
                    s.purchases.begin();
                    s.sales.begin();
                }
            }
            Action::LoadNotifications => s.notifications.begin(),
            Action::LoadAccount => {
                s.settings.begin();
                s.devices.begin();
            }
            Action::PreviewInvite(_) => s.invite_preview = Load::Loading,
            _ => {}
        }
    }

    pub fn dispatch(&mut self, action: Action) {
        if action.confirmation_title().is_some() && !std::mem::take(&mut self.confirmation_granted) {
            self.pending_confirmation = Some(action);
            return;
        }
        match action {
            Action::OpenRequests => {
                self.go(Route::Messages);
                self.messages.open_requests();
            }

            Action::Navigate(route) => self.go(route),
            Action::OpenCommunity(id) => {
                self.route = Route::Communities;
                let mut actions = Vec::new();
                let mut cx = Cx {
                    state: &self.state,
                    actions: &mut actions,
                    now: Utc::now(),
                    instant: Instant::now(),
                    compact: false,
                    crypto: &*self.crypto,
                    server_url: &self.config.server_url,
                };
                self.communities.select_community(&mut cx, id);
                for action in actions {
                    self.dispatch(action);
                }
            }
            Action::OpenChannel { community, channel } => {
                self.route = Route::Communities;
                self.communities.open_channel(community, channel);
            }
            Action::OpenConversation(id) => {
                self.route = Route::Messages;
                self.messages.open(id);
            }
            Action::CopyText(text) => {
                self.ctx.copy_text(text);
                self.state.push_toast(ToastKind::Info, "Copied");
            }
            Action::OpenUrl(url) => {
                if matches!(url::Url::parse(&url), Ok(u) if matches!(u.scheme(), "http" | "https")) && self.network {
                    let _ = open::that_detached(&url);
                }
            }
            Action::CancelOidc => {
                if let Some(t) = self.oidc_task.take() {
                    t.abort();
                }
                self.auth.busy = false;
                self.auth.waiting_for_browser = false;
            }
            Action::Intent(Intent::NewMessage) => {
                self.go(Route::Messages);
                self.messages.start_new_message();
                self.dispatch(Action::LoadFriends);
            }
            Action::Intent(intent) => {
                self.route = Route::Communities;
                self.communities.apply_intent(intent);
                self.dispatch(Action::LoadCommunities);
            }
            Action::SendTyping { channel, conversation } => {
                if let Some(rt) = &self.realtime {
                    rt.send(WsClientFrame::Typing { channel_id: channel, conversation_id: conversation });
                }
            }
            Action::SwitchServer { url } => {
                if let Some(be) = self.backend.clone() {
                    self.spawn_task(async move {
                        let _ = be.logout().await;
                        vec![]
                    });
                }
                self.config.server_url = url;
                self.sign_out_local();
            }
            Action::ReturnToCall => {
                let target = match self.state.active_call.as_ref().map(|c| &c.kind) {
                    Some(CallKind::Voice { channel_id, .. }) => {
                        self.state.find_channel(*channel_id).map(|c| Action::OpenChannel { community: c.community_id, channel: c.id })
                    }
                    Some(CallKind::Dm { call, .. }) => Some(Action::OpenConversation(call.conversation_id)),
                    None => None,
                };
                if let Some(t) = target {
                    self.dispatch(t);
                }
            }
            Action::SignOut => {
                if let Some(be) = self.backend.clone() {
                    self.spawn_task(async move {
                        let _ = be.logout().await;
                        vec![]
                    });
                }
                self.sign_out_local();
            }
            Action::ProbeServer { ref url } => {
                self.state.descriptor = Load::Loading;
                self.pending_server = Some(url.clone());
                self.run(action);
            }
            Action::SignIn { ref url, .. } | Action::Register { ref url, .. } => {
                self.state.auth_failure = None;
                self.pending_server = Some(url.clone());
                self.run(action);
            }
            Action::StartOidc { ref url } => {
                self.state.auth_failure = None;
                self.pending_server = Some(url.clone());
                let url = url.clone();
                let be = self.backend.clone().unwrap_or_else(|| Backend::new(&url, None).expect("http client"));
                self.oidc_task = self.spawn_task(async move { actions::run(be, Action::StartOidc { url }).await });
            }
            Action::MlsCloseSetup => self.state.mls_setup = MlsSetup::Closed,
            Action::MlsBeginSetup => {
                self.mls_form = views::mls_setup::SetupForm::default();
                self.state.mls_setup = MlsSetup::Working("Setting up private messaging");
                self.run(Action::MlsBeginSetup);
            }
            Action::MlsVerifyCode { realm_id, code } => {
                self.state.mls_setup = MlsSetup::Working("Checking your code");
                self.run(Action::MlsVerifyCode { realm_id, code });
            }
            Action::MlsFinishSetup { answers } => {
                self.state.mls_setup = MlsSetup::Working("Setting up this device");
                self.run(Action::MlsFinishSetup { answers });
            }
            Action::MarkNotificationRead(id) => {
                self.state.mark_notification_read_local(Some(id));
                self.run(Action::MarkNotificationRead(id));
            }
            Action::MarkAllNotificationsRead => {
                self.state.mark_notification_read_local(None);
                self.run(Action::MarkAllNotificationsRead);
            }
            Action::MarkChannelRead(id) => {
                self.state.clear_channel_unread(id);
                self.run(Action::MarkChannelRead(id));
            }
            Action::MarkDmRead(id) => {
                self.state.clear_dm_unread(id);
                self.run(Action::MarkDmRead(id));
            }
            other => {
                self.mark_loading(&other);
                self.run(other);
            }
        }
    }

    fn run(&mut self, action: Action) {
        let be = match &self.backend {
            Some(b) => b.clone(),
            None => match Backend::new(&self.config.server_url, None) {
                Ok(b) => b,
                Err(_) => return,
            },
        };
        self.spawn_task(actions::run_with(be, self.mls.clone(), action));
    }

    pub fn go(&mut self, route: Route) {
        if route != Route::Communities {
            self.state.webhook_created = None;
        }
        self.route = route;
        match route {
            Route::Home => self.dispatch(Action::LoadHome),
            Route::Messages => {
                self.dispatch(Action::LoadConversations);
                if self.state.friends.is_idle() {
                    self.dispatch(Action::LoadFriends);
                }
            }
            Route::Communities => self.dispatch(Action::LoadCommunities),
            Route::Vault => {
                let commerce = self.state.capabilities().vault_commerce;
                self.dispatch(Action::LoadVault { commerce });
            }
            Route::Notifications => self.dispatch(Action::LoadNotifications),
            Route::Settings => self.settings.reset(),
        }
    }

    // ── Per-frame housekeeping ─────────────────────────────────────────────

    fn sync_selection(&mut self) {
        self.state.open_channel = (self.route == Route::Communities).then(|| self.communities.selected_channel()).flatten();
        self.state.open_conversation = (self.route == Route::Messages).then(|| self.messages.selected()).flatten();
    }

    fn sync_subscriptions(&mut self) {
        let Some(rt) = &self.realtime else { return };
        let mut want = Subscriptions::default();
        if let Some(list) = self.state.conversations.data() {
            want.conversations = list.iter().map(|c| c.id).collect();
        }
        if let Some(list) = self.state.communities.data() {
            want.communities = list.iter().filter(|c| c.joined).map(|c| c.id).collect();
        }
        if let Some(ch) = self.state.open_channel {
            want.channels.insert(ch);
        }
        let add = Subscriptions {
            channels: want.channels.difference(&self.subscribed.channels).copied().collect(),
            conversations: want.conversations.difference(&self.subscribed.conversations).copied().collect(),
            communities: want.communities.difference(&self.subscribed.communities).copied().collect(),
        };
        let remove = Subscriptions {
            channels: self.subscribed.channels.difference(&want.channels).copied().collect(),
            conversations: self.subscribed.conversations.difference(&want.conversations).copied().collect(),
            communities: self.subscribed.communities.difference(&want.communities).copied().collect(),
        };
        let v = |s: &std::collections::BTreeSet<uuid::Uuid>| s.iter().copied().collect::<Vec<_>>();
        if add != Subscriptions::default() {
            rt.subscribe(&v(&add.channels), &v(&add.conversations), &v(&add.communities));
        }
        if remove != Subscriptions::default() {
            rt.unsubscribe(&v(&remove.channels), &v(&remove.conversations), &v(&remove.communities));
        }
        self.subscribed = want;
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if dropped.is_empty() || self.state.phase != Phase::SignedIn {
            return;
        }
        let files: Vec<PickedFile> = dropped
            .into_iter()
            .filter_map(|f| f.path)
            .filter_map(|path| {
                let meta = std::fs::metadata(&path).ok().filter(|m| m.is_file())?;
                Some(PickedFile { name: path.file_name()?.to_string_lossy().into_owned(), size: meta.len(), path })
            })
            .collect();
        if files.is_empty() {
            return;
        }
        match self.route {
            Route::Vault => self.route_files(PickTarget::Vault, files),
            Route::Communities if self.communities.selected_channel().is_some() => self.route_files(PickTarget::ChannelComposer, files),
            Route::Messages if self.messages.selected().is_some() => self.route_files(PickTarget::DmComposer, files),
            _ => self.state.push_toast(ToastKind::Info, "Open a channel, a conversation or the Vault, then drop the file."),
        }
    }

    // ── Frame ──────────────────────────────────────────────────────────────

    /// Draws one frame. Public so headless tests can drive it.
    pub fn frame(&mut self, ctx: &egui::Context) {
        self.pump();
        self.state.expire_toasts(Instant::now());
        self.handle_dropped_files(ctx);
        let mut actions: Vec<Action> = Vec::new();

        match self.state.phase {
            Phase::Restoring => self.splash(ctx),
            Phase::SignedOut => {
                egui::CentralPanel::default().frame(Frame::new().fill(theme::CANVAS_DEEP).inner_margin(Margin::same(16))).show(ctx, |ui| {
                    let mut cx = Cx {
                        state: &self.state,
                        actions: &mut actions,
                        now: Utc::now(),
                        instant: Instant::now(),
                        compact: false,
                        crypto: &*self.crypto,
                        server_url: &self.config.server_url,
                    };
                    self.auth.show(ui, &mut cx, self.logo.as_ref(), &self.config.recent_servers);
                });
            }
            Phase::SignedIn => self.shell(ctx, &mut actions),
        }
        if self.state.phase == Phase::SignedIn {
            views::mls_setup::show(ctx, &self.state, &mut self.mls_form, &mut actions);
        }
        if self.state.phase == Phase::SignedIn {
            self.quick_jump(ctx, &mut actions);
        }
        self.confirmation_dialog(ctx);
        self.toasts(ctx);

        for a in actions {
            self.dispatch(a);
        }
        if self.state.session_expired {
            self.state.session_expired = false;
            self.sign_out_local();
            self.state.push_toast(ToastKind::Error, "Your session has expired. Sign in again.");
        }
        self.sync_selection();
        self.sync_subscriptions();
        self.poll_private_messages(ctx);

        // Keep animations (spinners, toasts, call timer) ticking without busy-looping.
        let busy = !self.state.toasts.is_empty()
            || self.state.active_call.is_some()
            || matches!(self.state.phase, Phase::Restoring)
            || self.auth.busy;
        if busy {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
    }

    /// Keeps private conversations current: right after sign-in / enrollment / a conversation
    /// refresh, then every few seconds while Messages is open (slower elsewhere).
    fn poll_private_messages(&mut self, ctx: &egui::Context) {
        if self.mls.is_none() || self.state.phase != Phase::SignedIn || !self.crypto.can_send_private() {
            return;
        }
        let every = Duration::from_secs(if self.route == Route::Messages { 5 } else { 30 });
        ctx.request_repaint_after(every);
        if !self.mls_sync_due && self.last_mls_sync.elapsed() < every {
            return;
        }
        self.mls_sync_due = false;
        self.last_mls_sync = Instant::now();
        let conversations: Vec<_> = self
            .state
            .conversations
            .data()
            .map(|l| l.iter().filter(|c| c.encryption_mode == MODE_MLS).cloned().collect())
            .unwrap_or_default();
        if !conversations.is_empty() {
            self.dispatch(Action::MlsSync { conversations });
        }
    }

    fn splash(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().frame(Frame::new().fill(theme::CANVAS)).show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(ui.available_height() * 0.38);
                if let Some(tex) = &self.logo {
                    ui.add(egui::Image::new(tex).fit_to_exact_size(vec2(64.0, 64.0)));
                }
                ui.add_space(10.0);
                ui.spinner();
            });
        });
    }

    fn shell(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let compact = ctx.screen_rect().width() < COMPACT_WIDTH;
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::K)) {
            self.open_jump();
        }

        egui::SidePanel::left("rail")
            .exact_width(56.0)
            .resizable(false)
            .frame(Frame::new().fill(theme::CANVAS_DEEP).inner_margin(Margin::symmetric(10, 12)))
            .show(ctx, |ui| {
                ui.painter().vline(ui.max_rect().right() + 9.5, ui.max_rect().y_range(), Stroke::new(1.0_f32, theme::HAIRLINE));
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.vertical_centered(|ui| {
                    if let Some(tex) = &self.logo {
                        ui.add(egui::Image::new(tex).fit_to_exact_size(vec2(32.0, 32.0)));
                    }
                });
                ui.add_space(10.0);
                let items = [
                    (Route::Home, Icon::Home, 0),
                    (Route::Messages, Icon::Chat, self.state.unread_dms),
                    (Route::Communities, Icon::People, 0),
                    (Route::Vault, Icon::Vault, 0),
                    (Route::Notifications, Icon::Bell, self.state.unread_notifications),
                ];
                for (route, icon, badge) in items {
                    ui.vertical_centered(|ui| {
                        if widgets::rail_item(ui, icon, route.label(), self.route == route, badge).clicked() {
                            actions.push(Action::Navigate(route));
                        }
                    });
                }
                ui.add_space(8.0);
                widgets::separator(ui);
                ui.add_space(8.0);
                let dock_space = 92.0;
                egui::ScrollArea::vertical().id_salt("community_rail").max_height((ui.available_height() - dock_space).max(36.0)).show(
                    ui,
                    |ui| {
                        if let Some(list) = self.state.communities.data() {
                            for community in list.iter().filter(|c| c.joined) {
                                if widgets::community_squircle(
                                    ui,
                                    &community.name,
                                    self.route == Route::Communities && self.communities.selected_community() == Some(community.id),
                                    community.unread_count,
                                )
                                .clicked()
                                {
                                    self.route = Route::Communities;
                                    let mut cx = Cx {
                                        state: &self.state,
                                        actions,
                                        now: Utc::now(),
                                        instant: Instant::now(),
                                        compact,
                                        crypto: &*self.crypto,
                                        server_url: &self.config.server_url,
                                    };
                                    self.communities.select_community(&mut cx, community.id);
                                }
                            }
                        }
                        if widgets::rail_item(ui, Icon::Plus, "Explore Communities", false, 0).clicked() {
                            actions.push(Action::Intent(Intent::Discover));
                        }
                    },
                );
                ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
                    ui.add_space(4.0);
                    if let Some(me) = self.state.me() {
                        let status = self.state.status_of(me.id, &me.status).to_string();
                        let resp = widgets::avatar_on(ui, &me.display_name, 32.0, Some(&status), theme::CANVAS_DEEP);
                        if resp
                            .interact(Sense::click())
                            .on_hover_text(format!("{} ({})", me.display_name, crate::format::status_label(&status)))
                            .clicked()
                        {
                            actions.push(Action::Navigate(Route::Settings));
                        }
                    }
                    ui.add_space(4.0);
                });
            });

        if !compact {
            egui::SidePanel::left("context_sidebar")
                .exact_width(248.0)
                .resizable(false)
                .frame(Frame::new().fill(theme::CANVAS).inner_margin(Margin::ZERO))
                .show(ctx, |ui| self.context_sidebar(ui, actions));
        }
        if compact && self.state.active_call.is_some() {
            egui::TopBottomPanel::bottom("compact_call_dock")
                .frame(Frame::new().fill(theme::SURFACE_2).inner_margin(10))
                .show(ctx, |ui| self.call_dock(ui, actions));
        }
        egui::CentralPanel::default()
            .frame(Frame::new().fill(theme::SURFACE_1).inner_margin(Margin::same(if compact { 8 } else { 16 })))
            .show(ctx, |ui| {
                if self.realtime.is_some()
                    && self.state.realtime != RtStatus::Live
                    && self.session_started.elapsed() > Duration::from_secs(5)
                {
                    widgets::info_banner(ui, "Reconnecting to the server. New DMs will appear when it's back.");
                    ui.add_space(6.0);
                }
                let mut cx = Cx {
                    state: &self.state,
                    actions,
                    now: Utc::now(),
                    instant: Instant::now(),
                    compact,
                    crypto: &*self.crypto,
                    server_url: &self.config.server_url,
                };
                match self.route {
                    Route::Home => self.home.show(ui, &mut cx),
                    Route::Messages => self.messages.show(ui, &mut cx),
                    Route::Communities => self.communities.show(ui, &mut cx),
                    Route::Vault => self.vault.show(ui, &mut cx),
                    Route::Notifications => self.notifications.show(ui, &mut cx),
                    Route::Settings => self.settings.show(ui, &mut cx),
                }
            });
    }

    fn open_jump(&mut self) {
        self.jump_open = true;
        self.jump_query.clear();
        self.jump_focus = true;
        self.jump_selected = 0;
    }

    fn call_dock(&self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        if let Some(active) = &self.state.active_call {
            let incoming = matches!(&active.kind, CallKind::Dm { call, .. } if call.status == "ringing" && Some(call.initiated_by) != self.state.my_id());
            ui.horizontal(|ui| {
                if let CallKind::Dm { title, .. } = &active.kind {
                    widgets::avatar(ui, title, 24.0, None);
                }
                let (dot, _) = ui.allocate_exact_size(vec2(10.0, 18.0), Sense::hover());
                widgets::status_dot(ui.painter(), dot.center(), 3.0, if incoming { "offline" } else { "online" }, theme::SURFACE_2);
                let title = match &active.kind {
                    CallKind::Dm { title, .. } => title,
                    CallKind::Voice { channel_name, .. } => channel_name,
                };
                if ui.add(egui::Label::new(theme::row_title(title)).truncate().sense(Sense::click())).clicked() {
                    actions.push(Action::ReturnToCall);
                }
                if !incoming {
                    let elapsed = active.started.elapsed().as_secs();
                    ui.label(theme::tabular(format!("{:02}:{:02}", elapsed / 60, elapsed % 60)));
                }
            });
            if incoming {
                ui.label(theme::faint("Incoming call"));
            }
            ui.horizontal(|ui| match &active.kind {
                CallKind::Dm { call, title } if incoming => {
                    if widgets::primary_button(ui, "Accept").clicked() {
                        actions.push(Action::AnswerCall { call: call.clone(), title: title.clone(), accept: true });
                    }
                    if widgets::danger_button(ui, "Decline").clicked() {
                        actions.push(Action::AnswerCall { call: call.clone(), title: title.clone(), accept: false });
                    }
                }
                CallKind::Voice { channel_id, .. } => {
                    if widgets::icon_button(
                        ui,
                        if self.state.voice_muted { Icon::MicOff } else { Icon::Mic },
                        if self.state.voice_muted { "Unmute" } else { "Mute" },
                    )
                    .clicked()
                    {
                        actions.push(Action::SetVoiceFlags {
                            channel: *channel_id,
                            muted: !self.state.voice_muted,
                            deafened: self.state.voice_deafened,
                        });
                    }
                    if widgets::icon_button(ui, Icon::Speaker, if self.state.voice_deafened { "Undeafen" } else { "Deafen" }).clicked() {
                        actions.push(Action::SetVoiceFlags {
                            channel: *channel_id,
                            muted: self.state.voice_muted,
                            deafened: !self.state.voice_deafened,
                        });
                    }
                    if widgets::danger_button(ui, "Leave Voice").clicked() {
                        actions.push(Action::LeaveCall(active.kind.clone()));
                    }
                }
                CallKind::Dm { .. } => {
                    if widgets::danger_button(ui, "End Call").clicked() {
                        actions.push(Action::LeaveCall(active.kind.clone()));
                    }
                }
            });
            widgets::separator(ui);
        }
    }

    fn context_sidebar(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.painter().vline(ui.max_rect().right() - 0.5, ui.max_rect().y_range(), Stroke::new(1.0_f32, theme::HAIRLINE));
        egui::TopBottomPanel::bottom("user_dock")
            .exact_height(if self.state.active_call.is_some() { 154.0 } else { 56.0 })
            .resizable(false)
            .frame(Frame::new().fill(theme::SURFACE_2).inner_margin(Margin::symmetric(12, 10)))
            .show_inside(ui, |ui| {
                ui.painter().hline(ui.max_rect().x_range(), ui.max_rect().top() - 9.5, Stroke::new(1.0_f32, theme::HAIRLINE));
                self.call_dock(ui, actions);
                ui.horizontal(|ui| {
                    if let Some(me) = self.state.me() {
                        let status = self.state.status_of(me.id, &me.status);
                        widgets::avatar_on(ui, &me.display_name, 32.0, Some(status), theme::SURFACE_2);
                        ui.allocate_ui(vec2((ui.available_width() - 40.0).max(40.0), 32.0), |ui| {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.add(
                                    egui::Label::new(RichText::new(format!("@{}", me.username)).size(12.0).color(theme::INK)).truncate(),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(views::auth::host_label(&self.config.server_url))
                                            .font(theme::tabular_font(10.0))
                                            .color(theme::INK_MUTED),
                                    )
                                    .truncate(),
                                );
                            });
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::icon_button(ui, Icon::Gear, "Settings").clicked() {
                                actions.push(Action::Navigate(Route::Settings));
                            }
                        });
                    }
                });
            });
        let title = if self.route == Route::Communities {
            self.state
                .communities
                .data()
                .and_then(|list| list.iter().find(|c| Some(c.id) == self.communities.selected_community()))
                .map(|c| c.name.as_str())
                .unwrap_or("Communities")
        } else {
            self.route.label()
        };
        Frame::new().inner_margin(Margin::symmetric(16, 0)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.set_min_height(51.0);
                ui.add(egui::Label::new(theme::subheading(title)).truncate());
            });
        });
        widgets::separator(ui);
        Frame::new().inner_margin(Margin::symmetric(12, 10)).show(ui, |ui| {
            let trigger = Frame::new()
                .fill(theme::SURFACE_2)
                .stroke(Stroke::new(1.0_f32, theme::HAIRLINE))
                .corner_radius(radius(theme::R_CONTROL))
                .inner_margin(Margin::symmetric(8, 5))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        crate::icons::icon(ui, Icon::Search, 13.0, theme::INK_MUTED);
                        ui.label(RichText::new("Search or jump…").size(11.5).color(theme::INK_SECONDARY));
                        widgets::keycap_badge(ui, if cfg!(target_os = "macos") { "⌘K" } else { "Ctrl+K" });
                    })
                });
            if ui
                .interact(trigger.response.rect, ui.id().with("jump_trigger"), Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            {
                self.open_jump();
            }
            ui.add_space(10.0);
            let mut cx = Cx {
                state: &self.state,
                actions,
                now: Utc::now(),
                instant: Instant::now(),
                compact: false,
                crypto: &*self.crypto,
                server_url: &self.config.server_url,
            };
            match self.route {
                Route::Communities => self.communities.list_pane(ui, &mut cx),
                Route::Messages => self.messages.list_pane(ui, &mut cx),
                Route::Vault => self.vault.sidebar(ui, &mut cx),
                Route::Notifications => self.notifications.sidebar(ui),
                Route::Settings => self.settings.sidebar(ui),
                Route::Home => {
                    ui.label(theme::section_label("Activity"));
                    for (filter, label, icon) in [
                        (views::home::Filter::All, "All activity", Icon::Home),
                        (views::home::Filter::Mentions, "Mentions", Icon::Chat),
                        (views::home::Filter::Unread, "Unread channels", Icon::Bell),
                    ] {
                        if widgets::sidebar_row(ui, label, icon, self.home.filter == filter, 0).clicked() {
                            self.home.filter = filter;
                        }
                    }
                    ui.add_space(18.0);
                    ui.label(theme::section_label("Quick actions"));
                    for (label, icon, intent) in [
                        ("New DM", Icon::Chat, Intent::NewMessage),
                        ("Create Community", Icon::Plus, Intent::CreateCommunity),
                        ("Join by Invite", Icon::Link, Intent::JoinInvite),
                    ] {
                        if widgets::sidebar_row(ui, label, icon, false, 0).clicked() {
                            cx.act(Action::Intent(intent));
                        }
                    }
                }
            }
        });
    }

    fn quick_jump(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        if !self.jump_open {
            return;
        }
        let mut chosen = None;
        let close = widgets::dialog(ctx, "quick_jump", "Search or jump", 520.0, |ui| {
            let input = widgets::search_bar(ui, &mut self.jump_query, "Go to a page, community or conversation");
            if self.jump_focus {
                input.request_focus();
                self.jump_focus = false;
            }
            if input.changed() {
                self.jump_selected = 0;
            }
            let query = self.jump_query.trim().to_lowercase();
            let mut results = Vec::new();
            for route in Route::ALL {
                if route.label().to_lowercase().contains(&query) {
                    results.push((route.label().to_string(), Icon::ChevronRight, Action::Navigate(route)));
                }
            }
            if let Some(list) = self.state.communities.data() {
                for c in list.iter().filter(|c| c.joined) {
                    if c.name.to_lowercase().contains(&query) {
                        results.push((c.name.clone(), Icon::People, Action::OpenCommunity(c.id)));
                    }
                    if let Some(channels) = self.state.channels.get(&c.id).and_then(Load::data) {
                        for channel in channels {
                            let label = format!("#{} · {}", channel.name, c.name);
                            if label.to_lowercase().contains(&query) {
                                results.push((
                                    label,
                                    views::communities::channel_icon(&channel.kind),
                                    Action::OpenChannel { community: c.id, channel: channel.id },
                                ));
                            }
                        }
                    }
                }
            }
            if let Some(list) = self.state.conversations.data() {
                for c in list {
                    let title = views::messages::conversation_title(c, self.state.my_id());
                    if title.to_lowercase().contains(&query) {
                        results.push((title, Icon::Chat, Action::OpenConversation(c.id)));
                    }
                }
            }
            let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
            let moved = ui.input(|i| i.key_pressed(egui::Key::ArrowDown) || i.key_pressed(egui::Key::ArrowUp));
            if !results.is_empty() {
                if ui.input(|i| i.key_pressed(egui::Key::ArrowDown)) {
                    self.jump_selected = (self.jump_selected + 1) % results.len();
                }
                if ui.input(|i| i.key_pressed(egui::Key::ArrowUp)) {
                    self.jump_selected = (self.jump_selected + results.len() - 1) % results.len();
                }
                self.jump_selected = self.jump_selected.min(results.len() - 1);
            }
            egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                if results.is_empty() {
                    ui.label(theme::muted("No destinations found"));
                }
                for (index, (label, icon, action)) in results.into_iter().enumerate() {
                    let row = widgets::sidebar_row(ui, &label, icon, index == self.jump_selected, 0);
                    if index == self.jump_selected && moved {
                        row.scroll_to_me(Some(Align::Center));
                    }
                    if row.clicked() || (index == self.jump_selected && enter) {
                        chosen = Some(action);
                    }
                }
            });
            widgets::separator(ui);
            ui.horizontal(|ui| {
                widgets::keycap_badge(ui, "Enter");
                ui.label(theme::faint("Open"));
                widgets::keycap_badge(ui, "Esc");
                ui.label(theme::faint("Close"));
            });
        });
        if let Some(action) = chosen {
            actions.push(action);
            self.jump_open = false;
        }
        if close {
            self.jump_open = false;
        }
    }

    fn confirmation_dialog(&mut self, ctx: &egui::Context) {
        let Some(action) = self.pending_confirmation.clone() else {
            return;
        };
        let title = action.confirmation_title().unwrap_or("Confirm");
        let mut confirm = false;
        let mut cancel = false;
        let close = widgets::dialog(ctx, "destructive_confirmation", title, 400.0, |ui| {
            ui.label(theme::muted("This action cannot be undone."));
            ui.horizontal(|ui| {
                cancel = widgets::secondary_button(ui, "Cancel").clicked();
                confirm = widgets::danger_button(ui, title).clicked();
            });
        });
        if confirm {
            self.pending_confirmation = None;
            self.confirmation_granted = true;
            self.dispatch(action);
        } else if close || cancel {
            self.pending_confirmation = None;
        }
    }

    fn toasts(&mut self, ctx: &egui::Context) {
        if self.state.toasts.is_empty() {
            return;
        }
        let mut dismiss = Vec::new();
        let mut retry = Vec::new();
        egui::Area::new(egui::Id::new("toasts")).anchor(Align2::RIGHT_BOTTOM, vec2(-16.0, -16.0)).order(egui::Order::Tooltip).show(
            ctx,
            |ui| {
                ui.set_max_width(360.0);
                for t in &self.state.toasts {
                    let (color, stroke) = match t.kind {
                        ToastKind::Error => (theme::DANGER, Stroke::new(1.0_f32, theme::DANGER.gamma_multiply(0.5))),
                        ToastKind::Info => (theme::TEXT, Stroke::new(1.0_f32, theme::BORDER)),
                    };
                    Frame::new()
                        .fill(theme::CARD)
                        .stroke(stroke)
                        .corner_radius(radius(theme::R_CARD))
                        .inner_margin(Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(RichText::new(&t.text).color(color)).wrap());
                            ui.horizontal(|ui| {
                                if let Some(action) = &t.retry {
                                    if widgets::ghost_button(ui, "Try Again").clicked() {
                                        retry.push(action.clone());
                                        dismiss.push(t.id);
                                    }
                                }
                                if widgets::icon_button(ui, Icon::Close, "Close").clicked() {
                                    dismiss.push(t.id);
                                }
                            });
                        });
                    ui.add_space(6.0);
                }
            },
        );
        self.state.toasts.retain(|t| !dismiss.contains(&t.id));
        for action in retry {
            self.dispatch(action);
        }
    }
}

impl eframe::App for KachdApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.frame(ctx);
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        let c: Color32 = theme::CANVAS;
        [c.r() as f32 / 255.0, c.g() as f32 / 255.0, c.b() as f32 / 255.0, 1.0]
    }
}

#[cfg(test)]
mod shell_tests {
    use super::*;

    fn app() -> (KachdApp, egui::Context) {
        let ctx = egui::Context::default();
        let runtime = Arc::new(tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap());
        let mut app = KachdApp::for_test(ctx.clone(), runtime);
        app.state.phase = Phase::SignedIn;
        (app, ctx)
    }

    fn frame(app: &mut KachdApp, ctx: &egui::Context, width: f32, events: Vec<egui::Event>) -> egui::FullOutput {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, vec2(width, 800.0))),
                events,
                ..Default::default()
            },
            |ctx| app.frame(ctx),
        )
    }

    fn key(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key { key, physical_key: None, pressed: true, repeat: false, modifiers }
    }

    #[test]
    fn command_jump_opens_navigates_and_closes_at_both_window_sizes() {
        for width in [1280.0, 640.0] {
            let (mut app, ctx) = app();
            frame(&mut app, &ctx, width, vec![]);
            frame(&mut app, &ctx, width, vec![key(egui::Key::K, egui::Modifiers::COMMAND)]);
            assert!(app.jump_open, "command shortcut must work at {width}px");
            frame(&mut app, &ctx, width, vec![key(egui::Key::ArrowDown, egui::Modifiers::NONE)]);
            frame(&mut app, &ctx, width, vec![key(egui::Key::Enter, egui::Modifiers::NONE)]);
            assert_eq!(app.route, Route::Messages);
            app.open_jump();
            frame(&mut app, &ctx, width, vec![]);
            app.jump_query = "Vault".into();
            frame(&mut app, &ctx, width, vec![key(egui::Key::Enter, egui::Modifiers::NONE)]);
            assert_eq!(app.route, Route::Vault);
            assert!(!app.jump_open);
            app.open_jump();
            frame(&mut app, &ctx, width, vec![]);
            frame(&mut app, &ctx, width, vec![key(egui::Key::Escape, egui::Modifiers::NONE)]);
            assert!(!app.jump_open, "Escape must dismiss the palette");
        }
    }

    #[test]
    fn every_desktop_route_keeps_the_56px_rail_and_248px_context_sidebar() {
        let (mut app, ctx) = app();
        for route in Route::ALL {
            app.route = route;
            let mut output = frame(&mut app, &ctx, 1280.0, vec![]);
            for _ in 0..2 {
                output = frame(&mut app, &ctx, 1280.0, vec![]);
            }
            let panels: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Rect(rect) => Some(rect),
                    _ => None,
                })
                .collect();
            assert!(
                panels.iter().any(|rect| rect.fill == theme::CANVAS_DEEP && (rect.rect.width() - 56.0).abs() < 1.0),
                "rail missing on {route:?}"
            );
            assert!(
                panels.iter().any(|rect| rect.fill == theme::CANVAS && (rect.rect.width() - 248.0).abs() < 1.0),
                "context missing on {route:?}"
            );
        }
    }
}
