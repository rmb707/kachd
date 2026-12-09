//! Application state and pure reducers.
//!
//! Async work (see `actions.rs`) never touches state directly: it returns [`Msg`]
//! values which [`AppState::apply`] folds in. Realtime frames take the same path, so
//! every change is deterministic and unit-testable without a window or a server.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use kachd_protocol::{
    auth::*,
    community::*,
    discovery::{InstanceDescriptor, ServerCapabilities},
    dm::*,
    messaging::*,
    notifications::NotificationItem,
    realtime::WsServerEvent,
    vault::*,
    voice::*,
};
use uuid::Uuid;

use crate::{backend::ApiError, realtime::RtStatus};

// ── Loading slots ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub enum Load<T> {
    #[default]
    Idle,
    Loading,
    Ready(T),
    Failed(String),
}

impl<T> Load<T> {
    pub fn data(&self) -> Option<&T> {
        match self {
            Load::Ready(t) => Some(t),
            _ => None,
        }
    }

    pub fn data_mut(&mut self) -> Option<&mut T> {
        match self {
            Load::Ready(t) => Some(t),
            _ => None,
        }
    }

    pub fn is_loading(&self) -> bool {
        matches!(self, Load::Loading)
    }

    pub fn is_idle(&self) -> bool {
        matches!(self, Load::Idle)
    }

    /// Marks a (re)load as started without discarding data we already have.
    pub fn begin(&mut self) {
        if !matches!(self, Load::Ready(_)) {
            *self = Load::Loading;
        }
    }

    /// Folds a result in. A failed *refresh* keeps the stale data and returns the error
    /// so the caller can raise a toast; a failed first load becomes `Failed`.
    pub fn settle(&mut self, res: Result<T, ApiError>) -> Option<ApiError> {
        match res {
            Ok(v) => {
                *self = Load::Ready(v);
                None
            }
            Err(e) => {
                if !matches!(self, Load::Ready(_)) {
                    *self = Load::Failed(e.user_message());
                }
                Some(e)
            }
        }
    }
}

// ── Navigation ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Route {
    Home,
    Messages,
    Communities,
    Vault,
    Notifications,
    Settings,
}

impl Route {
    pub const ALL: [Route; 6] = [Route::Home, Route::Messages, Route::Communities, Route::Vault, Route::Notifications, Route::Settings];

    pub fn label(self) -> &'static str {
        match self {
            Route::Home => "Home",
            Route::Messages => "Messages",
            Route::Communities => "Communities",
            Route::Vault => "Vault",
            Route::Notifications => "Alerts",
            Route::Settings => "Settings",
        }
    }
}

// ── Session ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// Checking a stored token on launch.
    Restoring,
    SignedOut,
    SignedIn,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub user: UserSummary,
    pub capabilities: ServerCapabilities,
    pub instance_name: String,
}

#[derive(Debug, Clone)]
pub enum CallKind {
    Voice { channel_id: Uuid, channel_name: String },
    Dm { call: DmCallInfo, title: String },
}

#[derive(Debug, Clone)]
pub struct ActiveCall {
    pub kind: CallKind,
    pub started: Instant,
}

impl ActiveCall {
    pub fn title(&self) -> String {
        match &self.kind {
            CallKind::Voice { channel_name, .. } => format!("Voice: {channel_name}"),
            CallKind::Dm { title, call } => {
                format!("{} with {title}", if call.video { "Video call" } else { "Call" })
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Error,
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub id: u64,
    pub kind: ToastKind,
    pub text: String,
    pub created: Instant,
    pub retry: Option<crate::actions::Action>,
}

pub const TOAST_TTL: Duration = Duration::from_secs(6);
pub const TYPING_TTL: Duration = Duration::from_secs(6);

// ── Private-messaging setup wizard ──────────────────────────────────────────

/// Where the "Set Up This Device" flow stands.
#[derive(Clone, PartialEq, Eq, Default)]
pub enum MlsSetup {
    #[default]
    Closed,
    /// A step is running (label shown next to the spinner).
    Working(&'static str),
    /// An 8-digit code was emailed; waiting for it.
    Code {
        realm_id: String,
        realm_origin: String,
        error: Option<String>,
    },
    /// Write the phrase down, then retype the requested words.
    Phrase {
        phrase: String,
        positions: Vec<usize>,
        error: Option<String>,
    },
    Done,
    Failed(String),
}

impl std::fmt::Debug for MlsSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The recovery phrase must never end up in logs or panic output.
        match self {
            MlsSetup::Phrase { positions, .. } => f.debug_struct("Phrase").field("positions", positions).finish_non_exhaustive(),
            MlsSetup::Closed => f.write_str("Closed"),
            MlsSetup::Working(s) => f.debug_tuple("Working").field(s).finish(),
            MlsSetup::Code { error, .. } => f.debug_struct("Code").field("error", error).finish_non_exhaustive(),
            MlsSetup::Done => f.write_str("Done"),
            MlsSetup::Failed(e) => f.debug_tuple("Failed").field(e).finish(),
        }
    }
}

// ── Messages from async work and realtime ──────────────────────────────────

type Res<T> = Result<T, ApiError>;

#[derive(Debug, Clone)]
pub enum Msg {
    WebhookCreated {
        community: Uuid,
        url: String,
    },
    RetryAvailable(crate::actions::Action),
    MyFiles(Res<Vec<VaultFileItem>>),
    TrustedDevices(Res<kachd_protocol::secure::DeviceListView>),
    Admin {
        community: Uuid,
        section: String,
        res: Res<Vec<serde_json::Value>>,
    },
    VoiceFlags {
        muted: bool,
        deafened: bool,
    },
    Descriptor(Res<InstanceDescriptor>),
    /// Fresh sign-in / registration / OIDC claim.
    AuthSession(Res<AuthSessionResponse>),
    /// Stored token validated on launch.
    Restored(Res<BootstrapResponse>),
    SignedOut,
    Toast(ToastKind, String),
    Error(ApiError),
    Realtime(WsServerEvent),
    RealtimeStatus(RtStatus),

    Home(Res<Vec<HomeActivityItem>>),
    Communities(Res<Vec<CommunitySummary>>),
    Discover(Res<Vec<CommunitySummary>>),
    Channels {
        community: Uuid,
        res: Res<Vec<ChannelInfo>>,
    },
    Messages {
        channel: Uuid,
        res: Res<Vec<MessageItem>>,
    },
    MessageSaved(MessageItem),
    Members {
        community: Uuid,
        res: Res<Vec<CommunityMember>>,
    },
    Roles {
        community: Uuid,
        res: Res<Vec<CommunityRole>>,
    },
    Bans {
        community: Uuid,
        res: Res<Vec<BannedMemberRecord>>,
    },
    Audit {
        community: Uuid,
        res: Res<Vec<AuditLogEntry>>,
    },
    Threads {
        channel: Uuid,
        res: Res<Vec<ThreadSummary>>,
    },
    ThreadMessages {
        thread: Uuid,
        res: Res<Vec<MessageItem>>,
    },
    Search(Res<SearchResponse>),
    InvitePreview(Res<InviteInfo>),
    InviteCreated(InviteInfo),
    Voice {
        channel: Uuid,
        participants: Vec<VoiceParticipant>,
    },
    CallStarted {
        call: DmCallInfo,
        title: String,
    },
    VoiceJoined {
        channel_id: Uuid,
        channel_name: String,
    },
    CallEnded,

    Conversations(Res<Vec<DmConversationSummary>>),
    DmMessages {
        conversation: Uuid,
        res: Res<Vec<DmMessageItem>>,
    },
    DmMessageSaved(DmMessageItem),
    Friends(Res<Vec<FriendUser>>),
    FriendRequests(Res<Vec<FriendRequestItem>>),
    Blocks(Res<Vec<FriendUser>>),

    VaultFiles(Res<Vec<VaultFileItem>>),
    Purchases(Res<Vec<VaultPurchaseRecord>>),
    Sales(Res<Vec<VaultSaleRecord>>),

    Notifications(Res<Vec<NotificationItem>>),
    Devices(Res<Vec<DeviceSessionInfo>>),
    Settings(Res<AccountSettings>),
    Profile(UserSummary),

    /// Navigation requested by an async result (handled by the shell, ignored by `apply`).
    OpenConversation(Uuid),
    OpenChannel {
        community: Uuid,
        channel: Uuid,
    },
    /// Progress of the private-messaging setup wizard.
    MlsSetup(MlsSetup),
    /// The device status changed (the snapshot lives in the engine); just repaint.
    MlsStatusChanged,
    /// Messages this device decrypted from the OpenMLS log.
    MlsMessages(Vec<DmMessageItem>),
    /// A local file was chosen for upload.
    FilesPicked {
        target: PickTarget,
        files: Vec<PickedFile>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickTarget {
    ChannelComposer,
    DmComposer,
    Vault,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickedFile {
    pub path: std::path::PathBuf,
    pub name: String,
    pub size: u64,
}

// ── State ──────────────────────────────────────────────────────────────────

pub struct AppState {
    pub phase: Phase,
    pub descriptor: Load<InstanceDescriptor>,
    pub session: Option<Session>,
    pub realtime: RtStatus,
    pub unread_notifications: i64,
    pub unread_dms: i64,

    pub home: Load<Vec<HomeActivityItem>>,
    pub communities: Load<Vec<CommunitySummary>>,
    pub discover: Load<Vec<CommunitySummary>>,
    pub channels: HashMap<Uuid, Load<Vec<ChannelInfo>>>,
    pub messages: HashMap<Uuid, Load<Vec<MessageItem>>>,
    pub members: HashMap<Uuid, Load<Vec<CommunityMember>>>,
    pub roles: HashMap<Uuid, Load<Vec<CommunityRole>>>,
    pub bans: HashMap<Uuid, Load<Vec<BannedMemberRecord>>>,
    pub audit: HashMap<Uuid, Load<Vec<AuditLogEntry>>>,
    pub threads: HashMap<Uuid, Load<Vec<ThreadSummary>>>,
    pub thread_messages: HashMap<Uuid, Load<Vec<MessageItem>>>,
    pub search: Load<SearchResponse>,
    pub invite_preview: Load<InviteInfo>,
    pub last_invite: Option<InviteInfo>,
    pub voice: HashMap<Uuid, Vec<VoiceParticipant>>,

    pub conversations: Load<Vec<DmConversationSummary>>,
    pub dm_messages: HashMap<Uuid, Load<Vec<DmMessageItem>>>,
    /// Plaintext this device decrypted from `openmls-v1` conversations (never from the server).
    pub mls_messages: HashMap<Uuid, Vec<DmMessageItem>>,
    pub mls_setup: MlsSetup,
    pub friends: Load<Vec<FriendUser>>,
    pub friend_requests: Load<Vec<FriendRequestItem>>,
    pub blocks: Load<Vec<FriendUser>>,

    pub my_files: Load<Vec<VaultFileItem>>,
    pub trusted_devices: Load<kachd_protocol::secure::DeviceListView>,
    pub admin: HashMap<(Uuid, String), Load<Vec<serde_json::Value>>>,
    pub webhook_created: Option<(Uuid, String)>,
    pub voice_muted: bool,
    pub voice_deafened: bool,
    pub vault_files: Load<Vec<VaultFileItem>>,
    pub purchases: Load<Vec<VaultPurchaseRecord>>,
    pub sales: Load<Vec<VaultSaleRecord>>,

    pub notifications: Load<Vec<NotificationItem>>,
    pub devices: Load<Vec<DeviceSessionInfo>>,
    pub settings: Load<AccountSettings>,

    pub presence: HashMap<Uuid, (String, Option<String>)>,
    pub typing: HashMap<Uuid, Vec<(Uuid, String, Instant)>>,
    pub active_call: Option<ActiveCall>,
    pub toasts: Vec<Toast>,
    next_toast: u64,

    /// Selection mirrors maintained by the shell so unread counters don't bump for what
    /// the user is already looking at.
    pub open_channel: Option<Uuid>,
    pub open_conversation: Option<Uuid>,

    /// Files chosen through the picker, waiting for the owning view to claim them.
    pub picked: Vec<(PickTarget, Vec<PickedFile>)>,
    /// Set when the server rejects our token; the shell signs the user out.
    pub session_expired: bool,
    /// Last sign-in / registration failure (shown inline on the auth screen).
    pub auth_failure: Option<ApiError>,
    /// Why restoring the stored session failed, if it did.
    pub restore_error: Option<ApiError>,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

fn sort_messages(list: &mut [MessageItem]) {
    list.sort_by_key(|m| m.created_at);
}

fn upsert_message(list: &mut Vec<MessageItem>, msg: MessageItem) {
    match list.iter_mut().find(|m| m.id == msg.id) {
        Some(slot) => *slot = msg,
        None => {
            list.push(msg);
            sort_messages(list);
        }
    }
}

fn upsert_dm(list: &mut Vec<DmMessageItem>, msg: DmMessageItem) {
    match list.iter_mut().find(|m| m.id == msg.id) {
        Some(slot) => *slot = msg,
        None => {
            list.push(msg);
            list.sort_by_key(|m| m.created_at);
        }
    }
}

impl AppState {
    pub fn new() -> Self {
        Self {
            phase: Phase::SignedOut,
            descriptor: Load::Idle,
            session: None,
            realtime: RtStatus::Offline,
            unread_notifications: 0,
            unread_dms: 0,
            home: Load::Idle,
            communities: Load::Idle,
            discover: Load::Idle,
            channels: HashMap::new(),
            messages: HashMap::new(),
            members: HashMap::new(),
            roles: HashMap::new(),
            bans: HashMap::new(),
            audit: HashMap::new(),
            threads: HashMap::new(),
            thread_messages: HashMap::new(),
            search: Load::Idle,
            invite_preview: Load::Idle,
            last_invite: None,
            voice: HashMap::new(),
            conversations: Load::Idle,
            dm_messages: HashMap::new(),
            mls_messages: HashMap::new(),
            mls_setup: MlsSetup::Closed,
            friends: Load::Idle,
            friend_requests: Load::Idle,
            blocks: Load::Idle,
            my_files: Load::Idle,
            trusted_devices: Load::Idle,
            admin: HashMap::new(),
            webhook_created: None,
            voice_muted: false,
            voice_deafened: false,
            vault_files: Load::Idle,
            purchases: Load::Idle,
            sales: Load::Idle,
            notifications: Load::Idle,
            devices: Load::Idle,
            settings: Load::Idle,
            presence: HashMap::new(),
            typing: HashMap::new(),
            active_call: None,
            toasts: Vec::new(),
            next_toast: 1,
            open_channel: None,
            open_conversation: None,
            picked: Vec::new(),
            session_expired: false,
            auth_failure: None,
            restore_error: None,
        }
    }

    pub fn me(&self) -> Option<&UserSummary> {
        self.session.as_ref().map(|s| &s.user)
    }

    pub fn my_id(&self) -> Option<Uuid> {
        self.me().map(|u| u.id)
    }

    pub fn capabilities(&self) -> ServerCapabilities {
        self.session.as_ref().map(|s| s.capabilities.clone()).unwrap_or_default()
    }

    pub fn push_toast(&mut self, kind: ToastKind, text: impl Into<String>) {
        let text = text.into();
        if kind == ToastKind::Error && self.toasts.iter().any(|toast| toast.kind == kind && toast.text == text) {
            return;
        }
        let id = self.next_toast;
        self.next_toast += 1;
        self.toasts.push(Toast { id, kind, text, retry: None, created: Instant::now() });
        if self.toasts.iter().filter(|toast| toast.kind == ToastKind::Info).count() > 4 {
            if let Some(index) = self.toasts.iter().position(|toast| toast.kind == ToastKind::Info) {
                self.toasts.remove(index);
            }
        }
    }

    pub fn expire_toasts(&mut self, now: Instant) {
        self.toasts.retain(|t| t.kind == ToastKind::Error || now.duration_since(t.created) < TOAST_TTL);
    }

    pub fn raise(&mut self, err: &ApiError) {
        if err.is_unauthorized() && self.phase == Phase::SignedIn {
            self.session_expired = true;
        }
        self.push_toast(ToastKind::Error, err.user_message());
    }

    fn settle<T>(&mut self, pick: impl FnOnce(&mut Self) -> &mut Load<T>, res: Res<T>) {
        let err = pick(self).settle(res);
        if let Some(e) = err {
            self.raise(&e);
        }
    }

    fn settle_in<T>(&mut self, pick: impl FnOnce(&mut Self) -> &mut HashMap<Uuid, Load<T>>, key: Uuid, res: Res<T>) {
        let err = pick(self).entry(key).or_default().settle(res);
        if let Some(e) = err {
            self.raise(&e);
        }
    }

    /// Total unread across joined communities.
    pub fn community_unread(&self) -> i64 {
        self.communities.data().map(|c| c.iter().map(|c| c.unread_count).sum()).unwrap_or(0)
    }

    pub fn find_channel(&self, channel: Uuid) -> Option<&ChannelInfo> {
        self.channels.values().filter_map(Load::data).flatten().find(|c| c.id == channel)
    }

    pub fn typing_names(&self, scope: Uuid, now: Instant) -> Vec<String> {
        let me = self.my_id();
        self.typing
            .get(&scope)
            .map(|v| {
                v.iter()
                    .filter(|(uid, _, at)| Some(*uid) != me && now.duration_since(*at) < TYPING_TTL)
                    .map(|(_, name, _)| name.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Status for a user: realtime presence wins over the snapshot embedded in a DTO.
    pub fn status_of<'a>(&'a self, user: Uuid, fallback: &'a str) -> &'a str {
        self.presence.get(&user).map(|(s, _)| s.as_str()).unwrap_or(fallback)
    }

    pub fn reset_for_sign_out(&mut self) {
        let toasts = std::mem::take(&mut self.toasts);
        let next = self.next_toast;
        *self = Self::new();
        self.toasts = toasts;
        self.next_toast = next;
    }

    pub fn apply(&mut self, msg: Msg) {
        match msg {
            Msg::WebhookCreated { community, url } => self.webhook_created = Some((community, url)),
            Msg::RetryAvailable(action) => {
                if let Some(t) = self.toasts.iter_mut().rev().find(|t| t.kind == ToastKind::Error) {
                    t.retry = Some(action);
                }
            }
            Msg::MyFiles(res) => self.settle(|s| &mut s.my_files, res),
            Msg::TrustedDevices(res) => self.settle(|s| &mut s.trusted_devices, res),
            Msg::Admin { community, section, res } => {
                if let Some(e) = self.admin.entry((community, section)).or_default().settle(res) {
                    self.raise(&e);
                }
            }
            Msg::VoiceFlags { muted, deafened } => {
                self.voice_muted = muted;
                self.voice_deafened = deafened;
            }

            Msg::Descriptor(res) => {
                // Server picker probe: failures show inline on the sign-in screen, not as toasts.
                self.descriptor = match res {
                    Ok(d) => Load::Ready(d),
                    Err(e) => Load::Failed(e.user_message()),
                };
            }
            Msg::AuthSession(res) => match res {
                Ok(r) => {
                    let name = self.descriptor.data().map(|d| d.instance_name.clone()).unwrap_or_default();
                    self.session = Some(Session { user: r.user, capabilities: r.capabilities, instance_name: name });
                    self.phase = Phase::SignedIn;
                    self.session_expired = false;
                    self.auth_failure = None;
                }
                Err(e) => self.auth_failure = Some(e),
            },
            Msg::Restored(res) => match res {
                Ok(b) => {
                    self.unread_notifications = b.unread_notifications;
                    self.unread_dms = b.unread_dms;
                    self.session = Some(Session { user: b.user, capabilities: b.capabilities, instance_name: b.instance_name });
                    self.phase = Phase::SignedIn;
                    self.session_expired = false;
                }
                Err(e) => {
                    // Only a rejected token forgets the session; a flaky network keeps the
                    // user on the sign-in screen with the server pre-filled.
                    self.phase = Phase::SignedOut;
                    self.restore_error = Some(e);
                }
            },
            Msg::SignedOut => self.reset_for_sign_out(),
            Msg::Toast(kind, text) => self.push_toast(kind, text),
            Msg::Error(e) => self.raise(&e),
            Msg::Realtime(ev) => self.apply_event(ev),
            Msg::RealtimeStatus(s) => self.realtime = s,

            Msg::Home(res) => self.settle(|s| &mut s.home, res),
            Msg::Communities(res) => self.settle(|s| &mut s.communities, res),
            Msg::Discover(res) => self.settle(|s| &mut s.discover, res),
            Msg::Channels { community, res } => self.settle_in(|s| &mut s.channels, community, res),
            Msg::Messages { channel, res } => {
                let res = res.map(|mut l| {
                    sort_messages(&mut l);
                    l
                });
                self.settle_in(|s| &mut s.messages, channel, res);
            }
            Msg::MessageSaved(m) => self.apply_channel_message(m, false),
            Msg::Members { community, res } => self.settle_in(|s| &mut s.members, community, res),
            Msg::Roles { community, res } => self.settle_in(|s| &mut s.roles, community, res),
            Msg::Bans { community, res } => self.settle_in(|s| &mut s.bans, community, res),
            Msg::Audit { community, res } => self.settle_in(|s| &mut s.audit, community, res),
            Msg::Threads { channel, res } => self.settle_in(|s| &mut s.threads, channel, res),
            Msg::ThreadMessages { thread, res } => {
                let res = res.map(|mut l| {
                    sort_messages(&mut l);
                    l
                });
                self.settle_in(|s| &mut s.thread_messages, thread, res);
            }
            Msg::Search(res) => self.settle(|s| &mut s.search, res),
            Msg::InvitePreview(res) => {
                // Invite problems (expired / unknown code) are shown inline in the modal.
                self.invite_preview = match res {
                    Ok(i) => Load::Ready(i),
                    Err(e) => Load::Failed(e.user_message()),
                };
            }
            Msg::InviteCreated(i) => self.last_invite = Some(i),
            Msg::Voice { channel, participants } => {
                self.voice.insert(channel, participants);
            }
            Msg::VoiceJoined { channel_id, channel_name } => {
                self.voice_muted = false;
                self.voice_deafened = false;
                self.active_call = Some(ActiveCall { kind: CallKind::Voice { channel_id, channel_name }, started: Instant::now() });
            }
            Msg::CallStarted { call, title } => {
                self.active_call = Some(ActiveCall { kind: CallKind::Dm { call, title }, started: Instant::now() });
            }
            Msg::CallEnded => self.active_call = None,

            Msg::Conversations(res) => {
                self.settle(|s| &mut s.conversations, res);
                self.recount_dm_unread();
            }
            Msg::DmMessages { conversation, res } => {
                let res = res.map(|mut l| {
                    l.sort_by_key(|m| m.created_at);
                    l
                });
                self.settle_in(|s| &mut s.dm_messages, conversation, res);
            }
            Msg::DmMessageSaved(m) => self.apply_dm_message(m, false),
            Msg::Friends(res) => self.settle(|s| &mut s.friends, res),
            Msg::FriendRequests(res) => self.settle(|s| &mut s.friend_requests, res),
            Msg::Blocks(res) => self.settle(|s| &mut s.blocks, res),

            Msg::VaultFiles(res) => self.settle(|s| &mut s.vault_files, res),
            Msg::Purchases(res) => self.settle(|s| &mut s.purchases, res),
            Msg::Sales(res) => self.settle(|s| &mut s.sales, res),

            Msg::Notifications(res) => {
                self.settle(|s| &mut s.notifications, res);
                if let Some(list) = self.notifications.data() {
                    self.unread_notifications = list.iter().filter(|n| !n.read).count() as i64;
                }
            }
            Msg::Devices(res) => self.settle(|s| &mut s.devices, res),
            Msg::Settings(res) => self.settle(|s| &mut s.settings, res),
            Msg::Profile(user) => {
                if let Some(s) = &mut self.session {
                    s.user = user;
                }
            }
            Msg::FilesPicked { target, files } => self.picked.push((target, files)),
            Msg::MlsSetup(step) => self.mls_setup = step,
            Msg::MlsStatusChanged => {}
            Msg::MlsMessages(items) => self.apply_mls_messages(items),
            Msg::OpenConversation(_) | Msg::OpenChannel { .. } => {}
        }
    }

    /// Folds decrypted private messages in and keeps the conversation row's preview current.
    fn apply_mls_messages(&mut self, items: Vec<DmMessageItem>) {
        for msg in items {
            let conv = msg.conversation_id;
            let list = self.mls_messages.entry(conv).or_default();
            let known = list.iter().any(|m| m.id == msg.id);
            if known {
                continue;
            }
            let (preview, at) = (msg.content.clone(), msg.created_at);
            list.push(msg);
            list.sort_by_key(|m| m.created_at);
            let newest = list.last().is_some_and(|m| m.created_at == at);
            if newest {
                if let Some(c) = self.conversations.data_mut().and_then(|l| l.iter_mut().find(|c| c.id == conv)) {
                    c.last_message_preview = Some(preview);
                    c.last_message_at = Some(at);
                }
            }
        }
        if let Some(l) = self.conversations.data_mut() {
            l.sort_by(|a, b| b.last_message_at.cmp(&a.last_message_at).then(b.created_at.cmp(&a.created_at)));
        }
    }

    /// Server-held messages plus anything this device decrypted, oldest first, no duplicates.
    pub fn conversation_messages(&self, conv: Uuid) -> Option<Vec<DmMessageItem>> {
        let server = self.dm_messages.get(&conv).and_then(Load::data);
        let local = self.mls_messages.get(&conv).filter(|l| !l.is_empty());
        if server.is_none() && local.is_none() {
            return None;
        }
        let mut all: Vec<DmMessageItem> = server.cloned().unwrap_or_default();
        for m in local.into_iter().flatten() {
            if !all.iter().any(|x| x.id == m.id) {
                all.push(m.clone());
            }
        }
        all.sort_by_key(|m| m.created_at);
        Some(all)
    }

    fn recount_dm_unread(&mut self) {
        if let Some(list) = self.conversations.data() {
            self.unread_dms = list.iter().map(|c| c.unread_count).sum();
        }
    }

    /// `from_realtime` messages count as unread when the user isn't looking at them.
    fn apply_channel_message(&mut self, msg: MessageItem, from_realtime: bool) {
        let channel = msg.channel_id;
        let mine = Some(msg.author_id) == self.my_id();
        let viewing = self.open_channel == Some(channel);
        let known = self.messages.get(&channel).and_then(Load::data).is_some_and(|l| l.iter().any(|m| m.id == msg.id));
        if let Some(thread) = msg.thread_id {
            if let Some(list) = self.thread_messages.get_mut(&thread).and_then(Load::data_mut) {
                upsert_message(list, msg.clone());
            }
            return;
        }
        if let Some(list) = self.messages.get_mut(&channel).and_then(Load::data_mut) {
            upsert_message(list, msg);
        }
        if from_realtime && !mine && !viewing && !known {
            self.bump_channel_unread(channel);
        }
    }

    fn bump_channel_unread(&mut self, channel: Uuid) {
        let mut community = None;
        for list in self.channels.values_mut().filter_map(Load::data_mut) {
            if let Some(c) = list.iter_mut().find(|c| c.id == channel) {
                c.unread_count += 1;
                community = Some(c.community_id);
            }
        }
        if let (Some(cid), Some(list)) = (community, self.communities.data_mut()) {
            if let Some(c) = list.iter_mut().find(|c| c.id == cid) {
                c.unread_count += 1;
            }
        }
    }

    /// Clears a channel's unread counter locally (after the user opens it).
    pub fn clear_channel_unread(&mut self, channel: Uuid) {
        let mut cleared = 0;
        let mut community = None;
        for list in self.channels.values_mut().filter_map(Load::data_mut) {
            if let Some(c) = list.iter_mut().find(|c| c.id == channel) {
                cleared = std::mem::take(&mut c.unread_count);
                community = Some(c.community_id);
            }
        }
        if let (Some(cid), Some(list)) = (community, self.communities.data_mut()) {
            if let Some(c) = list.iter_mut().find(|c| c.id == cid) {
                c.unread_count = (c.unread_count - cleared).max(0);
            }
        }
    }

    pub fn clear_dm_unread(&mut self, conversation: Uuid) {
        if let Some(c) = self.conversations.data_mut().and_then(|l| l.iter_mut().find(|c| c.id == conversation)) {
            c.unread_count = 0;
        }
        self.recount_dm_unread();
    }

    fn apply_dm_message(&mut self, msg: DmMessageItem, from_realtime: bool) {
        let conv = msg.conversation_id;
        let mine = Some(msg.sender_id) == self.my_id();
        let viewing = self.open_conversation == Some(conv);
        let known = self.dm_messages.get(&conv).and_then(Load::data).is_some_and(|l| l.iter().any(|m| m.id == msg.id));
        let preview = if msg.content.is_empty() { "Encrypted message".to_string() } else { msg.content.clone() };
        let at = msg.created_at;
        if let Some(list) = self.dm_messages.get_mut(&conv).and_then(Load::data_mut) {
            upsert_dm(list, msg);
        }
        if let Some(c) = self.conversations.data_mut().and_then(|l| l.iter_mut().find(|c| c.id == conv)) {
            if !known {
                c.last_message_preview = Some(preview);
                c.last_message_at = Some(at);
                if from_realtime && !mine && !viewing {
                    c.unread_count += 1;
                }
            }
        }
        if let Some(l) = self.conversations.data_mut() {
            l.sort_by(|a, b| b.last_message_at.cmp(&a.last_message_at).then(b.created_at.cmp(&a.created_at)));
        }
        self.recount_dm_unread();
    }

    fn apply_event(&mut self, ev: WsServerEvent) {
        match ev {
            WsServerEvent::Ready { .. } | WsServerEvent::Pong { .. } => {}
            WsServerEvent::MessageCreated { message } => self.apply_channel_message(message, true),
            WsServerEvent::MessageUpdated { message } => self.apply_channel_message(message, false),
            WsServerEvent::MessageDeleted { channel_id, message_id } => {
                if let Some(list) = self.messages.get_mut(&channel_id).and_then(Load::data_mut) {
                    list.retain(|m| m.id != message_id);
                }
                for list in self.thread_messages.values_mut().filter_map(Load::data_mut) {
                    list.retain(|m| m.id != message_id);
                }
            }
            WsServerEvent::ReactionUpdated { channel_id, message_id, emoji, count } => {
                if let Some(m) =
                    self.messages.get_mut(&channel_id).and_then(Load::data_mut).and_then(|l| l.iter_mut().find(|m| m.id == message_id))
                {
                    if count <= 0 {
                        m.reactions.retain(|r| r.emoji != emoji);
                    } else if let Some(r) = m.reactions.iter_mut().find(|r| r.emoji == emoji) {
                        r.count = count;
                    } else {
                        m.reactions.push(ReactionSummary { emoji, count, reacted_by_me: false });
                    }
                }
            }
            WsServerEvent::PollUpdated { poll } => {
                if let Some(list) = self.messages.get_mut(&poll.channel_id).and_then(Load::data_mut) {
                    if let Some(m) = list.iter_mut().find(|m| m.poll.as_ref().is_some_and(|p| p.id == poll.id)) {
                        m.poll = Some(poll);
                    }
                }
            }
            WsServerEvent::ChannelUpdated { channel } => {
                let list = self.channels.entry(channel.community_id).or_default();
                if let Some(v) = list.data_mut() {
                    match v.iter_mut().find(|c| c.id == channel.id) {
                        Some(slot) => *slot = channel,
                        None => v.push(channel),
                    }
                    v.sort_by_key(|c| c.position);
                }
            }
            WsServerEvent::ChannelDeleted { community_id, channel_id } => {
                if let Some(v) = self.channels.get_mut(&community_id).and_then(Load::data_mut) {
                    v.retain(|c| c.id != channel_id);
                }
                self.messages.remove(&channel_id);
            }
            WsServerEvent::TypingStarted { channel_id, conversation_id, user_id, username } => {
                if let Some(scope) = channel_id.or(conversation_id) {
                    let now = Instant::now();
                    let entry = self.typing.entry(scope).or_default();
                    entry.retain(|(uid, _, at)| *uid != user_id && now.duration_since(*at) < TYPING_TTL);
                    entry.push((user_id, username, now));
                }
            }
            WsServerEvent::PresenceUpdated { user_id, status, custom_status } => {
                self.presence.insert(user_id, (status, custom_status));
            }
            WsServerEvent::DmMessageCreated { message } => self.apply_dm_message(message, true),
            WsServerEvent::MlsEnvelopeReceived { .. } => {
                // Envelopes are opened by the OpenMLS engine (kachd-client) once integrated.
            }
            WsServerEvent::VoiceParticipantsUpdated { channel_id, participants } => {
                self.voice.insert(channel_id, participants);
            }
            WsServerEvent::CallUpdated { call } => {
                if matches!(call.status.as_str(), "ended" | "rejected") {
                    if matches!(&self.active_call, Some(ActiveCall { kind: CallKind::Dm { call: c, .. }, .. }) if c.id == call.id) {
                        self.active_call = None;
                    }
                } else if let Some(ActiveCall { kind: CallKind::Dm { call: c, .. }, .. }) = &mut self.active_call {
                    if c.id == call.id {
                        *c = call;
                    }
                } else if self.active_call.is_none() && call.status == "ringing" && Some(call.initiated_by) != self.my_id() {
                    let title = self
                        .conversations
                        .data()
                        .and_then(|v| v.iter().find(|c| c.id == call.conversation_id))
                        .and_then(|c| c.participants.iter().find(|p| p.user_id == call.initiated_by))
                        .map(|p| p.display_name.clone())
                        .unwrap_or_else(|| "Unknown caller".into());
                    self.active_call = Some(ActiveCall { kind: CallKind::Dm { call, title }, started: Instant::now() });
                }
            }

            WsServerEvent::NotificationCreated { notification } => {
                if !notification.read {
                    self.unread_notifications += 1;
                }
                if let Some(list) = self.notifications.data_mut() {
                    if !list.iter().any(|n| n.id == notification.id) {
                        list.insert(0, notification);
                    }
                }
            }
            WsServerEvent::UnreadUpdated { unread_notifications, unread_dms } => {
                self.unread_notifications = unread_notifications;
                self.unread_dms = unread_dms;
            }
            WsServerEvent::Error { code, message } => {
                tracing::warn!(%code, %message, "realtime error");
                if code == "unauthorized" {
                    self.session_expired = true;
                }
            }
        }
    }

    pub fn mark_notification_read_local(&mut self, id: Option<Uuid>) {
        if let Some(list) = self.notifications.data_mut() {
            for n in list.iter_mut().filter(|n| id.is_none_or(|i| n.id == i)) {
                n.read = true;
            }
            self.unread_notifications = list.iter().filter(|n| !n.read).count() as i64;
        } else if id.is_none() {
            self.unread_notifications = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as Dur, Utc};

    fn api_err(status: u16) -> ApiError {
        ApiError { status, code: "x".into(), message: "m".into() }
    }

    fn user(id: Uuid) -> UserSummary {
        UserSummary {
            id,
            username: "ada".into(),
            display_name: "Ada".into(),
            email: None,
            avatar_url: None,
            banner_url: None,
            bio: None,
            status: "online".into(),
            custom_status: None,
            is_instance_owner: false,
            created_at: Utc::now(),
        }
    }

    fn signed_in(me: Uuid) -> AppState {
        let mut s = AppState::new();
        s.session = Some(Session { user: user(me), capabilities: ServerCapabilities::default(), instance_name: "t".into() });
        s.phase = Phase::SignedIn;
        s
    }

    fn channel(community: Uuid) -> ChannelInfo {
        ChannelInfo {
            id: Uuid::new_v4(),
            community_id: community,
            category_name: None,
            name: "general".into(),
            topic: None,
            kind: "text".into(),
            position: 0,
            nsfw: false,
            slowmode_seconds: 0,
            unread_count: 0,
            last_message_at: None,
            created_at: Utc::now(),
        }
    }

    fn community(id: Uuid) -> CommunitySummary {
        CommunitySummary {
            id,
            slug: "c".into(),
            name: "C".into(),
            description: None,
            icon_url: None,
            banner_url: None,
            owner_id: Uuid::new_v4(),
            visibility: "public".into(),
            topic: None,
            member_count: 1,
            unread_count: 0,
            joined: true,
            my_role: Some("member".into()),
            my_permissions: 0,
            created_at: Utc::now(),
        }
    }

    pub fn message(channel: Uuid, author: Uuid, text: &str, age_secs: i64) -> MessageItem {
        MessageItem {
            id: Uuid::new_v4(),
            channel_id: channel,
            thread_id: None,
            author_id: author,
            author_username: "u".into(),
            author_display_name: "U".into(),
            author_avatar_url: None,
            content: text.into(),
            reply_to_id: None,
            pinned: false,
            edited_at: None,
            deleted_at: None,
            attachments: vec![],
            reactions: vec![],
            poll: None,
            created_at: Utc::now() - Dur::seconds(age_secs),
        }
    }

    #[test]
    fn failed_first_load_is_failed_but_failed_refresh_keeps_data() {
        let mut slot: Load<Vec<i32>> = Load::Loading;
        assert!(slot.settle(Err(api_err(500))).is_some());
        assert!(matches!(slot, Load::Failed(_)));
        assert!(slot.settle(Ok(vec![1])).is_none());
        assert!(slot.settle(Err(api_err(500))).is_some());
        assert_eq!(slot.data(), Some(&vec![1]));
        // begin() never discards existing data.
        slot.begin();
        assert!(slot.data().is_some());
    }

    #[test]
    fn auth_session_signs_in_and_sign_out_clears_everything_but_toasts() {
        let mut s = AppState::new();
        s.apply(Msg::AuthSession(Ok(AuthSessionResponse {
            token: "t".into(),
            session_id: Uuid::new_v4(),
            expires_at: Utc::now(),
            user: user(Uuid::new_v4()),
            capabilities: ServerCapabilities::default(),
        })));
        assert_eq!(s.phase, Phase::SignedIn);
        s.push_toast(ToastKind::Info, "bye");
        s.apply(Msg::Communities(Ok(vec![community(Uuid::new_v4())])));
        s.apply(Msg::SignedOut);
        assert_eq!(s.phase, Phase::SignedOut);
        assert!(s.session.is_none());
        assert!(s.communities.is_idle());
        assert_eq!(s.toasts.len(), 1);
    }

    #[test]
    fn unauthorized_marks_session_expired() {
        let mut s = signed_in(Uuid::new_v4());
        s.apply(Msg::Error(api_err(401)));
        assert!(s.session_expired);
        assert_eq!(s.toasts.len(), 1);
    }

    #[test]
    fn restore_failure_returns_to_sign_in() {
        let mut s = AppState::new();
        s.phase = Phase::Restoring;
        s.apply(Msg::Restored(Err(api_err(0))));
        assert_eq!(s.phase, Phase::SignedOut);
    }

    #[test]
    fn realtime_message_updates_feed_and_unread_counters() {
        let me = Uuid::new_v4();
        let cid = Uuid::new_v4();
        let ch = channel(cid);
        let chid = ch.id;
        let mut s = signed_in(me);
        s.apply(Msg::Communities(Ok(vec![community(cid)])));
        s.apply(Msg::Channels { community: cid, res: Ok(vec![ch]) });
        s.apply(Msg::Messages { channel: chid, res: Ok(vec![]) });

        let other = Uuid::new_v4();
        let m1 = message(chid, other, "hello", 5);
        s.apply(Msg::Realtime(WsServerEvent::MessageCreated { message: m1.clone() }));
        // Duplicate delivery must not double count.
        s.apply(Msg::Realtime(WsServerEvent::MessageCreated { message: m1 }));
        assert_eq!(s.messages[&chid].data().unwrap().len(), 1);
        assert_eq!(s.channels[&cid].data().unwrap()[0].unread_count, 1);
        assert_eq!(s.communities.data().unwrap()[0].unread_count, 1);
        assert_eq!(s.community_unread(), 1);

        // Own messages and the open channel never bump unread.
        s.apply(Msg::Realtime(WsServerEvent::MessageCreated { message: message(chid, me, "mine", 4) }));
        s.open_channel = Some(chid);
        s.apply(Msg::Realtime(WsServerEvent::MessageCreated { message: message(chid, other, "seen", 3) }));
        assert_eq!(s.channels[&cid].data().unwrap()[0].unread_count, 1);
        assert_eq!(s.messages[&chid].data().unwrap().len(), 3);

        s.clear_channel_unread(chid);
        assert_eq!(s.channels[&cid].data().unwrap()[0].unread_count, 0);
        assert_eq!(s.community_unread(), 0);
    }

    #[test]
    fn messages_stay_ordered_and_edits_and_deletes_apply() {
        let (me, chid) = (Uuid::new_v4(), Uuid::new_v4());
        let mut s = signed_in(me);
        let newer = message(chid, me, "b", 1);
        let older = message(chid, me, "a", 100);
        s.apply(Msg::Messages { channel: chid, res: Ok(vec![newer.clone(), older.clone()]) });
        let texts: Vec<_> = s.messages[&chid].data().unwrap().iter().map(|m| m.content.clone()).collect();
        assert_eq!(texts, ["a", "b"]);

        let mut edited = newer.clone();
        edited.content = "b2".into();
        s.apply(Msg::Realtime(WsServerEvent::MessageUpdated { message: edited }));
        assert_eq!(s.messages[&chid].data().unwrap()[1].content, "b2");

        s.apply(Msg::Realtime(WsServerEvent::MessageDeleted { channel_id: chid, message_id: older.id }));
        assert_eq!(s.messages[&chid].data().unwrap().len(), 1);
    }

    #[test]
    fn reactions_and_polls_update_in_place() {
        let (me, chid) = (Uuid::new_v4(), Uuid::new_v4());
        let mut s = signed_in(me);
        let mut m = message(chid, me, "vote", 5);
        let poll = PollInfo {
            id: Uuid::new_v4(),
            channel_id: chid,
            message_id: Some(m.id),
            created_by: me,
            question: "q".into(),
            allow_multiple: false,
            closed: false,
            expires_at: None,
            total_votes: 0,
            options: vec![],
            created_at: Utc::now(),
        };
        m.poll = Some(poll.clone());
        let mid = m.id;
        s.apply(Msg::Messages { channel: chid, res: Ok(vec![m]) });
        s.apply(Msg::Realtime(WsServerEvent::ReactionUpdated { channel_id: chid, message_id: mid, emoji: "x".into(), count: 2 }));
        assert_eq!(s.messages[&chid].data().unwrap()[0].reactions[0].count, 2);
        s.apply(Msg::Realtime(WsServerEvent::ReactionUpdated { channel_id: chid, message_id: mid, emoji: "x".into(), count: 0 }));
        assert!(s.messages[&chid].data().unwrap()[0].reactions.is_empty());
        let mut updated = poll;
        updated.total_votes = 9;
        s.apply(Msg::Realtime(WsServerEvent::PollUpdated { poll: updated }));
        assert_eq!(s.messages[&chid].data().unwrap()[0].poll.as_ref().unwrap().total_votes, 9);
    }

    #[test]
    fn dm_messages_update_preview_unread_and_ordering() {
        let me = Uuid::new_v4();
        let conv_id = Uuid::new_v4();
        let mut s = signed_in(me);
        let conv = |id: Uuid, at: Option<chrono::DateTime<Utc>>| DmConversationSummary {
            id,
            kind: "direct".into(),
            name: None,
            owner_id: None,
            participants: vec![],
            mls_group_id: None,
            encryption_mode: "pending-setup".into(),
            unread_count: 0,
            last_message_preview: None,
            last_message_at: at,
            created_at: Utc::now(),
        };
        let quiet = conv(Uuid::new_v4(), Some(Utc::now() - Dur::hours(1)));
        s.apply(Msg::Conversations(Ok(vec![quiet.clone(), conv(conv_id, None)])));
        s.apply(Msg::DmMessages { conversation: conv_id, res: Ok(vec![]) });
        let dm = |text: &str, sender: Uuid| DmMessageItem {
            id: Uuid::new_v4(),
            conversation_id: conv_id,
            sender_id: sender,
            sender_username: "p".into(),
            sender_display_name: "P".into(),
            sender_avatar_url: None,
            content: text.into(),
            ciphertext_b64: None,
            encryption_mode: "pending-setup".into(),
            epoch: None,
            seq: None,
            reply_to_id: None,
            edited_at: None,
            deleted_at: None,
            attachments: vec![],
            reactions: vec![],
            created_at: Utc::now(),
        };
        s.apply(Msg::Realtime(WsServerEvent::DmMessageCreated { message: dm("ping", Uuid::new_v4()) }));
        let list = s.conversations.data().unwrap();
        assert_eq!(list[0].id, conv_id, "most recent conversation floats to the top");
        assert_eq!(list[0].unread_count, 1);
        assert_eq!(list[0].last_message_preview.as_deref(), Some("ping"));
        assert_eq!(s.unread_dms, 1);
        s.clear_dm_unread(conv_id);
        assert_eq!(s.unread_dms, 0);
        s.apply(Msg::Realtime(WsServerEvent::UnreadUpdated { unread_notifications: 4, unread_dms: 2 }));
        assert_eq!((s.unread_notifications, s.unread_dms), (4, 2));
    }

    #[test]
    fn notifications_count_and_mark_read() {
        let mut s = signed_in(Uuid::new_v4());
        let n = |read| NotificationItem {
            id: Uuid::new_v4(),
            kind: "mention".into(),
            title: "t".into(),
            body: "b".into(),
            community_id: None,
            channel_id: None,
            conversation_id: None,
            message_id: None,
            read,
            created_at: Utc::now(),
        };
        let first = n(false);
        s.apply(Msg::Notifications(Ok(vec![first.clone(), n(false), n(true)])));
        assert_eq!(s.unread_notifications, 2);
        s.mark_notification_read_local(Some(first.id));
        assert_eq!(s.unread_notifications, 1);
        s.apply(Msg::Realtime(WsServerEvent::NotificationCreated { notification: n(false) }));
        assert_eq!(s.unread_notifications, 2);
        s.mark_notification_read_local(None);
        assert_eq!(s.unread_notifications, 0);
    }

    #[test]
    fn typing_excludes_self_and_expires() {
        let me = Uuid::new_v4();
        let other = Uuid::new_v4();
        let scope = Uuid::new_v4();
        let mut s = signed_in(me);
        for (uid, name) in [(me, "me"), (other, "bo")] {
            s.apply(Msg::Realtime(WsServerEvent::TypingStarted {
                channel_id: Some(scope),
                conversation_id: None,
                user_id: uid,
                username: name.into(),
            }));
        }
        assert_eq!(s.typing_names(scope, Instant::now()), ["bo"]);
        assert!(s.typing_names(scope, Instant::now() + Duration::from_secs(30)).is_empty());
    }

    #[test]
    fn presence_overrides_snapshot_status() {
        let mut s = signed_in(Uuid::new_v4());
        let u = Uuid::new_v4();
        assert_eq!(s.status_of(u, "offline"), "offline");
        s.apply(Msg::Realtime(WsServerEvent::PresenceUpdated { user_id: u, status: "online".into(), custom_status: None }));
        assert_eq!(s.status_of(u, "offline"), "online");
    }

    #[test]
    fn calls_track_active_state() {
        let mut s = signed_in(Uuid::new_v4());
        let chan = Uuid::new_v4();
        s.apply(Msg::VoiceJoined { channel_id: chan, channel_name: "lounge".into() });
        assert_eq!(s.active_call.as_ref().unwrap().title(), "Voice: lounge");
        s.apply(Msg::CallEnded);
        assert!(s.active_call.is_none());

        let call = DmCallInfo {
            id: Uuid::new_v4(),
            conversation_id: Uuid::new_v4(),
            initiated_by: Uuid::new_v4(),
            status: "ringing".into(),
            video: true,
            room_name: "r".into(),
            participant_ids: vec![],
            started_at: Utc::now(),
            ended_at: None,
        };
        s.apply(Msg::Realtime(WsServerEvent::CallUpdated { call: call.clone() }));
        assert!(
            matches!(&s.active_call, Some(active) if matches!(&active.kind, CallKind::Dm { call: incoming, .. } if incoming.id == call.id)),
            "the first incoming ring must be retained"
        );
        s.apply(Msg::CallStarted { call: call.clone(), title: "Bo".into() });
        assert_eq!(s.active_call.as_ref().unwrap().title(), "Video call with Bo");
        let mut ended = call;
        ended.status = "ended".into();
        s.apply(Msg::Realtime(WsServerEvent::CallUpdated { call: ended }));
        assert!(s.active_call.is_none());
    }

    #[test]
    fn toasts_are_bounded_and_expire() {
        let mut s = AppState::new();
        for i in 0..10 {
            s.push_toast(ToastKind::Info, format!("t{i}"));
        }
        assert_eq!(s.toasts.len(), 4);
        s.expire_toasts(Instant::now() + TOAST_TTL + Duration::from_secs(1));
        assert!(s.toasts.is_empty());
    }

    #[test]
    fn error_toasts_persist_and_retain_retry_while_info_expires() {
        let mut state = AppState::new();
        state.raise(&api_err(503));
        state.apply(Msg::RetryAvailable(crate::actions::Action::LoadHome));
        state.push_toast(ToastKind::Info, "done");
        state.expire_toasts(Instant::now() + TOAST_TTL + Duration::from_secs(1));
        assert_eq!(state.toasts.len(), 1);
        assert!(matches!(state.toasts[0].retry, Some(crate::actions::Action::LoadHome)));
    }

    #[test]
    fn picked_files_wait_for_their_owner() {
        let mut s = AppState::new();
        let f = PickedFile { path: "/tmp/a.txt".into(), name: "a.txt".into(), size: 3 };
        s.apply(Msg::FilesPicked { target: PickTarget::Vault, files: vec![f.clone()] });
        assert_eq!(s.picked, vec![(PickTarget::Vault, vec![f])]);
    }
}

impl Msg {
    pub fn failed(&self) -> bool {
        matches!(
            self,
            Self::Error(_)
                | Self::Home(Err(_))
                | Self::Communities(Err(_))
                | Self::Discover(Err(_))
                | Self::Channels { res: Err(_), .. }
                | Self::Messages { res: Err(_), .. }
                | Self::Members { res: Err(_), .. }
                | Self::Roles { res: Err(_), .. }
                | Self::Bans { res: Err(_), .. }
                | Self::Audit { res: Err(_), .. }
                | Self::Threads { res: Err(_), .. }
                | Self::ThreadMessages { res: Err(_), .. }
                | Self::Search(Err(_))
                | Self::Conversations(Err(_))
                | Self::DmMessages { res: Err(_), .. }
                | Self::Friends(Err(_))
                | Self::FriendRequests(Err(_))
                | Self::Blocks(Err(_))
                | Self::VaultFiles(Err(_))
                | Self::MyFiles(Err(_))
                | Self::Purchases(Err(_))
                | Self::Sales(Err(_))
                | Self::Notifications(Err(_))
                | Self::TrustedDevices(Err(_))
                | Self::Devices(Err(_))
                | Self::Settings(Err(_))
                | Self::Admin { res: Err(_), .. }
        )
    }
}
