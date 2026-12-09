//! User intents and their async execution.
//!
//! Views never call the network. They push an [`Action`]; the shell either handles it
//! locally (navigation) or hands it to [`run`], which talks to the server and returns
//! [`Msg`] values for the reducer.

use std::{path::PathBuf, sync::Arc, time::Duration};

use kachd_protocol::{auth::*, community::*, dm::*, messaging::*, vault::*, voice::*};
use uuid::Uuid;

use crate::{
    backend::{ApiError, Backend, ModAction},
    config,
    mls::{ClientMlsCrypto, Enrollment, MlsError},
    oidc::{self, Pkce},
    state::{CallKind, MlsSetup, Msg, PickTarget, PickedFile, Route, ToastKind},
};

/// The OpenMLS engine, when this build could open its encrypted store.
pub type MlsHandle = Option<Arc<ClientMlsCrypto>>;

/// Cross-screen shortcuts (e.g. Home -> "Join by Invite").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intent {
    Discover,
    JoinInvite,
    CreateCommunity,
    /// Open Messages with the "New DM" dialog.
    NewMessage,
}

#[derive(Debug, Clone)]
pub enum Action {
    // Shell-local (never reach `run`)
    Navigate(Route),
    OpenChannel {
        community: Uuid,
        channel: Uuid,
    },
    OpenConversation(Uuid),
    OpenCommunity(Uuid),
    CopyText(String),
    OpenUrl(String),
    CancelOidc,
    Intent(Intent),
    SendTyping {
        channel: Option<Uuid>,
        conversation: Option<Uuid>,
    },
    SwitchServer {
        url: String,
    },
    ReturnToCall,

    // Session
    ProbeServer {
        url: String,
    },
    SignIn {
        url: String,
        identifier: String,
        password: String,
    },
    Register {
        url: String,
        email: String,
        username: String,
        display_name: String,
        password: String,
        invite_code: Option<String>,
    },
    StartOidc {
        url: String,
    },
    SignOut,

    // Loads
    LoadHome,
    LoadCommunities,
    LoadDiscover {
        query: String,
        topic: Option<String>,
    },
    LoadChannels(Uuid),
    LoadMessages(Uuid),
    LoadMembers(Uuid),
    LoadRoles(Uuid),
    LoadBans(Uuid),
    LoadAudit(Uuid),
    LoadThreads(Uuid),
    LoadThread(Uuid),
    LoadVoice(Uuid),
    Search {
        query: String,
        community: Option<Uuid>,
    },
    OpenRequests,
    LoadMyFiles,
    LoadAdmin {
        community: Uuid,
        section: String,
    },
    AdminMutation {
        community: Uuid,
        section: String,
        id: Option<Uuid>,
        body: Option<serde_json::Value>,
    },
    UpdateCommunity {
        id: Uuid,
        req: UpdateCommunityRequest,
    },
    DeleteCommunity(Uuid),
    UpdateChannel {
        community: Uuid,
        id: Uuid,
        req: UpdateChannelRequest,
    },
    DeleteChannel {
        community: Uuid,
        id: Uuid,
    },
    LoadConversations,
    LoadDmMessages {
        kind: String,
        id: Uuid,
    },
    LoadFriends,
    LoadVault {
        commerce: bool,
    },
    LoadNotifications,
    LoadAccount,

    // Communities
    CreateCommunity(CreateCommunityRequest),
    JoinCommunity(Uuid),
    LeaveCommunity(Uuid),
    CreateChannel {
        community: Uuid,
        req: CreateChannelRequest,
    },
    PreviewInvite(String),
    RedeemInvite(String),
    CreateInvite {
        community: Uuid,
        req: CreateInviteRequest,
    },
    CreateRole {
        community: Uuid,
        req: CreateRoleRequest,
    },
    UpdateRole {
        community: Uuid,
        role: Uuid,
        req: UpdateRoleRequest,
    },
    SetMemberRole {
        community: Uuid,
        member: Uuid,
        role: String,
    },
    Moderate {
        community: Uuid,
        member: Uuid,
        action: ModAction,
        reason: Option<String>,
        duration_seconds: Option<i64>,
    },

    // Channel messages
    SendMessage {
        channel: Uuid,
        content: String,
        reply_to: Option<Uuid>,
        files: Vec<PickedFile>,
    },
    EditMessage {
        channel: Uuid,
        message: Uuid,
        content: String,
    },
    DeleteMessage {
        channel: Uuid,
        message: Uuid,
    },
    Pin {
        channel: Uuid,
        message: Uuid,
        pinned: bool,
    },
    React {
        channel: Uuid,
        message: Uuid,
        emoji: String,
        on: bool,
    },
    MarkChannelRead(Uuid),
    CreateThread {
        channel: Uuid,
        req: CreateThreadRequest,
    },
    SendThreadMessage {
        channel: Uuid,
        thread: Uuid,
        content: String,
    },
    CreatePoll {
        channel: Uuid,
        req: CreatePollRequest,
    },
    VotePoll {
        channel: Uuid,
        poll: Uuid,
        options: Vec<Uuid>,
    },

    // Direct Messages & friends
    CreateDm(Uuid),
    CreateGroup(CreateGroupDmRequest),
    RenameGroup {
        id: Uuid,
        name: String,
    },
    AddGroupMembers {
        id: Uuid,
        users: Vec<Uuid>,
    },
    RemoveGroupMember {
        id: Uuid,
        user: Uuid,
    },
    LeaveGroup(Uuid),
    TransferGroup {
        id: Uuid,
        new_owner: Uuid,
    },
    SendDm {
        kind: String,
        id: Uuid,
        req: SendDmMessageRequest,
        files: Vec<PickedFile>,
    },
    EditDm {
        id: Uuid,
        message: Uuid,
        content: String,
    },
    DeleteDm {
        kind: String,
        id: Uuid,
        message: Uuid,
    },
    ReactDm {
        kind: String,
        id: Uuid,
        message: Uuid,
        emoji: String,
        on: bool,
    },
    MarkDmRead(Uuid),
    SendFriendRequest {
        username: String,
    },
    AcceptFriendRequest(Uuid),
    DeclineFriendRequest(Uuid),
    RemoveFriend(Uuid),
    BlockUser(Uuid),
    UnblockUser(Uuid),

    // Private messaging (OpenMLS). Plaintext never goes through `SendDm` for these.
    /// Bind the engine to the signed-in session and read the device status.
    MlsAttach {
        origin: String,
        token: String,
    },
    /// Register this OpenMLS device (optional verification for external identity providers).
    MlsBeginSetup,
    MlsVerifyCode {
        realm_id: String,
        code: String,
    },
    MlsFinishSetup {
        answers: Vec<String>,
    },
    MlsCloseSetup,
    /// Pull new Welcomes/messages and decrypt them.
    MlsSync {
        conversations: Vec<DmConversationSummary>,
    },
    MlsSend {
        conversation: DmConversationSummary,
        content: String,
        reply_to: Option<Uuid>,
    },

    // Files
    PickFiles {
        target: PickTarget,
        multiple: bool,
    },
    DownloadUrl {
        url: String,
        name: String,
    },
    UploadVault {
        file: PickedFile,
        title: String,
        description: Option<String>,
        community: Option<Uuid>,
        channel: Option<Uuid>,
        commerce: bool,
    },
    DownloadVault {
        id: Uuid,
        name: String,
    },
    DeleteVault {
        id: Uuid,
        commerce: bool,
    },
    ShareVault {
        id: Uuid,
        channel: Uuid,
        caption: Option<String>,
    },
    ReportFile {
        id: Uuid,
        reason: String,
        details: Option<String>,
    },

    // Calls
    AnswerCall {
        call: DmCallInfo,
        title: String,
        accept: bool,
    },
    SetVoiceFlags {
        channel: Uuid,
        muted: bool,
        deafened: bool,
    },
    JoinVoice {
        channel: Uuid,
        name: String,
    },
    LeaveCall(CallKind),
    StartCall {
        conversation: Uuid,
        title: String,
        video: bool,
    },

    // Notifications
    MarkNotificationRead(Uuid),
    MarkAllNotificationsRead,

    // Account
    SaveProfile(UpdateProfileRequest),
    SaveSettings(AccountSettings),
    ChangePassword {
        current: String,
        new: String,
    },
    RevokeDevice(Uuid),
}

impl Action {
    pub fn confirmation_title(&self) -> Option<&'static str> {
        Some(match self {
            Self::DeleteMessage { .. } | Self::DeleteDm { .. } => "Delete Message",
            Self::RevokeDevice(_) => "Revoke Session",
            Self::RemoveFriend(_) => "Remove Friend",
            Self::BlockUser(_) => "Block User",
            Self::RemoveGroupMember { .. } => "Remove Member",
            Self::TransferGroup { .. } => "Make Owner",
            Self::DeleteChannel { .. } => "Delete Channel",
            Self::DeleteCommunity(_) => "Delete Community",
            Self::AdminMutation { section, body: None, .. } => match section.as_str() {
                "automod" => "Delete Rule",
                "webhooks" => "Delete Webhook",
                "emojis" => "Delete Emoji",
                _ => return None,
            },
            _ => return None,
        })
    }
    pub fn retryable(&self) -> bool {
        matches!(
            self,
            Self::LoadHome
                | Self::LoadCommunities
                | Self::LoadDiscover { .. }
                | Self::LoadChannels(_)
                | Self::LoadMessages(_)
                | Self::LoadMembers(_)
                | Self::LoadRoles(_)
                | Self::LoadBans(_)
                | Self::LoadAudit(_)
                | Self::LoadThreads(_)
                | Self::LoadThread(_)
                | Self::LoadVoice(_)
                | Self::Search { .. }
                | Self::LoadConversations
                | Self::LoadDmMessages { .. }
                | Self::LoadFriends
                | Self::LoadVault { .. }
                | Self::LoadMyFiles
                | Self::LoadNotifications
                | Self::LoadAccount
                | Self::LoadAdmin { .. }
        )
    }

    /// Actions the shell resolves itself.
    pub fn is_local(&self) -> bool {
        matches!(
            self,
            Action::OpenRequests
                | Action::Navigate(_)
                | Action::OpenChannel { .. }
                | Action::OpenConversation(_)
                | Action::OpenCommunity(_)
                | Action::CopyText(_)
                | Action::OpenUrl(_)
                | Action::CancelOidc
                | Action::Intent(_)
                | Action::SendTyping { .. }
                | Action::SwitchServer { .. }
                | Action::ReturnToCall
                | Action::MlsCloseSetup
        )
    }
}

macro_rules! tri {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return vec![Msg::Error(e)],
        }
    };
}

fn info(text: impl Into<String>) -> Msg {
    Msg::Toast(ToastKind::Info, text.into())
}

pub fn platform() -> &'static str {
    std::env::consts::OS
}

pub fn device_name() -> String {
    let os = match platform() {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        other => other,
    };
    format!("Kachd Desktop ({os})")
}

pub fn guess_mime(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "txt" | "md" | "log" => "text/plain",
        "json" => "application/json",
        "csv" => "text/csv",
        "zip" => "application/zip",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        _ => "application/octet-stream",
    }
}

/// A file name that is safe to offer as a save-dialog default.
pub fn safe_file_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| if c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') { '_' } else { c })
        .collect();
    let cleaned = cleaned.trim().trim_start_matches('.').to_string();
    if cleaned.is_empty() {
        "download".into()
    } else {
        cleaned
    }
}

async fn read_file(file: &PickedFile) -> Result<Vec<u8>, ApiError> {
    tokio::fs::read(&file.path).await.map_err(|e| ApiError::network(format!("Couldn't read {}: {e}", file.name)))
}

async fn upload_all(be: &Backend, channel: Option<Uuid>, files: &[PickedFile]) -> Result<Vec<Uuid>, ApiError> {
    let mut ids = Vec::new();
    for f in files {
        let bytes = read_file(f).await?;
        ids.push(be.upload_attachment(channel, &f.name, guess_mime(&f.name), bytes).await?);
    }
    Ok(ids)
}

async fn refresh_messages(be: &Backend, channel: Uuid) -> Msg {
    Msg::Messages { channel, res: be.messages(channel, None).await }
}

async fn refresh_members(be: &Backend, community: Uuid) -> Vec<Msg> {
    let (members, bans) = tokio::join!(be.members(community), be.bans(community));
    let mut out = vec![Msg::Members { community, res: members }];
    // Bans are moderator-only; an authorisation failure shouldn't raise a toast.
    if let Ok(b) = bans {
        out.push(Msg::Bans { community, res: Ok(b) });
    }
    out
}

async fn save_download(be: &Backend, url: &str, name: &str) -> Vec<Msg> {
    let name = safe_file_name(name);
    let Some(handle) = rfd::AsyncFileDialog::new().set_file_name(&name).save_file().await else {
        return vec![]; // cancelled
    };
    let bytes = tri!(be.download(url).await);
    let path: PathBuf = handle.path().to_path_buf();
    match tokio::fs::write(&path, &bytes).await {
        Ok(()) => vec![info(format!("Saved {}", path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or(name)))],
        Err(e) => vec![Msg::Error(ApiError::network(format!("Couldn't save the file: {e}")))],
    }
}

async fn oidc_flow(url: &str) -> Vec<Msg> {
    let be = tri!(Backend::new(url, None));
    let listener = tri!(tokio::net::TcpListener::bind("127.0.0.1:0").await.map_err(|e| ApiError::network(e.to_string())));
    let port = tri!(listener.local_addr().map_err(|e| ApiError::network(e.to_string()))).port();
    let pkce = Pkce::generate();
    let start = match be
        .native_auth_start(&NativeAuthStartRequest {
            callback_uri: format!("http://127.0.0.1:{port}/callback"),
            code_challenge: pkce.challenge.clone(),
            platform: platform().into(),
            device_name: Some(device_name()),
        })
        .await
    {
        Ok(s) => s,
        Err(e) => return vec![Msg::AuthSession(Err(e))],
    };
    // Only ever hand http(s) URLs to the OS.
    match url::Url::parse(&start.authorize_url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => {
            if let Err(e) = open::that(u.as_str()) {
                return vec![Msg::AuthSession(Err(ApiError::network(format!("Couldn't open your browser: {e}"))))];
            }
        }
        _ => return vec![Msg::AuthSession(Err(ApiError::decode("The server returned an invalid sign-in link.")))],
    }
    let cb = match oidc::wait_for_callback(listener, Duration::from_secs(300)).await {
        Ok(cb) => cb,
        Err(e) => {
            let _ = be.native_auth_cancel(start.attempt_id).await;
            return vec![Msg::AuthSession(Err(ApiError { status: 0, code: "oidc".into(), message: e.to_string() }))];
        }
    };
    if cb.attempt.as_deref().is_some_and(|a| a != start.attempt_id.to_string()) {
        return vec![Msg::AuthSession(Err(ApiError {
            status: 0,
            code: "oidc".into(),
            message: "The sign-in response didn't match this attempt.".into(),
        }))];
    }
    let res =
        be.native_auth_claim(&NativeAuthClaimRequest { attempt_id: start.attempt_id, code: cb.code, code_verifier: pkce.verifier }).await;
    vec![Msg::AuthSession(res)]
}

fn split_overview(
    res: Result<crate::backend::FriendOverview, ApiError>,
) -> (Result<Vec<FriendUser>, ApiError>, Result<Vec<FriendRequestItem>, ApiError>) {
    match res {
        Ok(o) => (Ok(o.friends), Ok(o.requests)),
        Err(e) => (Err(e.clone()), Err(e)),
    }
}

/// A conversation this person just started: create its MLS group right away (best effort).
async fn prepare_private(mls: &MlsHandle, conv: &DmConversationSummary) {
    if let Some(mls) = mls {
        if let Err(e) = mls.prepare(conv).await {
            tracing::debug!(error = %e, "private group not prepared yet; it will be created on first send");
        }
    }
}

fn mls_error(e: MlsError) -> ApiError {
    ApiError { status: 0, code: "mls".into(), message: e.0 }
}

/// Private-messaging actions. `None` means this build has no OpenMLS engine.
async fn run_mls(mls: &MlsHandle, action: Action) -> Vec<Msg> {
    let Some(mls) = mls else {
        return vec![Msg::MlsSetup(MlsSetup::Failed("Private messaging isn't available on this device.".into()))];
    };
    match action {
        Action::MlsAttach { origin, token } => match mls.attach(&origin, &token).await {
            Ok(_) => vec![Msg::MlsStatusChanged],
            // The status stays "not set up"; a toast would only be noise on every launch.
            Err(e) => {
                tracing::warn!(error = %e, "private messaging unavailable for this session");
                vec![Msg::MlsStatusChanged]
            }
        },
        Action::MlsBeginSetup => {
            let step = match mls.begin_enrollment(&device_name(), platform()).await {
                Ok(Enrollment::Done) => MlsSetup::Done,
                Ok(Enrollment::NeedsCode { realm_id, realm_origin }) => MlsSetup::Code { realm_id, realm_origin, error: None },
                Err(e) => MlsSetup::Failed(e.0),
            };
            vec![Msg::MlsSetup(step), Msg::MlsStatusChanged]
        }
        Action::MlsVerifyCode { realm_id, code } => match mls.verify_code(&realm_id, &code).await {
            // Words were already confirmed on a previous attempt: publish straight away.
            Ok(c) if c.positions.is_empty() => finish_setup(mls, &[]).await,
            Ok(c) => vec![Msg::MlsSetup(MlsSetup::Phrase { phrase: c.phrase, positions: c.positions, error: None })],
            Err(e) => vec![Msg::MlsSetup(MlsSetup::Code { realm_id, realm_origin: String::new(), error: Some(e.0) })],
        },
        Action::MlsFinishSetup { answers } => finish_setup(mls, &answers).await,
        Action::MlsSync { conversations } => match mls.sync(&conversations).await {
            Ok(items) if items.is_empty() => vec![],
            Ok(items) => vec![Msg::MlsMessages(items)],
            Err(e) => {
                tracing::debug!(error = %e, "private message sync failed");
                vec![]
            }
        },
        Action::MlsSend { conversation, content, reply_to } => match mls.send(&conversation, &content, reply_to).await {
            Ok(items) => vec![Msg::MlsMessages(items)],
            Err(e) => vec![Msg::Error(mls_error(e))],
        },
        _ => vec![],
    }
}

async fn finish_setup(mls: &ClientMlsCrypto, answers: &[String]) -> Vec<Msg> {
    match mls.finish_enrollment(answers).await {
        Ok(_) => vec![Msg::MlsSetup(MlsSetup::Done), Msg::MlsStatusChanged],
        Err(e) => vec![Msg::MlsSetup(MlsSetup::Failed(e.0))],
    }
}

/// Executes an action against the server (no OpenMLS engine; private actions are refused).
pub async fn run(be: Backend, action: Action) -> Vec<Msg> {
    run_with(be, None, action).await
}

/// Executes an action against the server, using `mls` for private conversations.
pub async fn run_with(be: Backend, mls: MlsHandle, action: Action) -> Vec<Msg> {
    let retry = action.retryable().then(|| action.clone());
    let mut result = run_inner(be, mls, action).await;
    if result.iter().any(Msg::failed) {
        if let Some(action) = retry {
            result.push(Msg::RetryAvailable(action));
        }
    }
    result
}

async fn run_inner(be: Backend, mls: MlsHandle, action: Action) -> Vec<Msg> {
    match action {
        a @ (Action::MlsAttach { .. }
        | Action::MlsBeginSetup
        | Action::MlsVerifyCode { .. }
        | Action::MlsFinishSetup { .. }
        | Action::MlsSync { .. }
        | Action::MlsSend { .. }) => run_mls(&mls, a).await,

        a if a.is_local() => vec![],

        // ── Session ────────────────────────────────────────────────────────
        Action::ProbeServer { url } => {
            let be = tri!(Backend::new(&url, None));
            vec![Msg::Descriptor(be.descriptor().await)]
        }
        Action::SignIn { url, identifier, password } => {
            let be = tri!(Backend::new(&url, None));
            let res =
                be.login(&LoginRequest { identifier, password, device_name: Some(device_name()), platform: Some(platform().into()) }).await;
            vec![Msg::AuthSession(res)]
        }
        Action::Register { url, email, username, display_name, password, invite_code } => {
            let be = tri!(Backend::new(&url, None));
            let display_name = Some(display_name.trim().to_string()).filter(|d| !d.is_empty());
            let res = be
                .register(&RegisterRequest {
                    email,
                    username,
                    display_name,
                    password,
                    invite_code: invite_code.filter(|c| !c.trim().is_empty()),
                    device_name: Some(device_name()),
                    platform: Some(platform().into()),
                })
                .await;
            vec![Msg::AuthSession(res)]
        }
        Action::StartOidc { url } => oidc_flow(&url).await,
        Action::SignOut => {
            let _ = be.logout().await;
            vec![Msg::SignedOut]
        }

        // ── Loads ──────────────────────────────────────────────────────────
        Action::LoadHome => vec![Msg::Home(be.home_activity().await)],
        Action::LoadCommunities => vec![Msg::Communities(be.communities().await)],
        Action::LoadDiscover { query, topic } => {
            vec![Msg::Discover(be.discover(&query, topic.as_deref()).await)]
        }
        Action::LoadChannels(community) => vec![Msg::Channels { community, res: be.channels(community).await }],
        Action::LoadMessages(channel) => vec![refresh_messages(&be, channel).await],
        Action::LoadMembers(community) => refresh_members(&be, community).await,
        Action::LoadRoles(community) => vec![Msg::Roles { community, res: be.roles(community).await }],
        Action::LoadBans(community) => vec![Msg::Bans { community, res: be.bans(community).await }],
        Action::LoadAudit(community) => vec![Msg::Audit { community, res: be.audit_log(community).await }],
        Action::LoadThreads(channel) => vec![Msg::Threads { channel, res: be.threads(channel).await }],
        Action::LoadThread(thread) => vec![Msg::ThreadMessages { thread, res: be.thread_messages(thread).await }],
        Action::LoadVoice(channel) => match be.voice_participants(channel).await {
            Ok(participants) => vec![Msg::Voice { channel, participants }],
            Err(_) => vec![],
        },
        Action::Search { query, community } => {
            vec![Msg::Search(be.search_scoped(&query, community).await)]
        }
        Action::LoadMyFiles => vec![Msg::MyFiles(be.my_vault_files().await)],
        Action::LoadAdmin { community, section } => {
            vec![Msg::Admin { community, section: section.clone(), res: be.admin_list(community, &section).await }]
        }
        Action::AdminMutation { community, section, id, body } => {
            let result = tri!(be.admin_mutate(community, &section, id, body).await);
            let mut messages = vec![Msg::Admin { community, section: section.clone(), res: be.admin_list(community, &section).await }];
            if section == "webhooks" {
                if let Some(url) = result["url"].as_str() {
                    messages.push(Msg::WebhookCreated { community, url: url.into() });
                }
            }
            messages
        }
        Action::UpdateCommunity { id, req } => {
            tri!(be.update_community(id, &req).await);
            vec![Msg::Communities(be.communities().await)]
        }
        Action::DeleteCommunity(id) => {
            tri!(be.delete_community(id).await);
            vec![Msg::Communities(be.communities().await)]
        }
        Action::UpdateChannel { community, id, req } => {
            tri!(be.update_channel(id, &req).await);
            vec![Msg::Channels { community, res: be.channels(community).await }]
        }
        Action::DeleteChannel { community, id } => {
            tri!(be.delete_channel(id).await);
            vec![Msg::Channels { community, res: be.channels(community).await }]
        }
        Action::LoadConversations => vec![Msg::Conversations(be.conversations().await)],
        Action::LoadDmMessages { kind, id } => {
            let res = be.dm_messages(&kind, id).await;
            vec![Msg::DmMessages { conversation: id, res }]
        }
        Action::LoadFriends => {
            // One call serves both lists (`GET /api/v1/friends` -> { friends, requests }).
            let (overview, b) = tokio::join!(be.friend_overview(), be.blocks());
            let (f, r) = split_overview(overview);
            vec![Msg::Friends(f), Msg::FriendRequests(r), Msg::Blocks(b)]
        }
        Action::LoadVault { commerce } => {
            let files = be.vault_files().await;
            let mut out = vec![Msg::VaultFiles(files)];
            if commerce {
                let (p, s) = tokio::join!(be.vault_purchases(), be.vault_sales());
                out.push(Msg::Purchases(p));
                out.push(Msg::Sales(s));
            }
            out
        }
        Action::LoadNotifications => vec![Msg::Notifications(be.notifications().await)],
        Action::LoadAccount => {
            let (settings, devices, profile) = tokio::join!(be.settings(), be.devices(), be.profile());
            let mut out = vec![Msg::Settings(settings), Msg::Devices(devices), Msg::TrustedDevices(be.trusted_devices().await)];
            if let Ok(p) = profile {
                out.push(Msg::Profile(p));
            }
            out
        }

        // ── Communities ────────────────────────────────────────────────────
        Action::CreateCommunity(req) => {
            let c = tri!(be.create_community(&req).await);
            vec![info(format!("Created {}", c.name)), Msg::Communities(be.communities().await)]
        }
        Action::JoinCommunity(id) => {
            tri!(be.join_community(id).await);
            vec![info("Joined community"), Msg::Communities(be.communities().await)]
        }
        Action::LeaveCommunity(id) => {
            tri!(be.leave_community(id).await);
            vec![info("Left community"), Msg::Communities(be.communities().await)]
        }
        Action::CreateChannel { community, req } => {
            let ch = tri!(be.create_channel(community, &req).await);
            vec![info(format!("Created #{}", ch.name)), Msg::Channels { community, res: be.channels(community).await }]
        }
        Action::PreviewInvite(code) => {
            vec![Msg::InvitePreview(be.invite_preview(code.trim()).await)]
        }
        Action::RedeemInvite(code) => {
            let c = tri!(be.redeem_invite(code.trim()).await);
            vec![info(format!("Joined {}", c.name)), Msg::Communities(be.communities().await)]
        }
        Action::CreateInvite { community, req } => {
            let invite = tri!(be.create_invite(community, &req).await);
            vec![Msg::InviteCreated(invite)]
        }
        Action::CreateRole { community, req } => {
            tri!(be.create_role(community, &req).await);
            vec![info("Role created"), Msg::Roles { community, res: be.roles(community).await }]
        }
        Action::UpdateRole { community, role, req } => {
            tri!(be.update_role(community, role, &req).await);
            vec![info("Role updated"), Msg::Roles { community, res: be.roles(community).await }]
        }
        Action::SetMemberRole { community, member, role } => {
            tri!(be.set_member_role(community, member, &UpdateMemberRoleRequest { role: Some(role), role_ids: None }).await);
            let mut out = vec![info("Role changed")];
            out.extend(refresh_members(&be, community).await);
            out
        }
        Action::Moderate { community, member, action, reason, duration_seconds } => {
            tri!(
                be.moderate(
                    community,
                    member,
                    action,
                    &ModerationActionRequest { reason: reason.filter(|r| !r.trim().is_empty()), purge_hours: None, duration_seconds },
                )
                .await
            );
            let done = match action {
                ModAction::Kick => "Member removed",
                ModAction::Ban => "Member banned",
                ModAction::Unban => "Member unbanned",
                ModAction::Timeout => "Member timed out",
            };
            let mut out = vec![info(done)];
            out.extend(refresh_members(&be, community).await);
            out
        }

        // ── Channel messages ───────────────────────────────────────────────
        Action::SendMessage { channel, content, reply_to, files } => {
            let attachment_ids = if files.is_empty() { None } else { Some(tri!(upload_all(&be, Some(channel), &files).await)) };
            let nonce = Uuid::new_v4().to_string();
            let sent = tri!(
                    be.send_message(
                        channel,
                        &SendMessageRequest { content, reply_to_id: reply_to, attachment_ids, client_nonce: Some(nonce) },
                    )
                    .await
                );
            vec![Msg::MessageSaved(sent)]
        }
        Action::EditMessage { channel, message, content } => {
            tri!(be.edit_message(channel, message, &content).await);
            vec![refresh_messages(&be, channel).await]
        }
        Action::DeleteMessage { channel, message } => {
            tri!(be.delete_message(channel, message).await);
            vec![refresh_messages(&be, channel).await]
        }
        Action::Pin { channel, message, pinned } => {
            tri!(be.set_pinned(channel, message, pinned).await);
            vec![info(if pinned { "Message pinned" } else { "Message unpinned" }), refresh_messages(&be, channel).await]
        }
        Action::React { channel, message, emoji, on } => {
            tri!(be.set_reaction(channel, message, &emoji, on).await);
            vec![refresh_messages(&be, channel).await]
        }
        Action::MarkChannelRead(channel) => {
            let _ = be.mark_channel_read(channel, None).await;
            vec![]
        }
        Action::CreateThread { channel, req } => {
            let t = tri!(be.create_thread(channel, &req).await);
            vec![info(format!("Started thread: {}", t.title)), Msg::Threads { channel, res: be.threads(channel).await }]
        }
        Action::SendThreadMessage { channel, thread, content } => {
            let sent = tri!(
                be.send_thread_message(
                    thread,
                    &SendMessageRequest {
                        content,
                        reply_to_id: None,
                        attachment_ids: None,
                        client_nonce: Some(Uuid::new_v4().to_string())
                    },
                )
                .await
            );
            vec![
                Msg::MessageSaved(sent),
                Msg::ThreadMessages { thread, res: be.thread_messages(thread).await },
                Msg::Threads { channel, res: be.threads(channel).await },
            ]
        }
        Action::CreatePoll { channel, req } => {
            tri!(be.create_poll(channel, &req).await);
            vec![refresh_messages(&be, channel).await]
        }
        Action::VotePoll { channel, poll, options } => {
            tri!(be.vote_poll(channel, poll, options).await);
            vec![refresh_messages(&be, channel).await]
        }

        // ── Direct Messages & friends ──────────────────────────────────────
        Action::CreateDm(user) => {
            let conv = tri!(be.create_dm(user).await);
            prepare_private(&mls, &conv).await;
            vec![Msg::Conversations(be.conversations().await), Msg::OpenConversation(conv.id)]
        }
        Action::CreateGroup(req) => {
            let conv = tri!(be.create_group(&req).await);
            prepare_private(&mls, &conv).await;
            vec![Msg::Conversations(be.conversations().await), Msg::OpenConversation(conv.id)]
        }
        Action::RenameGroup { id, name } => {
            tri!(be.rename_group(id, &name).await);
            vec![Msg::Conversations(be.conversations().await)]
        }
        Action::AddGroupMembers { id, users } => {
            tri!(be.add_group_members(id, users).await);
            vec![info("Members added"), Msg::Conversations(be.conversations().await)]
        }
        Action::RemoveGroupMember { id, user } => {
            tri!(be.remove_group_member(id, user).await);
            vec![info("Member removed"), Msg::Conversations(be.conversations().await)]
        }
        Action::LeaveGroup(id) => {
            if let Some(mls) = &mls {
                tri!(mls.leave_group(id).await.map_err(mls_error));
            } else {
                tri!(be.leave_group(id).await);
            }
            vec![info("You left the group"), Msg::Conversations(be.conversations().await)]
        }
        Action::TransferGroup { id, new_owner } => {
            tri!(be.transfer_group(id, new_owner).await);
            vec![info("Ownership transferred"), Msg::Conversations(be.conversations().await)]
        }
        Action::SendDm { kind, id, mut req, files } => {
            if !files.is_empty() {
                req.attachment_ids = Some(tri!(upload_all(&be, None, &files).await));
            }
            let sent = tri!(be.send_dm(&kind, id, &req).await);
            vec![Msg::DmMessageSaved(sent)]
        }
        Action::EditDm { id, message, content } => {
            tri!(be.edit_dm(id, message, &content).await);
            vec![Msg::DmMessages { conversation: id, res: be.dm_messages("direct", id).await }]
        }
        Action::DeleteDm { kind, id, message } => {
            tri!(be.delete_dm(id, message).await);
            vec![Msg::DmMessages { conversation: id, res: be.dm_messages(&kind, id).await }]
        }
        Action::ReactDm { kind, id, message, emoji, on } => {
            tri!(be.set_dm_reaction(id, message, &emoji, on).await);
            vec![Msg::DmMessages { conversation: id, res: be.dm_messages(&kind, id).await }]
        }
        Action::MarkDmRead(id) => {
            let _ = be.mark_dm_read(id).await;
            vec![]
        }
        Action::SendFriendRequest { username } => {
            let name = username.trim().trim_start_matches('@').to_string();
            tri!(be.send_friend_request(&SendFriendRequest { username: Some(name.clone()), user_id: None }).await);
            let (f, r) = split_overview(be.friend_overview().await);
            vec![info(format!("Friend request sent to {name}")), Msg::Friends(f), Msg::FriendRequests(r)]
        }
        Action::AcceptFriendRequest(id) => {
            tri!(be.accept_friend_request(id).await);
            let (f, r) = split_overview(be.friend_overview().await);
            vec![Msg::Friends(f), Msg::FriendRequests(r)]
        }
        Action::DeclineFriendRequest(id) => {
            tri!(be.decline_friend_request(id).await);
            let (f, r) = split_overview(be.friend_overview().await);
            vec![Msg::Friends(f), Msg::FriendRequests(r)]
        }
        Action::RemoveFriend(user) => {
            tri!(be.remove_friend(user).await);
            let (f, r) = split_overview(be.friend_overview().await);
            vec![Msg::Friends(f), Msg::FriendRequests(r)]
        }
        Action::BlockUser(user) => {
            tri!(be.block_user(user).await);
            let (overview, b) = tokio::join!(be.friend_overview(), be.blocks());
            let (f, r) = split_overview(overview);
            vec![info("User blocked"), Msg::Friends(f), Msg::FriendRequests(r), Msg::Blocks(b)]
        }
        Action::UnblockUser(user) => {
            tri!(be.unblock_user(user).await);
            vec![Msg::Blocks(be.blocks().await)]
        }

        // ── Files ──────────────────────────────────────────────────────────
        Action::PickFiles { target, multiple } => {
            let dialog = rfd::AsyncFileDialog::new();
            let picked: Vec<_> =
                if multiple { dialog.pick_files().await.unwrap_or_default() } else { dialog.pick_file().await.into_iter().collect() };
            let mut files = Vec::new();
            for h in picked {
                let path = h.path().to_path_buf();
                let size = tokio::fs::metadata(&path).await.map(|m| m.len()).unwrap_or(0);
                files.push(PickedFile { path, name: h.file_name(), size });
            }
            if files.is_empty() {
                vec![]
            } else {
                vec![Msg::FilesPicked { target, files }]
            }
        }
        Action::DownloadUrl { url, name } => save_download(&be, &url, &name).await,
        Action::UploadVault { file, title, description, community, channel, commerce } => {
            let bytes = tri!(read_file(&file).await);
            let req = CreateVaultFileRequest {
                title,
                description,
                filename: file.name.clone(),
                content_type: guess_mime(&file.name).into(),
                size_bytes: bytes.len() as i64,
                price_cents: None,
                currency: None,
                community_id: community,
                channel_id: channel,
            };
            tri!(be.upload_vault_file(&req, bytes).await);
            let mut out = vec![info(format!("Uploaded {}", file.name))];
            out.push(Msg::VaultFiles(be.vault_files().await));
            out.push(Msg::MyFiles(be.my_vault_files().await));
            let _ = commerce;
            out
        }
        Action::DownloadVault { id, name } => {
            let url = format!("/api/v1/vault/files/{id}/download");
            save_download(&be, &url, &name).await
        }
        Action::DeleteVault { id, commerce } => {
            tri!(be.delete_vault_file(id).await);
            let _ = commerce;
            vec![info("File deleted"), Msg::VaultFiles(be.vault_files().await), Msg::MyFiles(be.my_vault_files().await)]
        }
        Action::ShareVault { id, channel, caption } => {
            tri!(
                be.share_vault_file(id, &ShareVaultFileRequest { channel_id: channel, caption: caption.filter(|c| !c.trim().is_empty()) })
                    .await
            );
            vec![info("Shared to channel")]
        }
        Action::ReportFile { id, reason, details } => {
            tri!(be.report_vault_file(id, &reason, details).await);
            vec![info("Report sent. Thank you.")]
        }

        // ── Calls ──────────────────────────────────────────────────────────
        Action::AnswerCall { call, title, accept } => {
            if accept {
                let call = tri!(be.accept_dm_call(call.id).await);
                vec![Msg::CallStarted { call, title }]
            } else {
                tri!(be.reject_dm_call(call.id).await);
                vec![Msg::CallEnded]
            }
        }
        Action::SetVoiceFlags { channel, muted, deafened } => {
            tri!(
                be.join_voice(channel, &VoiceJoinRequest { muted: Some(muted), deafened: Some(deafened), video_enabled: Some(false) })
                    .await
            );
            let mut result = vec![Msg::VoiceFlags { muted, deafened }];
            if let Ok(participants) = be.voice_participants(channel).await {
                result.push(Msg::Voice { channel, participants });
            }
            result
        }
        Action::JoinVoice { channel, name } => {
            tri!(be.join_voice(channel, &VoiceJoinRequest { muted: Some(false), deafened: Some(false), video_enabled: Some(false) }).await);
            let mut out = vec![Msg::VoiceJoined { channel_id: channel, channel_name: name }];
            if let Ok(participants) = be.voice_participants(channel).await {
                out.push(Msg::Voice { channel, participants });
            }
            out
        }
        Action::LeaveCall(kind) => {
            let res = match &kind {
                CallKind::Voice { channel_id, .. } => be.leave_voice(*channel_id).await.map(|_| ()),
                CallKind::Dm { call, .. } => be.end_dm_call(call.id).await.map(|_| ()),
            };
            if let Err(e) = res {
                return vec![Msg::Error(e)];
            }
            let mut out = vec![Msg::CallEnded];
            if let CallKind::Voice { channel_id, .. } = kind {
                if let Ok(participants) = be.voice_participants(channel_id).await {
                    out.push(Msg::Voice { channel: channel_id, participants });
                }
            }
            out
        }
        Action::StartCall { conversation, title, video } => {
            let call = tri!(be.start_dm_call(&StartDmCallRequest { conversation_id: conversation, video: Some(video) }).await);
            vec![Msg::CallStarted { call, title }]
        }

        // ── Notifications ──────────────────────────────────────────────────
        Action::MarkNotificationRead(id) => {
            let _ = be.mark_notification_read(id).await;
            vec![]
        }
        Action::MarkAllNotificationsRead => {
            tri!(be.mark_all_notifications_read().await);
            vec![]
        }

        // ── Account ────────────────────────────────────────────────────────
        Action::SaveProfile(req) => {
            let user = tri!(be.update_profile(&req).await);
            vec![Msg::Profile(user), info("Profile saved")]
        }
        Action::SaveSettings(settings) => match be.update_settings(&settings).await {
            Ok(saved) => vec![Msg::Settings(Ok(saved))],
            // Servers that acknowledge without a body: keep what we sent.
            Err(e) if e.code == "decode" => vec![Msg::Settings(Ok(settings))],
            Err(e) => vec![Msg::Error(e)],
        },
        Action::ChangePassword { current, new } => {
            tri!(be.change_password(&ChangePasswordRequest { current_password: current, new_password: new }).await);
            vec![info("Password changed")]
        }
        Action::RevokeDevice(id) => {
            tri!(be.revoke_device(id).await);
            vec![info("Device signed out"), Msg::Devices(be.devices().await)]
        }

        // Handled by the first arm; kept for exhaustiveness.
        Action::OpenRequests
        | Action::Navigate(_)
        | Action::OpenChannel { .. }
        | Action::OpenConversation(_)
        | Action::OpenCommunity(_)
        | Action::CopyText(_)
        | Action::OpenUrl(_)
        | Action::CancelOidc
        | Action::Intent(_)
        | Action::SendTyping { .. }
        | Action::SwitchServer { .. }
        | Action::ReturnToCall
        | Action::MlsCloseSetup => vec![],
    }
}

/// Default form values (also keeps `config` linked for URL helpers).
pub fn default_server() -> String {
    config::Config::default().server_url
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mime_guessing() {
        assert_eq!(guess_mime("a.PNG"), "image/png");
        assert_eq!(guess_mime("notes.md"), "text/plain");
        assert_eq!(guess_mime("noext"), "application/octet-stream");
    }

    #[test]
    fn save_names_cannot_escape_directories() {
        let cleaned = safe_file_name("../../etc/passwd");
        assert_eq!(cleaned, "_.._etc_passwd");
        assert!(!cleaned.contains('/') && !cleaned.contains('\\'));
        assert_eq!(safe_file_name("   "), "download");
        assert_eq!(safe_file_name("a:b*c.txt"), "a_b_c.txt");
        assert_eq!(safe_file_name(".hidden"), "hidden");
    }
}
