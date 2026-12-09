//! Typed HTTP routes for the portable REST API and MLS delivery service.

use std::{fmt, str::FromStr, time::Duration};

use kachd_protocol::{
    auth::*, community::*, discovery::InstanceDescriptor, dm::*, envelope::Page, messaging::*,
    notifications::*, permissions::ChannelOverride, secure::*, vault::*, voice::*,
};
use reqwest::{
    header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE, ORIGIN},
    Method, RequestBuilder, Response,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use url::{Host, Url};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{ClientError, Result};

const MAX_JSON: usize = 32 * 1024 * 1024;

/// An HTTPS origin or an explicitly supported cleartext loopback origin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Origin(String);

impl FromStr for Origin {
    type Err = ClientError;

    fn from_str(input: &str) -> Result<Self> {
        let invalid = || ClientError::Input("Use an HTTPS origin or HTTP localhost/127.0.0.1");
        // Reject parser normalization of credentials, paths and ambiguous separators.
        let input = input.trim();
        let authority = input.split_once("://").ok_or_else(invalid)?.1;
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        if authority.is_empty()
            || authority.contains(['@', '/', '\\', '?', '#', '%'])
            || input.chars().any(char::is_whitespace)
        {
            return Err(invalid());
        }
        let url = Url::parse(input).map_err(|_| invalid())?;
        let allowed = match (url.scheme(), url.host()) {
            ("https", Some(_)) => true,
            ("http", Some(Host::Domain("localhost"))) => authority
                .split(':')
                .next()
                .is_some_and(|host| host.eq_ignore_ascii_case("localhost")),
            ("http", Some(Host::Ipv4(ip))) if ip.octets() == [127, 0, 0, 1] => {
                authority.split(':').next() == Some("127.0.0.1")
            }
            _ => false,
        };
        if !allowed || url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return Err(invalid());
        }
        Ok(Self(url.origin().ascii_serialization()))
    }
}

impl Origin {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn websocket_url(&self) -> Url {
        let mut url = self.route("api/v1", &["ws"]).expect("static route");
        let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
        url.set_scheme(scheme).expect("websocket scheme");
        url
    }

    fn route(&self, prefix: &str, segments: &[&str]) -> Result<Url> {
        let mut url = Url::parse(&self.0).expect("validated origin");
        let mut path = url
            .path_segments_mut()
            .expect("HTTP origin has path segments");
        path.pop_if_empty();
        if !prefix.is_empty() {
            path.extend(prefix.split('/'));
        }
        for segment in segments {
            if matches!(*segment, "" | "." | "..") || segment.chars().any(char::is_control) {
                return Err(ClientError::Input("Invalid API path segment"));
            }
            path.push(segment);
        }
        drop(path);
        Ok(url)
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone)]
pub struct ApiClient {
    client: reqwest::Client,
    origin: Origin,
    token: Option<std::sync::Arc<Zeroizing<String>>>,
}

/// Collections may be unpaginated or use the protocol's cursor envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Collection<T> {
    Items(Vec<T>),
    Page(Page<T>),
}

impl<T> Collection<T> {
    pub fn items(&self) -> &[T] {
        match self {
            Self::Items(items) => items,
            Self::Page(page) => &page.items,
        }
    }

    pub fn items_mut(&mut self) -> &mut [T] {
        match self {
            Self::Items(items) => items,
            Self::Page(page) => &mut page.items,
        }
    }
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CursorQuery<'a> {
    pub cursor: Option<&'a str>,
    pub limit: Option<u32>,
}

#[derive(Default, Serialize)]
pub struct DiscoveryQuery<'a> {
    pub q: Option<&'a str>,
    pub topic: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchQuery<'a> {
    pub q: &'a str,
    pub community_id: Option<Uuid>,
    pub cursor: Option<&'a str>,
}

#[derive(Default, Serialize)]
pub struct NotificationQuery<'a> {
    pub filter: Option<&'a str>,
    pub cursor: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeAuthAttempt {
    pub attempt_id: Uuid,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeAuthApproval {
    pub attempt_id: Uuid,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateVaultFileRequest {
    pub title: Option<String>,
    pub description: Option<String>,
    pub price_cents: Option<i64>,
    pub currency: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateReportRequest {
    pub report_id: Uuid,
    pub status: String,
}

macro_rules! routes {
    ($($name:ident($($arg:ident: $arg_ty:ty),*) -> $out:ty = $method:ident $auth:literal [$($part:expr),+] $(query $query:ident)? $(body $body:ident)?;)+) => {
        $(pub async fn $name(&self, $($arg: $arg_ty),*) -> Result<$out> {
            let request = self.request(Method::$method, "api/v1", &[$(&$part),+], $auth)?;
            $(let request = request.query($query);)?
            $(let request = Self::json_body(request, $body)?;)?
            Self::json_response(request.send().await?).await
        })+
    };
}

impl ApiClient {
    pub fn new(origin: Origin) -> Result<Self> {
        let builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("kachd-client/", env!("CARGO_PKG_VERSION")));
        let client = if origin.as_str().starts_with("http://") {
            builder.no_proxy()
        } else {
            builder
        }
        .build()?;
        Ok(Self {
            client,
            origin,
            token: None,
        })
    }

    pub fn with_token(&self, token: Zeroizing<String>) -> Result<Self> {
        authorization(&token)?;
        let mut client = self.clone();
        client.token = Some(std::sync::Arc::new(token));
        Ok(client)
    }

    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    pub(crate) fn token(&self) -> Result<&str> {
        self.token
            .as_ref()
            .map(|token| token.as_str())
            .ok_or(ClientError::NotAuthenticated)
    }

    fn request(
        &self,
        method: Method,
        prefix: &str,
        path: &[&str],
        auth: bool,
    ) -> Result<RequestBuilder> {
        let url = self.origin.route(prefix, path)?;
        let send_origin = !method.is_safe();
        let mut request = self.client.request(method, url);
        if send_origin {
            request = request.header(ORIGIN, self.origin.as_str());
        }
        if auth {
            request = request.header(AUTHORIZATION, authorization(self.token()?)?);
        }
        Ok(request)
    }

    fn json_body<T: Serialize + ?Sized>(
        request: RequestBuilder,
        value: &T,
    ) -> Result<RequestBuilder> {
        // The initial serialization buffer may contain credentials or plaintext.
        let bytes = Zeroizing::new(serde_json::to_vec(value)?);
        Ok(request
            .header(CONTENT_TYPE, "application/json")
            .body(bytes.to_vec()))
    }

    async fn json_response<T: DeserializeOwned>(mut response: Response) -> Result<T> {
        let status = response.status();
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await? {
            if body.len().saturating_add(chunk.len()) > MAX_JSON {
                return Err(ClientError::Protocol(
                    "The JSON response exceeded the size limit",
                ));
            }
            body.extend_from_slice(&chunk);
        }
        let mut value: Value = if body.is_empty() {
            Value::Null
        } else {
            match serde_json::from_slice(&body) {
                Ok(value) => value,
                Err(_) if !status.is_success() => return Err(http_error(status.as_u16(), None)),
                Err(error) => return Err(error.into()),
            }
        };
        if !status.is_success() || value.get("ok") == Some(&Value::Bool(false)) {
            let error = value
                .as_object_mut()
                .and_then(|object| object.remove("error"));
            return Err(http_error(status.as_u16(), error));
        }
        let payload = match value.as_object_mut() {
            Some(object) if object.contains_key("ok") || object.contains_key("data") => {
                if object.get("ok").is_some_and(|ok| ok != &Value::Bool(true)) {
                    return Err(ClientError::Protocol(
                        "The API response envelope is invalid",
                    ));
                }
                object.remove("data").unwrap_or(Value::Null)
            }
            _ => value,
        };
        Ok(serde_json::from_value(payload)?)
    }

    pub async fn discover_instance(&self) -> Result<InstanceDescriptor> {
        Self::json_response(
            self.request(Method::GET, "", &[".well-known", "kachd-instance"], false)?
                .send()
                .await?,
        )
        .await
    }

    pub async fn health(&self) -> Result<Value> {
        Self::json_response(
            self.request(Method::GET, "api", &["health"], false)?
                .send()
                .await?,
        )
        .await
    }

    pub async fn health_db(&self) -> Result<Value> {
        Self::json_response(
            self.request(Method::GET, "api", &["health", "db"], false)?
                .send()
                .await?,
        )
        .await
    }

    pub async fn server_version(&self) -> Result<Value> {
        Self::json_response(
            self.request(Method::GET, "api", &["version"], false)?
                .send()
                .await?,
        )
        .await
    }

    /// Returns the OIDC redirect to hand to the platform browser.
    pub async fn oidc_start<Q: Serialize + ?Sized>(&self, query: &Q) -> Result<Response> {
        Ok(self
            .request(Method::GET, "api/v1", &["auth", "oidc", "start"], false)?
            .query(query)
            .send()
            .await?)
    }

    pub async fn oidc_callback<Q: Serialize + ?Sized>(&self, query: &Q) -> Result<Response> {
        Ok(self
            .request(Method::GET, "api/v1", &["auth", "oidc", "callback"], false)?
            .query(query)
            .send()
            .await?)
    }

    routes! {
        register(body: &RegisterRequest) -> AuthSessionResponse = POST false ["auth", "register"] body body;
        login(body: &LoginRequest) -> AuthSessionResponse = POST false ["auth", "login"] body body;
        logout() -> Value = POST true ["auth", "logout"];
        bootstrap() -> BootstrapResponse = GET true ["bootstrap"];
        native_auth_start(body: &NativeAuthStartRequest) -> NativeAuthStartResponse = POST false ["auth", "native", "start"] body body;
        native_auth_approve(body: &NativeAuthApproval) -> Value = POST true ["auth", "native", "approve"] body body;
        native_auth_claim(body: &NativeAuthClaimRequest) -> AuthSessionResponse = POST false ["auth", "native", "claim"] body body;
        native_auth_cancel(body: &NativeAuthAttempt) -> Value = POST false ["auth", "native", "cancel"] body body;
        account_profile() -> UserSummary = GET true ["account", "profile"];
        update_profile(body: &UpdateProfileRequest) -> UserSummary = PATCH true ["account", "profile"] body body;
        account_settings() -> AccountSettings = GET true ["account", "settings"];
        update_account_settings(body: &AccountSettings) -> AccountSettings = PATCH true ["account", "settings"] body body;
        change_password(body: &ChangePasswordRequest) -> Value = POST true ["account", "password"] body body;
        account_devices() -> Collection<DeviceSessionInfo> = GET true ["account", "devices"];
        delete_account_device(id: Uuid) -> Value = DELETE true ["account", "devices", id.to_string()];
        home_activity() -> Collection<HomeActivityItem> = GET true ["home", "activity"];
        discover_communities(query: &DiscoveryQuery<'_>) -> Collection<CommunitySummary> = GET true ["discover"] query query;
        list_communities() -> Collection<CommunitySummary> = GET true ["communities"];
        create_community(body: &CreateCommunityRequest) -> CommunitySummary = POST true ["communities"] body body;
        community(id: Uuid) -> CommunitySummary = GET true ["communities", id.to_string()];
        update_community(id: Uuid, body: &UpdateCommunityRequest) -> CommunitySummary = PATCH true ["communities", id.to_string()] body body;
        delete_community(id: Uuid) -> Value = DELETE true ["communities", id.to_string()];
        join_community(id: Uuid) -> Value = POST true ["communities", id.to_string(), "join"];
        leave_community(id: Uuid) -> Value = POST true ["communities", id.to_string(), "leave"];
        list_invites(id: Uuid) -> Collection<InviteInfo> = GET true ["communities", id.to_string(), "invites"];
        create_invite(id: Uuid, body: &CreateInviteRequest) -> InviteInfo = POST true ["communities", id.to_string(), "invites"] body body;
        preview_invite(code: &str) -> InviteInfo = GET false ["invites", code];
        redeem_invite(code: &str) -> Value = POST true ["invites", code, "redeem"];
        delete_invite(code: &str) -> Value = DELETE true ["invites", code];
        list_channels(id: Uuid) -> Collection<ChannelInfo> = GET true ["communities", id.to_string(), "channels"];
        create_channel(id: Uuid, body: &CreateChannelRequest) -> ChannelInfo = POST true ["communities", id.to_string(), "channels"] body body;
        update_channel(id: Uuid, body: &UpdateChannelRequest) -> ChannelInfo = PATCH true ["channels", id.to_string()] body body;
        delete_channel(id: Uuid) -> Value = DELETE true ["channels", id.to_string()];
        set_channel_override(id: Uuid, role: Uuid, body: &ChannelOverride) -> Value = PUT true ["channels", id.to_string(), "overrides", role.to_string()] body body;
        list_members(id: Uuid) -> Collection<CommunityMember> = GET true ["communities", id.to_string(), "members"];
        update_member_role(id: Uuid, member: Uuid, body: &UpdateMemberRoleRequest) -> CommunityMember = PATCH true ["communities", id.to_string(), "members", member.to_string(), "role"] body body;
        list_roles(id: Uuid) -> Collection<CommunityRole> = GET true ["communities", id.to_string(), "roles"];
        create_role(id: Uuid, body: &CreateRoleRequest) -> CommunityRole = POST true ["communities", id.to_string(), "roles"] body body;
        update_role(id: Uuid, role: Uuid, body: &UpdateRoleRequest) -> CommunityRole = PATCH true ["communities", id.to_string(), "roles", role.to_string()] body body;
        delete_role(id: Uuid, role: Uuid) -> Value = DELETE true ["communities", id.to_string(), "roles", role.to_string()];
        kick_member(id: Uuid, member: Uuid, body: &ModerationActionRequest) -> Value = POST true ["communities", id.to_string(), "members", member.to_string(), "kick"] body body;
        ban_member(id: Uuid, member: Uuid, body: &ModerationActionRequest) -> Value = POST true ["communities", id.to_string(), "members", member.to_string(), "ban"] body body;
        unban_member(id: Uuid, member: Uuid, body: &ModerationActionRequest) -> Value = POST true ["communities", id.to_string(), "members", member.to_string(), "unban"] body body;
        timeout_member(id: Uuid, member: Uuid, body: &ModerationActionRequest) -> Value = POST true ["communities", id.to_string(), "members", member.to_string(), "timeout"] body body;
        list_bans(id: Uuid) -> Collection<BannedMemberRecord> = GET true ["communities", id.to_string(), "bans"];
        audit_log(id: Uuid, query: &CursorQuery<'_>) -> Collection<AuditLogEntry> = GET true ["communities", id.to_string(), "audit-log"] query query;
        list_emojis(id: Uuid) -> Collection<CustomEmoji> = GET true ["communities", id.to_string(), "emojis"];
        create_emoji(id: Uuid, body: &Value) -> CustomEmoji = POST true ["communities", id.to_string(), "emojis"] body body;
        list_webhooks(id: Uuid) -> Collection<WebhookInfo> = GET true ["communities", id.to_string(), "webhooks"];
        create_webhook(id: Uuid, body: &Value) -> Value = POST true ["communities", id.to_string(), "webhooks"] body body;
        list_automod_rules(id: Uuid) -> Collection<AutoModRule> = GET true ["communities", id.to_string(), "automod"];
        create_automod_rule(id: Uuid, body: &Value) -> AutoModRule = POST true ["communities", id.to_string(), "automod"] body body;
        create_report(body: &CreateReportRequest) -> ContentReport = POST true ["reports"] body body;
        list_reports(id: Uuid) -> Collection<ContentReport> = GET true ["communities", id.to_string(), "reports"];
        update_report(id: Uuid, body: &UpdateReportRequest) -> ContentReport = PATCH true ["communities", id.to_string(), "reports"] body body;
        list_messages(id: Uuid, query: &CursorQuery<'_>) -> Collection<MessageItem> = GET true ["channels", id.to_string(), "messages"] query query;
        send_message(id: Uuid, body: &SendMessageRequest) -> MessageItem = POST true ["channels", id.to_string(), "messages"] body body;
        edit_message(id: Uuid, message: Uuid, body: &EditMessageRequest) -> MessageItem = PATCH true ["channels", id.to_string(), "messages", message.to_string()] body body;
        delete_message(id: Uuid, message: Uuid) -> Value = DELETE true ["channels", id.to_string(), "messages", message.to_string()];
        pin_message(id: Uuid, message: Uuid) -> Value = POST true ["channels", id.to_string(), "messages", message.to_string(), "pin"];
        unpin_message(id: Uuid, message: Uuid) -> Value = DELETE true ["channels", id.to_string(), "messages", message.to_string(), "pin"];
        toggle_reaction(id: Uuid, message: Uuid, body: &ToggleReactionRequest) -> Value = POST true ["channels", id.to_string(), "messages", message.to_string(), "reactions"] body body;
        delete_reaction(id: Uuid, message: Uuid, body: &ToggleReactionRequest) -> Value = DELETE true ["channels", id.to_string(), "messages", message.to_string(), "reactions"] body body;
        mark_channel_read(id: Uuid, body: &MarkReadRequest) -> Value = POST true ["channels", id.to_string(), "read"] body body;
        list_threads(id: Uuid, query: &CursorQuery<'_>) -> Collection<ThreadSummary> = GET true ["channels", id.to_string(), "threads"] query query;
        create_thread(id: Uuid, body: &CreateThreadRequest) -> ThreadSummary = POST true ["channels", id.to_string(), "threads"] body body;
        list_thread_messages(id: Uuid, query: &CursorQuery<'_>) -> Collection<MessageItem> = GET true ["threads", id.to_string(), "messages"] query query;
        send_thread_message(id: Uuid, body: &SendMessageRequest) -> MessageItem = POST true ["threads", id.to_string(), "messages"] body body;
        list_polls(id: Uuid) -> Collection<PollInfo> = GET true ["channels", id.to_string(), "polls"];
        create_poll(id: Uuid, body: &CreatePollRequest) -> PollInfo = POST true ["channels", id.to_string(), "polls"] body body;
        vote_poll(id: Uuid, poll: Uuid, body: &VotePollRequest) -> PollInfo = POST true ["channels", id.to_string(), "polls", poll.to_string(), "vote"] body body;
        remove_poll_vote(id: Uuid, poll: Uuid) -> PollInfo = DELETE true ["channels", id.to_string(), "polls", poll.to_string(), "vote"];
        presign_attachment(body: &PresignAttachmentRequest) -> PresignAttachmentResponse = POST true ["attachments", "presign"] body body;
        confirm_attachment(body: &ConfirmAttachmentRequest) -> AttachmentRef = POST true ["attachments", "confirm"] body body;
        search(query: &SearchQuery<'_>) -> SearchResponse = GET true ["search"] query query;
        list_friends() -> Value = GET true ["friends"];
        send_friend_request(body: &SendFriendRequest) -> Value = POST true ["friends", "requests"] body body;
        accept_friend_request(id: Uuid) -> Value = POST true ["friends", "requests", id.to_string(), "accept"];
        delete_friend(id: Uuid) -> Value = DELETE true ["friends", id.to_string()];
        list_blocks() -> Collection<FriendUser> = GET true ["blocks"];
        block_user(id: Uuid) -> Value = POST true ["blocks", id.to_string()];
        unblock_user(id: Uuid) -> Value = DELETE true ["blocks", id.to_string()];
        list_conversations() -> Collection<DmConversationSummary> = GET true ["conversations"];
        create_dm(body: &CreateDmRequest) -> DmConversationSummary = POST true ["conversations"] body body;
        list_dm_messages(id: Uuid, query: &CursorQuery<'_>) -> Collection<DmMessageItem> = GET true ["conversations", id.to_string(), "messages"] query query;
        send_dm_message(id: Uuid, body: &SendDmMessageRequest) -> DmMessageItem = POST true ["conversations", id.to_string(), "messages"] body body;
        edit_dm_message(id: Uuid, message: Uuid, body: &EditMessageRequest) -> DmMessageItem = PATCH true ["conversations", id.to_string(), "messages", message.to_string()] body body;
        delete_dm_message(id: Uuid, message: Uuid) -> Value = DELETE true ["conversations", id.to_string(), "messages", message.to_string()];
        toggle_dm_reaction(id: Uuid, message: Uuid, body: &ToggleReactionRequest) -> Value = POST true ["conversations", id.to_string(), "messages", message.to_string(), "reactions"] body body;
        delete_dm_reaction(id: Uuid, message: Uuid, body: &ToggleReactionRequest) -> Value = DELETE true ["conversations", id.to_string(), "messages", message.to_string(), "reactions"] body body;
        mark_conversation_read(id: Uuid, body: &MarkReadRequest) -> Value = POST true ["conversations", id.to_string(), "read"] body body;
        list_groups() -> Collection<DmConversationSummary> = GET true ["groups"];
        create_group_dm(body: &CreateGroupDmRequest) -> DmConversationSummary = POST true ["groups"] body body;
        group_dm(id: Uuid) -> DmConversationSummary = GET true ["groups", id.to_string()];
        update_group_dm(id: Uuid, body: &UpdateGroupDmRequest) -> DmConversationSummary = PATCH true ["groups", id.to_string()] body body;
        add_group_members(id: Uuid, body: &GroupDmMembersRequest) -> Value = POST true ["groups", id.to_string(), "members"] body body;
        remove_group_member(id: Uuid, user: Uuid) -> Value = DELETE true ["groups", id.to_string(), "members", user.to_string()];
        leave_group_dm(id: Uuid) -> Value = POST true ["groups", id.to_string(), "leave"];
        transfer_group_dm(id: Uuid, body: &TransferGroupOwnerRequest) -> Value = POST true ["groups", id.to_string(), "transfer"] body body;
        list_group_messages(id: Uuid, query: &CursorQuery<'_>) -> Collection<DmMessageItem> = GET true ["groups", id.to_string(), "messages"] query query;
        send_group_message(id: Uuid, body: &SendDmMessageRequest) -> DmMessageItem = POST true ["groups", id.to_string(), "messages"] body body;
        list_vault_files() -> Collection<VaultFileItem> = GET true ["vault", "files"];
        create_vault_file(body: &CreateVaultFileRequest) -> CreateVaultFileResponse = POST true ["vault", "files"] body body;
        vault_file(id: Uuid) -> VaultFileItem = GET true ["vault", "files", id.to_string()];
        update_vault_file(id: Uuid, body: &UpdateVaultFileRequest) -> VaultFileItem = PATCH true ["vault", "files", id.to_string()] body body;
        delete_vault_file(id: Uuid) -> Value = DELETE true ["vault", "files", id.to_string()];
        confirm_vault_file(id: Uuid) -> VaultFileItem = POST true ["vault", "files", id.to_string(), "confirm"];
        share_vault_file(id: Uuid, body: &ShareVaultFileRequest) -> Value = POST true ["vault", "files", id.to_string(), "share"] body body;
        report_vault_file(id: Uuid, body: &CreateReportRequest) -> Value = POST true ["vault", "files", id.to_string(), "report"] body body;
        list_vault_purchases() -> Collection<VaultPurchaseRecord> = GET true ["vault", "purchases"];
        list_vault_sales() -> Collection<VaultSaleRecord> = GET true ["vault", "sales"];
        purchase_vault_offer(id: Uuid) -> Value = POST true ["vault", "offers", id.to_string(), "purchase"];
        livekit_token(body: &LiveKitTokenRequest) -> LiveKitTokenResponse = POST true ["livekit", "token"] body body;
        voice_participants(id: Uuid) -> Collection<VoiceParticipant> = GET true ["voice", id.to_string(), "participants"];
        join_voice(id: Uuid, body: &VoiceJoinRequest) -> Value = POST true ["voice", id.to_string(), "join"] body body;
        leave_voice(id: Uuid) -> Value = POST true ["voice", id.to_string(), "leave"];
        list_dm_calls() -> Collection<DmCallInfo> = GET true ["dm-calls"];
        start_dm_call(body: &StartDmCallRequest) -> DmCallInfo = POST true ["dm-calls"] body body;
        accept_dm_call(id: Uuid) -> DmCallInfo = POST true ["dm-calls", id.to_string(), "accept"];
        reject_dm_call(id: Uuid) -> Value = POST true ["dm-calls", id.to_string(), "reject"];
        end_dm_call(id: Uuid) -> Value = POST true ["dm-calls", id.to_string(), "end"];
        list_notifications(query: &NotificationQuery<'_>) -> Collection<NotificationItem> = GET true ["notifications"] query query;
        mark_notification_read(id: Uuid) -> Value = POST true ["notifications", id.to_string(), "read"];
        mark_all_notifications_read() -> Value = POST true ["notifications", "read-all"];
        register_push_device(body: &RegisterPushDeviceRequest) -> Value = POST true ["push", "devices"] body body;
        delete_push_device(body: &RegisterPushDeviceRequest) -> Value = DELETE true ["push", "devices"] body body;
    }

    pub async fn upload_attachment(
        &self,
        token: &str,
        content_type: &str,
        body: impl Into<reqwest::Body>,
    ) -> Result<Value> {
        let response = self
            .request(
                Method::PUT,
                "api/v1",
                &["attachments", "upload", token],
                false,
            )?
            .header(CONTENT_TYPE, content_type)
            .body(body)
            .send()
            .await?;
        Self::json_response(response).await
    }

    /// Upload to a presigned URL without forwarding the Kachd bearer token.
    pub async fn upload_presigned(
        &self,
        url: &str,
        content_type: &str,
        body: impl Into<reqwest::Body>,
    ) -> Result<()> {
        let url = self.origin_url(url)?;
        let response = self
            .client
            .put(url)
            .header(CONTENT_TYPE, content_type)
            .body(body)
            .send()
            .await?;
        if response.status().is_success() {
            return Ok(());
        }
        Err(http_error(response.status().as_u16(), None))
    }

    /// Attachment bytes (local storage) or a presigned redirect (S3).
    pub async fn download_attachment(&self, id: Uuid) -> Result<Response> {
        let response = self
            .request(Method::GET, "api/v1", &["attachments", &id.to_string()], true)?
            .send()
            .await?;
        if response.status().is_success() || response.status().is_redirection() {
            return Ok(response);
        }
        Self::json_response::<Value>(response).await?;
        Err(ClientError::Protocol("Invalid download response"))
    }

    /// The response can contain bytes, a download descriptor, or a presigned redirect.
    pub async fn download_vault_file(&self, id: Uuid) -> Result<Response> {
        let response = self
            .request(
                Method::GET,
                "api/v1",
                &["vault", "files", &id.to_string(), "download"],
                true,
            )?
            .send()
            .await?;
        if response.status().is_success() || response.status().is_redirection() {
            return Ok(response);
        }
        Self::json_response::<Value>(response).await?;
        Err(ClientError::Protocol("Invalid download response"))
    }

    fn origin_url(&self, target: &str) -> Result<Url> {
        if target.starts_with("//") {
            return Err(ClientError::Input(
                "Use a relative path or an absolute upload URL",
            ));
        }
        let url = Url::parse(self.origin.as_str())
            .expect("validated origin")
            .join(target)
            .map_err(|_| ClientError::Input("Invalid upload URL"))?;
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err(ClientError::Input("Invalid upload URL"));
        }
        if url.scheme() != "https" && url.origin().ascii_serialization() != self.origin.as_str() {
            return Err(ClientError::Input("The upload URL must use HTTPS"));
        }
        Ok(url)
    }

    pub fn secure(&self) -> SecureApi<'_> {
        SecureApi { api: self }
    }
}

/// Typed routes of the kachd-server OpenMLS Delivery Service (`/api/secure/v1`).
/// Every route authenticates with the account session; device-scoped routes
/// additionally require that the session proved possession of an enrolled
/// device (`devices/challenge` + `devices/prove`).
pub struct SecureApi<'a> {
    api: &'a ApiClient,
}

macro_rules! secure_routes {
    ($($name:ident($($arg:ident: $arg_ty:ty),*) -> $out:ty = $method:ident [$($part:expr),+] $(query $query:ident)? $(body $body:ident)?;)+) => {
        $(pub async fn $name(&self, $($arg: $arg_ty),*) -> Result<$out> {
            let request = self.api.request(Method::$method, "api/secure/v1", &[$(&$part),+], true)?;
            $(let request = request.query($query);)?
            $(let request = ApiClient::json_body(request, $body)?;)?
            ApiClient::json_response(request.send().await?).await
        })+
    };
}

impl SecureApi<'_> {
    secure_routes! {
        realm() -> SecureRealmInfo = GET ["realm"];
        enroll_start(body: &EnrollStartRequest) -> EnrollStartResponse = POST ["enroll", "start"] body body;
        enroll_verify(body: &EnrollVerifyRequest) -> SecureDeviceRecord = POST ["enroll", "verify"] body body;
        device_challenge(body: &SecureDeviceRef) -> DeviceChallengeResponse = POST ["devices", "challenge"] body body;
        device_prove(body: &DeviceProveRequest) -> DeviceSessionView = POST ["devices", "prove"] body body;
        device_session() -> DeviceSessionView = GET ["devices", "session"];
        revoke_device(body: &SecureDeviceRef) -> Value = POST ["devices", "revoke"] body body;
        device_list() -> DeviceListView = GET ["device-lists"];
        publish_device_list(body: &PublishDeviceListRequest) -> DeviceListView = POST ["device-lists"] body body;
        user_device_list(user: Uuid) -> DeviceListView = GET ["users", user.to_string(), "device-lists"];
        key_package_inventory() -> Vec<KeyPackageInventoryItem> = GET ["key-packages", "inventory"];
        publish_key_packages(body: &KeyPackagePublishRequest) -> KeyPackagePublishResult = POST ["key-packages", "publish"] body body;
        reserve_key_packages(body: &ReserveKeyPackagesRequest) -> KeyPackageReservation = POST ["dm-key-reservations", "reserve"] body body;
        accept_dm_group(body: &AcceptDmGroupRequest) -> AcceptDmGroupResponse = POST ["dm-groups", "accept"] body body;
        resolve_dm_group(body: &SecureConversationRef) -> MlsGroupState = POST ["dm-groups", "resolve"] body body;
        receive_dm_log(query: &MlsLogQuery) -> MlsLogPage = GET ["dm-groups", "receive"] query query;
        read_dm_text(query: &MlsLogQuery) -> MlsLogPage = GET ["dm-groups", "text", "read"] query query;
        publish_dm_members(body: &MlsGroupEnvelopeRequest) -> MlsPublishResponse = POST ["dm-groups", "members", "publish"] body body;
        dm_member_welcomes(query: &MlsWelcomeQuery) -> Vec<MlsWelcomeView> = GET ["dm-groups", "members", "welcome"] query query;
        publish_dm_text(body: &MlsGroupEnvelopeRequest) -> MlsPublishResponse = POST ["dm-groups", "text", "publish"] body body;
    }
}

pub(crate) fn authorization(token: &str) -> Result<HeaderValue> {
    if token.is_empty() || token.bytes().any(|byte| !byte.is_ascii_graphic()) {
        return Err(ClientError::Input("Invalid bearer token"));
    }
    let value = Zeroizing::new(format!("Bearer {token}"));
    sensitive_header(&value)
}

fn sensitive_header(value: &str) -> Result<HeaderValue> {
    let mut header =
        HeaderValue::from_str(value).map_err(|_| ClientError::Input("Invalid credential"))?;
    header.set_sensitive(true);
    Ok(header)
}

fn http_error(status: u16, error: Option<Value>) -> ClientError {
    let default_code = match status {
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not_found",
        429 => "rate_limited",
        _ => "http_error",
    };
    let field = |key: &str| {
        error
            .as_ref()
            .and_then(|error| error.get(key))
            .and_then(Value::as_str)
    };
    ClientError::Remote {
        code: field("code").unwrap_or(default_code).to_owned(),
        message: field("message")
            .map(str::to_owned)
            .unwrap_or_else(|| format!("The server returned HTTP {status}")),
        status,
    }
}
