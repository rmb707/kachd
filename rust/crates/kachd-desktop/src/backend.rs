//! HTTP client for any `kachd-server`, speaking `kachd-protocol` types directly.
//!
//! Everything here is plain REST. Private (OpenMLS) conversations never go through this
//! module: they are handled by [`crate::mls`] (backed by `kachd-client`) behind
//! [`crate::crypto::DmCrypto`].
//!
//! Wire shapes were checked against `kachd-server`'s routes (`routes/social.rs`,
//! `routes/messages.rs`, `routes/dms.rs`): see the friends and reaction helpers below.
//!
//! Response handling accepts the canonical envelope `{"ok":true,"data":..}`, the
//! `{"data":..}` compat form and bare JSON (the discovery descriptor).

use std::time::Duration;

use kachd_protocol::{auth::*, community::*, discovery::InstanceDescriptor, dm::*, messaging::*, notifications::*, vault::*, voice::*};
use reqwest::{Method, RequestBuilder};
use serde::{de::DeserializeOwned, de::IgnoredAny, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// Result of an API call whose body we don't read.
pub type Done = IgnoredAny;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ApiError {
    /// HTTP status, or `0` for transport/decoding failures.
    pub status: u16,
    pub code: String,
    pub message: String,
}

impl ApiError {
    pub fn network(message: impl Into<String>) -> Self {
        Self { status: 0, code: "network".into(), message: message.into() }
    }

    pub fn decode(message: impl Into<String>) -> Self {
        Self { status: 0, code: "decode".into(), message: message.into() }
    }

    pub fn is_unauthorized(&self) -> bool {
        self.status == 401
    }

    /// Plain-language text for inline banners.
    pub fn user_message(&self) -> String {
        match (self.status, self.code.as_str()) {
            (0, "network") => "Can't reach the server. Check the address and your connection.".into(),
            (0, "mls") => self.message.clone(),
            (0, _) => "The server sent a response this app doesn't understand.".into(),
            (401, _) => "Your session has expired. Sign in again.".into(),
            (403, _) => "You don't have permission to do that.".into(),
            (404, _) => "That no longer exists.".into(),
            (429, _) => "Too many requests. Wait a moment and try again.".into(),
            (s, _) if s >= 500 => "The server had a problem. Try Again shortly.".into(),
            _ if !self.message.is_empty() => self.message.clone(),
            _ => "Something went wrong.".into(),
        }
    }
}

/// Percent-encodes a single path segment or query value.
pub fn pct(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Decodes a server response body into its inner `data` value.
pub fn unwrap_envelope(status: u16, body: &[u8]) -> Result<Value, ApiError> {
    let parsed: Result<Value, _> = serde_json::from_slice(body);
    let value = match parsed {
        Ok(v) => v,
        Err(_) if body.iter().all(u8::is_ascii_whitespace) && status < 400 => return Ok(Value::Null),
        Err(_) if status >= 400 => {
            return Err(ApiError {
                status,
                code: format!("http_{status}"),
                message: String::from_utf8_lossy(&body[..body.len().min(200)]).trim().to_string(),
            })
        }
        Err(e) => return Err(ApiError::decode(e.to_string())),
    };
    let error = value.get("error").filter(|e| !e.is_null());
    let ok_false = value.get("ok").and_then(Value::as_bool) == Some(false);
    if error.is_some() || ok_false || status >= 400 {
        let code = error.and_then(|e| e.get("code")).and_then(Value::as_str).map(str::to_owned).unwrap_or_else(|| format!("http_{status}"));
        let message = error.and_then(|e| e.get("message").or(Some(e))).and_then(Value::as_str).map(str::to_owned).unwrap_or_default();
        return Err(ApiError { status: if status == 0 { 400 } else { status }, code, message });
    }
    if let Some(data) = value.get("data") {
        return Ok(data.clone());
    }
    // Envelope without payload (`{"ok":true}`) vs bare JSON (descriptor).
    if value.as_object().is_some_and(|o| o.len() == 1 && o.contains_key("ok")) {
        return Ok(Value::Null);
    }
    Ok(value)
}

/// Lists arrive as a bare array or a `Page` (`{"items":[..]}`).
pub fn unwrap_list(value: Value) -> Value {
    match value {
        Value::Object(mut o) if o.contains_key("items") => o.remove("items").unwrap_or(Value::Null),
        Value::Null => Value::Array(vec![]),
        other => other,
    }
}

/// Friends and pending requests, as served together by `GET /api/v1/friends`.
#[derive(Debug, Clone, Default)]
pub struct FriendOverview {
    pub friends: Vec<FriendUser>,
    pub requests: Vec<FriendRequestItem>,
}

pub fn parse_friend_overview(value: Value) -> Result<FriendOverview, ApiError> {
    fn decode<T: DeserializeOwned>(v: Value) -> Result<T, ApiError> {
        serde_json::from_value(v).map_err(|e| ApiError::decode(e.to_string()))
    }
    match value {
        Value::Array(_) => Ok(FriendOverview { friends: decode(value)?, requests: vec![] }),
        Value::Object(mut o) => {
            let friends: Vec<FriendUser> =
                decode(o.remove("friends").map(|v| if v.is_null() { Value::Array(vec![]) } else { v }).unwrap_or(Value::Array(vec![])))?;
            let mut requests: Vec<FriendRequestItem> = match o.remove("requests") {
                Some(v) if !v.is_null() => decode(v)?,
                _ => vec![],
            };
            for key in ["incomingRequests", "outgoingRequests"] {
                if let Some(v) = o.remove(key).filter(|v| !v.is_null()) {
                    requests.extend(decode::<Vec<FriendRequestItem>>(v)?);
                }
            }
            Ok(FriendOverview { friends, requests })
        }
        Value::Null => Ok(FriendOverview::default()),
        _ => Err(ApiError::decode("Unexpected friends response.")),
    }
}

#[derive(Clone)]
pub struct Backend {
    http: reqwest::Client,
    origin: String,
    token: Option<String>,
}

impl Backend {
    /// `origin` must already be normalised (see [`crate::config::normalize_server_url`]).
    pub fn new(origin: &str, token: Option<String>) -> Result<Self, ApiError> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("kachd-desktop/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(45))
            .build()
            .map_err(|e| ApiError::network(e.to_string()))?;
        Ok(Self { http, origin: origin.trim_end_matches('/').to_string(), token })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    pub fn with_token(&self, token: Option<String>) -> Self {
        Self { token, ..self.clone() }
    }

    pub fn url(&self, path: &str) -> String {
        if path.starts_with("http://") || path.starts_with("https://") {
            path.to_string()
        } else {
            format!("{}{}", self.origin, path)
        }
    }

    fn builder(&self, method: Method, path: &str) -> RequestBuilder {
        let mut req = self.http.request(method, self.url(path));
        if let Some(t) = &self.token {
            req = req.bearer_auth(t);
        }
        req
    }

    async fn finish(req: RequestBuilder) -> Result<Value, ApiError> {
        let resp = req.send().await.map_err(|e| ApiError::network(e.to_string()))?;
        let status = resp.status().as_u16();
        let body = resp.bytes().await.map_err(|e| ApiError::network(e.to_string()))?;
        unwrap_envelope(status, &body)
    }

    async fn request<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&B>,
    ) -> Result<T, ApiError> {
        let mut req = self.builder(method, path);
        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let value = Self::finish(req).await?;
        serde_json::from_value(value).map_err(|e| ApiError::decode(e.to_string()))
    }

    async fn list<T: DeserializeOwned>(&self, path: &str, query: &[(&str, String)]) -> Result<Vec<T>, ApiError> {
        let mut req = self.builder(Method::GET, path);
        if !query.is_empty() {
            req = req.query(query);
        }
        let value = unwrap_list(Self::finish(req).await?);
        serde_json::from_value(value).map_err(|e| ApiError::decode(e.to_string()))
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        self.request::<T, ()>(Method::GET, path, &[], None).await
    }

    async fn post<T: DeserializeOwned, B: Serialize + ?Sized>(&self, path: &str, body: &B) -> Result<T, ApiError> {
        self.request(Method::POST, path, &[], Some(body)).await
    }

    async fn post_empty(&self, path: &str) -> Result<Done, ApiError> {
        self.request::<Done, ()>(Method::POST, path, &[], None).await
    }

    async fn patch<T: DeserializeOwned, B: Serialize + ?Sized>(&self, path: &str, body: &B) -> Result<T, ApiError> {
        self.request(Method::PATCH, path, &[], Some(body)).await
    }

    async fn delete(&self, path: &str) -> Result<Done, ApiError> {
        self.request::<Done, ()>(Method::DELETE, path, &[], None).await
    }

    /// Adds (`POST` with a JSON body) or removes (`DELETE ?emoji=`) a reaction. kachd-server
    /// accepts the emoji in the query or the body on DELETE; the query form survives proxies
    /// that drop DELETE bodies, including the web bridge.
    async fn react(&self, path: &str, emoji: &str, on: bool) -> Result<Done, ApiError> {
        if on {
            self.post(path, &ToggleReactionRequest { emoji: emoji.into() }).await
        } else {
            self.request::<Done, ()>(Method::DELETE, path, &[("emoji", emoji.to_string())], None).await
        }
    }

    // ── Discovery & auth ───────────────────────────────────────────────────

    pub async fn descriptor(&self) -> Result<InstanceDescriptor, ApiError> {
        self.get("/.well-known/kachd-instance").await
    }

    pub async fn register(&self, req: &RegisterRequest) -> Result<AuthSessionResponse, ApiError> {
        self.post("/api/v1/auth/register", req).await
    }

    pub async fn login(&self, req: &LoginRequest) -> Result<AuthSessionResponse, ApiError> {
        self.post("/api/v1/auth/login", req).await
    }

    pub async fn logout(&self) -> Result<Done, ApiError> {
        self.post_empty("/api/v1/auth/logout").await
    }

    pub async fn bootstrap(&self) -> Result<BootstrapResponse, ApiError> {
        self.get("/api/v1/bootstrap").await
    }

    pub async fn native_auth_start(&self, req: &NativeAuthStartRequest) -> Result<NativeAuthStartResponse, ApiError> {
        self.post("/api/v1/auth/native/start", req).await
    }

    pub async fn native_auth_claim(&self, req: &NativeAuthClaimRequest) -> Result<AuthSessionResponse, ApiError> {
        self.post("/api/v1/auth/native/claim", req).await
    }

    pub async fn native_auth_cancel(&self, attempt_id: Uuid) -> Result<Done, ApiError> {
        self.post("/api/v1/auth/native/cancel", &serde_json::json!({ "attemptId": attempt_id })).await
    }

    // ── Account ────────────────────────────────────────────────────────────

    pub async fn profile(&self) -> Result<UserSummary, ApiError> {
        self.get("/api/v1/account/profile").await
    }

    pub async fn update_profile(&self, req: &UpdateProfileRequest) -> Result<UserSummary, ApiError> {
        self.patch("/api/v1/account/profile", req).await
    }

    pub async fn settings(&self) -> Result<AccountSettings, ApiError> {
        self.get("/api/v1/account/settings").await
    }

    pub async fn update_settings(&self, req: &AccountSettings) -> Result<AccountSettings, ApiError> {
        self.patch("/api/v1/account/settings", req).await
    }

    pub async fn change_password(&self, req: &ChangePasswordRequest) -> Result<Done, ApiError> {
        self.post("/api/v1/account/password", req).await
    }

    pub async fn devices(&self) -> Result<Vec<DeviceSessionInfo>, ApiError> {
        self.list("/api/v1/account/devices", &[]).await
    }

    pub async fn revoke_device(&self, id: Uuid) -> Result<Done, ApiError> {
        self.delete(&format!("/api/v1/account/devices/{id}")).await
    }

    // ── Communities ────────────────────────────────────────────────────────

    pub async fn communities(&self) -> Result<Vec<CommunitySummary>, ApiError> {
        self.list("/api/v1/communities", &[]).await
    }

    pub async fn create_community(&self, req: &CreateCommunityRequest) -> Result<CommunitySummary, ApiError> {
        self.post("/api/v1/communities", req).await
    }

    pub async fn discover(&self, query: &str, topic: Option<&str>) -> Result<Vec<CommunitySummary>, ApiError> {
        let mut q = Vec::new();
        if !query.trim().is_empty() {
            q.push(("q", query.trim().to_string()));
        }
        if let Some(t) = topic {
            q.push(("topic", t.to_string()));
        }
        self.list("/api/v1/discover", &q).await
    }

    pub async fn join_community(&self, id: Uuid) -> Result<Done, ApiError> {
        self.post_empty(&format!("/api/v1/communities/{id}/join")).await
    }

    pub async fn leave_community(&self, id: Uuid) -> Result<Done, ApiError> {
        self.post_empty(&format!("/api/v1/communities/{id}/leave")).await
    }

    pub async fn home_activity(&self) -> Result<Vec<HomeActivityItem>, ApiError> {
        self.list("/api/v1/home/activity", &[]).await
    }

    pub async fn channels(&self, community: Uuid) -> Result<Vec<ChannelInfo>, ApiError> {
        self.list(&format!("/api/v1/communities/{community}/channels"), &[]).await
    }

    pub async fn create_channel(&self, community: Uuid, req: &CreateChannelRequest) -> Result<ChannelInfo, ApiError> {
        self.post(&format!("/api/v1/communities/{community}/channels"), req).await
    }

    pub async fn invite_preview(&self, code: &str) -> Result<InviteInfo, ApiError> {
        self.get(&format!("/api/v1/invites/{}", pct(code))).await
    }

    pub async fn redeem_invite(&self, code: &str) -> Result<CommunitySummary, ApiError> {
        self.post(&format!("/api/v1/invites/{}/redeem", pct(code)), &serde_json::json!({})).await
    }

    pub async fn create_invite(&self, community: Uuid, req: &CreateInviteRequest) -> Result<InviteInfo, ApiError> {
        self.post(&format!("/api/v1/communities/{community}/invites"), req).await
    }

    pub async fn members(&self, community: Uuid) -> Result<Vec<CommunityMember>, ApiError> {
        self.list(&format!("/api/v1/communities/{community}/members"), &[]).await
    }

    pub async fn roles(&self, community: Uuid) -> Result<Vec<CommunityRole>, ApiError> {
        self.list(&format!("/api/v1/communities/{community}/roles"), &[]).await
    }

    pub async fn create_role(&self, community: Uuid, req: &CreateRoleRequest) -> Result<CommunityRole, ApiError> {
        self.post(&format!("/api/v1/communities/{community}/roles"), req).await
    }

    pub async fn update_role(&self, community: Uuid, role: Uuid, req: &UpdateRoleRequest) -> Result<CommunityRole, ApiError> {
        self.patch(&format!("/api/v1/communities/{community}/roles/{role}"), req).await
    }

    pub async fn set_member_role(&self, community: Uuid, member: Uuid, req: &UpdateMemberRoleRequest) -> Result<Done, ApiError> {
        self.patch(&format!("/api/v1/communities/{community}/members/{member}/role"), req).await
    }

    pub async fn moderate(
        &self,
        community: Uuid,
        member: Uuid,
        action: ModAction,
        req: &ModerationActionRequest,
    ) -> Result<Done, ApiError> {
        self.post(&format!("/api/v1/communities/{community}/members/{member}/{}", action.path()), req).await
    }

    pub async fn bans(&self, community: Uuid) -> Result<Vec<BannedMemberRecord>, ApiError> {
        self.list(&format!("/api/v1/communities/{community}/bans"), &[]).await
    }

    pub async fn audit_log(&self, community: Uuid) -> Result<Vec<AuditLogEntry>, ApiError> {
        self.list(&format!("/api/v1/communities/{community}/audit-log"), &[]).await
    }

    // ── Channel messages ───────────────────────────────────────────────────

    pub async fn messages(&self, channel: Uuid, before: Option<&str>) -> Result<Vec<MessageItem>, ApiError> {
        let q: Vec<(&str, String)> = before.map(|b| vec![("cursor", b.to_string())]).unwrap_or_default();
        self.list(&format!("/api/v1/channels/{channel}/messages"), &q).await
    }

    pub async fn send_message(&self, channel: Uuid, req: &SendMessageRequest) -> Result<MessageItem, ApiError> {
        self.post(&format!("/api/v1/channels/{channel}/messages"), req).await
    }

    pub async fn edit_message(&self, channel: Uuid, message: Uuid, content: &str) -> Result<MessageItem, ApiError> {
        self.patch(&format!("/api/v1/channels/{channel}/messages/{message}"), &EditMessageRequest { content: content.into() }).await
    }

    pub async fn delete_message(&self, channel: Uuid, message: Uuid) -> Result<Done, ApiError> {
        self.delete(&format!("/api/v1/channels/{channel}/messages/{message}")).await
    }

    pub async fn set_pinned(&self, channel: Uuid, message: Uuid, pinned: bool) -> Result<Done, ApiError> {
        let path = format!("/api/v1/channels/{channel}/messages/{message}/pin");
        if pinned {
            self.post_empty(&path).await
        } else {
            self.delete(&path).await
        }
    }

    pub async fn set_reaction(&self, channel: Uuid, message: Uuid, emoji: &str, on: bool) -> Result<Done, ApiError> {
        let path = format!("/api/v1/channels/{channel}/messages/{message}/reactions");
        self.react(&path, emoji, on).await
    }

    pub async fn mark_channel_read(&self, channel: Uuid, last: Option<Uuid>) -> Result<Done, ApiError> {
        self.post(&format!("/api/v1/channels/{channel}/read"), &MarkReadRequest { last_read_message_id: last }).await
    }

    pub async fn threads(&self, channel: Uuid) -> Result<Vec<ThreadSummary>, ApiError> {
        self.list(&format!("/api/v1/channels/{channel}/threads"), &[]).await
    }

    pub async fn create_thread(&self, channel: Uuid, req: &CreateThreadRequest) -> Result<ThreadSummary, ApiError> {
        self.post(&format!("/api/v1/channels/{channel}/threads"), req).await
    }

    pub async fn thread_messages(&self, thread: Uuid) -> Result<Vec<MessageItem>, ApiError> {
        self.list(&format!("/api/v1/threads/{thread}/messages"), &[]).await
    }

    pub async fn send_thread_message(&self, thread: Uuid, req: &SendMessageRequest) -> Result<MessageItem, ApiError> {
        self.post(&format!("/api/v1/threads/{thread}/messages"), req).await
    }

    pub async fn create_poll(&self, channel: Uuid, req: &CreatePollRequest) -> Result<PollInfo, ApiError> {
        self.post(&format!("/api/v1/channels/{channel}/polls"), req).await
    }

    pub async fn vote_poll(&self, channel: Uuid, poll: Uuid, options: Vec<Uuid>) -> Result<PollInfo, ApiError> {
        self.post(&format!("/api/v1/channels/{channel}/polls/{poll}/vote"), &VotePollRequest { option_ids: options }).await
    }

    pub async fn search(&self, query: &str) -> Result<SearchResponse, ApiError> {
        self.request::<SearchResponse, ()>(Method::GET, "/api/v1/search", &[("q", query.to_string())], None).await
    }

    // ── Attachments ────────────────────────────────────────────────────────

    /// presign -> PUT bytes -> confirm. Returns the attachment id to include in a message.
    pub async fn upload_attachment(
        &self,
        channel: Option<Uuid>,
        filename: &str,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<Uuid, ApiError> {
        let presign: PresignAttachmentResponse = self
            .post(
                "/api/v1/attachments/presign",
                &PresignAttachmentRequest {
                    filename: filename.into(),
                    content_type: content_type.into(),
                    size_bytes: bytes.len() as i64,
                    channel_id: channel,
                    sha256_hex: None,
                },
            )
            .await?;
        self.put_bytes(&presign.upload_url, &presign.upload_method, content_type, bytes).await?;
        let _: Done = self.post("/api/v1/attachments/confirm", &ConfirmAttachmentRequest { attachment_id: presign.attachment_id }).await?;
        Ok(presign.attachment_id)
    }

    /// Uploads raw bytes to a (possibly relative) upload URL issued by the server.
    pub async fn put_bytes(&self, url: &str, method: &str, content_type: &str, bytes: Vec<u8>) -> Result<(), ApiError> {
        let method = Method::from_bytes(method.as_bytes()).unwrap_or(Method::PUT);
        let same_origin = !url.starts_with("http") || url.starts_with(&self.origin);
        let mut req = self.http.request(method, self.url(url)).header("content-type", content_type).body(bytes);
        // Never leak the device token to a third-party storage host (presigned S3/R2 URLs).
        if same_origin {
            if let Some(t) = &self.token {
                req = req.bearer_auth(t);
            }
        }
        let resp = req.send().await.map_err(|e| ApiError::network(e.to_string()))?;
        let status = resp.status().as_u16();
        if status >= 400 {
            let body = resp.bytes().await.unwrap_or_default();
            return Err(unwrap_envelope(status, &body).err().unwrap_or(ApiError {
                status,
                code: format!("http_{status}"),
                message: String::new(),
            }));
        }
        Ok(())
    }

    pub async fn download(&self, url_or_path: &str) -> Result<Vec<u8>, ApiError> {
        let same_origin = !url_or_path.starts_with("http") || url_or_path.starts_with(&self.origin);
        let mut req = self.http.get(self.url(url_or_path));
        if same_origin {
            if let Some(t) = &self.token {
                req = req.bearer_auth(t);
            }
        }
        let resp = req.send().await.map_err(|e| ApiError::network(e.to_string()))?;
        let status = resp.status().as_u16();
        let body = resp.bytes().await.map_err(|e| ApiError::network(e.to_string()))?;
        if status >= 400 {
            return Err(unwrap_envelope(status, &body).err().unwrap_or(ApiError {
                status,
                code: format!("http_{status}"),
                message: String::new(),
            }));
        }
        Ok(body.to_vec())
    }

    // ── Friends, blocks, DMs, group DMs ────────────────────────────────────

    /// `GET /api/v1/friends` -> `{ friends: […], requests: […] }` (kachd-server). Older
    /// servers answered a bare friends array, or split requests into
    /// `incomingRequests` / `outgoingRequests`; all three are accepted.
    pub async fn friend_overview(&self) -> Result<FriendOverview, ApiError> {
        let value: Value = self.get("/api/v1/friends").await?;
        parse_friend_overview(value)
    }

    pub async fn friends(&self) -> Result<Vec<FriendUser>, ApiError> {
        Ok(self.friend_overview().await?.friends)
    }

    pub async fn friend_requests(&self) -> Result<Vec<FriendRequestItem>, ApiError> {
        Ok(self.friend_overview().await?.requests)
    }

    pub async fn send_friend_request(&self, req: &SendFriendRequest) -> Result<Done, ApiError> {
        self.post("/api/v1/friends/requests", req).await
    }

    pub async fn accept_friend_request(&self, id: Uuid) -> Result<Done, ApiError> {
        self.post_empty(&format!("/api/v1/friends/requests/{id}/accept")).await
    }

    /// kachd-server has no `DELETE /friends/requests/{id}`: a pending request is a friendship
    /// row, removed (declined or cancelled) with `DELETE /friends/{peer}`.
    pub async fn decline_friend_request(&self, request: Uuid) -> Result<Done, ApiError> {
        let overview = self.friend_overview().await?;
        let item = overview.requests.iter().find(|r| r.id == request).ok_or_else(|| ApiError {
            status: 404,
            code: "not_found".into(),
            message: "That request no longer exists.".into(),
        })?;
        let peer = if item.direction == "incoming" { item.from_user_id } else { item.to_user_id };
        self.remove_friend(peer).await
    }

    pub async fn remove_friend(&self, user: Uuid) -> Result<Done, ApiError> {
        self.delete(&format!("/api/v1/friends/{user}")).await
    }

    pub async fn blocks(&self) -> Result<Vec<FriendUser>, ApiError> {
        self.list("/api/v1/blocks", &[]).await
    }

    pub async fn block_user(&self, user: Uuid) -> Result<Done, ApiError> {
        self.post_empty(&format!("/api/v1/blocks/{user}")).await
    }

    pub async fn unblock_user(&self, user: Uuid) -> Result<Done, ApiError> {
        self.delete(&format!("/api/v1/blocks/{user}")).await
    }

    /// 1:1 and group conversations, merged and de-duplicated by id.
    pub async fn conversations(&self) -> Result<Vec<DmConversationSummary>, ApiError> {
        let mut all: Vec<DmConversationSummary> = self.list("/api/v1/conversations", &[]).await?;
        // Group DMs may be served from their own collection; a missing/unsupported
        // route there must not hide 1:1 conversations.
        if let Ok(groups) = self.list::<DmConversationSummary>("/api/v1/groups", &[]).await {
            for g in groups {
                if !all.iter().any(|c| c.id == g.id) {
                    all.push(g);
                }
            }
        }
        all.sort_by(|a, b| b.last_message_at.cmp(&a.last_message_at).then(b.created_at.cmp(&a.created_at)));
        Ok(all)
    }

    pub async fn create_dm(&self, peer: Uuid) -> Result<DmConversationSummary, ApiError> {
        self.post("/api/v1/conversations", &CreateDmRequest { peer_user_id: peer }).await
    }

    pub async fn create_group(&self, req: &CreateGroupDmRequest) -> Result<DmConversationSummary, ApiError> {
        self.post("/api/v1/groups", req).await
    }

    pub async fn rename_group(&self, id: Uuid, name: &str) -> Result<DmConversationSummary, ApiError> {
        self.patch(&format!("/api/v1/groups/{id}"), &UpdateGroupDmRequest { name: Some(name.into()) }).await
    }

    pub async fn add_group_members(&self, id: Uuid, users: Vec<Uuid>) -> Result<Done, ApiError> {
        self.post(&format!("/api/v1/groups/{id}/members"), &GroupDmMembersRequest { user_ids: users }).await
    }

    pub async fn remove_group_member(&self, id: Uuid, user: Uuid) -> Result<Done, ApiError> {
        self.delete(&format!("/api/v1/groups/{id}/members/{user}")).await
    }

    pub async fn leave_group(&self, id: Uuid) -> Result<Done, ApiError> {
        self.post_empty(&format!("/api/v1/groups/{id}/leave")).await
    }

    pub async fn transfer_group(&self, id: Uuid, new_owner: Uuid) -> Result<Done, ApiError> {
        self.post(&format!("/api/v1/groups/{id}/transfer"), &TransferGroupOwnerRequest { new_owner_user_id: new_owner }).await
    }

    fn dm_base(kind: &str, id: Uuid) -> String {
        if kind == "group" {
            format!("/api/v1/groups/{id}")
        } else {
            format!("/api/v1/conversations/{id}")
        }
    }

    pub async fn dm_messages(&self, kind: &str, id: Uuid) -> Result<Vec<DmMessageItem>, ApiError> {
        self.list(&format!("{}/messages", Self::dm_base(kind, id)), &[]).await
    }

    pub async fn send_dm(&self, kind: &str, id: Uuid, req: &SendDmMessageRequest) -> Result<DmMessageItem, ApiError> {
        self.post(&format!("{}/messages", Self::dm_base(kind, id)), req).await
    }

    pub async fn edit_dm(&self, id: Uuid, message: Uuid, content: &str) -> Result<DmMessageItem, ApiError> {
        self.patch(&format!("/api/v1/conversations/{id}/messages/{message}"), &EditMessageRequest { content: content.into() }).await
    }

    pub async fn delete_dm(&self, id: Uuid, message: Uuid) -> Result<Done, ApiError> {
        self.delete(&format!("/api/v1/conversations/{id}/messages/{message}")).await
    }

    pub async fn set_dm_reaction(&self, id: Uuid, message: Uuid, emoji: &str, on: bool) -> Result<Done, ApiError> {
        let path = format!("/api/v1/conversations/{id}/messages/{message}/reactions");
        self.react(&path, emoji, on).await
    }

    pub async fn mark_dm_read(&self, id: Uuid) -> Result<Done, ApiError> {
        self.post(&format!("/api/v1/conversations/{id}/read"), &MarkReadRequest { last_read_message_id: None }).await
    }

    // ── Vault ──────────────────────────────────────────────────────────────

    pub async fn vault_files(&self) -> Result<Vec<VaultFileItem>, ApiError> {
        self.list("/api/v1/vault/files", &[]).await
    }

    pub async fn vault_purchases(&self) -> Result<Vec<VaultPurchaseRecord>, ApiError> {
        self.list("/api/v1/vault/purchases", &[]).await
    }

    pub async fn vault_sales(&self) -> Result<Vec<VaultSaleRecord>, ApiError> {
        self.list("/api/v1/vault/sales", &[]).await
    }

    /// create record -> PUT bytes to the issued upload URL.
    pub async fn upload_vault_file(&self, req: &CreateVaultFileRequest, bytes: Vec<u8>) -> Result<VaultFileItem, ApiError> {
        let created: CreateVaultFileResponse = self.post("/api/v1/vault/files", req).await?;
        self.put_bytes(&created.upload_url, "PUT", &req.content_type, bytes).await?;
        Ok(created.file)
    }

    pub async fn download_vault_file(&self, id: Uuid) -> Result<Vec<u8>, ApiError> {
        self.download(&format!("/api/v1/vault/files/{id}/download")).await
    }

    pub async fn delete_vault_file(&self, id: Uuid) -> Result<Done, ApiError> {
        self.delete(&format!("/api/v1/vault/files/{id}")).await
    }

    pub async fn share_vault_file(&self, id: Uuid, req: &ShareVaultFileRequest) -> Result<Done, ApiError> {
        self.post(&format!("/api/v1/vault/files/{id}/share"), req).await
    }

    pub async fn create_report(&self, req: &CreateReportRequest) -> Result<Done, ApiError> {
        self.post("/api/v1/reports", req).await
    }

    pub async fn my_vault_files(&self) -> Result<Vec<VaultFileItem>, ApiError> {
        self.list("/api/v1/vault/files", &[("scope", "mine".into())]).await
    }
    pub async fn report_vault_file(&self, id: Uuid, reason: &str, details: Option<String>) -> Result<Done, ApiError> {
        self.post(&format!("/api/v1/vault/files/{id}/report"), &serde_json::json!({"reason": reason, "details": details})).await
    }
    pub async fn search_scoped(&self, query: &str, community: Option<Uuid>) -> Result<SearchResponse, ApiError> {
        let mut params = vec![("q", query.to_string())];
        if let Some(id) = community {
            params.push(("communityId", id.to_string()));
        }
        self.request::<SearchResponse, ()>(Method::GET, "/api/v1/search", &params, None).await
    }
    pub async fn update_community(&self, id: Uuid, req: &UpdateCommunityRequest) -> Result<CommunitySummary, ApiError> {
        self.patch(&format!("/api/v1/communities/{id}"), req).await
    }
    pub async fn delete_community(&self, id: Uuid) -> Result<Done, ApiError> {
        self.delete(&format!("/api/v1/communities/{id}")).await
    }
    pub async fn update_channel(&self, id: Uuid, req: &UpdateChannelRequest) -> Result<ChannelInfo, ApiError> {
        self.patch(&format!("/api/v1/channels/{id}"), req).await
    }
    pub async fn delete_channel(&self, id: Uuid) -> Result<Done, ApiError> {
        self.delete(&format!("/api/v1/channels/{id}")).await
    }
    pub async fn admin_list(&self, community: Uuid, section: &str) -> Result<Vec<Value>, ApiError> {
        self.list(&format!("/api/v1/communities/{community}/{section}"), &[]).await
    }
    pub async fn admin_mutate(&self, community: Uuid, section: &str, id: Option<Uuid>, body: Option<Value>) -> Result<Value, ApiError> {
        let base = format!("/api/v1/communities/{community}/{section}");
        let path = id.map(|id| format!("{base}/{id}")).unwrap_or(base);
        match body {
            Some(body) if section == "reports" => self.patch(&path, &body).await,
            Some(body) => self.post(&path, &body).await,
            None => self.request::<Value, ()>(Method::DELETE, &path, &[], None).await,
        }
    }
    pub async fn trusted_devices(&self) -> Result<kachd_protocol::secure::DeviceListView, ApiError> {
        self.get("/api/secure/v1/device-lists").await
    }
    pub async fn accept_dm_call(&self, id: Uuid) -> Result<DmCallInfo, ApiError> {
        self.request::<DmCallInfo, ()>(Method::POST, &format!("/api/v1/dm-calls/{id}/accept"), &[], None).await
    }
    pub async fn reject_dm_call(&self, id: Uuid) -> Result<Done, ApiError> {
        self.post_empty(&format!("/api/v1/dm-calls/{id}/reject")).await
    }

    // ── Voice & calls ──────────────────────────────────────────────────────

    pub async fn room_token(&self, req: &LiveKitTokenRequest) -> Result<LiveKitTokenResponse, ApiError> {
        self.post("/api/v1/livekit/token", req).await
    }

    pub async fn dm_calls(&self) -> Result<Vec<DmCallInfo>, ApiError> {
        self.list("/api/v1/dm-calls", &[]).await
    }

    pub async fn voice_participants(&self, channel: Uuid) -> Result<Vec<VoiceParticipant>, ApiError> {
        self.list(&format!("/api/v1/voice/{channel}/participants"), &[]).await
    }

    pub async fn join_voice(&self, channel: Uuid, req: &VoiceJoinRequest) -> Result<Done, ApiError> {
        self.post(&format!("/api/v1/voice/{channel}/join"), req).await
    }

    pub async fn leave_voice(&self, channel: Uuid) -> Result<Done, ApiError> {
        self.post_empty(&format!("/api/v1/voice/{channel}/leave")).await
    }

    pub async fn start_dm_call(&self, req: &StartDmCallRequest) -> Result<DmCallInfo, ApiError> {
        self.post("/api/v1/dm-calls", req).await
    }

    pub async fn end_dm_call(&self, call: Uuid) -> Result<Done, ApiError> {
        self.post_empty(&format!("/api/v1/dm-calls/{call}/end")).await
    }

    // ── Notifications ──────────────────────────────────────────────────────

    pub async fn notifications(&self) -> Result<Vec<NotificationItem>, ApiError> {
        self.list("/api/v1/notifications", &[]).await
    }

    pub async fn mark_notification_read(&self, id: Uuid) -> Result<Done, ApiError> {
        self.post_empty(&format!("/api/v1/notifications/{id}/read")).await
    }

    pub async fn mark_all_notifications_read(&self) -> Result<Done, ApiError> {
        self.post_empty("/api/v1/notifications/read-all").await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModAction {
    Kick,
    Ban,
    Unban,
    Timeout,
}

impl ModAction {
    pub fn path(self) -> &'static str {
        match self {
            Self::Kick => "kick",
            Self::Ban => "ban",
            Self::Unban => "unban",
            Self::Timeout => "timeout",
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn friends_response_shapes_are_all_understood() {
        let id = uuid::Uuid::new_v4();
        let friend =
            json!({"userId": id, "username": "a", "displayName": "A", "avatarUrl": null, "status": "online", "customStatus": null});
        let request = json!({"id": id, "fromUserId": id, "toUserId": id, "peerUsername": "b", "peerDisplayName": "B", "peerAvatarUrl": null, "direction": "incoming", "status": "pending", "createdAt": "2026-12-06T12:00:00Z"});
        // kachd-server: { friends, requests }
        let o = super::parse_friend_overview(json!({"friends": [friend], "requests": [request]})).unwrap();
        assert_eq!((o.friends.len(), o.requests.len()), (1, 1));
        // bare array of friends
        assert_eq!(super::parse_friend_overview(json!([friend])).unwrap().friends.len(), 1);
        // split requests
        let o = super::parse_friend_overview(json!({"friends": [], "incomingRequests": [request], "outgoingRequests": [request]})).unwrap();
        assert_eq!(o.requests.len(), 2);
        assert!(super::parse_friend_overview(json!(null)).unwrap().friends.is_empty());
        assert!(super::parse_friend_overview(json!("nope")).is_err());
    }

    use super::*;
    use serde_json::json;

    #[test]
    fn envelope_unwraps_data() {
        let v = unwrap_envelope(200, br#"{"ok":true,"data":{"a":1}}"#).unwrap();
        assert_eq!(v, json!({"a": 1}));
        // Compat form without `ok`.
        assert_eq!(unwrap_envelope(200, br#"{"data":[1,2]}"#).unwrap(), json!([1, 2]));
    }

    #[test]
    fn bare_json_and_empty_ok_are_handled() {
        assert_eq!(unwrap_envelope(200, br#"{"product":"kachd"}"#).unwrap(), json!({"product":"kachd"}));
        assert_eq!(unwrap_envelope(200, br#"{"ok":true}"#).unwrap(), Value::Null);
        assert_eq!(unwrap_envelope(204, b"").unwrap(), Value::Null);
    }

    #[test]
    fn error_envelope_becomes_api_error() {
        let err = unwrap_envelope(403, br#"{"ok":false,"error":{"code":"forbidden","message":"nope"}}"#).unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.code, "forbidden");
        assert_eq!(err.message, "nope");
        assert_eq!(err.user_message(), "You don't have permission to do that.");
        let html = unwrap_envelope(502, b"<html>Bad gateway</html>").unwrap_err();
        assert_eq!(html.status, 502);
        assert!(html.user_message().contains("server had a problem"));
        // `ok:false` even with a 200 status is still an error.
        assert!(unwrap_envelope(200, br#"{"ok":false,"error":{"code":"x","message":"y"}}"#).is_err());
    }

    #[test]
    fn lists_accept_arrays_pages_and_null() {
        assert_eq!(unwrap_list(json!([1])), json!([1]));
        assert_eq!(unwrap_list(json!({"items":[2],"hasMore":false})), json!([2]));
        assert_eq!(unwrap_list(Value::Null), json!([]));
    }

    #[test]
    fn percent_encoding_protects_path_segments() {
        assert_eq!(pct("AbC-1_2.3~"), "AbC-1_2.3~");
        assert_eq!(pct("a b/c?d"), "a%20b%2Fc%3Fd");
    }

    #[test]
    fn requests_serialize_camel_case_like_the_server_expects() {
        let login = serde_json::to_value(LoginRequest {
            identifier: "ada".into(),
            password: "pw".into(),
            device_name: Some("Laptop".into()),
            platform: Some("linux".into()),
        })
        .unwrap();
        assert_eq!(login, json!({"identifier":"ada","password":"pw","deviceName":"Laptop","platform":"linux"}));
        let msg = serde_json::to_value(SendMessageRequest {
            content: "hi".into(),
            reply_to_id: None,
            attachment_ids: None,
            client_nonce: Some("n".into()),
        })
        .unwrap();
        assert_eq!(msg["clientNonce"], "n");
        assert!(msg.get("client_nonce").is_none());
    }

    #[test]
    fn mod_action_paths() {
        assert_eq!(ModAction::Kick.path(), "kick");
        assert_eq!(ModAction::Timeout.path(), "timeout");
    }
}
