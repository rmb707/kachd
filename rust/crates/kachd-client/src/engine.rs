//! Account-bound controller shared by Rust and native ABI callers.

use std::{collections::HashMap, path::Path, sync::Arc};

use chrono::{DateTime, Utc};
use kachd_protocol::{
    auth::{AuthSessionResponse, BootstrapResponse},
    discovery::ServerCapabilities,
    dm::{
        DmConversationSummary, DmMessageItem, SendDmMessageRequest,
        SendFriendRequest as FriendRequestBody, UpdateGroupDmRequest,
    },
    envelope::ApiEnvelope,
    ffi::FfiCommand,
    messaging::{
        EditMessageRequest, MarkReadRequest, SendMessageRequest, ToggleReactionRequest,
        VotePollRequest,
    },
    notifications::RegisterPushDeviceRequest,
    realtime::{WsClientFrame, WsServerEvent},
    vault::ShareVaultFileRequest,
    voice::{StartDmCallRequest, VoiceJoinRequest},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    api::{
        ApiClient, Collection, CursorQuery, DiscoveryQuery, NotificationQuery, Origin, SearchQuery,
    },
    mls::{self, GroupReadiness, MlsManager, MlsStatusSummary},
    realtime::Realtime,
    store::{LocalStore, OutboxItem, OutboxRoute},
    ClientError, Result,
};

const BOOTSTRAP_CACHE: &str = "bootstrap";
const CONVERSATIONS_CACHE: &str = "conversations";

#[derive(Default)]
pub struct KachdEngine {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    instance: Option<Instance>,
}

struct Instance {
    api: ApiClient,
    store: Arc<LocalStore>,
    session: Option<ActiveSession>,
}

struct ActiveSession {
    api: ApiClient,
    account: Uuid,
    capabilities: ServerCapabilities,
    mls: MlsManager,
    realtime: Option<Realtime>,
    legacy_scope: Uuid,
    raw_mls_handles: parking_lot::Mutex<HashMap<String, String>>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionMetadata {
    pub account_id: Uuid,
    pub session_id: Option<Uuid>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl KachdEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn configure_instance(
        &self,
        base_url: &str,
        storage_dir: impl AsRef<Path>,
        storage_key_b64: &str,
    ) -> Result<Origin> {
        let origin: Origin = base_url.parse()?;
        let mut state = self.state.lock().await;
        let store = Arc::new(LocalStore::open(
            storage_dir,
            origin.clone(),
            storage_key_b64,
        )?);
        if state.instance.as_ref().is_some_and(|instance| {
            instance.store.path() == store.path() && instance.api.origin() == &origin
        }) {
            return Ok(origin);
        }
        state.instance = Some(Instance {
            api: ApiClient::new(origin.clone())?,
            store,
            session: None,
        });
        Ok(origin)
    }

    pub async fn active_origin(&self) -> Option<Origin> {
        self.state
            .lock()
            .await
            .instance
            .as_ref()
            .map(|instance| instance.api.origin().clone())
    }

    pub async fn restore_session(
        &self,
        base_url: &str,
        token: Zeroizing<String>,
    ) -> Result<BootstrapResponse> {
        let origin: Origin = base_url.parse()?;
        let mut state = self.state.lock().await;
        let instance = state.instance.as_mut().ok_or(ClientError::NotConfigured)?;
        if instance.api.origin() != &origin {
            return Err(ClientError::Input(
                "Configure the session's origin before restoring it",
            ));
        }
        let api = instance.api.with_token(token)?;
        let bootstrap = api.bootstrap().await?;
        validate_bootstrap(&api, &bootstrap)?;
        let account = bootstrap.user.id;
        instance
            .store
            .put_cache(account, BOOTSTRAP_CACHE, &bootstrap)?;
        let metadata = SessionMetadata {
            account_id: account,
            session_id: None,
            expires_at: None,
        };
        instance.activate(api, metadata, bootstrap.capabilities.clone())?;
        instance.bind_enrolled_device().await;
        Ok(bootstrap)
    }

    /// Returns an authenticated transport for Rust callers of endpoints without an FFI command.
    pub async fn authenticated_api(&self) -> Result<ApiClient> {
        Ok(self.state.lock().await.instance()?.session()?.api.clone())
    }

    pub async fn save_draft(&self, target: Uuid, text: &str) -> Result<()> {
        let state = self.state.lock().await;
        let instance = state.instance()?;
        instance
            .store
            .put_draft(instance.session()?.account, target, text)
    }

    pub async fn draft(&self, target: Uuid) -> Result<Option<String>> {
        let state = self.state.lock().await;
        let instance = state.instance()?;
        instance.store.draft(instance.session()?.account, target)
    }

    pub async fn outbox(&self) -> Result<Vec<OutboxItem>> {
        let state = self.state.lock().await;
        let instance = state.instance()?;
        instance.store.outbox(instance.session()?.account)
    }

    pub async fn refresh_mls_status(&self) -> Result<MlsStatusSummary> {
        let state = self.state.lock().await;
        let session = state.instance()?.session()?;
        session.mls.refresh_status(&session.api).await
    }

    /// Upgrades a `pending-setup` conversation to OpenMLS once every participant
    /// has an enrolled device, or joins its existing group from a Welcome.
    pub async fn create_mls_group(&self, conversation: Uuid) -> Result<Value> {
        let state = self.state.lock().await;
        let instance = state.instance()?;
        let session = instance.session()?;
        let summary = instance.conversation(conversation, false).await?;
        let readiness = session.mls.ensure_group(&session.api, &summary).await?;
        let refreshed = instance.conversation(conversation, false).await?;
        Ok(json!({"ready": matches!(readiness, GroupReadiness::Ready(_)), "conversation": refreshed}))
    }

    /// Transfer readable text, never the MLS engine, account session or signing keys.
    pub async fn export_history(&self, id: Uuid) -> Result<crate::mls::HistoryExport> {
        let state = self.state.lock().await;
        let instance = state.instance()?;
        let session = instance.session()?;
        let conversation = instance.conversation(id, false).await?;
        session.mls.export_history(&session.api, &conversation).await
    }

    pub async fn import_history(
        &self,
        id: Uuid,
        file: &[u8],
        words: &str,
    ) -> Result<crate::mls::HistoryImport> {
        let state = self.state.lock().await;
        let instance = state.instance()?;
        let session = instance.session()?;
        let conversation = instance.conversation(id, false).await?;
        session.mls.import_history(&session.api, &conversation, file, words).await
    }

    pub async fn send_realtime(&self, frame: WsClientFrame) -> Result<()> {
        let state = self.state.lock().await;
        state
            .instance()?
            .session()?
            .realtime
            .as_ref()
            .ok_or(ClientError::Realtime)?
            .send(frame)
    }

    pub async fn drain_events(&self) -> Vec<WsServerEvent> {
        self.state
            .lock()
            .await
            .instance
            .as_ref()
            .and_then(|instance| instance.session.as_ref())
            .and_then(|session| session.realtime.as_ref())
            .map(Realtime::drain_events)
            .unwrap_or_default()
    }

    pub async fn flush_outbox(&self) -> Result<Vec<Value>> {
        let state = self.state.lock().await;
        let instance = state.instance()?;
        let account = instance.session()?.account;
        let mut receipts = Vec::new();
        for mut item in instance.store.outbox(account)? {
            let result = instance.deliver(&item).await;
            mls::zeroize_json(&mut item.body);
            receipts.push(result?);
        }
        Ok(receipts)
    }

    pub async fn execute_command(&self, command: FfiCommand) -> ApiEnvelope<Value> {
        match self.dispatch(command).await {
            Ok(data) => ApiEnvelope::ok(data),
            Err(error) => ApiEnvelope::err(error.code(), error.to_string()),
        }
    }

    async fn dispatch(&self, command: FfiCommand) -> Result<Value> {
        use FfiCommand::*;
        let command = match command {
            Version => {
                return Ok(
                    json!({"abiVersion":crate::protocol_version(), "version":env!("CARGO_PKG_VERSION")}),
                )
            }
            ConfigureInstance {
                base_url,
                storage_dir,
                storage_key_b64,
            } => {
                let storage_key = Zeroizing::new(storage_key_b64);
                let origin = self
                    .configure_instance(&base_url, storage_dir, &storage_key)
                    .await?;
                return Ok(json!({"baseUrl":origin.as_str()}));
            }
            DiscoverInstance { base_url } => {
                let api = ApiClient::new(base_url.parse()?)?;
                return value(api.discover_instance().await?);
            }
            RestoreSession { base_url, token } => {
                return value(
                    self.restore_session(&base_url, Zeroizing::new(token))
                        .await?,
                )
            }
            DrainRealtimeEvents => return Ok(json!({"events": self.drain_events().await})),
            MlsStatus => {
                let state = self.state.lock().await;
                let session = state
                    .instance
                    .as_ref()
                    .and_then(|instance| instance.session.as_ref());
                return value(match session {
                    Some(session) => session.mls.status()?,
                    None => MlsStatusSummary {
                        enrolled: false,
                        device_id: None,
                        realm_origin: None,
                        recovery_phrase_saved: false,
                        active_group_count: 0,
                        key_packages_remaining: 0,
                    },
                });
            }
            SecureCoreRaw { mut request } if request["op"] == "version" => {
                let result = mls::secure_raw(&request);
                mls::zeroize_json(&mut request);
                return result;
            }
            LegacyReaderRaw { mut request } if request["op"] == "version" => {
                let result = mls::legacy_raw(&request);
                mls::zeroize_json(&mut request);
                return result;
            }
            command => command,
        };

        let mut state = self.state.lock().await;
        let instance = state.instance.as_mut().ok_or(ClientError::NotConfigured)?;
        match command {
            Register { mut request } => {
                let result = instance.api.register(&request).await;
                request.password.zeroize();
                let response = instance.accept_auth(result?)?;
                instance.bind_enrolled_device().await;
                Ok(response)
            }
            Login { mut request } => {
                let result = instance.api.login(&request).await;
                request.password.zeroize();
                let response = instance.accept_auth(result?)?;
                instance.bind_enrolled_device().await;
                Ok(response)
            }
            PreviewInvite { code } => value(instance.api.preview_invite(&code).await?),
            Logout => {
                let session = instance
                    .session
                    .take()
                    .ok_or(ClientError::NotAuthenticated)?;
                let account = session.account;
                instance.store.clear_session(account)?;
                let api = session.api.clone();
                drop(session);
                api.logout().await
            }
            ForgetLocalAccount { account_id } => {
                if instance.session.as_ref().is_some_and(|session| session.account == account_id) {
                    instance.session = None;
                }
                instance.store.forget_account(account_id)?;
                Ok(serde_json::Value::Null)
            }
            ConnectRealtime => {
                let session = instance
                    .session
                    .as_mut()
                    .ok_or(ClientError::NotAuthenticated)?;
                if !session.realtime.as_ref().is_some_and(Realtime::is_running) {
                    session.realtime = Some(Realtime::connect(
                        session.api.origin(),
                        session.api.token()?,
                    )?);
                }
                Ok(json!({"started":true}))
            }
            command => instance.account_command(command).await,
        }
    }
}

impl State {
    fn instance(&self) -> Result<&Instance> {
        self.instance.as_ref().ok_or(ClientError::NotConfigured)
    }
}

impl Instance {
    fn session(&self) -> Result<&ActiveSession> {
        self.session.as_ref().ok_or(ClientError::NotAuthenticated)
    }

    /// Binds a fresh HTTP session to the locally enrolled MLS device (if any).
    async fn bind_enrolled_device(&self) {
        let Ok(session) = self.session() else { return };
        if let Err(error) = session.mls.bind_session(&session.api).await {
            tracing::warn!(code = error.code(), "Could not bind the session to the enrolled MLS device");
        }
    }

    /// Defense in depth next to the server's automatic subscriptions: when the
    /// realtime socket is live, subscribe to every id the UI just listed.
    fn subscribe(&self, channel_ids: Vec<Uuid>, conversation_ids: Vec<Uuid>, community_ids: Vec<Uuid>) {
        let Ok(session) = self.session() else { return };
        let Some(realtime) = session.realtime.as_ref().filter(|r| r.is_running()) else {
            return;
        };
        if channel_ids.is_empty() && conversation_ids.is_empty() && community_ids.is_empty() {
            return;
        }
        if realtime
            .send(WsClientFrame::Subscribe {
                channel_ids,
                conversation_ids,
                community_ids,
            })
            .is_err()
        {
            tracing::warn!("Realtime subscribe frame was not queued");
        }
    }

    fn accept_auth(&mut self, result: AuthSessionResponse) -> Result<Value> {
        let metadata = SessionMetadata {
            account_id: result.user.id,
            session_id: Some(result.session_id),
            expires_at: Some(result.expires_at),
        };
        let token = Zeroizing::new(result.token);
        let api = self.api.with_token(Zeroizing::new(token.to_string()))?;
        let capabilities = result.capabilities;
        self.activate(api, metadata, capabilities.clone())?;
        Ok(
            json!({"token":token.as_str(),"sessionId":result.session_id,"expiresAt":result.expires_at,
            "user":result.user,"capabilities":capabilities}),
        )
    }

    fn activate(
        &mut self,
        api: ApiClient,
        metadata: SessionMetadata,
        capabilities: ServerCapabilities,
    ) -> Result<()> {
        let account = metadata.account_id;
        let mls = MlsManager::new(self.store.clone(), account)?;
        self.store.put_session(account, &metadata)?;
        self.session = Some(ActiveSession {
            api,
            account,
            capabilities,
            mls,
            realtime: None,
            legacy_scope: Uuid::new_v4(),
            raw_mls_handles: parking_lot::Mutex::default(),
        });
        Ok(())
    }

    async fn account_command(&mut self, command: FfiCommand) -> Result<Value> {
        use FfiCommand::*;
        let session = self.session()?;
        let api = &session.api;
        let account = session.account;
        match command {
            Bootstrap => {
                let result = api.bootstrap().await;
                if let Ok(bootstrap) = &result {
                    validate_bootstrap(api, bootstrap)?;
                    if bootstrap.user.id != account {
                        return Err(ClientError::Protocol("The session account changed"));
                    }
                }
                let result = self.cached(account, BOOTSTRAP_CACHE, result)?;
                // Track live capabilities for send policy and other feature gates.
                self.session
                    .as_mut()
                    .expect("authenticated session")
                    .capabilities = result.capabilities.clone();
                value(result)
            }
            HomeActivity => {
                value(self.cached(account, "home_activity", api.home_activity().await)?)
            }
            DiscoverCommunities { query, topic } => value(
                api.discover_communities(&DiscoveryQuery {
                    q: query.as_deref(),
                    topic: topic.as_deref(),
                })
                .await?,
            ),
            ListCommunities => {
                let communities = self.cached(account, "communities", api.list_communities().await)?;
                self.subscribe(Vec::new(), Vec::new(), communities.items().iter().map(|c| c.id).collect());
                value(communities)
            }
            CreateCommunity { request } => value(api.create_community(&request).await?),
            JoinCommunity { community_id } => api.join_community(community_id).await,
            LeaveCommunity { community_id } => api.leave_community(community_id).await,
            RedeemInvite { code } => api.redeem_invite(&code).await,
            CreateInvite {
                community_id,
                request,
            } => value(api.create_invite(community_id, &request).await?),
            ListChannels { community_id } => {
                let channels = self.cached(
                    account,
                    &format!("channels/{community_id}"),
                    api.list_channels(community_id).await,
                )?;
                self.subscribe(
                    channels.items().iter().map(|c| c.id).collect(),
                    Vec::new(),
                    vec![community_id],
                );
                value(channels)
            }
            CreateChannel {
                community_id,
                request,
            } => value(api.create_channel(community_id, &request).await?),
            ListMembers { community_id } => value(self.cached(
                account,
                &format!("members/{community_id}"),
                api.list_members(community_id).await,
            )?),
            ListRoles { community_id } => value(self.cached(
                account,
                &format!("roles/{community_id}"),
                api.list_roles(community_id).await,
            )?),
            KickMember {
                community_id,
                member_id,
                request,
            } => api.kick_member(community_id, member_id, &request).await,
            BanMember {
                community_id,
                member_id,
                request,
            } => api.ban_member(community_id, member_id, &request).await,
            TimeoutMember {
                community_id,
                member_id,
                request,
            } => api.timeout_member(community_id, member_id, &request).await,
            ListMessages { channel_id, cursor } => {
                let query = CursorQuery {
                    cursor: cursor.as_deref(),
                    limit: None,
                };
                let messages = self.cached(
                    account,
                    &page_key("messages", channel_id, query.cursor),
                    api.list_messages(channel_id, &query).await,
                )?;
                self.subscribe(vec![channel_id], Vec::new(), Vec::new());
                value(messages)
            }
            SendMessage {
                channel_id,
                content,
                reply_to_id,
                attachment_ids,
            } => {
                let id = Uuid::new_v4();
                let request = SendMessageRequest {
                    content,
                    reply_to_id,
                    attachment_ids,
                    client_nonce: Some(id.to_string()),
                };
                self.send_outbox(OutboxItem {
                    id,
                    route: OutboxRoute::ChannelMessage(channel_id),
                    body: value(request)?,
                })
                .await
            }
            EditMessage {
                channel_id,
                message_id,
                content,
            } => value(
                api.edit_message(channel_id, message_id, &EditMessageRequest { content })
                    .await?,
            ),
            DeleteMessage {
                channel_id,
                message_id,
            } => api.delete_message(channel_id, message_id).await,
            ToggleReaction {
                channel_id,
                message_id,
                emoji,
            } => {
                api.toggle_reaction(channel_id, message_id, &ToggleReactionRequest { emoji })
                    .await
            }
            CreatePoll {
                channel_id,
                request,
            } => value(api.create_poll(channel_id, &request).await?),
            VotePoll {
                channel_id,
                poll_id,
                option_ids,
            } => value(
                api.vote_poll(channel_id, poll_id, &VotePollRequest { option_ids })
                    .await?,
            ),
            MarkChannelRead {
                channel_id,
                last_read_message_id,
            } => {
                let result = api
                    .mark_channel_read(
                        channel_id,
                        &MarkReadRequest {
                            last_read_message_id,
                        },
                    )
                    .await?;
                self.store
                    .put_read_cursor(account, channel_id, &last_read_message_id)?;
                Ok(result)
            }
            Search {
                query,
                community_id,
            } => value(
                api.search(&SearchQuery {
                    q: &query,
                    community_id,
                    cursor: None,
                })
                .await?,
            ),
            ListFriends => self.cached(account, "friends", api.list_friends().await),
            SendFriendRequest { username } => {
                api.send_friend_request(&FriendRequestBody {
                    username: Some(username),
                    user_id: None,
                })
                .await
            }
            AcceptFriendRequest { request_id } => api.accept_friend_request(request_id).await,
            BlockUser { user_id } => api.block_user(user_id).await,
            UnblockUser { user_id } => api.unblock_user(user_id).await,
            ListConversations => {
                let conversations =
                    self.cached(account, CONVERSATIONS_CACHE, api.list_conversations().await)?;
                self.subscribe(Vec::new(), conversations.items().iter().map(|c| c.id).collect(), Vec::new());
                value(conversations)
            }
            CreateDm { request } => {
                let conversation = api.create_dm(&request).await?;
                value(self.secure_new_conversation(conversation).await?)
            }
            CreateGroupDm { request } => {
                let conversation = api.create_group_dm(&request).await?;
                value(self.secure_new_conversation(conversation).await?)
            }
            RenameGroupDm { group_id, name } => value(
                api.update_group_dm(group_id, &UpdateGroupDmRequest { name: Some(name) })
                    .await?,
            ),
            LeaveGroupDm { group_id } => {
                let result = api.leave_group_dm(group_id).await?;
                session.mls.forget_active_group(group_id)?;
                Ok(result)
            }
            ListDmMessages {
                conversation_id,
                cursor,
            } => {
                let conversation = self.conversation(conversation_id, true).await?;
                // Carry the result of this exact sync to the composer. Readable
                // transferred text does not imply that this device can send.
                let membership = if conversation.encryption_mode != "openmls-v1" {
                    None
                } else if !session.mls.is_enrolled() {
                    Some(json!("unenrolled"))
                } else {
                    Some(match session.mls.sync_conversation(api, &conversation).await {
                        Ok(sync) => sync["state"].clone(),
                        Err(error) if error.is_offline() => json!("offline"),
                        Err(error) => {
                            tracing::warn!(code = error.code(), "MLS sync before listing failed");
                            json!("error")
                        }
                    })
                };
                let query = CursorQuery {
                    cursor: cursor.as_deref(),
                    limit: None,
                };
                let result = if conversation.kind == "group" {
                    api.list_group_messages(conversation_id, &query).await
                } else {
                    api.list_dm_messages(conversation_id, &query).await
                };
                let mut page = self.cached(
                    account,
                    &page_key("dm_messages", conversation_id, query.cursor),
                    result,
                )?;
                for item in page.items_mut() {
                    session.mls.reveal(item)?;
                }
                self.subscribe(Vec::new(), vec![conversation_id], Vec::new());
                let mut data = value(page)?;
                if let Some(state) = membership {
                    if data.is_array() {
                        data = json!({"items": data});
                    }
                    data["mlsState"] = state;
                }
                Ok(data)
            }
            SendDmMessage {
                conversation_id,
                content,
                reply_to_id,
            } => {
                let content = Zeroizing::new(content);
                let mut conversation = self.conversation(conversation_id, true).await?;
                if conversation.encryption_mode == "pending-setup" && session.mls.is_enrolled() {
                    // Upgrade seamlessly once every participant has enrolled.
                    if let GroupReadiness::Ready(_) = session.mls.ensure_group(api, &conversation).await? {
                        conversation = self.conversation(conversation_id, false).await?;
                    }
                }
                if conversation.encryption_mode == "openmls-v1" {
                    let item: DmMessageItem = session
                        .mls
                        .send_text(api, &conversation, &content, reply_to_id)
                        .await?;
                    return value(item);
                }
                require_plain_dm(&conversation)?;
                let id = Uuid::new_v4();
                let request = SendDmMessageRequest {
                    content: Some(content.to_string()),
                    ciphertext_b64: None,
                    encryption_mode: None,
                    epoch: None,
                    reply_to_id,
                    attachment_ids: None,
                    client_nonce: Some(id.to_string()),
                };
                self.send_outbox(OutboxItem {
                    id,
                    route: OutboxRoute::ConversationMessage(conversation_id),
                    body: value(request)?,
                })
                .await
            }
            MarkConversationRead {
                conversation_id,
                last_read_message_id,
            } => {
                let result = api
                    .mark_conversation_read(conversation_id, &MarkReadRequest { last_read_message_id })
                    .await?;
                self.store
                    .put_read_cursor(account, conversation_id, &Utc::now())?;
                Ok(result)
            }
            MlsEnrollDevice {
                device_name,
                platform,
            } => session.mls.enroll(api, device_name, platform).await,
            MlsDeviceCode => {
                let fingerprint = session.mls.device_fingerprint()?;
                Ok(json!(format!("KD1:{}:{fingerprint}", session.mls.device_id())))
            }
            MlsApproveDevice { conversation_id, device_code } => {
                let invalid = || ClientError::Input("Use the full code from your other enrolled device");
                let (device, fingerprint) = device_code.trim().strip_prefix("KD1:")
                    .and_then(|code| code.split_once(':')).ok_or_else(invalid)?;
                let target = Uuid::parse_str(device).map_err(|_| invalid())?;
                if device != target.to_string() || fingerprint.len() != 64
                    || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(invalid());
                }
                let conversation = self.conversation(conversation_id, false).await?;
                session.mls.admit_device(api, &conversation, target, fingerprint).await?;
                Ok(json!({"approved":true}))
            }
            MlsSyncInbox => {
                if !session.mls.is_enrolled() {
                    return Ok(json!([]));
                }
                session.mls.maintain(api).await?;
                let conversations = api.list_conversations().await?;
                let mut results = Vec::new();
                for conversation in conversations.items() {
                    if matches!(conversation.encryption_mode.as_str(), "openmls-v1" | "pending-setup") {
                        // One unusable conversation must not block the rest of the inbox.
                        results.push(match session.mls.sync_conversation(api, conversation).await {
                            Ok(result) => result,
                            Err(error) if error.is_offline() => return Err(error),
                            Err(error) => json!({"conversationId":conversation.id,"state":"error","code":error.code()}),
                        });
                    }
                }
                Ok(Value::Array(results))
            }
            ListVaultFiles => {
                value(self.cached(account, "vault_files", api.list_vault_files().await)?)
            }
            ShareVaultFile {
                file_id,
                channel_id,
                caption,
            } => {
                api.share_vault_file(
                    file_id,
                    &ShareVaultFileRequest {
                        channel_id,
                        caption,
                    },
                )
                .await
            }
            ListVaultPurchases => {
                value(self.cached(account, "vault_purchases", api.list_vault_purchases().await)?)
            }
            ListVaultSales => {
                value(self.cached(account, "vault_sales", api.list_vault_sales().await)?)
            }
            JoinVoiceChannel { channel_id } => {
                api.join_voice(
                    channel_id,
                    &VoiceJoinRequest {
                        muted: None,
                        deafened: None,
                        video_enabled: None,
                    },
                )
                .await
            }
            LeaveVoiceChannel { channel_id } => api.leave_voice(channel_id).await,
            StartDmCall {
                conversation_id,
                video,
            } => value(
                api.start_dm_call(&StartDmCallRequest {
                    conversation_id,
                    video: Some(video),
                })
                .await?,
            ),
            AcceptDmCall { call_id } => value(api.accept_dm_call(call_id).await?),
            EndDmCall { call_id } => api.end_dm_call(call_id).await,
            ListNotifications { filter } => {
                let key = format!("notifications/{filter:?}");
                value(
                    self.cached(
                        account,
                        &key,
                        api.list_notifications(&NotificationQuery {
                            filter: filter.as_deref(),
                            cursor: None,
                        })
                        .await,
                    )?,
                )
            }
            MarkNotificationRead { notification_id } => {
                api.mark_notification_read(notification_id).await
            }
            MarkAllNotificationsRead => api.mark_all_notifications_read().await,
            RegisterPushToken {
                platform,
                environment,
                token,
            } => {
                let mut request = RegisterPushDeviceRequest {
                    platform,
                    environment,
                    token,
                    device_label: None,
                };
                let result = api.register_push_device(&request).await;
                request.token.zeroize();
                result
            }
            GetAccountSettings => {
                value(self.cached(account, "account_settings", api.account_settings().await)?)
            }
            UpdateAccountSettings { mut settings } => {
                // The server's PATCH treats `null` as "unchanged"; `""` clears.
                for field in [
                    &mut settings.quiet_hours_start,
                    &mut settings.quiet_hours_end,
                    &mut settings.custom_status,
                ] {
                    field.get_or_insert_with(String::new);
                }
                value(self.cached(
                    account,
                    "account_settings",
                    api.update_account_settings(&settings).await,
                )?)
            }
            UpdateProfile { request } => value(api.update_profile(&request).await?),
            SecureCoreRaw { mut request } => {
                let result = session.secure_raw(&request);
                mls::zeroize_json(&mut request);
                result
            }
            LegacyReaderRaw { mut request } => {
                let result = session.legacy_raw(&mut request);
                mls::zeroize_json(&mut request);
                result
            }
            Version
            | ConfigureInstance { .. }
            | DiscoverInstance { .. }
            | RestoreSession { .. }
            | DrainRealtimeEvents
            | MlsStatus
            | Register { .. }
            | Login { .. }
            | PreviewInvite { .. }
            | Logout
            | ForgetLocalAccount { .. }
            | ConnectRealtime => unreachable!("dispatched before account routing"),
        }
    }

    /// Sets up OpenMLS for a newly created conversation when this device is
    /// enrolled and every participant has an enrolled device; otherwise the
    /// conversation honestly stays `pending-setup`.
    async fn secure_new_conversation(
        &self,
        conversation: DmConversationSummary,
    ) -> Result<DmConversationSummary> {
        let session = self.session()?;
        if !session.mls.is_enrolled() || conversation.encryption_mode == "openmls-v1" {
            return Ok(conversation);
        }
        match session.mls.ensure_group(&session.api, &conversation).await {
            Ok(GroupReadiness::Ready(_)) => self.conversation(conversation.id, false).await,
            Ok(_) => Ok(conversation),
            Err(error) => {
                tracing::warn!(code = error.code(), "OpenMLS setup for a new conversation failed");
                Ok(conversation)
            }
        }
    }

    fn cached<T: Serialize + serde::de::DeserializeOwned>(
        &self,
        account: Uuid,
        key: &str,
        result: Result<T>,
    ) -> Result<T> {
        match result {
            Ok(data) => {
                self.store.put_cache(account, key, &data)?;
                Ok(data)
            }
            Err(error) if error.is_offline() => self.store.cache(account, key)?.ok_or(error),
            Err(error) => Err(error),
        }
    }

    async fn conversation(&self, id: Uuid, allow_cached: bool) -> Result<DmConversationSummary> {
        let session = self.session()?;
        let result = session.api.list_conversations().await;
        let conversations: Collection<DmConversationSummary> = if allow_cached {
            self.cached(session.account, CONVERSATIONS_CACHE, result)?
        } else {
            result?
        };
        conversations
            .items()
            .iter()
            .find(|dm| dm.id == id)
            .cloned()
            .ok_or(ClientError::Input(
                "Conversation was not found in this account",
            ))
    }

    async fn send_outbox(&self, mut item: OutboxItem) -> Result<Value> {
        let account = self.session()?.account;
        self.store.enqueue(account, &item)?;
        let result = self.deliver(&item).await;
        mls::zeroize_json(&mut item.body);
        match result {
            Ok(receipt) => Ok(receipt),
            Err(error) if error.is_offline() => Ok(json!({"queued":true, "outboxId":item.id})),
            Err(error) => {
                if matches!(
                    error,
                    ClientError::Remote {
                        status: 400 | 403 | 404 | 410 | 413 | 422,
                        ..
                    }
                ) {
                    self.store.remove_outbox_item(account, item.id)?;
                }
                Err(error)
            }
        }
    }

    async fn deliver(&self, item: &OutboxItem) -> Result<Value> {
        let session = self.session()?;
        let response = match item.route {
            OutboxRoute::ChannelMessage(id) => {
                let mut request: SendMessageRequest = serde_json::from_value(item.body.clone())?;
                let result = session.api.send_message(id, &request).await;
                request.content.zeroize();
                value(result?)?
            }
            OutboxRoute::ConversationMessage(id) => {
                let conversation = self.conversation(id, false).await?;
                require_plain_dm(&conversation)?;
                let mut request: SendDmMessageRequest = serde_json::from_value(item.body.clone())?;
                let result = if conversation.kind == "group" {
                    session.api.send_group_message(id, &request).await
                } else {
                    session.api.send_dm_message(id, &request).await
                };
                request.content.zeroize();
                value(result?)?
            }
        };
        self.store.remove_outbox_item(session.account, item.id)?;
        Ok(response)
    }
}

impl ActiveSession {
    fn secure_raw(&self, request: &Value) -> Result<Value> {
        check_raw_account(self.account, request)?;
        let op = request["op"]
            .as_str()
            .ok_or(ClientError::Input("Missing native operation"))?;
        let mut handles = self.raw_mls_handles.lock();
        if op == "open" {
            let device = request["deviceId"]
                .as_str()
                .ok_or(ClientError::Input("Missing native device ID"))?;
            let response = mls::secure_raw(request)?;
            let handle = response["handle"]
                .as_str()
                .ok_or(ClientError::Protocol("Missing native handle"))?;
            handles.insert(handle.to_owned(), device.to_owned());
            return Ok(response);
        }
        if let Some(handle) = request["handle"].as_str() {
            if handles
                .get(handle)
                .is_none_or(|device| request["deviceId"] != device.as_str())
            {
                return Err(ClientError::Input(
                    "The native handle belongs to a different session",
                ));
            }
        }
        let response = mls::secure_raw(request)?;
        if op == "close" {
            if let Some(handle) = request["handle"].as_str() {
                handles.remove(handle);
            }
        }
        Ok(response)
    }

    fn legacy_raw(&self, request: &mut Value) -> Result<Value> {
        check_raw_account(self.account, request)?;
        // The legacy ABI uses accountId only as its in-process registry namespace.
        request["accountId"] = json!(self.legacy_scope);
        mls::legacy_raw(request)
    }
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        if mls::legacy_raw(&json!({"op":"lock_account", "accountId":self.legacy_scope})).is_err() {
            tracing::warn!("Unable to lock the native legacy history reader");
        }
        for (mut handle, device) in self.raw_mls_handles.get_mut().drain() {
            let mut request =
                json!({"op":"close","accountId":self.account,"deviceId":device,"handle":handle});
            if mls::secure_raw(&request).is_err() {
                tracing::warn!("Unable to close a raw native MLS handle");
            }
            mls::zeroize_json(&mut request);
            handle.zeroize();
        }
    }
}

fn value(value: impl Serialize) -> Result<Value> {
    Ok(serde_json::to_value(value)?)
}

fn page_key(resource: &str, id: Uuid, cursor: Option<&str>) -> String {
    format!("{resource}/{id}/{cursor:?}")
}

fn validate_bootstrap(api: &ApiClient, response: &BootstrapResponse) -> Result<()> {
    if response.canonical_origin.parse::<Origin>()? != *api.origin() {
        return Err(ClientError::Protocol(
            "Bootstrap did not match the configured origin",
        ));
    }
    Ok(())
}

/// Plaintext sends are only allowed before a conversation has an OpenMLS group.
fn require_plain_dm(conversation: &DmConversationSummary) -> Result<()> {
    if conversation.encryption_mode == "openmls-v1" {
        return Err(ClientError::Input(
            "This conversation requires an enrolled MLS device and an admitted group",
        ));
    }
    Ok(())
}

fn check_raw_account(account: Uuid, request: &Value) -> Result<()> {
    if request["accountId"] != account.to_string() {
        return Err(ClientError::Input(
            "The raw native request must use the signed-in account",
        ));
    }
    Ok(())
}
