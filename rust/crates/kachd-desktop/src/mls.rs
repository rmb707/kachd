//! Real OpenMLS support for private conversations, backed by `kachd-client`.
//!
//! [`ClientMlsCrypto`] is the production [`DmCrypto`]. The egui thread only ever reads a
//! small in-memory snapshot (device status plus already-decrypted bodies); every network or
//! cryptographic step runs on the tokio runtime through the async methods below and then
//! refreshes that snapshot.
//!
//! Safety properties this module upholds:
//! * Nothing is ever sent as plaintext into an `openmls-v1` conversation. [`ClientMlsCrypto::send`]
//!   refuses unless this device is enrolled, and the composer policy in `crypto.rs` is
//!   driven by the same status.
//! * The per-origin encrypted SQLite store lives in the user's app-data directory and is
//!   sealed with a random 32-byte key that is generated once and kept in a `0600` file.
//! * Enrollment, device lists, KeyPackages, Welcomes, and encrypted text logs speak the
//!   unified `/api/secure/v1/*` contract served by `kachd-server`.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::RwLock,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use kachd_client::KachdEngine;
use kachd_protocol::{
    dm::{DmConversationSummary, DmMessageItem},
    ffi::FfiCommand,
};
use rand::RngCore;
use serde_json::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{DmCrypto, MlsDeviceStatus, MODE_MLS};

/// A failure already phrased for the person using the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsError(pub String);

impl std::fmt::Display for MlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MlsError {}

impl From<kachd_client::ClientError> for MlsError {
    fn from(e: kachd_client::ClientError) -> Self {
        Self(friendly(e.code(), &e.to_string()))
    }
}

fn friendly(code: &str, message: &str) -> String {
    match code {
        "transport_error" | "realtime_unavailable" => "Can't reach the server. Check your connection and try again.".into(),
        "not_found" | "http_error" | "invalid_response" => {
            "This server's private-messaging service didn't give an answer this app understands. Private messaging isn't available here yet.".into()
        }
        "unauthorized" | "not_authenticated" => "Your session ended. Sign in again.".into(),
        "storage_authentication_failed" | "storage_error" => "This device's private-message storage couldn't be opened.".into(),
        _ if message.is_empty() => "Something went wrong with private messaging.".into(),
        _ => message.to_string(),
    }
}

/// Where enrollment stands, as shown by the setup dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enrollment {
    /// Enrolled and ready for private conversations.
    Done,
    /// Kept for compatibility with multi-step external identity providers.
    NeedsCode { realm_id: String, realm_origin: String },
}

/// Recovery phrase challenge structure retained for multi-step setup UI compatibility.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryChallenge {
    pub phrase: String,
    /// Zero-based positions in `phrase` the person must retype.
    pub positions: Vec<usize>,
}

impl std::fmt::Debug for RecoveryChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryChallenge").field("positions", &self.positions).finish_non_exhaustive()
    }
}

#[derive(Default)]
struct Snapshot {
    status: Option<MlsDeviceStatus>,
    account: Option<Uuid>,
    /// Decrypted text by message id; the only plaintext kept in memory.
    bodies: HashMap<Uuid, String>,
    not_member: HashSet<Uuid>,
}

pub struct ClientMlsCrypto {
    engine: KachdEngine,
    dir: PathBuf,
    key_b64: Zeroizing<String>,
    snap: RwLock<Snapshot>,
}

/// `<app data>/mls` (override with `KACHD_DATA_DIR`).
pub fn default_data_dir() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("KACHD_DATA_DIR") {
        return Some(PathBuf::from(dir).join("mls"));
    }
    directories::ProjectDirs::from("com", "Kachd", "Kachd Desktop").map(|d| d.data_dir().join("mls"))
}

/// Loads the storage key, creating it (random, `0600` on Unix) on first run. An existing
/// but malformed key is an error: replacing it would orphan every sealed record.
pub fn load_or_create_key(path: &Path) -> std::io::Result<Zeroizing<String>> {
    match std::fs::read_to_string(path) {
        Ok(existing) => {
            let existing = Zeroizing::new(existing.trim().to_string());
            let ok = STANDARD.decode(existing.as_bytes()).map(|b| b.len() == 32).unwrap_or(false);
            if ok {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
                }
                Ok(existing)
            } else {
                Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "the private-message storage key file is damaged"))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut raw = Zeroizing::new([0u8; 32]);
            rand::rngs::OsRng.fill_bytes(&mut *raw);
            let encoded = Zeroizing::new(STANDARD.encode(*raw));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            {
                use std::io::Write;
                let mut f = opts.open(path)?;
                f.write_all(encoded.as_bytes())?;
                f.sync_all()?;
            }
            Ok(encoded)
        }
        Err(e) => Err(e),
    }
}

impl ClientMlsCrypto {
    /// Opens the default per-user location, creating the key on first launch.
    pub fn open_default() -> std::io::Result<Self> {
        let dir = default_data_dir().ok_or_else(|| std::io::Error::other("no app data directory"))?;
        Self::open_in(dir)
    }

    pub fn open_in(dir: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let key = load_or_create_key(&dir.join("storage.key"))?;
        Ok(Self { engine: KachdEngine::new(), dir, key_b64: key, snap: RwLock::new(Snapshot::default()) })
    }

    fn set_status(&self, status: MlsDeviceStatus) {
        if let Ok(mut s) = self.snap.write() {
            s.status = Some(status);
        }
    }

    fn is_ready(&self) -> bool {
        matches!(self.status(), MlsDeviceStatus::Ready { .. })
    }

    fn remember_items(&self, items: &[DmMessageItem]) {
        if let Ok(mut s) = self.snap.write() {
            for item in items {
                if !item.content.is_empty() {
                    s.bodies.insert(item.id, item.content.clone());
                }
            }
        }
    }

    /// Binds the engine to this server + session and reads the local device status.
    pub async fn attach(&self, origin: &str, token: &str) -> Result<MlsDeviceStatus, MlsError> {
        self.engine.configure_instance(origin, &self.dir, &self.key_b64).await?;
        let boot = self.engine.restore_session(origin, Zeroizing::new(token.to_string())).await?;
        if let Ok(mut s) = self.snap.write() {
            s.account = Some(boot.user.id);
            s.bodies.clear();
            s.not_member.clear();
            s.status = None;
        }
        self.read_status().await
    }

    /// Forgets the in-memory session and every decrypted body.
    pub async fn detach(&self) {
        let _ = self.engine.execute_command(FfiCommand::Logout).await;
        if let Ok(mut s) = self.snap.write() {
            *s = Snapshot::default();
        }
    }

    /// Shared engine leave removes the REST membership and forgets the local MLS group.
    pub async fn leave_group(&self, id: Uuid) -> Result<(), MlsError> {
        unwrap_envelope(self.engine.execute_command(FfiCommand::LeaveGroupDm { group_id: id }).await)?;
        if let Ok(mut snap) = self.snap.write() {
            snap.bodies.clear();
        }
        Ok(())
    }

    /// Reads the local (offline) enrollment state.
    pub async fn read_status(&self) -> Result<MlsDeviceStatus, MlsError> {
        let env = self.engine.execute_command(FfiCommand::MlsStatus).await;
        let data = unwrap_envelope(env)?;
        let status = match (data["enrolled"].as_bool(), data["deviceId"].as_str()) {
            (Some(true), Some(id)) => MlsDeviceStatus::Ready { device_id: id.to_string() },
            _ => MlsDeviceStatus::NotEnrolled,
        };
        self.set_status(status.clone());
        Ok(status)
    }

    // ── Enrollment ─────────────────────────────────────────────────────────

    /// Enrolls this device with `kachd-server`'s `/api/secure/v1` delivery service
    /// (Ed25519 challenge/verify, session proof, signed device list, and KeyPackages).
    pub async fn begin_enrollment(&self, device_name: &str, platform: &str) -> Result<Enrollment, MlsError> {
        let env = self
            .engine
            .execute_command(FfiCommand::MlsEnrollDevice { device_name: device_name.to_string(), platform: platform.to_string() })
            .await;
        let data = unwrap_envelope(env)?;
        if data["enrolled"].as_bool() == Some(true) || data["stage"] == "enrolled" {
            self.read_status().await?;
            return Ok(Enrollment::Done);
        }
        Err(MlsError("Private messaging enrollment didn't complete on this server.".into()))
    }

    /// Retained for compatibility with the multi-step wizard action enum.
    pub async fn verify_code(&self, _realm_id: &str, code: &str) -> Result<RecoveryChallenge, MlsError> {
        let code = code.trim();
        if code.len() != 8 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(MlsError("Enter the 8-digit code from your email.".into()));
        }
        self.read_status().await?;
        Ok(RecoveryChallenge { phrase: String::new(), positions: vec![] })
    }

    /// Retained for compatibility with the multi-step wizard action enum.
    pub async fn finish_enrollment(&self, _answers: &[String]) -> Result<MlsDeviceStatus, MlsError> {
        self.read_status().await
    }

    // ── Messaging ──────────────────────────────────────────────────────────

    /// Prepares the MLS group for a conversation this person started or opened.
    pub async fn prepare(&self, conv: &DmConversationSummary) -> Result<(), MlsError> {
        if !self.is_ready() {
            return Ok(());
        }
        let _ = self.engine.execute_command(FfiCommand::MlsSyncInbox).await;
        self.engine.create_mls_group(conv.id).await?;
        Ok(())
    }

    /// Encrypts and publishes `text`. Refuses (never falls back to plaintext) unless this
    /// device is enrolled. Returns the sent message (and any new messages from peers).
    pub async fn send(&self, conv: &DmConversationSummary, text: &str, reply_to: Option<Uuid>) -> Result<Vec<DmMessageItem>, MlsError> {
        if conv.encryption_mode != MODE_MLS {
            return Err(MlsError("Only private conversations can be sent through the private channel.".into()));
        }
        if !self.is_ready() {
            return Err(MlsError("Set up private messaging on this device first.".into()));
        }
        let env = self
            .engine
            .execute_command(FfiCommand::SendDmMessage { conversation_id: conv.id, content: text.to_string(), reply_to_id: reply_to })
            .await;
        let data = unwrap_envelope(env)?;
        let item: DmMessageItem =
            serde_json::from_value(data).map_err(|_| MlsError("The server returned an unreadable message.".into()))?;
        self.remember_items(std::slice::from_ref(&item));
        let mut out = vec![item];
        if let Ok(mut inbox) = self.sync(std::slice::from_ref(conv)).await {
            inbox.retain(|m| !out.iter().any(|o| o.id == m.id));
            out.extend(inbox);
        }
        Ok(out)
    }

    pub(crate) async fn device_code(&self) -> Result<String, MlsError> {
        let response = unwrap_envelope(self.engine.execute_command(FfiCommand::MlsDeviceCode).await)?;
        response.as_str().map(str::to_owned).ok_or_else(|| MlsError("Couldn’t read this device’s code.".into()))
    }

    pub(crate) async fn approve_device(&self, conversation_id: Uuid, device_code: String) -> Result<(), MlsError> {
        unwrap_envelope(self.engine.execute_command(FfiCommand::MlsApproveDevice { conversation_id, device_code }).await)?;
        Ok(())
    }

    pub(crate) async fn export_history(&self, id: Uuid) -> Result<kachd_client::mls::HistoryExport, MlsError> {
        Ok(self.engine.export_history(id).await?)
    }

    pub(crate) async fn import_history(&self, id: Uuid, file: &[u8], words: &str) -> Result<kachd_client::mls::HistoryImport, MlsError> {
        Ok(self.engine.import_history(id, file, words).await?)
    }

    pub(crate) async fn older_private(&self, conversation_id: Uuid, before: Uuid) -> Result<(Vec<DmMessageItem>, bool), MlsError> {
        let page = self.engine.execute_command(FfiCommand::ListDmMessages {
            conversation_id, cursor: Some(before.to_string()),
        }).await;
        let data = unwrap_envelope(page)?;
        let more = data["has_more"].as_bool().unwrap_or(false);
        let rows = decode_dm_rows(data)?;
        if rows.iter().any(|row| row.conversation_id != conversation_id || row.id == before) {
            return Err(MlsError("The server returned an inconsistent history page.".into()));
        }
        self.remember_items(&rows);
        Ok((rows, more))
    }

    /// Pull pending Welcomes and return the latest page of each conversation.
    /// Older rows are opened with the same engine on demand, not on every poll.
    pub async fn sync(&self, conversations: &[DmConversationSummary]) -> Result<Vec<DmMessageItem>, MlsError> {
        if !self.is_ready() {
            return Ok(vec![]);
        }
        let env = self.engine.execute_command(FfiCommand::MlsSyncInbox).await;
        let results = unwrap_envelope(env)?;
        if let Ok(mut snap) = self.snap.write() {
            for result in results.as_array().into_iter().flatten() {
                let Some(id) = result["conversationId"].as_str().and_then(|v| v.parse::<Uuid>().ok()) else { continue };
                match result["state"].as_str() {
                    Some("not_member") => { snap.not_member.insert(id); }
                    Some("ready") => { snap.not_member.remove(&id); }
                    _ => {} // A failed sync is not proof of membership.
                }
            }
        }
        let mut out = Vec::new();
        for conv in conversations.iter().filter(|c| c.encryption_mode == MODE_MLS) {
            let env = self.engine.execute_command(FfiCommand::ListDmMessages { conversation_id: conv.id, cursor: None }).await;
            let data = unwrap_envelope(env)?;
            let rows = decode_dm_rows(data)?;
            self.remember_items(&rows);
            out.extend(rows);
        }
        Ok(out)
    }
}

fn decode_dm_rows(value: Value) -> Result<Vec<DmMessageItem>, MlsError> {
    let list = match value {
        Value::Object(mut obj) if obj.contains_key("items") => obj.remove("items").unwrap_or(Value::Array(vec![])),
        other => other,
    };
    serde_json::from_value(list).map_err(|_| MlsError("The server returned an unreadable message list.".into()))
}

fn unwrap_envelope(env: kachd_protocol::envelope::ApiEnvelope<Value>) -> Result<Value, MlsError> {
    if env.ok {
        Ok(env.data.unwrap_or(Value::Null))
    } else {
        let e = env.error;
        Err(MlsError(friendly(e.as_ref().map(|e| e.code.as_str()).unwrap_or(""), e.as_ref().map(|e| e.message.as_str()).unwrap_or(""))))
    }
}

impl DmCrypto for ClientMlsCrypto {
    fn status(&self) -> MlsDeviceStatus {
        self.snap.read().ok().and_then(|s| s.status.clone()).unwrap_or(MlsDeviceStatus::NotEnrolled)
    }

    fn can_send_private(&self) -> bool {
        self.is_ready()
    }

    fn missing_membership(&self, conversation: Uuid) -> bool {
        self.snap.read().map_or(true, |s| s.not_member.contains(&conversation))
    }

    fn open(&self, message: &DmMessageItem) -> Option<String> {
        self.snap.read().ok().and_then(|s| s.bodies.get(&message.id).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        std::env::temp_dir().join(format!("kachd-mls-{}", Uuid::new_v4()))
    }

    #[test]
    fn storage_key_is_random_stable_and_owner_only() {
        let dir = temp();
        let path = dir.join("storage.key");
        let first = load_or_create_key(&path).unwrap();
        assert_eq!(STANDARD.decode(first.as_bytes()).unwrap().len(), 32);
        let again = load_or_create_key(&path).unwrap();
        assert_eq!(*first, *again, "an existing key is reused, never regenerated");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let other = load_or_create_key(&temp().join("storage.key")).unwrap();
        assert_ne!(*first, *other, "keys are random per install");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_damaged_key_is_an_error_not_silently_replaced() {
        let dir = temp();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("storage.key");
        std::fs::write(&path, "not a key").unwrap();
        assert!(load_or_create_key(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not a key");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_fresh_device_is_not_enrolled_and_cannot_send() {
        let dir = temp();
        let mls = ClientMlsCrypto::open_in(dir.clone()).unwrap();
        assert_eq!(mls.status(), MlsDeviceStatus::NotEnrolled);
        assert!(!mls.can_send_private());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn errors_are_phrased_for_people() {
        assert!(friendly("transport_error", "x").contains("Can't reach"));
        assert!(friendly("not_found", "x").contains("isn't available here yet"));
        assert_eq!(friendly("conflict", "Pick another."), "Pick another.");
    }
}
