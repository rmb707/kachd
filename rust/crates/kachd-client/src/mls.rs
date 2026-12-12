//! End-to-end encrypted DMs with OpenMLS against the kachd-server Delivery
//! Service (`/api/secure/v1/*`).
//!
//! Cryptography is the audited OpenMLS 0.9 engine of `packages/secure-core`
//! (ciphersuite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, pure-ciphertext
//! wire policy, ratchet tree in the Welcome). This module owns the protocol
//! glue only:
//!
//! * **Device identity.** A per-account device id, an Ed25519 device signing key
//!   (enrollment + session binding + device lists) and an OpenMLS signature key
//!   with the Basic credential `kachd/v1/{user}/{device}`. All secrets live in
//!   the AES-256-GCM sealed local SQLite store; the server only sees public keys.
//! * **Enrollment.** `enroll/start` → sign `"kachd-secure/v1/enroll\0" ‖ challenge`
//!   → `enroll/verify` → `devices/challenge` + `devices/prove` → signed
//!   `device-lists` → `key-packages/publish`.
//! * **Groups.** The creator reserves one single-use KeyPackage per peer device,
//!   verifies each one is bound to that peer's enrolled device, creates the
//!   OpenMLS group, registers it (`dm-groups/accept`) and publishes the Add
//!   commit with per-device Welcomes. Peers join from their Welcome.
//! * **Text.** Only OpenMLS `PrivateMessage` ciphertext is published
//!   (`dm-groups/text/publish`). Receivers process the gap-free ordered log
//!   (`dm-groups/receive`), authenticate the sender's leaf credential against
//!   the envelope's user/device, and cache plaintext in the sealed store.

mod admission;
mod native;

use std::{
    collections::{BTreeSet, HashMap},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, TimeZone, Utc};
use ed25519_dalek::{Signer as _, SigningKey};
use kachd_protocol::{
    dm::{
        DmConversationSummary, DmMessageItem, EnrollStartRequest, EnrollVerifyRequest,
        KeyPackagePublishRequest, MlsGroupEnvelopeRequest, MlsLogEnvelope, MlsWelcomeTarget,
        ReserveKeyPackagesRequest, SecureDeviceRecord,
    },
    secure::{
        device_list_signing_bytes, AcceptDmGroupRequest, DeviceProveRequest, MlsLogQuery,
        MlsWelcomeQuery, PublishDeviceListRequest, SecureDeviceRef, ENROLL_CONTEXT,
        PROVE_CONTEXT,
    },
};
use kachd_secure_core_spike::{
    hex as mls_hex,
    roster::{KachdRosterV1, RosterJson},
    CoreError, Diff, Engine, Processed, WirePolicy,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    api::ApiClient,
    store::{hex, LocalStore},
    ClientError, Result,
};
pub use kachd_protocol::ffi::MlsStatusSummary;
pub use native::{legacy_raw, secure_raw, zeroize_json};

mod history;
pub use history::{HistoryExport, HistoryImport, MAX_HISTORY_BYTES};

const ENROLLMENT: &str = "mls_enrollment";
const DEVICE: &str = "mls_device";
const ENGINE: &str = "mls_engine";
const GROUPS: &str = "mls_groups";
const SETUP: &str = "mls_group_setup";
const KEY_PACKAGE_BATCH: usize = 20;
const KEY_PACKAGE_LOW_WATER: usize = 8;
const LOG_PAGE: i64 = 100;
const PAYLOAD_VERSION: u8 = 1;
const PLATFORMS: &[&str] = &["android", "ios", "macos", "windows", "linux"];

/// Device secrets, sealed in the local store and wiped from memory on drop.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct DeviceSecrets {
    signing_seed: [u8; 32],
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceState {
    enrolled: bool,
    device_name: String,
    platform: String,
    key_packages_available: usize,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct EngineRows {
    rows: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupRecord {
    group_id: Uuid,
    /// Highest DS log sequence this device has applied (gap-free cursor).
    processed_seq: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admission: Option<admission::PendingAdmission>,
}

/// Publication state of a group this device created, retained until the Add
/// commit is accepted so a retry re-sends exactly the same commit + Welcome.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupSetup {
    group_id: Uuid,
    commit_b64: String,
    welcome_b64: String,
    targets: Vec<(Uuid, String)>,
    nonce: String,
}

/// A text entry from the ordered log, sealed locally and keyed by the hash of
/// its ciphertext (which is also how the timeline row on the server is matched).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CachedText {
    pub message_id: Option<Uuid>,
    pub sender_id: Uuid,
    pub sender_device_id: String,
    /// `None` when this device could not decrypt / authenticate the envelope.
    pub content: Option<String>,
    pub reply_to_id: Option<Uuid>,
    pub seq: Option<i64>,
    pub epoch: i64,
    pub sent_at: DateTime<Utc>,
}

impl Drop for CachedText {
    fn drop(&mut self) {
        self.content.zeroize();
    }
}

/// Inner, encrypted message payload.
#[derive(Serialize, Deserialize)]
struct TextPayload {
    v: u8,
    id: Uuid,
    body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reply: Option<Uuid>,
    ts: i64,
}

impl Drop for TextPayload {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

/// Public device descriptor published as the opaque server `credentialB64`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceCredential {
    v: u8,
    identity: String,
    mls_signature_key_b64: String,
}

/// Outcome of [`MlsManager::ensure_group`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupReadiness {
    /// The conversation is encrypted and this device holds the group.
    Ready(Uuid),
    /// Some participant has no enrolled device / key package yet.
    Pending,
    /// The conversation is encrypted, but this device was never welcomed.
    NotMember,
}

pub struct MlsManager {
    store: Arc<LocalStore>,
    account: Uuid,
    device: Uuid,
    engine: Mutex<Option<Engine>>,
    network: tokio::sync::Mutex<()>,
    bound: AtomicBool,
}

impl MlsManager {
    pub fn new(store: Arc<LocalStore>, account: Uuid) -> Result<Self> {
        let device = store.get_or_insert(
            &account.to_string(),
            ENROLLMENT,
            "device_id",
            Uuid::new_v4(),
        )?;
        Ok(Self {
            store,
            account,
            device,
            engine: Mutex::new(None),
            network: tokio::sync::Mutex::new(()),
            bound: AtomicBool::new(false),
        })
    }

    pub fn device_id(&self) -> Uuid {
        self.device
    }

    fn scope(&self) -> String {
        format!("{}:{}", self.account, self.device)
    }

    fn identity(&self) -> String {
        format!("kachd/v1/{}/{}", self.account, self.device)
    }

    fn state(&self) -> Result<DeviceState> {
        Ok(self
            .store
            .get(&self.scope(), DEVICE, "state")?
            .unwrap_or_default())
    }

    fn save_state(&self, state: &DeviceState) -> Result<()> {
        self.store.put(&self.scope(), DEVICE, "state", state)
    }

    pub fn is_enrolled(&self) -> bool {
        self.state().is_ok_and(|state| state.enrolled)
    }

    pub fn status(&self) -> Result<MlsStatusSummary> {
        let state = self.state()?;
        Ok(MlsStatusSummary {
            enrolled: state.enrolled,
            device_id: Some(self.device.to_string()),
            realm_origin: state
                .enrolled
                .then(|| self.store.origin().as_str().to_owned()),
            // Recovery is per device: each device enrolls with its own keys.
            recovery_phrase_saved: false,
            active_group_count: self.store.list::<GroupRecord>(&self.scope(), GROUPS)?.len(),
            key_packages_remaining: state.key_packages_available,
        })
    }

    fn check_origin(&self, api: &ApiClient) -> Result<()> {
        if api.origin() != self.store.origin() {
            return Err(ClientError::Input(
                "The MLS client and store must use the same origin",
            ));
        }
        Ok(())
    }

    // ── Local key material ────────────────────────────────────────────────

    fn signing_key(&self) -> Result<SigningKey> {
        let secrets = self.store.get_or_insert(
            &self.scope(),
            DEVICE,
            "secrets",
            DeviceSecrets {
                signing_seed: rand::random(),
            },
        )?;
        Ok(SigningKey::from_bytes(&secrets.signing_seed))
    }

    fn sign(&self, message: &[u8]) -> Result<String> {
        Ok(STANDARD.encode(self.signing_key()?.sign(message).to_bytes()))
    }

    /// Runs `call` with the OpenMLS engine loaded from the sealed store.
    fn with_engine<T>(&self, call: impl FnOnce(&mut Engine) -> Result<T>) -> Result<T> {
        let mut slot = self.engine.lock();
        if slot.is_none() {
            let rows: Option<EngineRows> = self.store.get(&self.scope(), ENGINE, "rows")?;
            let mut engine = match rows {
                Some(rows) => {
                    let bytes = Zeroizing::new(
                        STANDARD
                            .decode(&rows.rows)
                            .map_err(|_| ClientError::Protocol("Corrupt local MLS state"))?,
                    );
                    let diff = Diff::decode(&bytes).map_err(native_error)?;
                    Engine::from_rows(&diff, WirePolicy::PureCiphertext).map_err(native_error)?
                }
                None => Engine::new(WirePolicy::PureCiphertext),
            };
            if engine.signature_public_key().is_none() {
                engine
                    .create_identity(self.identity().as_bytes())
                    .map_err(native_error)?;
                *slot = Some(engine);
                self.persist_engine(slot.as_ref().expect("engine"), Vec::new())?;
            } else {
                *slot = Some(engine);
            }
        }
        let result = call(slot.as_mut().expect("engine loaded"));
        if result.is_err() {
            // Reload from the last durable state on the next call.
            slot.take();
        }
        result
    }

    /// Seals the full engine state, plus any extra records, in one transaction.
    fn persist_engine(&self, engine: &Engine, extra: Vec<(String, String, Value)>) -> Result<()> {
        let rows = EngineRows {
            rows: STANDARD.encode(Zeroizing::new(engine.dump_rows().encode())),
        };
        let mut entries = vec![(ENGINE.to_owned(), "rows".to_owned(), serde_json::to_value(&rows)?)];
        entries.extend(extra);
        let result = self.store.put_all(&self.scope(), &entries);
        for (_, _, value) in &mut entries {
            zeroize_json(value);
        }
        result
    }

    fn credential(&self, engine: &Engine) -> Result<String> {
        let key = engine
            .signature_public_key()
            .ok_or(ClientError::Protocol("Missing MLS signature key"))?;
        Ok(STANDARD.encode(serde_json::to_vec(&DeviceCredential {
            v: 1,
            identity: self.identity(),
            mls_signature_key_b64: STANDARD.encode(key),
        })?))
    }

    // ── Enrollment and session binding ────────────────────────────────────

    /// Enrolls this device (idempotent) and returns `{stage, deviceId, status}`.
    pub async fn enroll(
        &self,
        api: &ApiClient,
        device_name: String,
        platform: String,
    ) -> Result<Value> {
        let _network = self.network.lock().await;
        self.check_origin(api)?;
        let device_name = device_name.trim().to_owned();
        if device_name.is_empty()
            || device_name.chars().count() > 80
            || !PLATFORMS.contains(&platform.as_str())
        {
            return Err(ClientError::Input(
                "Enter a device name and a supported native platform",
            ));
        }
        let mut state = self.state()?;
        if state.enrolled {
            match self.prove_session(api).await {
                Ok(()) => {
                    self.replenish(api).await?;
                    return Ok(json!({"stage":"enrolled","deviceId":self.device,"status":self.status()?}));
                }
                // The server no longer knows this device: enroll it again.
                Err(ClientError::Remote { status: 404, .. }) => state.enrolled = false,
                Err(error) => return Err(error),
            }
        }
        let secure = api.secure();
        let realm = secure.realm().await?;
        if !realm.mls_enabled || realm.protocol_version != 1 {
            return Err(ClientError::Protocol(
                "The server does not offer the OpenMLS v1 delivery service",
            ));
        }
        let signing = self.signing_key()?;
        let credential = self.with_engine(|engine| self.credential(engine))?;
        let start = secure
            .enroll_start(&EnrollStartRequest {
                device_id: self.device.to_string(),
                platform: platform.clone(),
                device_name: device_name.clone(),
                signing_public_key_b64: STANDARD.encode(signing.verifying_key().as_bytes()),
                credential_b64: credential,
                aik_public_key_b64: None,
            })
            .await?;
        let challenge = decode(&start.challenge_b64)?;
        let mut message = ENROLL_CONTEXT.to_vec();
        message.extend_from_slice(&challenge);
        let record = secure
            .enroll_verify(&EnrollVerifyRequest {
                enrollment_id: start.enrollment_id,
                signature_b64: STANDARD.encode(signing.sign(&message).to_bytes()),
                device_list_b64: None,
                recovery_backup_b64: None,
            })
            .await?;
        if record.device_id != self.device.to_string()
            || record.user_id != self.account
            || record.status != "active"
            || decode(&record.signing_public_key_b64)? != signing.verifying_key().as_bytes()
        {
            return Err(ClientError::Protocol(
                "The enrolled device record does not match this device",
            ));
        }
        state.device_name = device_name;
        state.platform = platform;
        state.enrolled = true;
        self.save_state(&state)?;
        self.bound.store(false, Ordering::SeqCst);
        self.prove_session(api).await?;
        self.publish_device_list(api).await?;
        self.replenish(api).await?;
        Ok(json!({"stage":"enrolled","deviceId":self.device,"status":self.status()?}))
    }

    /// Binds the current HTTP session to this enrolled device
    /// (`devices/challenge` + Ed25519 proof over `devices/prove`).
    pub async fn bind_session(&self, api: &ApiClient) -> Result<()> {
        if !self.is_enrolled() {
            return Ok(());
        }
        let _network = self.network.lock().await;
        self.check_origin(api)?;
        self.prove_session(api).await
    }

    async fn prove_session(&self, api: &ApiClient) -> Result<()> {
        let secure = api.secure();
        let challenge = secure
            .device_challenge(&SecureDeviceRef {
                device_id: self.device.to_string(),
            })
            .await?;
        let mut message = PROVE_CONTEXT.to_vec();
        message.extend_from_slice(&decode(&challenge.challenge_b64)?);
        let view = secure
            .device_prove(&DeviceProveRequest {
                challenge_id: challenge.challenge_id,
                signature_b64: self.sign(&message)?,
            })
            .await?;
        if view.device_id.as_deref() != Some(&self.device.to_string()) {
            return Err(ClientError::Protocol(
                "The session was not bound to this device",
            ));
        }
        self.bound.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn ensure_bound(&self, api: &ApiClient) -> Result<()> {
        if !self.is_enrolled() {
            return Err(ClientError::Input("Enroll this device for encrypted messages first"));
        }
        if !self.bound.load(Ordering::SeqCst) {
            self.prove_session(api).await?;
        }
        Ok(())
    }

    /// Publishes a new signed version of this account's active device list.
    async fn publish_device_list(&self, api: &ApiClient) -> Result<()> {
        let secure = api.secure();
        for _ in 0..2 {
            let current = secure.device_list().await?;
            let mut devices: Vec<Value> = current
                .devices
                .iter()
                .map(|d| json!({"deviceId":d.device_id,"signingPublicKeyB64":d.signing_public_key_b64,"credentialB64":d.credential_b64}))
                .collect();
            devices.sort_by(|a, b| a["deviceId"].as_str().cmp(&b["deviceId"].as_str()));
            let list = serde_json::to_vec(&json!({"v":1,"userId":self.account,"devices":devices}))?;
            let version = current.version.unwrap_or(0) + 1;
            let digest: [u8; 32] = Sha256::digest(&list).into();
            let request = PublishDeviceListRequest {
                version,
                device_list_b64: STANDARD.encode(&list),
                signature_b64: Some(self.sign(&device_list_signing_bytes(self.account, version, &digest))?),
            };
            match secure.publish_device_list(&request).await {
                Ok(_) => return Ok(()),
                Err(ClientError::Remote { status: 409, .. }) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(ClientError::StateConflict)
    }

    /// Tops up this device's single-use KeyPackages on the server.
    async fn replenish(&self, api: &ApiClient) -> Result<()> {
        let secure = api.secure();
        let device = self.device.to_string();
        let available = secure
            .key_package_inventory()
            .await?
            .into_iter()
            .find(|item| item.device_id == device)
            .map_or(0, |item| item.available.max(0) as usize);
        let mut state = self.state()?;
        state.key_packages_available = available;
        if available < KEY_PACKAGE_LOW_WATER {
            let packages = self.with_engine(|engine| {
                let (packages, _) = engine
                    .key_packages(KEY_PACKAGE_BATCH, false)
                    .map_err(native_error)?;
                self.persist_engine(engine, Vec::new())?;
                packages
                    .iter()
                    .map(|wire| Ok(STANDARD.encode(mls_hex::decode(wire).map_err(native_error)?)))
                    .collect::<Result<Vec<_>>>()
            })?;
            let result = secure
                .publish_key_packages(&KeyPackagePublishRequest {
                    device_id: device.clone(),
                    key_packages_b64: packages,
                })
                .await?;
            if result.device_id != device || result.published <= 0 {
                return Err(ClientError::Protocol(
                    "The server did not store this device's key packages",
                ));
            }
            state.key_packages_available = result.available.max(0) as usize;
        }
        self.save_state(&state)
    }

    pub async fn refresh_status(&self, api: &ApiClient) -> Result<MlsStatusSummary> {
        if self.is_enrolled() {
            let _network = self.network.lock().await;
            self.check_origin(api)?;
            self.ensure_bound(api).await?;
            self.replenish(api).await?;
        }
        self.status()
    }

    // ── Groups ────────────────────────────────────────────────────────────

    fn group(&self, conversation: Uuid) -> Result<Option<GroupRecord>> {
        self.store
            .get(&self.scope(), GROUPS, &conversation.to_string())
    }

    pub(crate) fn forget_active_group(&self, conversation: Uuid) -> Result<()> {
        self.store
            .delete(&self.scope(), GROUPS, &conversation.to_string())
    }

    /// Makes `conversation` end-to-end encrypted for this device: joins its
    /// existing group, or creates the group when it is still `pending-setup`
    /// and every participant has an enrolled device with a KeyPackage.
    pub async fn ensure_group(
        &self,
        api: &ApiClient,
        conversation: &DmConversationSummary,
    ) -> Result<GroupReadiness> {
        let _network = self.network.lock().await;
        self.check_origin(api)?;
        self.ensure_bound(api).await?;
        self.ensure_group_locked(api, conversation).await
    }

    async fn ensure_group_locked(
        &self,
        api: &ApiClient,
        conversation: &DmConversationSummary,
    ) -> Result<GroupReadiness> {
        if let Some(record) = self.group(conversation.id)? {
            if conversation.mls_group_id.as_deref() == Some(&record.group_id.to_string())
                || conversation.encryption_mode != "openmls-v1"
            {
                return Ok(GroupReadiness::Ready(record.group_id));
            }
            // The server registered a different group: this one is obsolete.
            self.forget_active_group(conversation.id)?;
        }
        if let Some(setup) = self
            .store
            .get::<GroupSetup>(&self.scope(), SETUP, &conversation.id.to_string())?
        {
            return self.publish_setup(api, conversation, setup).await;
        }
        match (conversation.encryption_mode.as_str(), conversation.mls_group_id.as_deref()) {
            ("openmls-v1", Some(group)) => {
                let group = Uuid::parse_str(group)
                    .map_err(|_| ClientError::Protocol("Encrypted conversation has an invalid MLS group ID"))?;
                self.join_from_welcome(api, conversation.id, group).await
            }
            ("pending-setup", _) => self.create_group(api, conversation).await,
            _ => Ok(GroupReadiness::Pending),
        }
    }

    async fn create_group(
        &self,
        api: &ApiClient,
        conversation: &DmConversationSummary,
    ) -> Result<GroupReadiness> {
        let secure = api.secure();
        let members: BTreeSet<Uuid> = conversation.participants.iter().map(|p| p.user_id).collect();
        if !members.contains(&self.account) || members.len() < 2 {
            return Ok(GroupReadiness::Pending);
        }
        // Every peer must have at least one enrolled device; keep their MLS keys.
        let mut device_keys: HashMap<(Uuid, String), Vec<u8>> = HashMap::new();
        for user in &members {
            let list = secure.user_device_list(*user).await?;
            if *user != self.account && list.devices.is_empty() {
                return Ok(GroupReadiness::Pending);
            }
            for device in &list.devices {
                if let Some(key) = mls_key(device, *user) {
                    device_keys.insert((*user, device.device_id.clone()), key);
                }
            }
        }
        let reservation = secure
            .reserve_key_packages(&ReserveKeyPackagesRequest {
                target_device_id: None,
                target_user_ids: members.iter().copied().collect(),
                reservation_key: format!("mls-setup:{}:{}", conversation.id, Uuid::new_v4()),
            })
            .await?;
        let mut packages = Vec::new();
        let mut targets = Vec::new();
        let mut covered = BTreeSet::new();
        for reserved in &reservation.reservations {
            let key = reserved.key_package.key_package_b64.as_str();
            if reserved.key_package.device_id != reserved.target_device_id
                || reserved.key_package.user_id != reserved.target_user_id
                || !members.contains(&reserved.target_user_id)
            {
                return Err(ClientError::Protocol("Key package reservation did not match its target"));
            }
            let bytes = decode(key)?;
            let expected = device_keys
                .get(&(reserved.target_user_id, reserved.target_device_id.clone()))
                .ok_or(ClientError::Protocol("Key package belongs to an unknown device"))?;
            let binding = self.with_engine(|engine| engine.key_package_binding(&bytes).map_err(native_error))?;
            let identity = format!("kachd/v1/{}/{}", reserved.target_user_id, reserved.target_device_id);
            if binding.identity != identity.as_bytes() || &binding.signature_key != expected {
                return Err(ClientError::Protocol(
                    "A key package is not bound to its enrolled device",
                ));
            }
            covered.insert(reserved.target_user_id);
            packages.push(bytes);
            targets.push((reserved.target_user_id, reserved.target_device_id.clone()));
        }
        if members.iter().any(|user| *user != self.account && !covered.contains(user)) {
            // A peer has no unreserved key package yet; stay honest about it.
            return Ok(GroupReadiness::Pending);
        }
        let group = Uuid::new_v4();
        let roster = roster(conversation, &members)?;
        let setup = self.with_engine(|engine| {
            engine
                .create_group(group.as_bytes(), &roster)
                .map_err(native_error)?;
            let (out, _) = engine
                .commit(group.as_bytes(), &packages, &[], None, &[], false)
                .map_err(native_error)?;
            let welcome = out
                .welcome
                .ok_or(ClientError::Protocol("OpenMLS produced no Welcome"))?;
            let setup = GroupSetup {
                group_id: group,
                commit_b64: STANDARD.encode(mls_hex::decode(&out.commit).map_err(native_error)?),
                welcome_b64: STANDARD.encode(mls_hex::decode(&welcome).map_err(native_error)?),
                targets,
                nonce: format!("setup:{group}"),
            };
            self.persist_engine(
                engine,
                vec![(SETUP.to_owned(), conversation.id.to_string(), serde_json::to_value(&setup)?)],
            )?;
            Ok(setup)
        })?;
        self.publish_setup(api, conversation, setup).await
    }

    /// Registers the group and publishes its Add commit + Welcomes (idempotent).
    async fn publish_setup(
        &self,
        api: &ApiClient,
        conversation: &DmConversationSummary,
        setup: GroupSetup,
    ) -> Result<GroupReadiness> {
        let secure = api.secure();
        let group = setup.group_id;
        let accepted = secure
            .accept_dm_group(&AcceptDmGroupRequest {
                conversation_id: conversation.id,
                mls_group_id: group.to_string(),
                device_id: Some(self.device.to_string()),
                epoch: Some(0),
            })
            .await;
        match accepted {
            Ok(response) if response.group.mls_group_id == group.to_string() => {}
            Ok(_) | Err(ClientError::Remote { status: 409, .. }) => {
                // Another participant registered the conversation's group first.
                self.abandon_setup(conversation.id, group)?;
                let current = secure
                    .resolve_dm_group(&kachd_protocol::secure::SecureConversationRef {
                        conversation_id: conversation.id,
                    })
                    .await?;
                let current = Uuid::parse_str(&current.mls_group_id)
                    .map_err(|_| ClientError::Protocol("Invalid MLS group ID"))?;
                return self.join_from_welcome(api, conversation.id, current).await;
            }
            Err(error) => return Err(error),
        }
        let welcome_targets = setup
            .targets
            .iter()
            .map(|(user, device)| MlsWelcomeTarget {
                recipient_user_id: *user,
                recipient_device_id: device.clone(),
                welcome_b64: setup.welcome_b64.clone(),
            })
            .collect();
        let published = secure
            .publish_dm_members(&MlsGroupEnvelopeRequest {
                conversation_id: conversation.id,
                mls_group_id: group.to_string(),
                epoch: 0,
                sender_device_id: self.device.to_string(),
                kind: "commit".into(),
                payload_b64: setup.commit_b64.clone(),
                welcome_targets: Some(welcome_targets),
                client_nonce: Some(setup.nonce.clone()),
            })
            .await?;
        let record = GroupRecord {
            group_id: group,
            processed_seq: published.envelope.seq,
            admission: None,
        };
        self.with_engine(|engine| {
            if engine.has_pending_commit(group.as_bytes()).map_err(native_error)? {
                engine.merge_pending(group.as_bytes()).map_err(native_error)?;
            }
            self.persist_engine(
                engine,
                vec![(GROUPS.to_owned(), conversation.id.to_string(), serde_json::to_value(record)?)],
            )
        })?;
        self.store
            .delete(&self.scope(), SETUP, &conversation.id.to_string())?;
        Ok(GroupReadiness::Ready(group))
    }

    fn abandon_setup(&self, conversation: Uuid, group: Uuid) -> Result<()> {
        self.with_engine(|engine| {
            if engine.group_ids().map_err(native_error)?.contains(&hex(group.as_bytes())) {
                engine.delete_group(group.as_bytes()).map_err(native_error)?;
            }
            self.persist_engine(engine, Vec::new())
        })?;
        self.store.delete(&self.scope(), SETUP, &conversation.to_string())
    }

    async fn join_from_welcome(
        &self,
        api: &ApiClient,
        conversation: Uuid,
        group: Uuid,
    ) -> Result<GroupReadiness> {
        let welcomes = api
            .secure()
            .dm_member_welcomes(&MlsWelcomeQuery {
                device_id: Some(self.device.to_string()),
                conversation_id: Some(conversation),
            })
            .await?;
        let group_id = group.to_string();
        for welcome in welcomes.iter().rev().filter(|w| w.mls_group_id == group_id) {
            let bytes = decode(&welcome.welcome_b64)?;
            let joined = self.with_engine(|engine| {
                let (gid, _) = engine.join_welcome(&bytes).map_err(native_error)?;
                if gid != group.as_bytes() {
                    engine.delete_group(&gid).map_err(native_error)?;
                    return Err(ClientError::Protocol("The Welcome is for a different group"));
                }
                let roster = engine
                    .roster(&gid)
                    .map_err(native_error)?
                    .ok_or(ClientError::Protocol("The Welcome has no Kachd roster"))?;
                if roster.conversation_id != hex(conversation.as_bytes())
                    || !roster.members.contains(&hex(self.account.as_bytes()))
                {
                    engine.delete_group(&gid).map_err(native_error)?;
                    return Err(ClientError::Protocol(
                        "The Welcome roster does not match this conversation",
                    ));
                }
                let record = GroupRecord {
                    group_id: group,
                    processed_seq: welcome.log_seq,
                    admission: None,
                };
                self.persist_engine(
                    engine,
                    vec![(GROUPS.to_owned(), conversation.to_string(), serde_json::to_value(record)?)],
                )
            });
            match joined {
                Ok(()) => return Ok(GroupReadiness::Ready(group)),
                Err(error) => tracing::warn!(code = error.code(), "Unusable MLS Welcome"),
            }
        }
        Ok(GroupReadiness::NotMember)
    }

    // ── Text ──────────────────────────────────────────────────────────────

    /// Encrypts and publishes one text message. Only OpenMLS ciphertext leaves
    /// this device. Returns the server's timeline row with local plaintext.
    pub async fn send_text(
        &self,
        api: &ApiClient,
        conversation: &DmConversationSummary,
        text: &str,
        reply_to_id: Option<Uuid>,
    ) -> Result<DmMessageItem> {
        let _network = self.network.lock().await;
        self.check_origin(api)?;
        self.ensure_bound(api).await?;
        if text.trim().is_empty() || text.chars().count() > 4000 {
            return Err(ClientError::Input("Messages must contain 1 to 4000 characters"));
        }
        let group = match self.ensure_group_locked(api, conversation).await? {
            GroupReadiness::Ready(group) => group,
            GroupReadiness::Pending => {
                return Err(ClientError::Input(
                    "Encrypted messaging is waiting for every participant to enroll a device",
                ))
            }
            GroupReadiness::NotMember => {
                return Err(ClientError::Input(
                    "This device has not been added to the encrypted conversation yet",
                ))
            }
        };
        self.sync_locked(api, conversation, group).await?;
        if self.group(conversation.id)?.is_some_and(|record| record.admission.is_some()) {
            return Err(ClientError::Input("Retry the pending device admission before sending"));
        }
        let id = Uuid::new_v4();
        let mut last_error = None;
        for _ in 0..2 {
            let now = Utc::now();
            let payload = TextPayload {
                v: PAYLOAD_VERSION,
                id,
                body: text.to_owned(),
                reply: reply_to_id,
                ts: now.timestamp_millis(),
            };
            let plaintext = Zeroizing::new(serde_json::to_vec(&payload)?);
            let (epoch, ciphertext_b64) = self.with_engine(|engine| {
                let epoch = engine.epoch(group.as_bytes()).map_err(native_error)?;
                let (wire, _) = engine
                    .encrypt(group.as_bytes(), &plaintext, &[])
                    .map_err(native_error)?;
                let ciphertext_b64 = STANDARD.encode(mls_hex::decode(&wire).map_err(native_error)?);
                let cached = CachedText {
                    message_id: Some(id),
                    sender_id: self.account,
                    sender_device_id: self.device.to_string(),
                    content: Some(text.to_owned()),
                    reply_to_id,
                    seq: None,
                    epoch: epoch as i64,
                    sent_at: now,
                };
                // The ratchet advanced: persist before anything leaves the device.
                self.persist_engine(
                    engine,
                    vec![(text_bucket(conversation.id), cipher_key(&ciphertext_b64), serde_json::to_value(&cached)?)],
                )?;
                Ok((epoch, ciphertext_b64))
            })?;
            let published = api
                .secure()
                .publish_dm_text(&MlsGroupEnvelopeRequest {
                    conversation_id: conversation.id,
                    mls_group_id: group.to_string(),
                    epoch: epoch as i64,
                    sender_device_id: self.device.to_string(),
                    kind: "application".into(),
                    payload_b64: ciphertext_b64.clone(),
                    welcome_targets: None,
                    client_nonce: Some(id.to_string()),
                })
                .await;
            match published {
                Ok(response) => {
                    if let Some(mut record) = self.group(conversation.id)? {
                        if response.envelope.seq == record.processed_seq + 1 {
                            record.processed_seq = response.envelope.seq;
                            self.store.put(&self.scope(), GROUPS, &conversation.id.to_string(), &record)?;
                        }
                    }
                    let mut item = response.message.unwrap_or_else(|| DmMessageItem {
                        id,
                        conversation_id: conversation.id,
                        sender_id: self.account,
                        sender_username: String::new(),
                        sender_display_name: String::new(),
                        sender_avatar_url: None,
                        content: String::new(),
                        ciphertext_b64: Some(ciphertext_b64.clone()),
                        encryption_mode: "openmls-v1".into(),
                        epoch: Some(epoch as i64),
                        seq: Some(response.envelope.seq),
                        reply_to_id,
                        edited_at: None,
                        deleted_at: None,
                        attachments: Vec::new(),
                        reactions: Vec::new(),
                        created_at: response.envelope.created_at,
                    });
                    self.reveal(&mut item)?;
                    return Ok(item);
                }
                Err(error @ ClientError::Remote { status: 409, .. }) => {
                    // The group moved to a newer epoch: catch up and re-encrypt.
                    self.store
                        .delete(&self.scope(), &text_bucket(conversation.id), &cipher_key(&ciphertext_b64))?;
                    self.sync_locked(api, conversation, group).await?;
                    last_error = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_error.unwrap_or(ClientError::StateConflict))
    }

    /// Joins pending Welcomes and applies new log entries of one conversation.
    /// Returns the number of new text entries.
    pub async fn sync_conversation(
        &self,
        api: &ApiClient,
        conversation: &DmConversationSummary,
    ) -> Result<Value> {
        let _network = self.network.lock().await;
        self.check_origin(api)?;
        self.ensure_bound(api).await?;
        let readiness = self.ensure_group_locked(api, conversation).await?;
        let received = match readiness {
            GroupReadiness::Ready(group) => self.sync_locked(api, conversation, group).await?,
            _ => 0,
        };
        let state = match readiness {
            GroupReadiness::Ready(_) => "ready",
            GroupReadiness::Pending => "pending",
            GroupReadiness::NotMember => "not_member",
        };
        Ok(json!({"conversationId":conversation.id,"state":state,"received":received}))
    }

    /// Ensures KeyPackages stay available for peers that start new conversations.
    pub async fn maintain(&self, api: &ApiClient) -> Result<()> {
        if !self.is_enrolled() {
            return Ok(());
        }
        let _network = self.network.lock().await;
        self.check_origin(api)?;
        self.ensure_bound(api).await?;
        self.replenish(api).await
    }

    async fn sync_locked(
        &self,
        api: &ApiClient,
        conversation: &DmConversationSummary,
        group: Uuid,
    ) -> Result<usize> {
        let secure = api.secure();
        let mut received = 0;
        loop {
            let mut record = self
                .group(conversation.id)?
                .ok_or(ClientError::Protocol("Missing local MLS group"))?;
            let page = secure
                .receive_dm_log(&MlsLogQuery {
                    conversation_id: conversation.id,
                    after: Some(record.processed_seq),
                    limit: Some(LOG_PAGE),
                })
                .await?;
            if page.entries.is_empty() {
                return Ok(received);
            }
            for envelope in &page.entries {
                if envelope.seq != record.processed_seq + 1 {
                    return Err(ClientError::Protocol("The MLS log has a gap or is out of order"));
                }
                record.processed_seq = envelope.seq;
                if self.apply(conversation.id, group, envelope, &mut record)? {
                    received += 1;
                }
            }
            if !page.has_more {
                return Ok(received);
            }
        }
    }

    /// Applies one ordered log entry; returns `true` for a new text entry.
    fn apply(
        &self,
        conversation: Uuid,
        group: Uuid,
        envelope: &MlsLogEnvelope,
        record: &mut GroupRecord,
    ) -> Result<bool> {
        let own = envelope.sender_device_id == self.device.to_string();
        let foreign_group = envelope.mls_group_id != group.to_string();
        self.with_engine(|engine| {
            let local_epoch = engine.epoch(group.as_bytes()).map_err(native_error)? as i64;
            if record.admission.is_some() && envelope.kind == "commit" {
                self.resolve_admission(engine, record, envelope, local_epoch, own)?;
                return self.persist_engine(engine, vec![record.entry(conversation)?]).map(|()| false);
            }
            let record_entry = record.entry(conversation)?;
            // Own entries were applied when sent; older epochs predate our membership.
            if own || foreign_group || envelope.epoch < local_epoch || envelope.kind == "welcome" {
                return self.persist_engine(engine, vec![record_entry]).map(|()| false);
            }
            let bytes = decode(&envelope.payload_b64)?;
            let (processed, _) = engine.process(group.as_bytes(), &bytes);
            let mut extra = vec![record_entry];
            let mut new_text = false;
            match processed {
                Ok(Processed::App { plaintext, sender, .. }) => {
                    let plaintext = Zeroizing::new(mls_hex::decode(&plaintext).map_err(native_error)?);
                    let cached = self.authenticate(engine, group, envelope, &sender, &plaintext);
                    extra.push((
                        text_bucket(conversation),
                        cipher_key(&envelope.payload_b64),
                        serde_json::to_value(&cached)?,
                    ));
                    new_text = true;
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(code = error.code, seq = envelope.seq, "Undecryptable MLS envelope");
                    if envelope.kind == "application" {
                        let cached = undecryptable(envelope);
                        extra.push((
                            text_bucket(conversation),
                            cipher_key(&envelope.payload_b64),
                            serde_json::to_value(&cached)?,
                        ));
                        new_text = true;
                    }
                }
            }
            self.persist_engine(engine, extra)?;
            Ok(new_text)
        })
    }

    /// Checks that the authenticated MLS sender leaf is the envelope's
    /// user/device and parses the payload. Anything else is kept undecryptable.
    fn authenticate(
        &self,
        engine: &Engine,
        group: Uuid,
        envelope: &MlsLogEnvelope,
        sender: &str,
        plaintext: &[u8],
    ) -> CachedText {
        let expected = hex(format!("kachd/v1/{}/{}", envelope.sender_user_id, envelope.sender_device_id).as_bytes());
        let leaf = sender
            .strip_prefix("member:")
            .and_then(|leaf| leaf.parse::<u32>().ok());
        let authentic = leaf.is_some_and(|leaf| {
            engine
                .members(group.as_bytes())
                .is_ok_and(|members| members.iter().any(|(index, identity)| *index == leaf && *identity == expected))
        });
        let payload = serde_json::from_slice::<TextPayload>(plaintext)
            .ok()
            .filter(|payload| payload.v == PAYLOAD_VERSION);
        match payload {
            Some(payload) if authentic => CachedText {
                message_id: Some(payload.id),
                sender_id: envelope.sender_user_id,
                sender_device_id: envelope.sender_device_id.clone(),
                content: Some(payload.body.clone()),
                reply_to_id: payload.reply,
                seq: Some(envelope.seq),
                epoch: envelope.epoch,
                sent_at: Utc
                    .timestamp_millis_opt(payload.ts)
                    .single()
                    .unwrap_or(envelope.created_at),
            },
            _ => undecryptable(envelope),
        }
    }

    /// Fills a ciphertext timeline row with locally decrypted plaintext. Rows
    /// this device cannot read keep `content: ""` and their `ciphertextB64`.
    pub fn reveal(&self, item: &mut DmMessageItem) -> Result<()> {
        if item.encryption_mode != "openmls-v1" || item.deleted_at.is_some() {
            return Ok(());
        }
        let Some(ciphertext) = item.ciphertext_b64.as_deref() else {
            return Ok(());
        };
        let cached: Option<CachedText> =
            self.store
                .get(&self.scope(), &text_bucket(item.conversation_id), &cipher_key(ciphertext))?;
        if let Some(cached) = cached {
            if cached.sender_id == item.sender_id {
                if let Some(content) = &cached.content {
                    item.content = content.clone();
                    item.ciphertext_b64 = None;
                    item.reply_to_id = cached.reply_to_id.or(item.reply_to_id);
                    return Ok(());
                }
            }
        }
        // Locally processed MLS messages always win over a transferred copy.
        self.reveal_transferred(item)
    }
}

fn undecryptable(envelope: &MlsLogEnvelope) -> CachedText {
    CachedText {
        message_id: None,
        sender_id: envelope.sender_user_id,
        sender_device_id: envelope.sender_device_id.clone(),
        content: None,
        reply_to_id: None,
        seq: Some(envelope.seq),
        epoch: envelope.epoch,
        sent_at: envelope.created_at,
    }
}

fn text_bucket(conversation: Uuid) -> String {
    format!("mls_text:{conversation}")
}

fn cipher_key(ciphertext_b64: &str) -> String {
    hex(&Sha256::digest(ciphertext_b64.trim().as_bytes()))
}

fn roster(conversation: &DmConversationSummary, members: &BTreeSet<Uuid>) -> Result<Vec<u8>> {
    let group = conversation.kind == "group";
    let owner = if group {
        conversation.owner_id.unwrap_or(Uuid::nil())
    } else {
        Uuid::nil()
    };
    KachdRosterV1::try_from(&RosterJson {
        kind: if group { 2 } else { 1 },
        conversation_id: hex(conversation.id.as_bytes()),
        owner: hex(owner.as_bytes()),
        members: members.iter().map(|id| hex(id.as_bytes())).collect(),
        meta_commitment: hex(&[0; 32]),
        version: 1,
    })
    .and_then(|roster| roster.encode())
    .map_err(native_error)
}

/// The MLS signature key a device published in its credential, if it is
/// consistent with the device's user.
fn mls_key(device: &SecureDeviceRecord, user: Uuid) -> Option<Vec<u8>> {
    let bytes = STANDARD.decode(&device.credential_b64).ok()?;
    let credential: DeviceCredential = serde_json::from_slice(&bytes).ok()?;
    (device.status == "active"
        && device.user_id == user
        && credential.identity == format!("kachd/v1/{user}/{}", device.device_id))
    .then(|| STANDARD.decode(&credential.mls_signature_key_b64).ok())
    .flatten()
}

fn decode(value: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(value.trim())
        .map_err(|_| ClientError::Protocol("Invalid base64 from the delivery service"))
}

fn native_error(error: CoreError) -> ClientError {
    ClientError::Native(error.code.to_owned())
}
