//! Membership changes of an existing one-to-one DM (Stage 5): a device of
//! either account is added or removed after the DM was created.
//!
//! - `prepare` builds one MLS commit (Adds for new verified devices, Removes
//!   for retired ones) and journals it as the group's single pending commit.
//! - The commit is ordered by the DS in the conversation's text log. Every
//!   member applies it from there (`receive_commit`, called by the receive
//!   log), including the committer, which merges its own pending commit only
//!   when it reads that exact commit back.
//! - A foreign commit at the epoch of our pending commit clears ours: the log
//!   proves the slot is taken.
//! - `join` lets a newly added device join from the commit's Welcome. It has
//!   no history before its join sequence.
//!
//! Nothing here grants send authority; the text path still checks that the
//! current members equal both accounts' current verified devices.
use crate::{codec, dm_group::{self, Add, Candidate, UserHead}, dm_text::Message, enrollment, ops::Code, ordered_history};
use kachd_secure_core_spike::roster::KachdRosterV1;
use kachd_secure_core_spike::{CommitFacts, Diff, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MEMBERS: &[u8] = b"kachd-native/v1/dm-members/";
const PENDING: &[u8] = b"kachd-native/v1/dm-commit/";
const LATE: &[u8] = b"kachd-native/v1/dm-late/";
const LATE_USE: &[u8] = b"kachd-native/v1/dm-late-use/";
pub(crate) const MEMBERS_PREFIX: &[u8] = MEMBERS;
pub(crate) const LATE_PREFIX: &[u8] = LATE;
const MAX_EPOCHS: usize = 256;
const MAX_ROW: usize = 2 * 1024 * 1024 + 65536;
const MAX_HEADER: usize = 16384;
const MAX_DEVICES: usize = 64;
const MAX_LATE: usize = 4096;
const MAX_SEQUENCE: u64 = 9_007_199_254_740_991;
const MAX_ROSTER_VERSION: u32 = 4096;

fn fail<T>() -> Result<T, Code> { Err(Code::CommandFailed) }
fn bad<T>() -> Result<T, Code> { Err(Code::SnapshotRejected) }
fn key(prefix: &[u8], gid: &[u8]) -> Vec<u8> { let mut k = prefix.to_vec(); k.extend_from_slice(gid); k }

// ------------------------------------------------------------------ wire

/// The header of a membership commit: AAD-bound to the commit. Heads are in
/// the conversation's orientation (creator, peer), so both sides agree.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Header {
    pub v: u8, pub epoch: u64, pub kind: String, pub notify: bool,
    pub creator_head: String, pub peer_head: String,
    pub adds: Vec<Add>, pub removes: Vec<Add>,
    /// Group DMs (then both heads above are empty): every roster user after
    /// the commit with the head the committer used, and the roster version
    /// after it. Absent for a one-to-one DM, whose bytes are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heads: Option<Vec<UserHead>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rv: Option<u32>,
    /// A roster change (group DMs; owner only, design §6.2 R3): users added
    /// (every eligible device of each is in `adds`) and users removed
    /// (every leaf of each is in `removes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl: Option<Acl>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Acl { pub add: Vec<String>, pub remove: Vec<String> }
pub(crate) const HEADER_KIND: &str = "members";
/// `Some` if `header` (b64url) frames a membership commit; never authority.
pub(crate) fn header_of(header: &str) -> Option<Header> {
    let bytes = codec::b64(header, MAX_HEADER).ok()?;
    let h: Header = serde_json::from_slice(&bytes).ok()?;
    (h.kind == HEADER_KIND).then_some(h)
}
fn check_header(raw: &str, h: &Header) -> Result<Vec<u8>, Code> {
    let bytes = codec::b64(raw, MAX_HEADER)?;
    if codec::to_b64(&bytes) != raw || serde_json::to_vec(h).map_err(|_| Code::Internal)? != bytes ||
        h.v != 1 || h.kind != HEADER_KIND || h.notify || h.epoch == 0 || h.epoch >= MAX_SEQUENCE ||
        h.adds.len() + h.removes.len() == 0 || h.adds.len() > 63 || h.removes.len() > 63 {
        return Err(Code::InvalidInput)
    }
    match &h.heads {
        None => {
            if h.rv.is_some() || h.acl.is_some() { return Err(Code::InvalidInput) }
            for head in [&h.creator_head, &h.peer_head] {
                let b = codec::b64(head, 32)?;
                if b.len() != 32 || codec::to_b64(&b) != *head { return Err(Code::InvalidInput) }
            }
        }
        Some(heads) => {
            // The owner is checked against the candidate by every receiver.
            let owner = heads.first().map(|x| x.u.clone()).unwrap_or_default();
            dm_group::check_users(heads, &owner)?;
            if !h.creator_head.is_empty() || !h.peer_head.is_empty() || !h.rv.is_some_and(|v| (1..=MAX_ROSTER_VERSION).contains(&v)) { return Err(Code::InvalidInput) }
            let users: BTreeSet<&str> = heads.iter().map(|x| x.u.as_str()).collect();
            if let Some(acl) = &h.acl {
                for list in [&acl.add, &acl.remove] {
                    let mut previous: Option<&str> = None;
                    for u in list {
                        enrollment::uuid(u)?;
                        if previous.is_some_and(|p| p >= u.as_str()) { return Err(Code::InvalidInput) }
                        previous = Some(u);
                    }
                }
                if acl.add.len() + acl.remove.len() == 0 || acl.add.iter().any(|u| !users.contains(u.as_str()))
                    || acl.remove.iter().any(|u| users.contains(u.as_str())) { return Err(Code::InvalidInput) }
                // Every added user gets a device; nothing remains of a removed one.
                if acl.add.iter().any(|u| !h.adds.iter().any(|a| &a.u == u)) || acl.remove.iter().any(|u| !h.removes.iter().any(|r| &r.u == u)) { return Err(Code::InvalidInput) }
            }
            let removed: BTreeSet<&str> = h.acl.iter().flat_map(|a| a.remove.iter().map(String::as_str)).collect();
            if h.adds.iter().any(|a| !users.contains(a.u.as_str())) || h.removes.iter().any(|r| !users.contains(r.u.as_str()) && !removed.contains(r.u.as_str())) { return Err(Code::InvalidInput) }
        }
    }
    for list in [&h.adds, &h.removes] {
        let mut previous: Option<(&str, &str)> = None;
        for a in list {
            enrollment::uuid(&a.u)?; enrollment::uuid(&a.d)?;
            if previous.is_some_and(|p| p >= (a.u.as_str(), a.d.as_str())) { return Err(Code::InvalidInput) }
            previous = Some((&a.u, &a.d));
        }
    }
    let adds: BTreeSet<_> = h.adds.iter().map(|a| (&a.u, &a.d)).collect();
    if h.removes.iter().any(|r| adds.contains(&(&r.u, &r.d))) { return Err(Code::InvalidInput) }
    Ok(bytes)
}
pub(crate) fn aad(header: &[u8]) -> Vec<u8> {
    let mut aad = b"kachd/dh/v1".to_vec(); aad.extend_from_slice(&Sha256::digest(header)); aad
}
/// Domain-separated from text (`kachd/native/dm-text-wire/v1`).
pub(crate) fn wire_hash(m: &Message) -> String {
    let mut h = Sha256::new();
    h.update(b"kachd/native/dm-members-wire/v1\0");
    h.update(m.epoch.to_be_bytes());
    for s in [&m.conversation_id, &m.group_id, &m.message_id, &m.sender_user_id, &m.sender_device_id, &m.header, &m.wire] {
        h.update((s.len() as u32).to_be_bytes()); h.update(s.as_bytes());
    }
    codec::to_b64(&h.finalize())
}
/// Public framing of a membership commit message. Not authentication.
pub(crate) fn validate_message(m: &Message) -> Result<Header, Code> {
    enrollment::uuid(&m.conversation_id)?;
    if enrollment::uuid(&m.group_id)?[6] >> 4 != 4 { return Err(Code::InvalidInput) }
    crate::dm_message_envelope::message_id(&m.message_id).map_err(|_| Code::InvalidInput)?;
    enrollment::uuid(&m.sender_user_id)?; enrollment::uuid(&m.sender_device_id)?;
    let h = header_of(&m.header).ok_or(Code::InvalidInput)?;
    let bytes = check_header(&m.header, &h)?;
    if h.epoch != m.epoch || m.wire_hash != wire_hash(m) { return Err(Code::InvalidInput) }
    let wire = codec::hex_nonempty(&m.wire, crate::command::MAX_WIRE_BYTES)?;
    let framed = kachd_secure_core_spike::engine::private_message_header(&wire).map_err(|_| Code::InvalidInput)?;
    if framed.group_id != enrollment::uuid(&m.group_id)? || framed.epoch != m.epoch || !framed.is_commit || framed.aad != aad(&bytes) {
        return Err(Code::InvalidInput)
    }
    Ok(h)
}

// ------------------------------------------------------------------ signed rows

fn canonical<T: Serialize>(d: &T) -> Result<[u8; 32], Code> {
    Ok(Sha256::digest(serde_json::to_vec(d).map_err(|_| Code::Internal)?).into())
}
fn sign<T: Serialize>(engine: &Engine, d: &T) -> Result<String, Code> {
    Ok(codec::to_b64(&engine.sign_dm_receive_hash(&canonical(d)?).map_err(|_| Code::CommandFailed)?))
}
fn verify_signature<T: Serialize>(engine: &Engine, d: &T, s: &str) -> Result<(), Code> {
    let public: [u8; 32] = engine.signature_public_key().ok_or(Code::SnapshotRejected)?.try_into().map_err(|_| Code::SnapshotRejected)?;
    let raw = codec::b64(s, 64).map_err(|_| Code::SnapshotRejected)?;
    if raw.len() != 64 || codec::to_b64(&raw) != s { return bad() }
    let mut message = b"kachd/native/dm-receive/v1\0".to_vec(); message.extend_from_slice(&canonical(d)?);
    ed25519_dalek::VerifyingKey::from_bytes(&public).map_err(|_| Code::SnapshotRejected)?
        .verify_strict(&message, &ed25519_dalek::Signature::from_slice(&raw).map_err(|_| Code::SnapshotRejected)?)
        .map_err(|_| Code::SnapshotRejected)
}
fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, Code> {
    if bytes.len() > MAX_ROW { return bad() }
    let r: T = serde_json::from_slice(bytes).map_err(|_| Code::SnapshotRejected)?;
    if serde_json::to_vec(&r).map_err(|_| Code::SnapshotRejected)? != bytes { return bad() }
    Ok(r)
}
fn encode<T: Serialize>(r: &T) -> Result<Vec<u8>, Code> {
    let b = serde_json::to_vec(r).map_err(|_| Code::Internal)?;
    if b.len() > MAX_ROW { return Err(Code::StateTooLarge) }
    Ok(b)
}
fn get(engine: &Engine, k: &[u8]) -> Result<Option<Vec<u8>>, Code> {
    Ok(engine.storage().values.read().map_err(|_| Code::Internal)?.get(k).cloned())
}

/// One epoch of the group as this device applied it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Epoch {
    pub epoch: u64,
    /// Log sequence of the commit that started this epoch (1: creation).
    pub sequence: u64,
    pub creator_head: String, pub peer_head: String,
    pub members: Vec<Add>,
    /// Group DMs (then both heads above are empty): the roster in force,
    /// its version and each user's head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roster: Option<EpochRoster>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct EpochRoster { pub v: u32, pub users: Vec<UserHead> }
impl Epoch {
    /// The users of the conversation in this epoch, with their heads.
    pub fn users(&self, c: &Candidate) -> Vec<(String, String)> {
        match &self.roster {
            Some(r) => r.users.iter().map(|x| (x.u.clone(), x.h.clone())).collect(),
            None => vec![(c.body.creator_user_id.clone(), self.creator_head.clone()), (c.body.peer_user_id.clone(), self.peer_head.clone())],
        }
    }
    pub fn user_ids(&self, c: &Candidate) -> BTreeSet<String> { self.users(c).into_iter().map(|(u, _)| u).collect() }
    /// The `kachd_roster_v1` the engine must hold in this epoch.
    pub fn expected_roster(&self, c: &Candidate) -> Result<Vec<u8>, Code> {
        let r = match &self.roster {
            None => c.body.creation_roster()?,
            Some(r) => dm_group::group_roster(&c.body.conversation_id, &c.body.creator_user_id, r.users.iter().map(|x| x.u.as_str()), r.v)?,
        };
        KachdRosterV1::try_from(&r).map_err(|_| Code::CommandFailed)?.encode().map_err(|_| Code::CommandFailed)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct MembersData { v: u8, kind: String, account: String, device: String, conversation: String, group: String, epochs: Vec<Epoch> }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MembersRow { data: MembersData, signature: String }

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Prepared {
    pub message: Message,
    pub welcome: Option<String>,
    pub group_info: Option<String>,
    pub key_package_refs: Vec<String>,
    pub members_after: Vec<Add>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PendingData { v: u8, kind: String, account: String, device: String, prepared: Prepared }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingRow { data: PendingData, signature: String }

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Package { pub wire: String, pub key_package_ref: String, pub expires_at: u64 }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct JoinInput {
    pub candidate: Candidate,
    pub sequence: u64,
    pub message: Message,
    pub welcome: String,
    pub group_info: String,
    pub key_package: Package,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct LateData { v: u8, kind: String, account: String, device: String, input: JoinInput, epoch: Epoch }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LateRow { data: LateData, signature: String }

pub(crate) fn has_state(rows: &dyn crate::snapshot::RowView) -> bool {
    [MEMBERS, PENDING].iter().any(|p| rows.any_prefix(p))
}
pub(crate) fn has_late(rows: &dyn crate::snapshot::RowView) -> bool {
    [LATE, LATE_USE].iter().any(|p| rows.any_prefix(p))
}
/// The conversation of a late-join row (load planning only).
pub(crate) fn conversation_of(value: &[u8]) -> Option<String> {
    #[derive(Deserialize)] struct B { #[serde(rename = "conversationId")] conversation_id: String }
    #[derive(Deserialize)] struct C { body: B }
    #[derive(Deserialize)] struct I { candidate: C }
    #[derive(Deserialize)] struct D { input: I }
    #[derive(Deserialize)] struct R { data: D }
    serde_json::from_slice::<R>(value).ok().map(|r| r.data.input.candidate.body.conversation_id)
}

fn sorted(members: &BTreeSet<(String, String)>) -> Vec<Add> {
    members.iter().map(|(u, d)| Add { u: u.clone(), d: d.clone() }).collect()
}
fn set(members: &[Add]) -> BTreeSet<(String, String)> { members.iter().map(|a| (a.u.clone(), a.d.clone())).collect() }
fn check_epoch(e: &Epoch, b: &dm_group::Body, account: &str, device: &str) -> Result<(), Code> {
    if e.epoch == 0 || e.epoch >= MAX_SEQUENCE || e.sequence == 0 || e.sequence > MAX_SEQUENCE ||
        e.members.len() < 2 || e.members.len() > MAX_DEVICES || b.is_group() != e.roster.is_some() { return bad() }
    if let Some(r) = &e.roster {
        // A group epoch: the owner never leaves; every device is a roster user's.
        dm_group::check_users(&r.users, &b.creator_user_id).map_err(|_| Code::SnapshotRejected)?;
        if !e.creator_head.is_empty() || !e.peer_head.is_empty() || r.v == 0 || r.v > MAX_ROSTER_VERSION { return bad() }
        let mut previous: Option<(&str, &str)> = None; let mut local = false;
        for a in &e.members {
            if previous.is_some_and(|p| p >= (a.u.as_str(), a.d.as_str())) || enrollment::uuid(&a.d).is_err() || !r.users.iter().any(|x| x.u == a.u) { return bad() }
            local |= a.u == account && a.d == device;
            previous = Some((&a.u, &a.d));
        }
        if !local { return bad() }
        return Ok(())
    }
    for head in [&e.creator_head, &e.peer_head] {
        let x = codec::b64(head, 32).map_err(|_| Code::SnapshotRejected)?;
        if x.len() != 32 || codec::to_b64(&x) != *head { return bad() }
    }
    let mut previous: Option<(&str, &str)> = None; let (mut own, mut peer, mut local) = (false, false, false);
    for a in &e.members {
        if previous.is_some_and(|p| p >= (a.u.as_str(), a.d.as_str())) || enrollment::uuid(&a.d).is_err() { return bad() }
        if a.u == b.creator_user_id { own = true } else if a.u == b.peer_user_id { peer = true } else { return bad() }
        local |= a.u == account && a.d == device;
        previous = Some((&a.u, &a.d));
    }
    if !own || !peer || !local { return bad() }
    Ok(())
}

// ------------------------------------------------------------------ history

/// The group's epochs as this device knows them: creation (epoch 1) or its
/// late join first, then each applied membership commit.
pub(crate) struct History { pub epochs: Vec<Epoch>, pub late: Option<String> }
impl History {
    pub fn latest(&self) -> &Epoch { self.epochs.last().expect("history is never empty") }
    /// The epoch in force for a log entry at `sequence`.
    pub fn at(&self, sequence: u64) -> Option<&Epoch> { self.epochs.iter().rev().find(|e| e.sequence < sequence) }
    /// The receive chain starts after this sequence with this hash.
    pub fn base(&self, candidate: &Candidate) -> (u64, String) {
        match &self.late { Some(h) => (self.epochs[0].sequence, h.clone()), None => (1, candidate.hash.clone()) }
    }
}
fn genesis(c: &Candidate) -> Result<Epoch, Code> {
    let b = &c.body;
    let header: dm_group::Header = serde_json::from_slice(&codec::b64(&b.header, MAX_HEADER)?).map_err(|_| Code::SnapshotRejected)?;
    let mut members: BTreeSet<_> = header.adds.iter().map(|a| (a.u.clone(), a.d.clone())).collect();
    members.insert((b.creator_user_id.clone(), b.creator_device_id.clone()));
    Ok(match &b.roster {
        None => Epoch { epoch: 1, sequence: 1, creator_head: b.own_head.clone(), peer_head: b.peer_head.clone(), members: sorted(&members), roster: None },
        Some(users) => Epoch { epoch: 1, sequence: 1, creator_head: String::new(), peer_head: String::new(), members: sorted(&members),
            roster: Some(EpochRoster { v: 1, users: users.clone() }) },
    })
}
fn load_members(engine: &Engine, account: &str, device: &str, c: &Candidate, gid: &[u8]) -> Result<Option<Vec<Epoch>>, Code> {
    let Some(bytes) = get(engine, &key(MEMBERS, gid))? else { return Ok(None) };
    let r: MembersRow = decode(&bytes)?;
    let d = &r.data; let b = &c.body;
    if d.v != 1 || d.kind != "members" || d.account != account || d.device != device || d.conversation != b.conversation_id ||
        d.group != b.group_id || d.epochs.is_empty() || d.epochs.len() > MAX_EPOCHS { return bad() }
    verify_signature(engine, d, &r.signature)?;
    for (i, e) in d.epochs.iter().enumerate() {
        check_epoch(e, b, account, device)?;
        if i > 0 && (e.epoch != d.epochs[i - 1].epoch + 1 || e.sequence <= d.epochs[i - 1].sequence) { return bad() }
        if i > 0 { if let (Some(a), Some(p)) = (&e.roster, &d.epochs[i - 1].roster) { if a.v != p.v && a.v != p.v + 1 { return bad() } } }
    }
    Ok(Some(r.data.epochs.clone()))
}
fn load_late(engine: &Engine, account: &str, device: &str, gid: &[u8]) -> Result<Option<(LateRow, String)>, Code> {
    let Some(bytes) = get(engine, &key(LATE, gid))? else { return Ok(None) };
    let r: LateRow = decode(&bytes)?;
    let d = &r.data;
    if d.v != 1 || d.kind != "late" || d.account != account || d.device != device ||
        enrollment::uuid(&d.input.candidate.body.group_id).map_err(|_| Code::SnapshotRejected)? != gid { return bad() }
    verify_signature(engine, d, &r.signature)?;
    basic_join(&d.input).map_err(|_| Code::SnapshotRejected)?;
    check_epoch(&d.epoch, &d.input.candidate.body, account, device)?;
    if d.epoch.epoch != d.input.message.epoch + 1 || d.epoch.sequence != d.input.sequence { return bad() }
    let hash = codec::to_b64(&canonical(d)?);
    Ok(Some((r, hash)))
}
pub(crate) fn history(engine: &Engine, account: &str, device: &str, c: &Candidate) -> Result<History, Code> {
    let gid = enrollment::uuid(&c.body.group_id)?;
    let late = load_late(engine, account, device, &gid)?;
    let later = load_members(engine, account, device, c, &gid)?;
    match late {
        Some((row, hash)) => {
            let epochs = later.ok_or(Code::SnapshotRejected)?;
            if epochs[0] != row.data.epoch { return bad() }
            Ok(History { epochs, late: Some(hash) })
        }
        None => {
            let mut epochs = vec![genesis(c)?];
            if let Some(later) = later {
                if later[0].epoch != 2 || later[0].sequence < 2 { return bad() }
                epochs.extend(later);
            }
            Ok(History { epochs, late: None })
        }
    }
}
fn members_row(engine: &Engine, account: &str, device: &str, c: &Candidate, epochs: Vec<Epoch>) -> Result<Vec<u8>, Code> {
    if epochs.len() > MAX_EPOCHS { return Err(Code::StateTooLarge) }
    let data = MembersData { v: 1, kind: "members".into(), account: account.into(), device: device.into(),
        conversation: c.body.conversation_id.clone(), group: c.body.group_id.clone(), epochs };
    encode(&MembersRow { signature: sign(engine, &data)?, data })
}

/// The retained candidate of a group this device joined late.
pub(crate) fn late_candidate(engine: &Engine, account: &str, device: &str, cid: &str, gid: &str) -> Result<Option<Candidate>, Code> {
    let g = enrollment::uuid(gid)?;
    Ok(load_late(engine, account, device, &g)?.map(|(r, _)| r.data.input.candidate).filter(|c| c.body.conversation_id == cid))
}
fn late_rows(engine: &Engine, account: &str, device: &str) -> Result<Vec<LateRow>, Code> {
    let keys = {
        let values = engine.storage().values.read().map_err(|_| Code::Internal)?;
        for (k, v) in values.iter().filter(|(k, _)| k.starts_with(LATE_USE)) {
            if k.len() != LATE_USE.len() + 32 || v.len() != 16 { return bad() }
            if crate::partition::loaded(v) && !values.contains_key(&key(LATE, v)) { return bad() }
        }
        values.keys().filter(|k| k.starts_with(LATE)).cloned().collect::<Vec<_>>()
    };
    if keys.len() > MAX_LATE { return bad() }
    let mut out = Vec::new(); let mut conversations = BTreeSet::new();
    for k in keys {
        if k.len() != LATE.len() + 16 { return bad() }
        let (r, _) = load_late(engine, account, device, &k[LATE.len()..])?.ok_or(Code::SnapshotRejected)?;
        if !conversations.insert(r.data.input.candidate.body.conversation_id.clone()) { return bad() }
        let marker = get(engine, &late_use_key(&r.data.input.key_package.key_package_ref)?)?;
        if marker.as_deref() != Some(&k[LATE.len()..]) { return bad() }
        out.push(r);
    }
    Ok(out)
}
fn late_use_key(reference: &str) -> Result<Vec<u8>, Code> {
    let b = codec::b64(reference, 32)?;
    if b.len() != 32 || codec::to_b64(&b) != reference { return Err(Code::InvalidInput) }
    Ok(key(LATE_USE, &b))
}
pub(crate) fn contains_conversation(engine: &Engine, account: &str, device: &str, cid: &str) -> Result<bool, Code> {
    Ok(late_rows(engine, account, device)?.iter().any(|r| r.data.input.candidate.body.conversation_id == cid))
}

fn load_pending(engine: &Engine, account: &str, device: &str, gid: &[u8]) -> Result<Option<Prepared>, Code> {
    let Some(bytes) = get(engine, &key(PENDING, gid))? else { return Ok(None) };
    let r: PendingRow = decode(&bytes)?;
    let d = &r.data;
    if d.v != 1 || d.kind != "commit" || d.account != account || d.device != device ||
        d.prepared.message.sender_user_id != account || d.prepared.message.sender_device_id != device ||
        enrollment::uuid(&d.prepared.message.group_id).map_err(|_| Code::SnapshotRejected)? != gid { return bad() }
    verify_signature(engine, d, &r.signature)?;
    validate_message(&d.prepared.message).map_err(|_| Code::SnapshotRejected)?;
    Ok(Some(r.data.prepared))
}
/// Applies the membership rows of `diff` to the disposable engine, so a
/// later check in the same command sees the new epoch.
pub(crate) fn apply_native(engine: &Engine, diff: &Diff) -> Result<(), Code> {
    let mut values = engine.storage().values.write().map_err(|_| Code::Internal)?;
    let ours = |k: &[u8]| k.starts_with(MEMBERS) || k.starts_with(PENDING);
    for (k, v) in diff.puts.iter().filter(|(k, _)| ours(k)) { values.insert(k.clone(), v.clone()); }
    for k in diff.deletes.iter().filter(|k| ours(k)) { values.remove(k); }
    Ok(())
}
/// True once `gid` has a membership commit applied or pending here.
pub(crate) fn changed(engine: &Engine, gid: &[u8]) -> Result<bool, Code> {
    let values = engine.storage().values.read().map_err(|_| Code::Internal)?;
    Ok(values.contains_key(&key(MEMBERS, gid)) || values.contains_key(&key(PENDING, gid)))
}
/// True when this device holds a journaled membership commit for `gid`.
pub(crate) fn has_pending(engine: &Engine, gid: &[u8]) -> Result<bool, Code> {
    Ok(engine.storage().values.read().map_err(|_| Code::Internal)?.contains_key(&key(PENDING, gid)))
}

/// Engine state must equal the latest recorded epoch: epoch, members, and a
/// pending MLS commit exactly when a pending row exists.
pub(crate) fn check_engine(engine: &Engine, account: &str, device: &str, c: &Candidate) -> Result<History, Code> {
    let h = history(engine, account, device, c)?;
    let gid = enrollment::uuid(&c.body.group_id)?;
    let pending = load_pending(engine, account, device, &gid)?;
    if engine.epoch(&gid).map_err(|_| Code::SnapshotRejected)? != h.latest().epoch ||
        engine.has_pending_commit(&gid).map_err(|_| Code::SnapshotRejected)? != pending.is_some() { return bad() }
    if let Some(p) = &pending { if p.message.epoch != h.latest().epoch { return bad() } }
    let actual = tree(engine, &gid).map_err(|_| Code::SnapshotRejected)?;
    if actual.keys().cloned().collect::<BTreeSet<_>>() != set(&h.latest().members) { return bad() }
    // The roster in the engine is the one of the latest epoch.
    if engine_roster(engine, &gid).map_err(|_| Code::SnapshotRejected)? != h.latest().expected_roster(c).map_err(|_| Code::SnapshotRejected)? { return bad() }
    Ok(h)
}
/// `(user, device) -> MLS signature key (b64)` of the current tree, local first checked.
fn tree(engine: &Engine, gid: &[u8]) -> Result<BTreeMap<(String, String), (u32, String)>, Code> {
    let own = engine.own_leaf(gid).map_err(|_| Code::CommandFailed)?;
    let mut out = BTreeMap::new(); let mut local = None;
    for (index, identity, key) in engine.member_bindings(gid).map_err(|_| Code::CommandFailed)? {
        let (u, d) = parse_identity(&identity)?;
        if index == own { local = Some((u.clone(), d.clone())) }
        if out.insert((u, d), (index, codec::to_b64(&key))).is_some() { return fail() }
    }
    if local.is_none() { return fail() }
    Ok(out)
}
fn parse_identity(identity: &[u8]) -> Result<(String, String), Code> {
    let s = std::str::from_utf8(identity).map_err(|_| Code::CommandFailed)?;
    let p = s.split('/').collect::<Vec<_>>();
    if p.len() != 4 || p[0] != "kachd" || p[1] != "v1" { return fail() }
    enrollment::uuid(p[2])?; enrollment::uuid(p[3])?;
    Ok((p[2].into(), p[3].into()))
}

// ------------------------------------------------------------------ policy

struct Side { eligible: BTreeMap<String, String>, retired: BTreeSet<String>, head: String }
/// The current verified view of every user named, by user id.
type Views = BTreeMap<String, Side>;
fn side(engine: &Engine, user: &str, account: &str, device: &str) -> Result<Side, Code> {
    let (_, policy, blocked) = ordered_history::effective_policy(engine, user, account, device)?;
    if blocked { return fail() }
    let v = policy.view().map_err(|_| Code::CommandFailed)?;
    let retired = v.cutoffs.keys().filter_map(|k| k.strip_prefix("id/").map(str::to_owned)).collect();
    Ok(Side { eligible: v.eligible.iter().map(|t| (t.id.clone(), t.mls.clone())).collect(), retired, head: v.head })
}
/// The current verified views of `users` (both accounts of a one-to-one
/// DM, or every roster user of a group DM).
fn views(engine: &Engine, account: &str, device: &str, users: &BTreeSet<String>) -> Result<Views, Code> {
    let mut v = BTreeMap::new();
    for u in users { v.insert(u.clone(), side(engine, u, account, device)?); }
    Ok(v)
}
/// This device is still eligible in its own current verified view (not
/// retired, not blocked). Required before it decrypts anything new.
pub(crate) fn local_current(engine: &Engine, account: &str, device: &str) -> Result<(), Code> {
    let (anchor, own, blocked) = ordered_history::own_policy(engine, account, device)?;
    let own = own.view().map_err(|_| Code::CommandFailed)?;
    let local = anchor.local.as_ref().ok_or(Code::CommandFailed)?;
    if blocked || anchor.self_retired || !own.eligible.iter().any(|d| d.id == local.id && d.mls == local.mls && d.auth == local.auth) {
        return fail()
    }
    Ok(())
}
/// `(own head, peer head)` of the current verified views.
pub(crate) fn current_heads(engine: &Engine, account: &str, device: &str, peer: &str) -> Result<(String, String), Code> {
    Ok((side(engine, account, account, device)?.head, side(engine, peer, account, device)?.head))
}
/// Group DMs: the exact current bindings of every user of the latest
/// epoch (the send check), at each user's current head.
pub(crate) fn current_group_bindings(engine: &Engine, account: &str, device: &str, c: &Candidate) -> Result<BTreeMap<(String, String), String>, Code> {
    let h = history(engine, account, device, c)?;
    let heads = h.latest().user_ids(c).iter()
        .map(|u| Ok(UserHead { u: u.clone(), h: side(engine, u, account, device)?.head }))
        .collect::<Result<Vec<_>, Code>>()?;
    crate::recipient_keys::group_bindings(engine, account, device, &heads)
}
/// Every user that was in the conversation in any epoch this device holds.
pub(crate) fn users_ever(c: &Candidate, h: &History) -> BTreeSet<String> {
    h.epochs.iter().flat_map(|e| e.user_ids(c)).collect()
}
/// The users and heads a commit header was made from.
fn header_heads(c: &Candidate, h: &Header) -> Vec<(String, String)> {
    match &h.heads {
        Some(x) => x.iter().map(|x| (x.u.clone(), x.h.clone())).collect(),
        None => vec![(c.body.creator_user_id.clone(), h.creator_head.clone()), (c.body.peer_user_id.clone(), h.peer_head.clone())],
    }
}
/// A receiver's check of a commit (or of the members it joins):
/// - with the committer's heads, the members must equal every view exactly;
/// - otherwise every added device must be eligible or retired, and every
///   removed device retired: no unknown device, no live sibling removed.
/// Devices of a user the roster change removes are not checked (the owner
/// removes them all; nothing of that user remains).
fn acceptable(heads: &[(String, String)], h: &Header, after: &BTreeSet<(String, String)>, keys: &BTreeMap<(String, String), String>, v: &Views) -> Result<(), Code> {
    let exact = heads.iter().all(|(u, hd)| v.get(u).is_some_and(|s| &s.head == hd));
    for (u, d) in after {
        let s = v.get(u).ok_or(Code::CommandFailed)?;
        match s.eligible.get(d) {
            Some(mls) => if keys.get(&(u.clone(), d.clone())).is_some_and(|k| k != mls) { return fail() },
            None => if exact || !s.retired.contains(d) { return fail() },
        }
    }
    let gone: BTreeSet<&str> = h.acl.iter().flat_map(|a| a.remove.iter().map(String::as_str)).collect();
    for r in &h.removes {
        if gone.contains(r.u.as_str()) { continue }
        let s = v.get(&r.u).ok_or(Code::CommandFailed)?;
        if !s.retired.contains(&r.d) && !(exact && !s.eligible.contains_key(&r.d)) { return fail() }
    }
    if exact {
        let mut all = BTreeSet::new();
        for (u, _) in heads { for d in v.get(u).ok_or(Code::CommandFailed)?.eligible.keys() { all.insert((u.clone(), d.clone())); } }
        if &all != after { return fail() }
    }
    Ok(())
}

/// Stage 5b: the creation members of a DM, read from the creation Welcome's
/// tree, checked against this device's current (possibly newer) views:
/// every member is eligible with the same MLS key, or retired; this device
/// is eligible with its own key. Unknown devices fail.
pub(crate) fn creation_acceptable(engine: &Engine, account: &str, device: &str, c: &Candidate, tree: &BTreeMap<(String, String), String>) -> Result<(), Code> {
    local_current(engine, account, device)?;
    let users: BTreeSet<String> = c.body.users().into_iter().map(|(u, _)| u).collect();
    let v = views(engine, account, device, &users)?;
    let local = engine.signature_public_key().map(|k| codec::to_b64(&k)).ok_or(Code::CommandFailed)?;
    if v.get(account).and_then(|s| s.eligible.get(device)) != Some(&local) || tree.get(&(account.into(), device.into())) != Some(&local) { return fail() }
    for ((u, d), key) in tree {
        let s = v.get(u).ok_or(Code::CommandFailed)?;
        match s.eligible.get(d) { Some(mls) => if mls != key { return fail() }, None => if !s.retired.contains(d) { return fail() } }
    }
    Ok(())
}

// ------------------------------------------------------------------ prepare

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct PrepareInput {
    pub conversation_id: String, pub group_id: String, pub commit_id: String,
    pub key_packages: Vec<String>,
    /// Group DMs, owner only: the users to add and to remove.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roster: Option<Acl>,
}
/// Group DMs: the roster of the latest epoch (absent for a one-to-one DM).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RosterObservation { owner: String, users: Vec<String>, version: u32 }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Observation {
    status: &'static str,
    epoch: u64,
    members: Vec<Add>,
    commit: Option<Prepared>,
    #[serde(skip_serializing_if = "Option::is_none")]
    roster: Option<RosterObservation>,
}
fn roster_observation(c: &Candidate, e: &Epoch) -> Option<RosterObservation> {
    e.roster.as_ref().map(|r| RosterObservation { owner: c.body.creator_user_id.clone(), users: r.users.iter().map(|x| x.u.clone()).collect(), version: r.v })
}
fn sorted_users(list: &[String]) -> Result<(), Code> {
    let mut previous: Option<&str> = None;
    for u in list {
        enrollment::uuid(u)?;
        if previous.is_some_and(|p| p >= u.as_str()) { return Err(Code::InvalidInput) }
        previous = Some(u);
    }
    Ok(())
}
pub(crate) fn validate_prepare(p: &PrepareInput) -> Result<(), Code> {
    crate::dm_receive::validate_group(&p.conversation_id, &p.group_id)?;
    crate::dm_message_envelope::message_id(&p.commit_id).map_err(|_| Code::InvalidInput)?;
    if p.key_packages.len() > 63 { return Err(Code::InvalidInput) }
    for k in &p.key_packages { codec::hex_nonempty(k, crate::command::MAX_KEY_PACKAGE_BYTES)?; }
    if let Some(acl) = &p.roster {
        sorted_users(&acl.add)?; sorted_users(&acl.remove)?;
        if acl.add.len() + acl.remove.len() == 0 || acl.add.len() > dm_group::MAX_GROUP_USERS || acl.remove.len() > dm_group::MAX_GROUP_USERS
            || acl.add.iter().any(|u| acl.remove.contains(u)) { return Err(Code::InvalidInput) }
    }
    Ok(())
}
/// Status of one DM's membership against every user's current devices:
/// `current` (nothing to commit), `pending` (our journaled commit), or
/// `stale` (a commit is needed; `members` lists the devices it must reach).
pub(crate) fn read(engine: &Engine, account: &str, device: &str, cid: &str, gid: &str) -> Result<Observation, Code> {
    let c = crate::dm_text::group(engine, account, device, cid, gid)?;
    let h = check_engine(engine, account, device, &c)?;
    let g = enrollment::uuid(gid)?;
    let roster = roster_observation(&c, h.latest());
    if let Some(p) = load_pending(engine, account, device, &g)? {
        return Ok(Observation { status: "pending", epoch: h.latest().epoch, members: h.latest().members.clone(), commit: Some(p), roster })
    }
    let v = views(engine, account, device, &h.latest().user_ids(&c))?;
    let target = target(&v);
    let status = if target == set(&h.latest().members) { "current" } else { "stale" };
    Ok(Observation { status, epoch: h.latest().epoch, members: sorted(&target), commit: None, roster })
}
fn target(v: &Views) -> BTreeSet<(String, String)> {
    let mut t = BTreeSet::new();
    for (u, s) in v { for d in s.eligible.keys() { t.insert((u.clone(), d.clone())); } }
    t
}
pub(crate) fn prepare(engine: &Engine, account: &str, device: &str, p: &PrepareInput) -> Result<(Diff, Observation), Code> {
    let c = crate::dm_text::group(engine, account, device, &p.conversation_id, &p.group_id)?;
    let h = check_engine(engine, account, device, &c)?;
    let gid = enrollment::uuid(&p.group_id)?;
    let latest = h.latest();
    let before_users = latest.user_ids(&c);
    // The users after this commit: unchanged, or (group DMs, owner only,
    // design §6.2 R3) the roster change asked for.
    let (users, rv) = match &p.roster {
        None => (before_users.clone(), latest.roster.as_ref().map(|r| r.v)),
        Some(acl) => {
            let r = latest.roster.as_ref().ok_or(Code::CommandFailed)?;
            if account != c.body.creator_user_id || acl.add.iter().any(|u| before_users.contains(u))
                || acl.remove.iter().any(|u| !before_users.contains(u) || u == &c.body.creator_user_id) { return fail() }
            let mut n = before_users.clone();
            for u in &acl.remove { n.remove(u); }
            for u in &acl.add { n.insert(u.clone()); }
            if !(dm_group::MIN_GROUP_USERS..=dm_group::MAX_GROUP_USERS).contains(&n.len()) { return fail() }
            (n, Some(r.v.checked_add(1).filter(|v| *v <= MAX_ROSTER_VERSION).ok_or(Code::StateTooLarge)?))
        }
    };
    let v = views(engine, account, device, &users)?;
    let roster = roster_observation(&c, latest);
    let mut replaced = Diff::default();
    if let Some(existing) = load_pending(engine, account, device, &gid)? {
        if existing.message.message_id == p.commit_id {
            return Ok((Diff::default(), Observation { status: "pending", epoch: latest.epoch, members: latest.members.clone(), commit: Some(existing), roster }))
        }
        // A new attempt replaces the pending commit only when the devices it
        // would install are no longer the current devices: the DS can then
        // never order it (it accepts only the current devices), so it is
        // safe to drop. The host calls this only after the DS refused the
        // old commit as not stored.
        if set(&existing.members_after) == target(&v) { return fail() }
        replaced = engine.clear_pending(&gid).map_err(|_| Code::CommandFailed)?;
        replaced.deletes.push(key(PENDING, &gid));
    }
    let own = v.get(account).ok_or(Code::CommandFailed)?;
    let tree = tree(engine, &gid)?;
    if !own.eligible.contains_key(device) || tree.get(&(account.into(), device.into())).map(|x| &x.1) != own.eligible.get(device) { return fail() }
    // Every user of a group keeps at least one device.
    if c.body.is_group() && v.values().any(|s| s.eligible.is_empty()) { return fail() }
    let target = target(&v);
    let current: BTreeSet<_> = tree.keys().cloned().collect();
    if target == current {
        if !p.key_packages.is_empty() || p.roster.is_some() { return fail() }
        return Ok((replaced, Observation { status: "current", epoch: latest.epoch, members: sorted(&current), commit: None, roster }))
    }
    for ((u, d), (_, mls)) in &tree {
        if target.contains(&(u.clone(), d.clone())) && v.get(u).and_then(|s| s.eligible.get(d)) != Some(mls) { return fail() }
    }
    let adds: BTreeSet<_> = target.difference(&current).cloned().collect();
    let removes: BTreeSet<_> = current.difference(&target).cloned().collect();
    if p.key_packages.len() != adds.len() { return fail() }
    let mut packages = BTreeMap::new(); let mut refs = BTreeSet::new(); let mut inits = BTreeSet::new();
    for hex in &p.key_packages {
        let bytes = codec::hex_nonempty(hex, crate::command::MAX_KEY_PACKAGE_BYTES)?;
        let kp = engine.key_package_binding(&bytes).map_err(|_| Code::CommandFailed)?;
        let (u, d) = parse_identity(&kp.identity)?;
        if !adds.contains(&(u.clone(), d.clone())) || v.get(&u).and_then(|s| s.eligible.get(&d)) != Some(&codec::to_b64(&kp.signature_key)) ||
            !refs.insert(kp.reference.clone()) || !inits.insert(kp.init_key) || packages.insert((u, d), (bytes, codec::to_b64(&kp.reference))).is_some() { return fail() }
    }
    let header = match &latest.roster {
        None => Header { v: 1, epoch: latest.epoch, kind: HEADER_KIND.into(), notify: false,
            creator_head: v.get(&c.body.creator_user_id).ok_or(Code::CommandFailed)?.head.clone(),
            peer_head: v.get(&c.body.peer_user_id).ok_or(Code::CommandFailed)?.head.clone(),
            adds: sorted(&adds), removes: sorted(&removes), heads: None, rv: None, acl: None },
        Some(_) => Header { v: 1, epoch: latest.epoch, kind: HEADER_KIND.into(), notify: false, creator_head: String::new(), peer_head: String::new(),
            adds: sorted(&adds), removes: sorted(&removes),
            heads: Some(v.iter().map(|(u, s)| UserHead { u: u.clone(), h: s.head.clone() }).collect()), rv, acl: p.roster.clone() },
    };
    let header_bytes = serde_json::to_vec(&header).map_err(|_| Code::Internal)?;
    if header_bytes.len() > MAX_HEADER { return Err(Code::StateTooLarge) }
    let new_roster = match &p.roster {
        Some(_) => Some(Epoch { epoch: 0, sequence: 0, creator_head: String::new(), peer_head: String::new(), members: vec![],
            roster: Some(EpochRoster { v: rv.ok_or(Code::CommandFailed)?, users: header.heads.clone().ok_or(Code::CommandFailed)? }) }.expected_roster(&c)?),
        None => None,
    };
    let leaves = removes.iter().map(|k| tree.get(k).map(|x| x.0).ok_or(Code::CommandFailed)).collect::<Result<Vec<_>, _>>()?;
    let kps = packages.values().map(|(b, _)| b.clone()).collect::<Vec<_>>();
    let (out, commit_diff) = engine.commit(&gid, &kps, &leaves, new_roster.as_deref(), &aad(&header_bytes), true).map_err(|_| Code::CommandFailed)?;
    let mut diff = replaced;
    diff.merge(commit_diff);
    if out.epoch != latest.epoch || out.welcome.is_some() != !adds.is_empty() { return fail() }
    let mut message = Message { conversation_id: p.conversation_id.clone(), group_id: p.group_id.clone(), message_id: p.commit_id.clone(),
        sender_user_id: account.into(), sender_device_id: device.into(), epoch: latest.epoch,
        header: codec::to_b64(&header_bytes), wire: out.commit, wire_hash: String::new() };
    message.wire_hash = wire_hash(&message);
    validate_message(&message)?;
    let prepared = Prepared { message, welcome: out.welcome, group_info: out.group_info,
        key_package_refs: packages.values().map(|(_, r)| r.clone()).collect(), members_after: sorted(&target) };
    let data = PendingData { v: 1, kind: "commit".into(), account: account.into(), device: device.into(), prepared: prepared.clone() };
    let pending_key = key(PENDING, &gid);
    diff.deletes.retain(|k| k != &pending_key);
    diff.puts.push((pending_key, encode(&PendingRow { signature: sign(engine, &data)?, data })?));
    Ok((diff, Observation { status: "pending", epoch: latest.epoch, members: latest.members.clone(), commit: Some(prepared), roster }))
}

// ------------------------------------------------------------------ receive

/// The users after a commit and, for a roster change, the roster the MLS
/// commit must install. Checks the commit's kind against the conversation,
/// the owner rule (R3) and the roster bounds.
fn users_after(c: &Candidate, latest: &Epoch, h: &Header, sender: &str) -> Result<(BTreeSet<String>, Option<Vec<u8>>), Code> {
    let before = latest.user_ids(c);
    if c.body.is_group() != h.heads.is_some() { return fail() }
    let after: BTreeSet<String> = match &h.heads { None => before.clone(), Some(x) => x.iter().map(|x| x.u.clone()).collect() };
    if !after.contains(&c.body.creator_user_id) { return fail() }
    let roster = match &h.acl {
        Some(acl) => {
            // R3: only a device of the owner changes the roster.
            if sender != c.body.creator_user_id { return fail() }
            let mut n = before.clone();
            for u in &acl.remove { if !n.remove(u) { return fail() } }
            for u in &acl.add { if !n.insert(u.clone()) { return fail() } }
            if n != after || h.rv != latest.roster.as_ref().map(|r| r.v + 1) { return fail() }
            let e = Epoch { epoch: 0, sequence: 0, creator_head: String::new(), peer_head: String::new(), members: vec![],
                roster: Some(EpochRoster { v: h.rv.ok_or(Code::CommandFailed)?, users: h.heads.clone().ok_or(Code::CommandFailed)? }) };
            Some(e.expected_roster(c)?)
        }
        None => {
            if after != before || h.rv != latest.roster.as_ref().map(|r| r.v) { return fail() }
            None
        }
    };
    if !(dm_group::MIN_GROUP_USERS..=dm_group::MAX_GROUP_USERS).contains(&after.len()) && c.body.is_group() { return fail() }
    Ok((after, roster))
}
/// Apply the commit ordered at `sequence` (the receive log calls this only
/// at `through + 1`). Returns the engine diff and the new epoch. Refuses
/// without any change when the commit is not acceptable here.
pub(crate) fn receive_commit(engine: &Engine, account: &str, device: &str, c: &Candidate, sequence: u64, m: &Message)
    -> Result<(Diff, Epoch), Code> {
    let h = validate_message(m).map_err(|_| Code::CommandFailed)?;
    let hist = check_engine(engine, account, device, c).map_err(|_| Code::CommandFailed)?;
    let latest = hist.latest();
    if m.conversation_id != c.body.conversation_id || m.group_id != c.body.group_id || h.epoch != latest.epoch { return fail() }
    let (users, expected_roster) = users_after(c, latest, &h, &m.sender_user_id)?;
    let gid = enrollment::uuid(&m.group_id)?;
    let before = set(&latest.members);
    let removes = set(&h.removes); let adds = set(&h.adds);
    if !removes.is_subset(&before) || !adds.is_disjoint(&before) || !before.contains(&(m.sender_user_id.clone(), m.sender_device_id.clone())) { return fail() }
    let after: BTreeSet<_> = before.difference(&removes).chain(adds.iter()).cloned().collect();
    if !after.contains(&(account.into(), device.into())) || after.iter().any(|(u, _)| !users.contains(u)) { return fail() }
    let header_bytes = codec::b64(&m.header, MAX_HEADER)?;
    let wire = codec::hex_nonempty(&m.wire, crate::command::MAX_WIRE_BYTES)?;
    let mut diff = Diff::default();
    if let Some(p) = load_pending(engine, account, device, &gid)? {
        diff.deletes.push(key(PENDING, &gid));
        if p.message == *m {
            // Our own commit, read back from the log: the slot is ours.
            if set(&p.members_after) != after { return fail() }
            diff.merge(engine.merge_pending(&gid).map_err(|_| Code::CommandFailed)?);
            return finish(engine, account, device, c, &gid, &h, sequence, after, diff)
        }
        // Lost race: the log holds another commit at our epoch.
        diff.merge(engine.clear_pending(&gid).map_err(|_| Code::CommandFailed)?);
    } else if m.sender_user_id == account && m.sender_device_id == device {
        return fail()
    }
    let v = views(engine, account, device, &users)?;
    let heads = header_heads(c, &h);
    let expected_committer = format!("kachd/v1/{}/{}", m.sender_user_id, m.sender_device_id).into_bytes();
    let to_identity = |s: &BTreeSet<(String, String)>| s.iter().map(|(u, d)| format!("kachd/v1/{u}/{d}").into_bytes()).collect::<BTreeSet<_>>();
    let (want_adds, want_removes) = (to_identity(&adds), to_identity(&removes));
    let policy = |f: &CommitFacts| -> Result<(), kachd_secure_core_spike::CoreError> {
        let no = || kachd_secure_core_spike::CoreError::code("E_MEMBER_POLICY");
        let mut keys = BTreeMap::new();
        for (identity, k) in &f.adds { keys.insert(parse_identity(identity).map_err(|_| no())?, codec::to_b64(k)); }
        if f.committer != expected_committer || f.self_removed || f.old_epoch != h.epoch || f.new_epoch != h.epoch + 1 ||
            f.adds.iter().map(|(i, _)| i.clone()).collect::<BTreeSet<_>>() != want_adds || f.adds.len() != want_adds.len() ||
            f.removes.iter().cloned().collect::<BTreeSet<_>>() != want_removes || f.removes.len() != want_removes.len() ||
            f.roster_after != expected_roster ||
            acceptable(&heads, &h, &after, &keys, &v).is_err() { return Err(no()) }
        Ok(())
    };
    let (_, commit_diff) = engine.process_member_commit(&gid, &wire, &aad(&header_bytes), policy).map_err(|_| Code::CommandFailed)?;
    diff.merge(commit_diff);
    finish(engine, account, device, c, &gid, &h, sequence, after, diff)
}
fn epoch_after(h: &Header, sequence: u64, after: &BTreeSet<(String, String)>) -> Result<Epoch, Code> {
    Ok(Epoch { epoch: h.epoch + 1, sequence, creator_head: h.creator_head.clone(), peer_head: h.peer_head.clone(), members: sorted(after),
        roster: match &h.heads { Some(x) => Some(EpochRoster { v: h.rv.ok_or(Code::CommandFailed)?, users: x.clone() }), None => None } })
}
fn engine_roster(engine: &Engine, gid: &[u8]) -> Result<Vec<u8>, Code> {
    let r = engine.roster(gid).map_err(|_| Code::CommandFailed)?.ok_or(Code::CommandFailed)?;
    KachdRosterV1::try_from(&r).map_err(|_| Code::CommandFailed)?.encode().map_err(|_| Code::CommandFailed)
}
#[allow(clippy::too_many_arguments)]
fn finish(engine: &Engine, account: &str, device: &str, c: &Candidate, gid: &[u8], h: &Header, sequence: u64,
    after: BTreeSet<(String, String)>, mut diff: Diff) -> Result<(Diff, Epoch), Code> {
    let epoch = epoch_after(h, sequence, &after)?;
    if engine.epoch(gid).map_err(|_| Code::CommandFailed)? != h.epoch + 1 || engine.has_pending_commit(gid).map_err(|_| Code::CommandFailed)? ||
        tree(engine, gid)?.keys().cloned().collect::<BTreeSet<_>>() != after || engine_roster(engine, gid)? != epoch.expected_roster(c)? { return fail() }
    let mut hist = history(engine, account, device, c)?;
    if sequence <= hist.latest().sequence { return fail() }
    hist.epochs.push(epoch.clone());
    let later = if hist.late.is_some() { hist.epochs } else { hist.epochs.split_off(1) };
    diff.puts.push((key(MEMBERS, gid), members_row(engine, account, device, c, later)?));
    Ok((diff, epoch))
}

// ------------------------------------------------------------------ late join

fn basic_join(p: &JoinInput) -> Result<Header, Code> {
    let c = &p.candidate; let b = &c.body;
    for id in [&b.conversation_id, &b.group_id, &b.creator_user_id, &b.creator_device_id] { enrollment::uuid(id)?; }
    dm_group::check_shape(b)?;
    if enrollment::uuid(&b.group_id)?[6] >> 4 != 4 || c.hash != dm_group::hash(b)? { return Err(Code::InvalidInput) }
    if p.message.conversation_id != b.conversation_id || p.message.group_id != b.group_id || p.sequence < 2 || p.sequence > MAX_SEQUENCE { return Err(Code::InvalidInput) }
    let h = validate_message(&p.message)?;
    if b.is_group() != h.heads.is_some() { return Err(Code::InvalidInput) }
    codec::hex_nonempty(&p.welcome, crate::command::MAX_WELCOME_BYTES)?;
    codec::hex_nonempty(&p.group_info, crate::command::MAX_WELCOME_BYTES)?;
    codec::hex_nonempty(&p.key_package.wire, crate::command::MAX_KEY_PACKAGE_BYTES)?;
    late_use_key(&p.key_package.key_package_ref)?;
    if p.key_package.expires_at == 0 || p.key_package.expires_at > MAX_SEQUENCE { return Err(Code::InvalidInput) }
    Ok(h)
}
pub(crate) fn validate_join(p: &JoinInput) -> Result<(), Code> { basic_join(p).map(|_| ()) }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct JoinObservation { status: &'static str, conversation_id: String, group_id: Option<String>, epoch: Option<u64>, sequence: Option<u64> }
/// The group this device joined late in `cid` (`none` if it did not).
pub(crate) fn read_late(engine: &Engine, account: &str, device: &str, cid: &str) -> Result<JoinObservation, Code> {
    let found = late_rows(engine, account, device)?.into_iter().find(|r| r.data.input.candidate.body.conversation_id == cid);
    Ok(match found {
        Some(r) => JoinObservation { status: "joined", conversation_id: cid.into(), group_id: Some(r.data.input.candidate.body.group_id.clone()),
            epoch: Some(r.data.epoch.epoch), sequence: Some(r.data.input.sequence) },
        None => JoinObservation { status: "none", conversation_id: cid.into(), group_id: None, epoch: None, sequence: None },
    })
}
pub(crate) fn join(engine: &Engine, account: &str, device: &str, p: &JoinInput) -> Result<(Diff, JoinObservation), Code> {
    let h = basic_join(p)?;
    let b = &p.candidate.body;
    let done = |epoch: u64| JoinObservation { status: "joined", conversation_id: b.conversation_id.clone(), group_id: Some(b.group_id.clone()), epoch: Some(epoch), sequence: Some(p.sequence) };
    if let Some(existing) = late_rows(engine, account, device)?.into_iter().find(|r| r.data.input.candidate.body.conversation_id == b.conversation_id) {
        if serde_json::to_vec(&existing.data.input).map_err(|_| Code::Internal)? != serde_json::to_vec(p).map_err(|_| Code::Internal)? { return fail() }
        return Ok((Diff::default(), done(existing.data.epoch.epoch)))
    }
    // The users after the commit: both accounts of a one-to-one DM, or the
    // roster the commit installs (a group DM; this account may be one the
    // owner just added).
    let users: BTreeSet<String> = match &h.heads { None => [b.creator_user_id.clone(), b.peer_user_id.clone()].into(), Some(x) => x.iter().map(|x| x.u.clone()).collect() };
    if !users.contains(account) || !users.contains(&b.creator_user_id) { return fail() }
    // R3: a roster change is the owner's.
    if h.acl.is_some() && p.message.sender_user_id != b.creator_user_id { return fail() }
    // A device already in this conversation never joins it a second time.
    if crate::dm_inbound::contains_conversation(engine, account, device, &b.conversation_id)? ||
        !matches!(dm_group::read(engine, account, device, &b.conversation_id)?.status_for_inbound(), "none" | "closed") { return fail() }
    dm_group::reject_existing_conversation(engine, account, device, &b.conversation_id)?;
    let gid = enrollment::uuid(&b.group_id)?;
    if engine.group_ids().map_err(|_| Code::CommandFailed)?.contains(&codec::to_hex(&gid)) || get(engine, &late_use_key(&p.key_package.key_package_ref)?)?.is_some() { return fail() }
    let adds = set(&h.adds);
    if !adds.contains(&(account.into(), device.into())) { return fail() }
    let v = views(engine, account, device, &users)?;
    let own = v.get(account).ok_or(Code::CommandFailed)?;
    let local_key = own.eligible.get(device).ok_or(Code::CommandFailed)?.clone();
    if engine.signature_public_key().map(|k| codec::to_b64(&k)) != Some(local_key.clone()) { return fail() }
    let kp = engine.key_package_binding(&codec::hex_nonempty(&p.key_package.wire, crate::command::MAX_KEY_PACKAGE_BYTES)?).map_err(|_| Code::CommandFailed)?;
    if kp.identity != format!("kachd/v1/{account}/{device}").as_bytes() || codec::to_b64(&kp.signature_key) != local_key ||
        codec::to_b64(&kp.reference) != p.key_package.key_package_ref || kp.expires_at != p.key_package.expires_at { return fail() }
    let probe = epoch_after(&h, p.sequence, &BTreeSet::new())?;
    let roster = probe.expected_roster(&p.candidate)?;
    let committer = format!("kachd/v1/{}/{}", p.message.sender_user_id, p.message.sender_device_id).into_bytes();
    let heads = header_heads(&p.candidate, &h);
    let mut after = BTreeSet::new();
    let check = |members: &BTreeMap<Vec<u8>, Vec<u8>>| -> Result<(), kachd_secure_core_spike::CoreError> {
        let no = || kachd_secure_core_spike::CoreError::code("E_MEMBER_POLICY");
        let mut keys = BTreeMap::new();
        for (identity, k) in members { let t = parse_identity(identity).map_err(|_| no())?; keys.insert(t.clone(), codec::to_b64(k)); after.insert(t); }
        // The committer was a member at the old epoch and is not removed.
        if h.removes.iter().any(|r| format!("kachd/v1/{}/{}", r.u, r.d).into_bytes() == committer) { return Err(no()) }
        if !adds.is_subset(&after) || h.removes.iter().any(|r| after.contains(&(r.u.clone(), r.d.clone()))) || after.iter().any(|(u, _)| !users.contains(u)) { return Err(no()) }
        acceptable(&heads, &h, &after, &keys, &v).map_err(|_| no())
    };
    let (_, mut diff) = engine.join_welcome_at(&codec::hex_nonempty(&p.welcome, crate::command::MAX_WELCOME_BYTES)?,
        &codec::hex_nonempty(&p.group_info, crate::command::MAX_WELCOME_BYTES)?, &gid, &roster, h.epoch + 1, &committer, &kp.reference, check)
        .map_err(|_| Code::CommandFailed)?;
    let epoch = epoch_after(&h, p.sequence, &after)?;
    check_epoch(&epoch, b, account, device).map_err(|_| Code::CommandFailed)?;
    let data = LateData { v: 1, kind: "late".into(), account: account.into(), device: device.into(), input: p.clone(), epoch: epoch.clone() };
    diff.puts.push((key(LATE, &gid), encode(&LateRow { signature: sign(engine, &data)?, data })?));
    diff.puts.push((late_use_key(&p.key_package.key_package_ref)?, gid.to_vec()));
    diff.puts.push((key(MEMBERS, &gid), members_row(engine, account, device, &p.candidate, vec![epoch.clone()])?));
    Ok((diff, done(epoch.epoch)))
}

/// Open-time check of every late-join row and its use marker.
pub(crate) fn validate_state(engine: &Engine, account: &str, device: &str) -> Result<(), Code> {
    for r in late_rows(engine, account, device).map_err(|_| Code::SnapshotRejected)? {
        let c = &r.data.input.candidate;
        check_engine(engine, account, device, c).map_err(|_| Code::SnapshotRejected)?;
    }
    let values = engine.storage().values.read().map_err(|_| Code::Internal)?;
    // A members or pending row is meaningful only beside its DM's own record.
    for k in values.keys().filter(|k| k.starts_with(MEMBERS) || k.starts_with(PENDING)) {
        let gid = &k[if k.starts_with(MEMBERS) { MEMBERS.len() } else { PENDING.len() }..];
        if gid.len() != 16 { return bad() }
        let owned = [dm_group::CANDIDATE_PREFIX, crate::dm_inbound::RECORD_PREFIX, LATE].iter().any(|p| values.contains_key(&key(p, gid)));
        if !owned { return bad() }
    }
    Ok(())
}
