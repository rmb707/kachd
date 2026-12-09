//! Policy-owned initial-epoch outgoing text. No transport acceptance or sending
//! authority is returned: callers must separately order/publish exact bytes.
use crate::{
    codec, dm_group, dm_inbound, dm_message_envelope as envelope, enrollment, ops::Code,
    recipient_keys,
};
use kachd_secure_core_spike::{Diff, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};
const PREFIX: &[u8] = b"kachd-native/v1/dm-text/";
const MAX_ROWS: usize = 1024;
const MAX_ROW: usize = 196608;
const MAX_WIRE: usize = 80 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Input {
    conversation_id: String,
    group_id: String,
    #[serde(deserialize_with = "text_object")]
    text: envelope::Inner,
}
fn text_object<'de, D>(deserializer: D) -> Result<envelope::Inner, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
    if !raw.get().trim_start().starts_with('{') {
        return Err(serde::de::Error::custom("object required"));
    }
    serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)
}
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Message {
    pub(crate) conversation_id: String,
    pub(crate) group_id: String,
    pub(crate) message_id: String,
    pub(crate) sender_user_id: String,
    pub(crate) sender_device_id: String,
    pub(crate) epoch: u64,
    pub(crate) header: String,
    pub(crate) wire: String,
    pub(crate) wire_hash: String,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Record {
    v: u8,
    account_id: String,
    device_id: String,
    input: Input,
    message: Message,
    franking_key: String,
    signature: String,
}
impl Drop for Record {
    fn drop(&mut self) {
        self.franking_key.zeroize();
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Unsigned<'a> {
    v: u8,
    account_id: &'a str,
    device_id: &'a str,
    input: &'a Input,
    message: &'a Message,
    franking_key: &'a str,
}
#[derive(Serialize)]
pub(crate) struct Observation {
    status: &'static str,
    message: Option<Message>,
}
fn observation(row: Option<&Record>) -> Observation {
    Observation {
        status: if row.is_some() { "prepared" } else { "none" },
        message: row.map(|r| r.message.clone()),
    }
}
fn key(id: &str) -> Result<Vec<u8>, Code> {
    let mut k = PREFIX.to_vec();
    k.extend_from_slice(&envelope::message_id(id).map_err(|_| Code::InvalidInput)?);
    Ok(k)
}
pub(crate) fn has_state(rows: &dyn crate::snapshot::RowView) -> bool {
    rows.any_prefix(PREFIX)
}
pub(crate) const ROW_PREFIX: &[u8] = PREFIX;
/// The row key of a retained outgoing text, if `id` is a valid message id.
pub(crate) fn row_key(id: &str) -> Option<Vec<u8>> {
    key(id).ok()
}
/// The conversation of a retained outgoing text row (load planning only;
/// the row is fully verified wherever a command uses it).
pub(crate) fn conversation_of(value: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct I {
        #[serde(rename = "conversationId")]
        conversation_id: String,
    }
    #[derive(Deserialize)]
    struct R {
        input: I,
    }
    serde_json::from_slice::<R>(value).ok().map(|r| r.input.conversation_id)
}
impl Input {
    /// `(conversation, group, message id, reply id)`.
    pub(crate) fn scope(&self) -> (&str, &str, &str, Option<&str>) {
        (&self.conversation_id, &self.group_id, self.text.id(), self.text.reply())
    }
}
pub(crate) fn validate_input(input: &Input) -> Result<(), Code> {
    let group = enrollment::uuid(&input.group_id)?;
    enrollment::uuid(&input.conversation_id)?;
    if group[6] >> 4 != 4 {
        return Err(Code::InvalidInput);
    }
    input
        .text
        .canonical_json()
        .map_err(|_| Code::InvalidInput)?;
    Ok(())
}
pub(crate) fn group(
    engine: &Engine,
    account: &str,
    device: &str,
    cid: &str,
    gid: &str,
) -> Result<dm_group::Candidate, Code> {
    let a = dm_group::admitted_candidate(engine, account, device, cid, gid)?;
    let b = dm_inbound::joined_candidate(engine, account, device, cid, gid)?;
    let c = crate::dm_members::late_candidate(engine, account, device, cid, gid)?;
    match (a, b, c) {
        (Some(c), None, None) | (None, Some(c), None) | (None, None, Some(c)) => Ok(c),
        _ => Err(Code::CommandFailed),
    }
}
pub(crate) fn current_group(
    engine: &Engine,
    account: &str,
    device: &str,
    cid: &str,
    gid: &str,
) -> Result<dm_group::Candidate, Code> {
    let candidate = group(engine, account, device, cid, gid)?;
    let b = &candidate.body;
    if b.is_group() {
        return current_group_dm(engine, account, device, candidate, gid);
    }
    let peer = if account == b.creator_user_id {
        &b.peer_user_id
    } else if account == b.peer_user_id {
        &b.creator_user_id
    } else {
        return Err(Code::CommandFailed);
    };
    // Stage 5: the latest applied epoch (not the creation epoch) must hold
    // exactly both accounts' current verified devices, with no pending commit.
    crate::dm_members::check_engine(engine, account, device, &candidate)
        .map_err(|_| Code::CommandFailed)?;
    let (own_head, peer_head) = crate::dm_members::current_heads(engine, account, device, peer)?;
    let expected =
        recipient_keys::current_bindings(engine, account, device, peer, &own_head, &peer_head)?;
    let gid = enrollment::uuid(gid)?;
    if engine
        .has_pending_commit(&gid)
        .map_err(|_| Code::CommandFailed)?
    {
        return Err(Code::CommandFailed);
    }
    let own_leaf = engine.own_leaf(&gid).map_err(|_| Code::CommandFailed)?;
    let mut local = false;
    let mut actual = BTreeMap::new();
    let mut unique = BTreeSet::new();
    for (index, identity, signature) in engine
        .member_bindings(&gid)
        .map_err(|_| Code::CommandFailed)?
    {
        let identity = std::str::from_utf8(&identity).map_err(|_| Code::CommandFailed)?;
        let parts = identity.split('/').collect::<Vec<_>>();
        let signature = codec::to_b64(&signature);
        if parts.len() == 4 && index == own_leaf {
            local = parts[2] == account && parts[3] == device;
        }
        if parts.len() != 4
            || parts[0] != "kachd"
            || parts[1] != "v1"
            || !unique.insert(signature.clone())
            || actual
                .insert((parts[2].into(), parts[3].into()), signature)
                .is_some()
        {
            return Err(Code::CommandFailed);
        }
    }
    if !local || actual != expected {
        return Err(Code::CommandFailed);
    }
    Ok(candidate)
}
/// Group DMs: the latest applied epoch holds exactly every roster user's
/// current verified devices, with no pending commit (the send check).
fn current_group_dm(
    engine: &Engine,
    account: &str,
    device: &str,
    candidate: dm_group::Candidate,
    gid: &str,
) -> Result<dm_group::Candidate, Code> {
    crate::dm_members::check_engine(engine, account, device, &candidate)
        .map_err(|_| Code::CommandFailed)?;
    let expected = crate::dm_members::current_group_bindings(engine, account, device, &candidate)?;
    let gid = enrollment::uuid(gid)?;
    if engine.has_pending_commit(&gid).map_err(|_| Code::CommandFailed)? {
        return Err(Code::CommandFailed);
    }
    let own_leaf = engine.own_leaf(&gid).map_err(|_| Code::CommandFailed)?;
    let mut actual = BTreeMap::new();
    let mut local = false;
    for (index, identity, signature) in engine.member_bindings(&gid).map_err(|_| Code::CommandFailed)? {
        let identity = std::str::from_utf8(&identity).map_err(|_| Code::CommandFailed)?;
        let parts = identity.split('/').collect::<Vec<_>>();
        if parts.len() != 4 || parts[0] != "kachd" || parts[1] != "v1" {
            return Err(Code::CommandFailed);
        }
        if index == own_leaf {
            local = parts[2] == account && parts[3] == device;
        }
        if actual.insert((parts[2].to_owned(), parts[3].to_owned()), codec::to_b64(&signature)).is_some() {
            return Err(Code::CommandFailed);
        }
    }
    if !local || actual != expected {
        return Err(Code::CommandFailed);
    }
    Ok(candidate)
}
fn fresh(engine: &Engine, account: &str, device: &str, input: &Input) -> Result<(), Code> {
    let candidate = current_group(
        engine,
        account,
        device,
        &input.conversation_id,
        &input.group_id,
    )?;
    let users = crate::dm_members::history(engine, account, device, &candidate)?
        .latest()
        .user_ids(&candidate);
    if input.text.mentions().iter().any(|u| !users.contains(u)) {
        return Err(Code::CommandFailed);
    }
    Ok(())
}
pub(crate) fn wire_hash(message: &Message) -> String {
    let mut h = Sha256::new();
    h.update(b"kachd/native/dm-text-wire/v1\0");
    h.update(message.epoch.to_be_bytes());
    for s in [
        &message.conversation_id,
        &message.group_id,
        &message.message_id,
        &message.sender_user_id,
        &message.sender_device_id,
        &message.header,
        &message.wire,
    ] {
        h.update((s.len() as u32).to_be_bytes());
        h.update(s.as_bytes());
    }
    codec::to_b64(&h.finalize())
}
fn digest(row: &Record) -> Result<[u8; 32], Code> {
    let bytes = Zeroizing::new(
        serde_json::to_vec(&Unsigned {
            v: row.v,
            account_id: &row.account_id,
            device_id: &row.device_id,
            input: &row.input,
            message: &row.message,
            franking_key: &row.franking_key,
        })
        .map_err(|_| Code::Internal)?,
    );
    Ok(Sha256::digest(bytes.as_slice()).into())
}
fn verify(engine: &Engine, row: &Record, account: &str, device: &str) -> Result<(), Code> {
    validate_input(&row.input)?;
    let m = &row.message;
    if row.v != 1
        || row.account_id != account
        || row.device_id != device
        || m.sender_user_id != account
        || m.sender_device_id != device
        || m.conversation_id != row.input.conversation_id
        || m.group_id != row.input.group_id
        || m.message_id != row.input.text.id()
        || m.wire_hash != wire_hash(m)
    {
        return Err(Code::CommandFailed);
    }
    let candidate = group(engine, account, device, &m.conversation_id, &m.group_id)?;
    let history = crate::dm_members::history(engine, account, device, &candidate)?;
    if m.epoch < history.epochs[0].epoch || m.epoch > history.latest().epoch {
        return Err(Code::CommandFailed);
    }
    let raw_key = Zeroizing::new(codec::b64(&row.franking_key, 32)?);
    if raw_key.len() != 32 || codec::to_b64(&raw_key) != row.franking_key {
        return Err(Code::CommandFailed);
    }
    let fk = Zeroizing::new(
        raw_key
            .as_slice()
            .try_into()
            .map_err(|_| Code::CommandFailed)?,
    );
    let gid = enrollment::uuid(&m.group_id)?;
    let expected = envelope::prepare_with_key(&gid, account, m.epoch, &row.input.text, fk)
        .map_err(|_| Code::CommandFailed)?;
    if codec::to_b64(&expected.header) != m.header {
        return Err(Code::CommandFailed);
    }
    let wire = codec::hex_nonempty(&m.wire, MAX_WIRE)?;
    let header = kachd_secure_core_spike::engine::private_message_header(&wire)
        .map_err(|_| Code::CommandFailed)?;
    if header.group_id != gid
        || header.epoch != m.epoch
        || !header.is_application
        || header.aad != expected.aad
    {
        return Err(Code::CommandFailed);
    }
    let public: [u8; 32] = engine
        .signature_public_key()
        .ok_or(Code::CommandFailed)?
        .try_into()
        .map_err(|_| Code::CommandFailed)?;
    let signature = codec::b64(&row.signature, 64)?;
    if signature.len() != 64 || codec::to_b64(&signature) != row.signature {
        return Err(Code::CommandFailed);
    }
    let mut message = b"kachd/native/dm-outgoing-text/v1\0".to_vec();
    message.extend_from_slice(&digest(row)?);
    ed25519_dalek::VerifyingKey::from_bytes(&public)
        .map_err(|_| Code::CommandFailed)?
        .verify_strict(
            &message,
            &ed25519_dalek::Signature::from_slice(&signature).map_err(|_| Code::CommandFailed)?,
        )
        .map_err(|_| Code::CommandFailed)
}
fn decode(
    engine: &Engine,
    k: &[u8],
    bytes: Zeroizing<Vec<u8>>,
    account: &str,
    device: &str,
) -> Result<Record, Code> {
    if k.len() != PREFIX.len() + 16 || bytes.len() > MAX_ROW {
        return Err(Code::SnapshotRejected);
    }
    let row: Record = serde_json::from_slice(&bytes).map_err(|_| Code::SnapshotRejected)?;
    let canonical = Zeroizing::new(serde_json::to_vec(&row).map_err(|_| Code::SnapshotRejected)?);
    if canonical.as_slice() != bytes.as_slice() {
        return Err(Code::SnapshotRejected);
    }
    if key(row.input.text.id()).map_err(|_| Code::SnapshotRejected)? != k {
        return Err(Code::SnapshotRejected);
    }
    verify(engine, &row, account, device).map_err(|_| Code::SnapshotRejected)?;
    Ok(row)
}
fn rows(engine: &Engine, account: &str, device: &str) -> Result<Vec<Record>, Code> {
    let encoded = engine
        .storage()
        .values
        .read()
        .map_err(|_| Code::Internal)?
        .iter()
        .filter(|(k, _)| k.starts_with(PREFIX))
        .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone())))
        .collect::<Vec<_>>();
    if encoded.len() > MAX_ROWS {
        return Err(Code::SnapshotRejected);
    }
    encoded
        .into_iter()
        .map(|(k, v)| decode(engine, &k, v, account, device))
        .collect()
}
fn retained(
    engine: &Engine,
    account: &str,
    device: &str,
    id: &str,
) -> Result<Option<Record>, Code> {
    let k = key(id)?;
    let bytes = engine
        .storage()
        .values
        .read()
        .map_err(|_| Code::Internal)?
        .get(&k)
        .map(|v| Zeroizing::new(v.clone()));
    bytes
        .map(|v| decode(engine, &k, v, account, device))
        .transpose()
}
pub(crate) fn validate_state(engine: &Engine, account: &str, device: &str) -> Result<(), Code> {
    rows(engine, account, device).map(|_| ())
}
pub(crate) fn read(
    engine: &Engine,
    account: &str,
    device: &str,
    id: &str,
) -> Result<Observation, Code> {
    let row = retained(engine, account, device, id)?;
    Ok(observation(row.as_ref()))
}
pub(crate) fn prepare(
    engine: &Engine,
    account: &str,
    device: &str,
    input: &Input,
) -> Result<(Diff, Observation), Code> {
    validate_input(input)?;
    let mut replaced = false;
    if let Some(row) = retained(engine, account, device, input.text.id())? {
        let a = Zeroizing::new(serde_json::to_vec(&row.input).map_err(|_| Code::Internal)?);
        let b = Zeroizing::new(serde_json::to_vec(input).map_err(|_| Code::Internal)?);
        if a.as_slice() != b.as_slice() {
            return Err(Code::CommandFailed);
        }
        // Stage 5: a text prepared before a membership commit this device has
        // since applied can never be ordered (the DS orders texts only at the
        // current epoch). If no own echo of it is in the log, it was not
        // stored before the commit, so it is prepared again at the current
        // epoch under the same id. Otherwise the retained copy stands.
        let candidate = group(engine, account, device, &input.conversation_id, &input.group_id)?;
        let latest = crate::dm_members::history(engine, account, device, &candidate)?.latest().epoch;
        if row.message.epoch >= latest
            || crate::dm_receive::has_entry(engine, account, device, &input.conversation_id, input.text.id())?
        {
            return Ok((Diff::default(), observation(Some(&row))));
        }
        replaced = true;
    }
    // A message id seen in the log is never prepared again (Stage 6: a
    // deleted own text has no retained row left, but its entry remains).
    if !replaced && crate::dm_receive::has_entry(engine, account, device, &input.conversation_id, input.text.id())? {
        return Err(Code::CommandFailed);
    }
    if !replaced && engine
        .storage()
        .values
        .read()
        .map_err(|_| Code::Internal)?
        .keys()
        .filter(|k| k.starts_with(PREFIX))
        .count()
        >= MAX_ROWS
    {
        return Err(Code::StateTooLarge);
    }
    fresh(engine, account, device, input)?;
    // Stage 6: an edit, delete or reaction refers to a live text already
    // ordered in this conversation; only its author edits or deletes it.
    if let Some(target) = input.text.target() {
        let t = crate::dm_receive::target_text(engine, account, device, &input.conversation_id, target)?
            .ok_or(Code::CommandFailed)?;
        let author = t.sender_user_id == account;
        let allowed = match &input.text {
            envelope::Inner::Edit(e) => author && e.ts >= t.ts && e.ts - t.ts <= envelope::EDIT_WINDOW_MS,
            envelope::Inner::Delete(_) => author,
            _ => true,
        };
        if !allowed {
            return Err(Code::CommandFailed);
        }
    }
    if let Some(reply) = input.text.reply() {
        if retained(engine, account, device, reply)?
            .is_none_or(|r| r.input.conversation_id != input.conversation_id)
            && !crate::dm_receive::known_reply(
                engine,
                account,
                device,
                &input.conversation_id,
                reply,
            )?
        {
            return Err(Code::CommandFailed);
        }
    }
    let gid = enrollment::uuid(&input.group_id)?;
    let epoch = engine.epoch(&gid).map_err(|_| Code::CommandFailed)?;
    let prepared =
        envelope::prepare(&gid, account, epoch, &input.text).map_err(|_| Code::CommandFailed)?;
    let (wire, mut diff) = engine
        .encrypt(&gid, &prepared.plaintext, &prepared.aad)
        .map_err(|_| Code::CommandFailed)?;
    let mut message = Message {
        conversation_id: input.conversation_id.clone(),
        group_id: input.group_id.clone(),
        message_id: input.text.id().to_owned(),
        sender_user_id: account.into(),
        sender_device_id: device.into(),
        epoch,
        header: codec::to_b64(&prepared.header),
        wire,
        wire_hash: String::new(),
    };
    message.wire_hash = wire_hash(&message);
    let mut row = Record {
        v: 1,
        account_id: account.into(),
        device_id: device.into(),
        input: input.clone(),
        message,
        franking_key: codec::to_b64(&prepared.plaintext[1..33]),
        signature: String::new(),
    };
    row.signature = codec::to_b64(
        &engine
            .sign_dm_text_hash(&digest(&row)?)
            .map_err(|_| Code::CommandFailed)?,
    );
    verify(engine, &row, account, device)?;
    let bytes = Zeroizing::new(serde_json::to_vec(&row).map_err(|_| Code::Internal)?);
    if bytes.len() > MAX_ROW {
        return Err(Code::StateTooLarge);
    }
    diff.puts.push((key(input.text.id())?, bytes.to_vec()));
    Ok((diff, observation(Some(&row))))
}

/// Only exact witnessed native-owned echoes may supply our own plaintext.
pub(crate) fn echo(
    engine: &Engine,
    account: &str,
    device: &str,
    message: &Message,
) -> Result<Option<envelope::Inner>, Code> {
    match retained(engine, account, device, &message.message_id)? {
        Some(row) if row.message == *message => Ok(Some(row.input.text.clone())),
        _ => Ok(None),
    }
}
