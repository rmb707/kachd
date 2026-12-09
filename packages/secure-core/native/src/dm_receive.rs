//! Protected receive log (texts and, since Stage 5, membership commits). Ratchet writes, rejected evidence, plaintext
//! archive and ordered cursor are committed together; no host-authored verdicts.
use crate::{
    codec, dm_group, dm_message_envelope as envelope,
    dm_text::{self, Message},
    enrollment,
    ops::Code,
};
use kachd_secure_core_spike::{Diff, Engine, Processed};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};
const ENTRY: &[u8] = b"kachd-native/v1/dm-received/";
const CURSOR: &[u8] = b"kachd-native/v1/dm-receive-cursor/";
const MAX_RECORDS: usize = 1024;
const MAX_ROW: usize = 262144;
const MAX_SEQUENCE: u64 = 9_007_199_254_740_991;
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Input {
    pub sequence: u64,
    #[serde(deserialize_with = "message_object")]
    pub message: Message,
}
fn message_object<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Message, D::Error> {
    let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
    if !raw.get().trim_start().starts_with('{') {
        return Err(serde::de::Error::custom("object required"));
    }
    serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct GroupInput {
    pub conversation_id: String,
    pub group_id: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReadInput {
    pub conversation_id: String,
    pub group_id: String,
    pub sequence: u64,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Received,
    Own,
    Rejected,
    /// A membership commit applied at this sequence (Stage 5).
    Commit,
    /// Stage 6: the DS dropped this entry's ciphertext (its author deleted
    /// it) before this device read it. Nothing was decrypted.
    Purged,
    /// Stage 6: the author deleted this text (or this edit's text). Its
    /// content is gone from this device; the entry keeps its place in the
    /// chain through `original`.
    Deleted,
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Reason {
    WireHashMismatch,
    InvalidEnvelope,
    InvalidCiphertext,
    SenderMismatch,
    OwnMessageUnavailable,
    DuplicateMessageId,
    /// Stage 6: an edit or delete by someone other than the text's author.
    NotAuthor,
    /// Stage 6: the referenced text is not a live text earlier in this log.
    TargetUnavailable,
    /// Stage 6: an edit more than 15 minutes after its text.
    EditExpired,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EntryData {
    v: u8,
    kind: String,
    account: String,
    device: String,
    sequence: u64,
    previous: String,
    message: Message,
    status: Status,
    reason: Option<Reason>,
    plaintext: Option<String>,
    ratchet_changed: bool,
    /// Stage 6, deleted entries only: the chain hash of the entry before
    /// its content was removed, so later entries still link to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original: Option<String>,
    /// Stage 6, deleted entries only: the sequence of the delete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    redacted_by: Option<u64>,
}
impl Drop for EntryData {
    fn drop(&mut self) {
        if let Some(p) = &mut self.plaintext {
            p.zeroize();
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    data: EntryData,
    signature: String,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CursorData {
    v: u8,
    kind: String,
    account: String,
    device: String,
    conversation: String,
    group: String,
    through: u64,
    last: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    data: CursorData,
    signature: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EntryObservation {
    sequence: u64,
    message_id: String,
    sender_user_id: Option<String>,
    sender_device_id: Option<String>,
    wire_hash: String,
    status: &'static str,
    reason: Option<Reason>,
    ratchet_changed: bool,
    text: Option<envelope::Inner>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Observation {
    conversation_id: String,
    group_id: String,
    peer_user_id: String,
    through: u64,
    replayed: bool,
    entry: Option<EntryObservation>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CursorObservation {
    conversation_id: String,
    group_id: String,
    peer_user_id: String,
    through: u64,
}
fn fail<T>() -> Result<T, Code> {
    Err(Code::CommandFailed)
}
/// The hash that links an entry into the conversation's chain: its own
/// canonical hash, or for a deleted entry the hash it had before deletion.
fn chain(d: &EntryData) -> Result<String, Code> {
    match &d.original {
        Some(h) => Ok(h.clone()),
        None => Ok(codec::to_b64(&canonical_hash(d)?)),
    }
}
fn canonical_hash<T: Serialize>(data: &T) -> Result<[u8; 32], Code> {
    let bytes = Zeroizing::new(serde_json::to_vec(data).map_err(|_| Code::Internal)?);
    Ok(Sha256::digest(bytes.as_slice()).into())
}
fn sign<T: Serialize>(engine: &Engine, data: &T) -> Result<String, Code> {
    Ok(codec::to_b64(
        &engine
            .sign_dm_receive_hash(&canonical_hash(data)?)
            .map_err(|_| Code::CommandFailed)?,
    ))
}
fn signature<T: Serialize>(engine: &Engine, data: &T, s: &str) -> Result<(), Code> {
    let public: [u8; 32] = engine
        .signature_public_key()
        .ok_or(Code::CommandFailed)?
        .try_into()
        .map_err(|_| Code::CommandFailed)?;
    let raw = codec::b64(s, 64)?;
    if raw.len() != 64 || codec::to_b64(&raw) != s {
        return fail();
    }
    let mut message = b"kachd/native/dm-receive/v1\0".to_vec();
    message.extend_from_slice(&canonical_hash(data)?);
    ed25519_dalek::VerifyingKey::from_bytes(&public)
        .map_err(|_| Code::CommandFailed)?
        .verify_strict(
            &message,
            &ed25519_dalek::Signature::from_slice(&raw).map_err(|_| Code::CommandFailed)?,
        )
        .map_err(|_| Code::CommandFailed)
}
pub(crate) fn validate_group(cid: &str, gid: &str) -> Result<(), Code> {
    enrollment::uuid(cid)?;
    if enrollment::uuid(gid)?[6] >> 4 != 4 {
        return Err(Code::InvalidInput);
    }
    Ok(())
}
fn sequence(n: u64) -> Result<(), Code> {
    if !(2..=MAX_SEQUENCE).contains(&n) {
        return Err(Code::InvalidInput);
    }
    Ok(())
}
fn hash_field(s: &str) -> Result<(), Code> {
    let bytes = codec::b64(s, 32)?;
    if bytes.len() != 32 || codec::to_b64(&bytes) != s {
        return Err(Code::InvalidInput);
    }
    Ok(())
}
fn validate_message(m: &Message) -> Result<(), Code> {
    if crate::dm_members::header_of(&m.header).is_some() {
        return crate::dm_members::validate_message(m).map(|_| ());
    }
    validate_group(&m.conversation_id, &m.group_id)?;
    envelope::message_id(&m.message_id).map_err(|_| Code::InvalidInput)?;
    enrollment::uuid(&m.sender_user_id)?;
    enrollment::uuid(&m.sender_device_id)?;
    if m.epoch == 0 || m.epoch > MAX_SEQUENCE {
        return Err(Code::InvalidInput);
    }
    hash_field(&m.wire_hash)?;
    let header = codec::b64(&m.header, 512)?;
    if header.is_empty() || codec::to_b64(&header) != m.header {
        return Err(Code::InvalidInput);
    }
    // Stage 6: an empty wire is an entry whose ciphertext the DS purged.
    if !m.wire.is_empty() {
        codec::hex_nonempty(&m.wire, 81920)?;
    }
    Ok(())
}
pub(crate) fn validate_input(p: &Input) -> Result<(), Code> {
    sequence(p.sequence)?;
    validate_message(&p.message)
}
pub(crate) fn validate_read(p: &ReadInput) -> Result<(), Code> {
    validate_group(&p.conversation_id, &p.group_id)?;
    sequence(p.sequence)
}
fn row_key(prefix: &[u8], cid: &str) -> Result<Vec<u8>, Code> {
    let mut k = prefix.to_vec();
    k.extend_from_slice(&enrollment::uuid(cid)?);
    Ok(k)
}
fn entry_key(cid: &str, n: u64) -> Result<Vec<u8>, Code> {
    let mut k = row_key(ENTRY, cid)?;
    k.extend_from_slice(&n.to_be_bytes());
    Ok(k)
}
fn get(engine: &Engine, k: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, Code> {
    Ok(engine
        .storage()
        .values
        .read()
        .map_err(|_| Code::Internal)?
        .get(k)
        .map(|v| Zeroizing::new(v.clone())))
}
fn encode<T: Serialize>(r: &T) -> Result<Vec<u8>, Code> {
    let bytes = serde_json::to_vec(r).map_err(|_| Code::Internal)?;
    if bytes.len() > MAX_ROW {
        return Err(Code::StateTooLarge);
    }
    Ok(bytes)
}
fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, Code> {
    if bytes.len() > MAX_ROW {
        return Err(Code::SnapshotRejected);
    }
    let r: T = serde_json::from_slice(bytes).map_err(|_| Code::SnapshotRejected)?;
    let canonical = Zeroizing::new(serde_json::to_vec(&r).map_err(|_| Code::SnapshotRejected)?);
    if canonical.as_slice() != bytes {
        return Err(Code::SnapshotRejected);
    }
    Ok(r)
}
fn owned(
    engine: &Engine,
    account: &str,
    device: &str,
    cid: &str,
    gid: &str,
) -> Result<dm_group::Candidate, Code> {
    validate_group(cid, gid)?;
    dm_text::group(engine, account, device, cid, gid)
}
/// The sender was a member of the epoch in force at `sequence`, and the
/// message claims that epoch.
fn allowed(history: &crate::dm_members::History, sequence: u64, m: &Message) -> bool {
    history.at(sequence).is_some_and(|e| {
        e.epoch == m.epoch
            && e
                .members
                .iter()
                .any(|a| a.u == m.sender_user_id && a.d == m.sender_device_id)
    })
}
fn text(
    engine: &Engine,
    row: &EntryData,
    account: &str,
    device: &str,
) -> Result<Option<envelope::Inner>, Code> {
    let m = &row.message;
    let candidate = owned(engine, account, device, &m.conversation_id, &m.group_id)?;
    let history = crate::dm_members::history(engine, account, device, &candidate)?;
    let redacted = row.original.is_some() || row.redacted_by.is_some();
    if redacted != (row.status == Status::Deleted)
        || (m.wire.is_empty() != matches!(row.status, Status::Purged | Status::Deleted))
    {
        return fail();
    }
    match row.status {
        Status::Purged => {
            if row.reason.is_some() || row.plaintext.is_some() || row.ratchet_changed
                || crate::dm_members::header_of(&m.header).is_some()
            {
                return fail();
            }
            Ok(None)
        }
        Status::Deleted => {
            if row.reason.is_some()
                || row.plaintext.is_some()
                || row.redacted_by.is_none_or(|n| n <= row.sequence)
            {
                return fail();
            }
            hash_field(row.original.as_deref().unwrap_or_default())?;
            Ok(None)
        }
        Status::Commit => {
            if row.reason.is_some() || row.plaintext.is_some() || !row.ratchet_changed {
                return fail();
            }
            crate::dm_members::validate_message(m)?;
            let applied = history
                .epochs
                .iter()
                .find(|e| e.sequence == row.sequence)
                .ok_or(Code::CommandFailed)?;
            if applied.epoch != m.epoch + 1 || !allowed(&history, row.sequence, m) {
                return fail();
            }
            Ok(None)
        }
        Status::Rejected => {
            if row.reason.is_none() || row.plaintext.is_some() {
                return fail();
            }
            Ok(None)
        }
        Status::Own => {
            if row.reason.is_some()
                || row.plaintext.is_some()
                || row.ratchet_changed
                || m.sender_user_id != account
                || m.sender_device_id != device
                || !allowed(&history, row.sequence, m)
            {
                return fail();
            }
            dm_text::echo(engine, account, device, m)?
                .map(Some)
                .ok_or(Code::CommandFailed)
        }
        Status::Received => {
            if row.reason.is_some()
                || !allowed(&history, row.sequence, m)
                || (m.sender_user_id == account && m.sender_device_id == device)
            {
                return fail();
            }
            let raw = row.plaintext.as_ref().ok_or(Code::CommandFailed)?;
            let bytes = Zeroizing::new(codec::b64(raw, 65536)?);
            if codec::to_b64(&bytes) != *raw {
                return fail();
            }
            let header = codec::b64(&m.header, 512)?;
            let aad = envelope::aad(&header);
            let gid = enrollment::uuid(&m.group_id)?;
            let verified = envelope::validate(&gid, &m.sender_user_id, m.epoch, &header, &aad, bytes)
                .map_err(|_| Code::CommandFailed)?;
            let users = crate::dm_members::users_ever(&candidate, &history);
            if verified.text.id() != m.message_id
                || verified.text.mentions().iter().any(|u| !users.contains(u))
            {
                return fail();
            }
            Ok(Some(verified.text.clone()))
        }
    }
}
fn verify_entry(engine: &Engine, row: &Entry, account: &str, device: &str) -> Result<(), Code> {
    let r = &row.data;
    if r.v != 1 || r.kind != "entry" || r.account != account || r.device != device {
        return fail();
    }
    validate_input(&Input {
        sequence: r.sequence,
        message: r.message.clone(),
    })?;
    hash_field(&r.previous)?;
    signature(engine, r, &row.signature)?;
    let expected = if r.status == Status::Commit {
        crate::dm_members::wire_hash(&r.message)
    } else {
        dm_text::wire_hash(&r.message)
    };
    if !matches!(r.status, Status::Rejected | Status::Purged | Status::Deleted) && r.message.wire_hash != expected {
        return fail();
    }
    text(engine, r, account, device)?;
    Ok(())
}
fn read_entry(
    engine: &Engine,
    account: &str,
    device: &str,
    cid: &str,
    gid: &str,
    n: u64,
) -> Result<Option<Entry>, Code> {
    let bytes = get(engine, &entry_key(cid, n)?)?;
    bytes
        .map(|bytes| {
            let r: Entry = decode(&bytes)?;
            verify_entry(engine, &r, account, device)?;
            if r.data.sequence != n
                || r.data.message.conversation_id != cid
                || r.data.message.group_id != gid
            {
                return fail();
            }
            Ok(r)
        })
        .transpose()
}
fn cursor(
    engine: &Engine,
    account: &str,
    device: &str,
    cid: &str,
    gid: &str,
) -> Result<Option<Cursor>, Code> {
    let bytes = get(engine, &row_key(CURSOR, cid)?)?;
    bytes
        .map(|bytes| {
            let c: Cursor = decode(&bytes)?;
            let r = &c.data;
            if r.v != 1
                || r.kind != "cursor"
                || r.account != account
                || r.device != device
                || r.conversation != cid
                || r.group != gid
            {
                return fail();
            }
            sequence(r.through)?;
            hash_field(&r.last)?;
            signature(engine, r, &c.signature)?;
            let tail = read_entry(engine, account, device, cid, gid, r.through)?
                .ok_or(Code::CommandFailed)?;
            if chain(&tail.data)? != r.last {
                return fail();
            }
            Ok(c)
        })
        .transpose()
}
fn observation(
    engine: &Engine,
    account: &str,
    device: &str,
    cid: &str,
    gid: &str,
    through: u64,
    row: Option<&Entry>,
    replayed: bool,
) -> Result<Observation, Code> {
    let entry = row
        .map(|r| -> Result<EntryObservation, Code> {
            let d = &r.data;
            Ok(EntryObservation {
                sequence: d.sequence,
                message_id: d.message.message_id.clone(),
                sender_user_id: (d.status != Status::Rejected)
                    .then(|| d.message.sender_user_id.clone()),
                sender_device_id: (d.status != Status::Rejected)
                    .then(|| d.message.sender_device_id.clone()),
                wire_hash: d.message.wire_hash.clone(),
                status: match d.status {
                    Status::Received => "received",
                    Status::Own => "own",
                    Status::Rejected => "rejected",
                    Status::Commit => "commit",
                    Status::Purged => "purged",
                    Status::Deleted => "deleted",
                },
                reason: d.reason,
                ratchet_changed: d.ratchet_changed,
                text: text(engine, d, account, device)?,
            })
        })
        .transpose()?;
    Ok(Observation {
        conversation_id: cid.into(),
        group_id: gid.into(),
        peer_user_id: peer(engine, account, device, cid, gid)?,
        through,
        replayed,
        entry,
    })
}
pub(crate) fn has_state(rows: &dyn crate::snapshot::RowView) -> bool {
    rows.any_prefix(ENTRY) || rows.any_prefix(CURSOR)
}
pub(crate) const ENTRY_PREFIX: &[u8] = ENTRY;
pub(crate) const CURSOR_PREFIX: &[u8] = CURSOR;
fn verify_state(engine: &Engine, account: &str, device: &str) -> Result<(), Code> {
    let rows = engine
        .storage()
        .values
        .read()
        .map_err(|_| Code::Internal)?
        .iter()
        .filter(|(k, _)| k.starts_with(ENTRY) || k.starts_with(CURSOR))
        .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone())))
        .collect::<Vec<_>>();
    if rows.len() > MAX_RECORDS * 2 {
        return Err(Code::SnapshotRejected);
    }
    let mut cursors = BTreeMap::new();
    let mut entries = BTreeMap::new();
    for (k, v) in rows {
        if k.starts_with(CURSOR) {
            let r: Cursor = decode(&v)?;
            if row_key(CURSOR, &r.data.conversation)? != k
                || cursors.insert(r.data.conversation.clone(), r).is_some()
            {
                return Err(Code::SnapshotRejected);
            }
        } else {
            let r: Entry = decode(&v)?;
            verify_entry(engine, &r, account, device).map_err(|_| Code::SnapshotRejected)?;
            if entry_key(&r.data.message.conversation_id, r.data.sequence)? != k
                || entries
                    .insert((r.data.message.conversation_id.clone(), r.data.sequence), r)
                    .is_some()
            {
                return Err(Code::SnapshotRejected);
            }
        }
    }
    if entries.len() > MAX_RECORDS {
        return Err(Code::SnapshotRejected);
    }
    for (cid, c) in &cursors {
        let gid = &c.data.group;
        let parent =
            owned(engine, account, device, cid, gid).map_err(|_| Code::SnapshotRejected)?;
        cursor(engine, account, device, cid, gid)
            .map_err(|_| Code::SnapshotRejected)?
            .ok_or(Code::SnapshotRejected)?;
        let history = crate::dm_members::history(engine, account, device, &parent)
            .map_err(|_| Code::SnapshotRejected)?;
        let (start, base) = history.base(&parent);
        if c.data.through <= start || c.data.through - start > MAX_RECORDS as u64 {
            return Err(Code::SnapshotRejected);
        }
        let mut previous = base;
        let mut commits = std::collections::BTreeSet::new();
        for n in start + 1..=c.data.through {
            let r = entries
                .remove(&(cid.clone(), n))
                .ok_or(Code::SnapshotRejected)?;
            if r.data.message.group_id != *gid || r.data.previous != previous {
                return Err(Code::SnapshotRejected);
            }
            if r.data.status == Status::Commit {
                commits.insert(n);
            }
            previous = chain(&r.data)?;
        }
        if previous != c.data.last
            || commits != history.epochs.iter().skip(1).map(|e| e.sequence).collect()
        {
            return Err(Code::SnapshotRejected);
        }
    }
    if !entries.is_empty() {
        return Err(Code::SnapshotRejected);
    }
    Ok(())
}
pub(crate) fn read_cursor(
    engine: &Engine,
    account: &str,
    device: &str,
    cid: &str,
    gid: &str,
) -> Result<CursorObservation, Code> {
    let parent = owned(engine, account, device, cid, gid)?;
    let (start, _) = crate::dm_members::history(engine, account, device, &parent)?.base(&parent);
    let c = cursor(engine, account, device, cid, gid)?;
    Ok(CursorObservation {
        conversation_id: cid.into(),
        group_id: gid.into(),
        peer_user_id: peer(engine, account, device, cid, gid)?,
        through: c.map(|c| c.data.through).unwrap_or(start),
    })
}
pub(crate) fn read(
    engine: &Engine,
    account: &str,
    device: &str,
    p: &ReadInput,
) -> Result<Observation, Code> {
    let c = read_cursor(engine, account, device, &p.conversation_id, &p.group_id)?;
    let row = read_entry(
        engine,
        account,
        device,
        &p.conversation_id,
        &p.group_id,
        p.sequence,
    )?;
    observation(
        engine,
        account,
        device,
        &p.conversation_id,
        &p.group_id,
        c.through,
        row.as_ref(),
        true,
    )
}
pub(crate) fn receive(
    engine: &Engine,
    account: &str,
    device: &str,
    p: &Input,
) -> Result<(Diff, Observation), Code> {
    validate_input(p)?;
    let m = &p.message;
    let parent = owned(engine, account, device, &m.conversation_id, &m.group_id)?;
    let history = crate::dm_members::check_engine(engine, account, device, &parent)
        .map_err(|_| Code::CommandFailed)?;
    let (start, base) = history.base(&parent);
    let epoch = history.latest().epoch;
    let saved = cursor(engine, account, device, &m.conversation_id, &m.group_id)?;
    let through = saved.as_ref().map(|c| c.data.through).unwrap_or(start);
    if p.sequence <= through {
        let row = read_entry(
            engine,
            account,
            device,
            &m.conversation_id,
            &m.group_id,
            p.sequence,
        )?
        .ok_or(Code::CommandFailed)?;
        if row.data.message != *m {
            return fail();
        }
        return Ok((
            Diff::default(),
            observation(
                engine,
                account,
                device,
                &m.conversation_id,
                &m.group_id,
                through,
                Some(&row),
                true,
            )?,
        ));
    }
    if p.sequence != through + 1 {
        return fail();
    }
    // A retired or blocked device decrypts and applies nothing new.
    crate::dm_members::local_current(engine, account, device)?;
    let existing = engine
        .storage()
        .values
        .read()
        .map_err(|_| Code::Internal)?
        .iter()
        .filter(|(k, _)| k.starts_with(ENTRY))
        .map(|(_, v)| Zeroizing::new(v.clone()))
        .collect::<Vec<_>>();
    if existing.len() >= MAX_RECORDS {
        return Err(Code::StateTooLarge);
    }
    let mut duplicate = false;
    for bytes in existing {
        let r: Entry = decode(&bytes)?;
        if r.data.message.conversation_id == m.conversation_id
            && r.data.message.message_id == m.message_id
        {
            duplicate = true;
        }
    }
    let mut diff = Diff::default();
    let mut data = EntryData {
        v: 1,
        kind: "entry".into(),
        account: account.into(),
        device: device.into(),
        sequence: p.sequence,
        previous: saved.map(|c| c.data.last).unwrap_or(base),
        message: m.clone(),
        status: Status::Rejected,
        reason: Some(Reason::InvalidCiphertext),
        plaintext: None,
        ratchet_changed: false,
        original: None,
        redacted_by: None,
    };
    if m.wire.is_empty() {
        // Stage 6: the DS dropped this ciphertext because its author deleted
        // it. A commit is never purged. Nothing is decrypted; a later delete
        // in this log marks it deleted.
        if crate::dm_members::header_of(&m.header).is_some() {
            return fail();
        }
        data.status = Status::Purged;
        data.reason = None;
    } else if crate::dm_members::header_of(&m.header).is_some() {
        // A membership commit: applied, or refused with no change at all.
        if duplicate {
            return fail();
        }
        let (changes, _) =
            crate::dm_members::receive_commit(engine, account, device, &parent, p.sequence, m)?;
        // The entry below is verified against the new epoch, so the native
        // membership rows are applied to this disposable engine first (the
        // MLS rows already are).
        crate::dm_members::apply_native(engine, &changes)?;
        diff = changes;
        data.status = Status::Commit;
        data.reason = None;
        data.ratchet_changed = true;
    } else if duplicate {
        data.reason = Some(Reason::DuplicateMessageId);
    } else if m.wire_hash != dm_text::wire_hash(m) {
        data.reason = Some(Reason::WireHashMismatch);
    } else if m.sender_user_id == account && m.sender_device_id == device {
        if m.epoch == epoch && dm_text::echo(engine, account, device, m)?.is_some() {
            data.status = Status::Own;
            data.reason = None;
        } else {
            data.reason = Some(Reason::OwnMessageUnavailable);
        }
    } else {
        let gid = enrollment::uuid(&m.group_id)?;
        let header = codec::b64(&m.header, 512)?;
        let aad = envelope::aad(&header);
        let wire = codec::hex_nonempty(&m.wire, 81920)?;
        let framed = kachd_secure_core_spike::engine::private_message_header(&wire);
        if framed.is_err()
            || framed.as_ref().is_ok_and(|h| {
                h.group_id != gid || h.epoch != epoch || m.epoch != epoch || !h.is_application || h.aad != aad
            })
        {
            data.reason = Some(Reason::InvalidEnvelope);
        } else {
            let members = engine
                .member_bindings(&gid)
                .map_err(|_| Code::CommandFailed)?;
            let (result, changes) = engine.process_checked(&gid, &wire, &aad);
            data.ratchet_changed = !changes.is_empty();
            diff = changes;
            if let Ok(Processed::App {
                plaintext,
                epoch: processed_epoch,
                sender,
                aad: authenticated,
            }) = result
            {
                let plaintext = Zeroizing::new(plaintext);
                let binding = sender
                    .strip_prefix("member:")
                    .and_then(|i| i.parse::<u32>().ok())
                    .and_then(|index| members.iter().find(|(i, _, _)| *i == index));
                let expected = format!("kachd/v1/{}/{}", m.sender_user_id, m.sender_device_id);
                if processed_epoch != epoch || authenticated != codec::to_hex(&aad) {
                    data.reason = Some(Reason::InvalidEnvelope);
                } else if binding
                    .is_none_or(|(_, identity, _)| identity.as_slice() != expected.as_bytes())
                {
                    data.reason = Some(Reason::SenderMismatch);
                } else {
                    data.reason = Some(Reason::InvalidEnvelope);
                    if let Ok(bytes) = codec::hex_nonempty(&plaintext, 65536) {
                        let decoded = Zeroizing::new(bytes);
                        let archive = Zeroizing::new(codec::to_b64(&decoded));
                        if envelope::validate(&gid, &m.sender_user_id, epoch, &header, &aad, decoded)
                            .is_ok()
                        {
                            data.status = Status::Received;
                            data.reason = None;
                            data.plaintext = Some(archive.to_string());
                            if text(engine, &data, account, device).is_err() {
                                data.status = Status::Rejected;
                                data.reason = Some(Reason::InvalidEnvelope);
                                if let Some(mut secret) = data.plaintext.take() {
                                    secret.zeroize();
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // Stage 6: an edit, delete or reaction applies only to a live text
    // earlier in this log; only that text's author may edit or delete it.
    // A delete removes the text's content (and its edits') on this device.
    let mut effects = Diff::default();
    if matches!(data.status, Status::Received | Status::Own) {
        if let Some(inner) = text(engine, &data, account, device)? {
            if let Some(target) = inner.target() {
                match action_check(engine, account, device, &m.conversation_id, &m.sender_user_id, &inner)? {
                    None => {
                        if let envelope::Inner::Delete(_) = inner {
                            effects = redact(engine, account, device, &m.conversation_id, target, p.sequence)?;
                        }
                    }
                    Some(reason) => {
                        data.status = Status::Rejected;
                        data.reason = Some(reason);
                        if let Some(mut secret) = data.plaintext.take() {
                            secret.zeroize();
                        }
                    }
                }
            }
        }
    }
    let row = Entry {
        signature: sign(engine, &data)?,
        data,
    };
    verify_entry(engine, &row, account, device)?;
    let cursor_data = CursorData {
        v: 1,
        kind: "cursor".into(),
        account: account.into(),
        device: device.into(),
        conversation: m.conversation_id.clone(),
        group: m.group_id.clone(),
        through: p.sequence,
        last: chain(&row.data)?,
    };
    let cursor = Cursor {
        signature: sign(engine, &cursor_data)?,
        data: cursor_data,
    };
    diff.puts
        .push((entry_key(&m.conversation_id, p.sequence)?, encode(&row)?));
    diff.puts
        .push((row_key(CURSOR, &m.conversation_id)?, encode(&cursor)?));
    diff.merge(effects);
    Ok((
        diff,
        observation(
            engine,
            account,
            device,
            &m.conversation_id,
            &m.group_id,
            p.sequence,
            Some(&row),
            false,
        )?,
    ))
}

/// Whether the log of `cid` holds any entry (of any status) with `id`.
pub(crate) fn has_entry(
    engine: &Engine,
    account: &str,
    device: &str,
    cid: &str,
    id: &str,
) -> Result<bool, Code> {
    let prefix = row_key(ENTRY, cid)?;
    let rows = engine
        .storage()
        .values
        .read()
        .map_err(|_| Code::Internal)?
        .iter()
        .filter(|(k, _)| k.starts_with(&prefix))
        .map(|(_, v)| Zeroizing::new(v.clone()))
        .collect::<Vec<_>>();
    for bytes in rows {
        let row: Entry = decode(&bytes)?;
        verify_entry(engine, &row, account, device)?;
        if row.data.message.message_id == id {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A reply target must be a verified entry of this conversation, not a rejected claim.
pub(crate) fn known_reply(
    engine: &Engine,
    account: &str,
    device: &str,
    cid: &str,
    id: &str,
) -> Result<bool, Code> {
    let prefix = row_key(ENTRY, cid)?;
    let rows = engine
        .storage()
        .values
        .read()
        .map_err(|_| Code::Internal)?
        .iter()
        .filter(|(k, _)| k.starts_with(&prefix))
        .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone())))
        .collect::<Vec<_>>();
    for (k, bytes) in rows {
        let row: Entry = decode(&bytes)?;
        if entry_key(&row.data.message.conversation_id, row.data.sequence)? != k {
            return fail();
        }
        verify_entry(engine, &row, account, device)?;
        if row.data.message.message_id == id
            && matches!(row.data.status, Status::Received | Status::Own)
            && matches!(text(engine, &row.data, account, device)?, Some(envelope::Inner::Text(_)))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn validate_state(engine: &Engine, account: &str, device: &str) -> Result<(), Code> {
    verify_state(engine, account, device).map_err(|_| Code::SnapshotRejected)
}

fn peer(
    engine: &Engine,
    account: &str,
    device: &str,
    cid: &str,
    gid: &str,
) -> Result<String, Code> {
    let p = owned(engine, account, device, cid, gid)?;
    // A group DM has no single peer (its roster is in `dm_members`).
    if p.body.is_group() {
        return Ok(String::new());
    }
    if p.body.creator_user_id == account {
        Ok(p.body.peer_user_id)
    } else if p.body.peer_user_id == account {
        Ok(p.body.creator_user_id)
    } else {
        fail()
    }
}

/// Stage 6: a live text of a conversation (an edit, delete or reaction
/// target): its sender's account, its own timestamp and its sequence.
pub(crate) struct Target {
    pub sender_user_id: String,
    pub ts: u64,
}
fn conversation_rows(engine: &Engine, account: &str, device: &str, cid: &str) -> Result<Vec<Entry>, Code> {
    let prefix = row_key(ENTRY, cid)?;
    let rows = engine
        .storage()
        .values
        .read()
        .map_err(|_| Code::Internal)?
        .iter()
        .filter(|(k, _)| k.starts_with(&prefix))
        .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone())))
        .collect::<Vec<_>>();
    let mut out = Vec::with_capacity(rows.len());
    for (k, bytes) in rows {
        let row: Entry = decode(&bytes)?;
        if entry_key(&row.data.message.conversation_id, row.data.sequence)? != k {
            return fail();
        }
        verify_entry(engine, &row, account, device)?;
        out.push(row);
    }
    Ok(out)
}
pub(crate) fn target_text(engine: &Engine, account: &str, device: &str, cid: &str, id: &str) -> Result<Option<Target>, Code> {
    for row in conversation_rows(engine, account, device, cid)? {
        let d = &row.data;
        if d.message.message_id != id || !matches!(d.status, Status::Received | Status::Own) {
            continue;
        }
        if let Some(envelope::Inner::Text(t)) = text(engine, d, account, device)? {
            return Ok(Some(Target { sender_user_id: d.message.sender_user_id.clone(), ts: t.ts }));
        }
    }
    Ok(None)
}
/// `None` when the action may apply, else the refusal recorded for it.
fn action_check(engine: &Engine, account: &str, device: &str, cid: &str, sender: &str, inner: &envelope::Inner) -> Result<Option<Reason>, Code> {
    let Some(target) = inner.target() else { return Ok(None) };
    let Some(t) = target_text(engine, account, device, cid, target)? else {
        // A text the DS already purged (its author deleted it before this
        // device read it) may still be marked deleted by that author.
        let purged = matches!(inner, envelope::Inner::Delete(_))
            && conversation_rows(engine, account, device, cid)?.iter().any(|r| {
                r.data.message.message_id == target && r.data.status == Status::Purged && r.data.message.sender_user_id == sender
            });
        return Ok((!purged).then_some(Reason::TargetUnavailable));
    };
    Ok(match inner {
        envelope::Inner::Edit(_) if t.sender_user_id != sender => Some(Reason::NotAuthor),
        envelope::Inner::Edit(e) if e.ts < t.ts || e.ts - t.ts > envelope::EDIT_WINDOW_MS => Some(Reason::EditExpired),
        envelope::Inner::Delete(_) if t.sender_user_id != sender => Some(Reason::NotAuthor),
        _ => None,
    })
}
/// The rows a delete of `target` rewrites: the text itself and every live
/// edit of it lose their content (and this device's retained outgoing copy
/// of them, if it sent them). Each keeps its sequence and chain link.
fn redact(engine: &Engine, account: &str, device: &str, cid: &str, target: &str, by: u64) -> Result<Diff, Code> {
    let mut diff = Diff::default();
    for row in conversation_rows(engine, account, device, cid)? {
        let hit = {
            let d = &row.data;
            d.message.message_id == target
                && matches!(d.status, Status::Received | Status::Own | Status::Purged)
                || matches!(d.status, Status::Received | Status::Own)
                    && matches!(text(engine, d, account, device)?, Some(envelope::Inner::Edit(ref e)) if e.target == target)
        };
        if !hit {
            continue;
        }
        let mut d = row.data;
        let original = chain(&d)?;
        if let Some(mut secret) = d.plaintext.take() {
            secret.zeroize();
        }
        d.status = Status::Deleted;
        d.reason = None;
        d.message.wire = String::new();
        d.original = Some(original);
        d.redacted_by = Some(by);
        if let Some(k) = dm_text::row_key(&d.message.message_id) {
            if get(engine, &k)?.is_some() {
                diff.deletes.push(k);
            }
        }
        let k = entry_key(cid, d.sequence)?;
        let rewritten = Entry { signature: sign(engine, &d)?, data: d };
        diff.puts.push((k, encode(&rewritten)?));
    }
    Ok(diff)
}
