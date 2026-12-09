//! Per-record sealed storage: snapshot format v2 (`docs/secure/SNAPSHOT-SPLIT.md`).
//!
//! The committed state is the same [`State`] as v1. Only its persisted form
//! differs: one small **root** record (revision, identity/fence tag, record
//! manifest, journal) plus **data records**, each holding the rows of one
//! shard (one MLS group, one large row, or one of [`BUCKETS`] buckets for the
//! remaining device rows). A transaction re-seals the root and only the data
//! records whose rows it changed.
//!
//! Sealed root:   `"KSN2" ‖ u16 2 ‖ u64 revision ‖ nonce[12] ‖ ct ‖ tag`
//! Sealed record: `"KSG2" ‖ u16 2 ‖ id[16] ‖ u64 generation ‖ nonce[12] ‖ ct ‖ tag`
//!
//! Both use AES-256-GCM under a key derived (HKDF-SHA-256) from the session
//! storage key, never the storage key itself. The AAD binds the domain, the
//! record kind, the whole header (so id, generation or revision), the account,
//! the device and the realm. The root's manifest lists every live record as
//! `id ‖ generation ‖ len ‖ SHA-256(sealed record)`, so a record from another
//! group, an older generation (replay), another device or an aborted attempt
//! is refused at open even though it would decrypt.
//!
//! Root plaintext: `str account ‖ str device ‖ u64 revision ‖ u8 tag ‖
//! u32 n ‖ n×(id[16] ‖ u64 generation ‖ u32 len ‖ sha256[32]) ‖ journal`
//! (journal exactly as in v1). Record plaintext: `u32 n ‖ n×(bytes key ‖
//! bytes value)`, keys sorted, n ≥ 1. Trailing bytes are rejected.

use crate::ops::Code;
use crate::snapshot::{put_bytes, put_len, Reader, State, MAX_ROWS, MAX_SNAPSHOT_BYTES};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

pub const RECORD_FORMAT: u16 = 2;
/// Capability advertised by `version` as `recordStorageVersion`. 2: record
/// storage is the only host mode (the whole-snapshot mode is removed).
pub const RECORD_STORAGE_VERSION: u32 = 2;
/// Rows at least this large get a record of their own.
pub const SOLO_BYTES: usize = 8 * 1024;
/// Buckets for device rows that belong to no group.
pub const BUCKETS: u8 = 64;
/// Sum of the sealed root and every live record. Operations load only the
/// groups they touch (`partition.rs`), so this bounds only `open`, which
/// still carries every record in one request (`MAX_REQUEST_BYTES`). The root
/// and each record stay under [`MAX_SNAPSHOT_BYTES`].
pub const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_RECORDS: usize = MAX_ROWS;

const ROOT_MAGIC: &[u8; 4] = b"KSN2";
const RECORD_MAGIC: &[u8; 4] = b"KSG2";
const ROOT_HEADER_LEN: usize = 4 + 2 + 8 + 12;
const RECORD_HEADER_LEN: usize = 4 + 2 + 16 + 8 + 12;
const TAG_LEN: usize = 16;
const MANIFEST_ENTRY: usize = 16 + 8 + 4 + 32;
const DOMAIN: &[u8] = b"kachd-secure-native/records/v2\0";
const SEAL_INFO: &[u8] = b"kachd/native/records/v2/seal";
const NAME_INFO: &[u8] = b"kachd/native/records/v2/name";

pub(crate) type RecordId = [u8; 16];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Meta {
    pub generation: u64,
    pub len: u32,
    pub sha256: [u8; 32],
}

pub(crate) type Manifest = BTreeMap<RecordId, Meta>;

/// Keys derived once per session from the (realm-derived) storage key.
pub(crate) struct Keys {
    seal: Zeroizing<[u8; 32]>,
    name: Zeroizing<[u8; 32]>,
}

impl Keys {
    pub(crate) fn derive(storage_key: &[u8; 32]) -> Result<Keys, Code> {
        let hk = hkdf::Hkdf::<Sha256>::new(None, storage_key);
        let mut seal = Zeroizing::new([0u8; 32]);
        let mut name = Zeroizing::new([0u8; 32]);
        hk.expand(SEAL_INFO, &mut seal[..]).map_err(|_| Code::Internal)?;
        hk.expand(NAME_INFO, &mut name[..]).map_err(|_| Code::Internal)?;
        Ok(Keys { seal, name })
    }

    /// Opaque record id: the host never sees a group id or a row key.
    fn id(&self, shard: &Shard) -> RecordId {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.name[..]).expect("any key length");
        match shard {
            Shard::Group(g) => { mac.update(b"g"); mac.update(&(g.len() as u32).to_be_bytes()); mac.update(g); }
            Shard::Bucket(b) => { mac.update(b"b"); mac.update(&[*b]); }
            Shard::Solo(k) => { mac.update(b"s"); mac.update(&(k.len() as u32).to_be_bytes()); mac.update(k); }
        }
        let out = mac.finalize().into_bytes();
        out[..16].try_into().expect("16 of 32")
    }
}

/// Where a row is stored. Part of the format: a reader refuses a row found
/// in any other record, so changing this function needs a format version.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Shard {
    Group(Vec<u8>),
    Bucket(u8),
    Solo(Vec<u8>),
}

/// OpenMLS `MemoryStorage` labels whose key starts with the JSON GroupId
/// (`{"value":{"vec":[..]}}`, or `[` + it for (group, ref) tuples).
const MLS_GROUP_LABELS: &[&[u8]] = &[
    b"Tree", b"GroupContext", b"InterimTranscriptHash", b"ConfirmationTag",
    b"MlsGroupJoinConfig", b"OwnLeafNodes", b"GroupState", b"QueuedProposal",
    b"ProposalQueueRefs", b"OwnLeafNodeIndex", b"EpochSecrets", b"ResumptionPsk",
    b"MessageSecrets", b"EpochKeyPairs",
];
/// Native rows keyed by a raw 16-byte MLS group id.
const NATIVE_GROUP_PREFIXES: &[&[u8]] = &[
    b"kachd-native/v1/dm-candidate/", b"kachd-native/v1/dm-closure/",
    b"kachd-native/v1/dm-admission/", b"kachd-native/v1/dm-proof/",
    b"kachd-native/v1/dm-inbound/",
    // Stage 5 membership rows, keyed by the raw group id.
    b"kachd-native/v1/dm-members/", b"kachd-native/v1/dm-commit/",
    b"kachd-native/v1/dm-late/",
];
const GROUP_ID_JSON: &[u8] = b"{\"value\":{\"vec\":[";

fn mls_group_id(rest: &[u8]) -> Option<Vec<u8>> {
    let rest = rest.strip_prefix(b"[").unwrap_or(rest);
    let mut rest = rest.strip_prefix(GROUP_ID_JSON)?;
    let mut id = Vec::new();
    loop {
        let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 || digits > 3 { return None; }
        let n: u16 = std::str::from_utf8(&rest[..digits]).ok()?.parse().ok()?;
        id.push(u8::try_from(n).ok()?);
        rest = &rest[digits..];
        match rest.first()? {
            b',' => rest = &rest[1..],
            b']' => return rest.starts_with(b"]}}").then_some(id),
            _ => return None,
        }
        if id.len() > 255 { return None; }
    }
}

pub(crate) fn group_of(key: &[u8]) -> Option<Vec<u8>> {
    for p in NATIVE_GROUP_PREFIXES {
        if let Some(g) = key.strip_prefix(*p) {
            return (g.len() == 16).then(|| g.to_vec());
        }
    }
    for label in MLS_GROUP_LABELS {
        if let Some(rest) = key.strip_prefix(*label) {
            if let Some(g) = mls_group_id(rest) { return Some(g); }
        }
    }
    None
}

/// FNV-1a 64: spreads device rows; not a security property.
fn fnv(key: &[u8]) -> u64 {
    key.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ *b as u64).wrapping_mul(0x0000_0100_0000_01b3))
}

/// The bucket a non-group row of under [`SOLO_BYTES`] is stored in.
pub(crate) fn bucket(key: &[u8]) -> u8 {
    (fnv(key) % BUCKETS as u64) as u8
}

pub(crate) fn shard(key: &[u8], value: &[u8]) -> Shard {
    if value.len() >= SOLO_BYTES {
        Shard::Solo(key.to_vec())
    } else if let Some(g) = group_of(key) {
        Shard::Group(g)
    } else {
        Shard::Bucket(bucket(key))
    }
}

/// The rows of one shard in the state being sealed, sorted by key.
pub(crate) trait ShardRows {
    fn rows(&self, shard: &Shard) -> Vec<(&[u8], &[u8])>;
}

/// Shard rows straight from a whole [`State`] (unit tests).
#[cfg(test)]
struct StateRows<'a>(&'a State);

#[cfg(test)]
impl ShardRows for StateRows<'_> {
    fn rows(&self, s: &Shard) -> Vec<(&[u8], &[u8])> {
        self.0.rows.iter().filter(|(k, v)| shard(k, v) == *s).map(|(k, v)| (k.as_slice(), v.as_slice())).collect()
    }
}

pub(crate) fn name(id: &RecordId, generation: u64) -> String {
    format!("{}-{:016x}", crate::codec::to_hex(id), generation)
}

fn realm_part(out: &mut Vec<u8>, realm: Option<&[u8; 32]>) {
    match realm {
        None => out.push(0),
        Some(id) => { out.push(1); out.extend_from_slice(id); }
    }
}

fn aad(kind: &[u8], header: &[u8], account: &str, device: &str, realm: Option<&[u8; 32]>) -> Vec<u8> {
    let mut a = Vec::with_capacity(DOMAIN.len() + kind.len() + header.len() + 8 + account.len() + device.len() + 33);
    a.extend_from_slice(DOMAIN);
    a.extend_from_slice(kind);
    a.extend_from_slice(header);
    a.extend_from_slice(&(account.len() as u32).to_be_bytes());
    a.extend_from_slice(account.as_bytes());
    a.extend_from_slice(&(device.len() as u32).to_be_bytes());
    a.extend_from_slice(device.as_bytes());
    realm_part(&mut a, realm);
    a
}

/// Encrypts everything after `header_len` in place and appends the tag.
/// The buffer stays zeroizing until it holds only ciphertext.
fn seal_into(mut out: Zeroizing<Vec<u8>>, header_len: usize, aad: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, Code> {
    let nonce: [u8; 12] = out[header_len - 12..header_len].try_into().map_err(|_| Code::Internal)?;
    let tag = Aes256Gcm::new(key.into())
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad, &mut out[header_len..])
        .map_err(|_| Code::Internal)?;
    out.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *out))
}

fn open_from(sealed: &[u8], header_len: usize, aad: &[u8], key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, Code> {
    if sealed.len() < header_len + TAG_LEN {
        return Err(Code::SnapshotRejected);
    }
    let (header, rest) = sealed.split_at(header_len);
    let (ct, tag) = rest.split_at(rest.len() - TAG_LEN);
    let mut plain = Zeroizing::new(ct.to_vec());
    Aes256Gcm::new(key.into())
        .decrypt_in_place_detached(Nonce::from_slice(&header[header_len - 12..]), aad, &mut plain, Tag::from_slice(tag))
        .map_err(|_| Code::SnapshotRejected)?;
    Ok(plain)
}

struct Ctx<'a> {
    keys: &'a Keys,
    account: &'a str,
    device: &'a str,
    realm: Option<&'a [u8; 32]>,
}

fn seal_record(c: &Ctx<'_>, id: &RecordId, generation: u64, rows: &[(&[u8], &[u8])]) -> Result<Vec<u8>, Code> {
    let body: usize = 4 + rows.iter().map(|(k, v)| 8 + k.len() + v.len()).sum::<usize>();
    let total = RECORD_HEADER_LEN + body + TAG_LEN;
    if total > MAX_SNAPSHOT_BYTES {
        return Err(Code::StateTooLarge);
    }
    // The buffer holds plaintext until it is encrypted in place, so it is
    // sized exactly (no reallocation copies) and zeroized on any error.
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    out.extend_from_slice(RECORD_MAGIC);
    out.extend_from_slice(&RECORD_FORMAT.to_be_bytes());
    out.extend_from_slice(id);
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&crate::codec::random::<12>()?);
    let a = aad(b"record\0", &out, c.account, c.device, c.realm);
    put_len(&mut out, rows.len())?;
    for (k, v) in rows {
        put_bytes(&mut out, k)?;
        put_bytes(&mut out, v)?;
    }
    let sealed = seal_into(out, RECORD_HEADER_LEN, &a, &c.keys.seal)?;
    debug_assert_eq!(sealed.len(), total);
    Ok(sealed)
}

fn seal_root(c: &Ctx<'_>, state: &State, tag: u8, manifest: &Manifest) -> Result<Vec<u8>, Code> {
    if !state.journal_fits() {
        return Err(Code::SnapshotRejected);
    }
    let body = 4 + c.account.len() + 4 + c.device.len() + 8 + 1 + 4 + manifest.len() * MANIFEST_ENTRY + state.journal_encoded_len();
    let total = ROOT_HEADER_LEN + body + TAG_LEN;
    if total > MAX_SNAPSHOT_BYTES {
        return Err(Code::StateTooLarge);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    out.extend_from_slice(ROOT_MAGIC);
    out.extend_from_slice(&RECORD_FORMAT.to_be_bytes());
    out.extend_from_slice(&state.revision.to_be_bytes());
    out.extend_from_slice(&crate::codec::random::<12>()?);
    let a = aad(b"root\0", &out, c.account, c.device, c.realm);
    put_bytes(&mut out, c.account.as_bytes())?;
    put_bytes(&mut out, c.device.as_bytes())?;
    out.extend_from_slice(&state.revision.to_be_bytes());
    out.push(tag);
    put_len(&mut out, manifest.len())?;
    for (id, m) in manifest {
        out.extend_from_slice(id);
        out.extend_from_slice(&m.generation.to_be_bytes());
        out.extend_from_slice(&m.len.to_be_bytes());
        out.extend_from_slice(&m.sha256);
    }
    state.put_journal(&mut out)?;
    let sealed = seal_into(out, ROOT_HEADER_LEN, &a, &c.keys.seal)?;
    debug_assert_eq!(sealed.len(), total);
    Ok(sealed)
}

/// One staged write: the new root, the records to put and the names to
/// delete once the root is durable.
pub(crate) struct Sealed {
    pub root: Vec<u8>,
    pub puts: Vec<(String, Vec<u8>)>,
    pub obsolete: Vec<String>,
    pub manifest: Manifest,
}

/// Which shards a transaction changed: `changed` keys looked up in the old
/// and new rows (a row may move shard when its size crosses [`SOLO_BYTES`]).
#[cfg(test)]
pub(crate) fn touched(old: &State, new: &State, changed: &[Vec<u8>]) -> BTreeSet<Shard> {
    let mut t = BTreeSet::new();
    for k in changed {
        if let Some(v) = old.rows.get(k) { t.insert(shard(k, v)); }
        if let Some(v) = new.rows.get(k) { t.insert(shard(k, v)); }
    }
    t
}

#[cfg(test)]
pub(crate) fn all_shards(state: &State) -> BTreeSet<Shard> {
    state.rows.iter().map(|(k, v)| shard(k, v)).collect()
}

/// Seals a whole `state` (unit tests): see [`seal_with`].
#[cfg(test)]
pub(crate) fn seal(
    state: &State,
    previous: &Manifest,
    touched: &BTreeSet<Shard>,
    keys: &Keys,
    account: &str,
    device: &str,
    realm: Option<&[u8; 32]>,
) -> Result<Sealed, Code> {
    seal_with(state, state.encode_tag()?, previous, touched, &StateRows(state), keys, account, device, realm)
}

/// Seals revision `meta.revision`: the root (revision, `tag`, manifest and
/// `meta`'s journal) and every record in `touched`, with its rows from
/// `rows`. Other entries of `previous` are kept unchanged.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_with(
    meta: &State,
    tag: u8,
    previous: &Manifest,
    touched: &BTreeSet<Shard>,
    rows: &dyn ShardRows,
    keys: &Keys,
    account: &str,
    device: &str,
    realm: Option<&[u8; 32]>,
) -> Result<Sealed, Code> {
    let c = Ctx { keys, account, device, realm };
    let state = meta;
    let groups: Vec<(&Shard, Vec<(&[u8], &[u8])>)> = touched.iter().map(|s| (s, rows.rows(s))).collect();
    let mut manifest = previous.clone();
    let mut puts = Vec::new();
    let mut obsolete = Vec::new();
    for (s, rows) in groups {
        let id = keys.id(s);
        if let Some(old) = manifest.remove(&id) {
            obsolete.push(name(&id, old.generation));
        }
        if rows.is_empty() {
            continue;
        }
        let sealed = seal_record(&c, &id, state.revision, &rows)?;
        manifest.insert(id, Meta {
            generation: state.revision,
            len: u32::try_from(sealed.len()).map_err(|_| Code::StateTooLarge)?,
            sha256: Sha256::digest(&sealed).into(),
        });
        // Same name only if the generation repeats, which a revision cannot.
        obsolete.retain(|n| *n != name(&id, state.revision));
        puts.push((name(&id, state.revision), sealed));
    }
    if manifest.len() > MAX_RECORDS {
        return Err(Code::StateTooLarge);
    }
    let root = seal_root(&c, state, tag, &manifest)?;
    let total: usize = root.len() + manifest.values().map(|m| m.len as usize).sum::<usize>();
    if total > MAX_TOTAL_BYTES {
        return Err(Code::StateTooLarge);
    }
    Ok(Sealed { root, puts, obsolete, manifest })
}

/// Name of a record the host holds before any v2 root exists (a migration
/// that did not finish). Only the header is read.
pub(crate) fn stale_name(sealed: &[u8]) -> Result<String, Code> {
    if sealed.len() < RECORD_HEADER_LEN + TAG_LEN || &sealed[..4] != RECORD_MAGIC || sealed[4..6] != RECORD_FORMAT.to_be_bytes() {
        return Err(Code::SnapshotRejected);
    }
    let id: RecordId = sealed[6..22].try_into().map_err(|_| Code::SnapshotRejected)?;
    Ok(name(&id, u64::from_be_bytes(sealed[22..30].try_into().map_err(|_| Code::SnapshotRejected)?)))
}

pub(crate) fn is_root(sealed: &[u8]) -> bool {
    sealed.len() >= 4 && &sealed[..4] == ROOT_MAGIC
}

/// Result of opening a root and its records.
pub(crate) struct Opened {
    pub state: State,
    pub manifest: Manifest,
    /// Records the host holds that the root does not reference (an aborted
    /// or superseded write). Safe to delete.
    pub stale: Vec<String>,
}

/// Opens a v2 root and the host's records. Every referenced record must be
/// present with its exact digest; any mismatch is `snapshot_rejected`.
pub(crate) fn open(
    root: &[u8],
    records: &[Vec<u8>],
    keys: &Keys,
    account: &str,
    device: &str,
    realm: Option<&[u8; 32]>,
) -> Result<Opened, Code> {
    if root.len() > MAX_SNAPSHOT_BYTES || root.len() < ROOT_HEADER_LEN + TAG_LEN
        || &root[..4] != ROOT_MAGIC || root[4..6] != RECORD_FORMAT.to_be_bytes() {
        return Err(Code::SnapshotRejected);
    }
    let revision = u64::from_be_bytes(root[6..14].try_into().map_err(|_| Code::SnapshotRejected)?);
    let plain = open_from(root, ROOT_HEADER_LEN, &aad(b"root\0", &root[..ROOT_HEADER_LEN], account, device, realm), &keys.seal)?;
    let mut r = Reader(&plain);
    if r.bytes()? != account.as_bytes() || r.bytes()? != device.as_bytes() || r.u64()? != revision {
        return Err(Code::SnapshotRejected);
    }
    let mut state = State::default();
    state.revision = revision;
    state.apply_tag(r.u8()?)?;
    let n = r.u32()? as usize;
    if n > MAX_RECORDS {
        return Err(Code::SnapshotRejected);
    }
    let mut manifest = Manifest::new();
    for _ in 0..n {
        let id: RecordId = r.take(16)?.try_into().map_err(|_| Code::SnapshotRejected)?;
        let generation = r.u64()?;
        let len = r.u32()?;
        let sha256: [u8; 32] = r.take(32)?.try_into().map_err(|_| Code::SnapshotRejected)?;
        if generation > revision || manifest.last_key_value().is_some_and(|(last, _)| *last >= id) {
            return Err(Code::SnapshotRejected);
        }
        manifest.insert(id, Meta { generation, len, sha256 });
    }
    state.read_journal(&mut r)?;
    if !r.0.is_empty() || !state.journal_fits() {
        return Err(Code::SnapshotRejected);
    }
    drop(plain);

    let c = Ctx { keys, account, device, realm };
    let mut total = root.len();
    let mut seen = BTreeSet::new();
    let mut stale = BTreeSet::new();
    for sealed in records {
        if sealed.len() < RECORD_HEADER_LEN + TAG_LEN || sealed.len() > MAX_SNAPSHOT_BYTES
            || &sealed[..4] != RECORD_MAGIC || sealed[4..6] != RECORD_FORMAT.to_be_bytes() {
            return Err(Code::SnapshotRejected);
        }
        let id: RecordId = sealed[6..22].try_into().map_err(|_| Code::SnapshotRejected)?;
        let generation = u64::from_be_bytes(sealed[22..30].try_into().map_err(|_| Code::SnapshotRejected)?);
        let meta = match manifest.get(&id) {
            Some(m) if m.generation == generation => *m,
            _ => {
                // Not part of this root: never decrypted, never loaded.
                stale.insert(name(&id, generation));
                continue;
            }
        };
        let digest: [u8; 32] = Sha256::digest(sealed).into();
        if !seen.insert(id) || meta.len as usize != sealed.len() || digest != meta.sha256 {
            return Err(Code::SnapshotRejected);
        }
        total += sealed.len();
        let plain = open_from(sealed, RECORD_HEADER_LEN, &aad(b"record\0", &sealed[..RECORD_HEADER_LEN], c.account, c.device, c.realm), &keys.seal)?;
        let mut r = Reader(&plain);
        let rows = r.u32()? as usize;
        if rows == 0 || rows > MAX_ROWS {
            return Err(Code::SnapshotRejected);
        }
        let mut last: Option<&[u8]> = None;
        let mut shard_id: Option<(Shard, RecordId)> = None;
        for _ in 0..rows {
            let k = r.bytes()?;
            let v = r.bytes()?;
            if last.is_some_and(|l| l >= k) {
                return Err(Code::SnapshotRejected);
            }
            last = Some(k);
            // Every row must belong to this record: no row can be moved
            // into another group's record, even by a valid writer bug.
            let s = shard(k, v);
            let expected = match &shard_id {
                Some((prev, pid)) if *prev == s => *pid,
                _ => { let pid = keys.id(&s); shard_id = Some((s, pid)); pid }
            };
            if expected != id || state.rows.insert(k.to_vec(), v.to_vec()).is_some() {
                return Err(Code::SnapshotRejected);
            }
        }
        if !r.0.is_empty() || state.rows.len() > MAX_ROWS {
            return Err(Code::SnapshotRejected);
        }
    }
    if seen.len() != manifest.len() || total > MAX_TOTAL_BYTES {
        return Err(Code::SnapshotRejected);
    }
    state.check_fences()?;
    Ok(Opened { state, manifest, stale: stale.into_iter().collect() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::JournalEntry;

    fn keys() -> Keys { Keys::derive(&[3u8; 32]).unwrap() }

    fn sample() -> State {
        let mut s = State::default();
        s.revision = 9;
        s.identity = true;
        s.dm_group_fence = true; // the sample holds a dm-candidate row
        let gid = [0xabu8; 16];
        let gjson = format!("{{\"value\":{{\"vec\":[{}]}}}}", gid.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(","));
        for label in ["Tree", "MessageSecrets", "GroupContext"] {
            s.rows.insert([label.as_bytes(), gjson.as_bytes(), &[0, 1]].concat(), label.as_bytes().repeat(10));
        }
        s.rows.insert([b"QueuedProposal[".as_slice(), gjson.as_bytes(), b",{\"x\":1}]\0\x01"].concat(), b"proposal".to_vec());
        s.rows.insert([b"kachd-native/v1/dm-candidate/".as_slice(), &gid].concat(), b"candidate".to_vec());
        s.rows.insert(b"kachd/v1/self".to_vec(), b"self".to_vec());
        s.rows.insert(b"KeyPackage-x".to_vec(), vec![7; 100]);
        s.rows.insert(b"big-history".to_vec(), vec![1; SOLO_BYTES]);
        s.journal.push(JournalEntry { operation_id: "op-00000001".into(), digest: [9; 32], result: Zeroizing::new(br#"{"kind":"x"}"#.to_vec()) });
        s
    }

    fn sealed_all(s: &State, k: &Keys) -> Sealed {
        seal(s, &Manifest::new(), &all_shards(s), k, "acct", "dev", None).unwrap()
    }

    fn records(x: &Sealed) -> Vec<Vec<u8>> { x.puts.iter().map(|(_, r)| r.clone()).collect() }

    #[test]
    fn group_rows_share_one_shard_and_others_spread() {
        let s = sample();
        let gid = vec![0xabu8; 16];
        let mut group = 0;
        for (k, v) in &s.rows {
            match shard(k, v) {
                Shard::Group(g) => { assert_eq!(g, gid); group += 1; }
                Shard::Solo(_) => assert_eq!(v.len(), SOLO_BYTES),
                Shard::Bucket(b) => assert!(b < BUCKETS),
            }
        }
        assert_eq!(group, 5);
        assert_eq!(group_of(b"Tree{\"value\":{\"vec\":[1,256]}}"), None);
        assert_eq!(group_of(b"Tree{\"value\":{\"vec\":[]}}"), None);
        assert_eq!(group_of(b"kachd-native/v1/dm-candidate/short"), None);
    }

    #[test]
    fn roundtrip_and_partial_reseal() {
        let k = keys();
        let s = sample();
        let first = sealed_all(&s, &k);
        assert!(first.obsolete.is_empty());
        let o = open(&first.root, &records(&first), &k, "acct", "dev", None).unwrap();
        assert_eq!(o.state.rows, s.rows);
        assert_eq!(o.state.journal.len(), 1);
        assert!(o.stale.is_empty());

        // Change one group row: only the root and that group's record change.
        let mut next = s.duplicate();
        next.revision += 1;
        let key = next.rows.keys().find(|k| k.starts_with(b"MessageSecrets")).unwrap().clone();
        next.rows.insert(key.clone(), b"advanced".to_vec());
        let t = touched(&s, &next, &[key]);
        let second = seal(&next, &first.manifest, &t, &k, "acct", "dev", None).unwrap();
        assert_eq!(second.puts.len(), 1);
        assert_eq!(second.obsolete.len(), 1);
        let mut store: BTreeMap<String, Vec<u8>> = first.puts.iter().cloned().collect();
        for (n, r) in &second.puts { store.insert(n.clone(), r.clone()); }
        // Before the obsolete record is deleted it is reported as stale.
        let all: Vec<Vec<u8>> = store.values().cloned().collect();
        let o = open(&second.root, &all, &k, "acct", "dev", None).unwrap();
        assert_eq!(o.state.rows, next.rows);
        assert_eq!(o.stale, second.obsolete);
        for n in &second.obsolete { store.remove(n); }
        let all: Vec<Vec<u8>> = store.values().cloned().collect();
        assert!(open(&second.root, &all, &k, "acct", "dev", None).unwrap().stale.is_empty());
    }

    #[test]
    fn swap_replay_missing_and_foreign_records_are_refused() {
        let k = keys();
        let s = sample();
        let first = sealed_all(&s, &k);
        let recs = records(&first);
        // Missing record.
        assert_eq!(open(&first.root, &recs[1..], &k, "acct", "dev", None).err(), Some(Code::SnapshotRejected));
        // Duplicate record.
        let mut dup = recs.clone(); dup.push(recs[0].clone());
        assert_eq!(open(&first.root, &dup, &k, "acct", "dev", None).err(), Some(Code::SnapshotRejected));
        // Another device, another account, another key, another realm.
        assert!(open(&first.root, &recs, &k, "acct", "dev2", None).is_err());
        assert!(open(&first.root, &recs, &k, "acct2", "dev", None).is_err());
        assert!(open(&first.root, &recs, &Keys::derive(&[4; 32]).unwrap(), "acct", "dev", None).is_err());
        assert!(open(&first.root, &recs, &k, "acct", "dev", Some(&[1; 32])).is_err());

        // Replay: an older generation of a record under the newer root.
        let mut next = s.duplicate();
        next.revision += 1;
        let key = next.rows.keys().find(|k| k.starts_with(b"Tree")).unwrap().clone();
        next.rows.insert(key.clone(), b"epoch2".to_vec());
        let second = seal(&next, &first.manifest, &touched(&s, &next, &[key]), &k, "acct", "dev", None).unwrap();
        let replayed: Vec<Vec<u8>> = recs.clone(); // old group record, no new one
        assert_eq!(open(&second.root, &replayed, &k, "acct", "dev", None).err(), Some(Code::SnapshotRejected));

        // Swap: relabel an old record with the new generation (header edit):
        // the digest and the AAD both refuse it.
        let (new_name, new_rec) = &second.puts[0];
        let old_rec = recs.iter().find(|r| r[6..22] == new_rec[6..22]).unwrap();
        let mut forged = old_rec.clone();
        forged[22..30].copy_from_slice(&new_rec[22..30]);
        let mut set: Vec<Vec<u8>> = recs.iter().filter(|r| r[6..22] != new_rec[6..22]).cloned().collect();
        set.push(forged);
        assert_eq!(open(&second.root, &set, &k, "acct", "dev", None).err(), Some(Code::SnapshotRejected));
        assert!(new_name.starts_with(&crate::codec::to_hex(&new_rec[6..22])));

        // Swap ids between two records of the same root (move a group's rows
        // into another record): AAD binds the id, so decryption fails, and
        // even a matching digest would hit the per-row shard check.
        let mut swapped = recs.clone();
        let a = swapped[0][6..22].to_vec();
        let b = swapped[1][6..22].to_vec();
        swapped[0][6..22].copy_from_slice(&b);
        swapped[1][6..22].copy_from_slice(&a);
        assert_eq!(open(&first.root, &swapped, &k, "acct", "dev", None).err(), Some(Code::SnapshotRejected));

        // Tampered record body and tampered root.
        let mut bad = recs.clone();
        let last = bad[0].len() - 1; bad[0][last] ^= 1;
        assert_eq!(open(&first.root, &bad, &k, "acct", "dev", None).err(), Some(Code::SnapshotRejected));
        let mut root = first.root.clone(); root[8] ^= 1;
        assert_eq!(open(&root, &recs, &k, "acct", "dev", None).err(), Some(Code::SnapshotRejected));
    }

    #[test]
    fn crash_between_record_writes_keeps_the_previous_root_openable() {
        let k = keys();
        let s = sample();
        let first = sealed_all(&s, &k);
        let mut store: BTreeMap<String, Vec<u8>> = first.puts.iter().cloned().collect();
        let mut next = s.duplicate();
        next.revision += 1;
        let changed: Vec<Vec<u8>> = next.rows.keys().filter(|k| !k.starts_with(b"big")).cloned().collect();
        for key in &changed { next.rows.insert(key.clone(), b"v2".to_vec()); }
        let second = seal(&next, &first.manifest, &touched(&s, &next, &changed), &k, "acct", "dev", None).unwrap();
        assert!(second.puts.len() >= 2);
        // A non-atomic host writes the new records one by one and dies after
        // each: the old root still opens to the old state; new ones are stale.
        for (i, (n, r)) in second.puts.iter().enumerate() {
            store.insert(n.clone(), r.clone());
            let all: Vec<Vec<u8>> = store.values().cloned().collect();
            let o = open(&first.root, &all, &k, "acct", "dev", None).unwrap();
            assert_eq!(o.state.rows, s.rows);
            assert_eq!(o.stale.len(), i + 1);
            // The new root is not openable until every new record is there.
            let r2 = open(&second.root, &all, &k, "acct", "dev", None);
            assert_eq!(r2.is_ok(), i + 1 == second.puts.len());
        }
    }

    #[test]
    fn empty_shard_is_removed_and_large_rows_move_records() {
        let k = keys();
        let s = sample();
        let first = sealed_all(&s, &k);
        let mut next = s.duplicate();
        next.revision += 1;
        next.rows.insert(b"big-history".to_vec(), vec![2; 10]); // drops below SOLO_BYTES
        let t = touched(&s, &next, &[b"big-history".to_vec()]);
        assert_eq!(t.len(), 2);
        let second = seal(&next, &first.manifest, &t, &k, "acct", "dev", None).unwrap();
        assert_eq!(second.manifest.len(), first.manifest.len() - 1 + usize::from(!first.manifest.contains_key(&k.id(&shard(b"big-history", &[2; 10])))));
        let mut store: BTreeMap<String, Vec<u8>> = first.puts.iter().cloned().collect();
        for (n, r) in &second.puts { store.insert(n.clone(), r.clone()); }
        for n in &second.obsolete { store.remove(n); }
        let o = open(&second.root, &store.values().cloned().collect::<Vec<_>>(), &k, "acct", "dev", None).unwrap();
        assert_eq!(o.state.rows, next.rows);
    }
}
