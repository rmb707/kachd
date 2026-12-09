//! Contact trust, persisted only through the native prepare/persist/confirm
//! transaction. A DS response never replaces an existing AIK pin. This is not
//! yet an effective device set: revocation and MLS roster policy follow.

use crate::{codec, enrollment, ops::Code};
use ed25519_dalek::{Signature, VerifyingKey};
use kachd_secure_core_spike::{Diff, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub(crate) const VERSION: u32 = 1;
pub(crate) const MAX_LIST_BYTES: usize = 16 * 1024;
pub(crate) const MAX_CHAIN_LISTS: usize = 32;
const MAX_ROW_BYTES: usize = 64 * 1024;
const MAX_CONTACTS: usize = 1024;
const MAX_INTEGER: u64 = (1 << 53) - 1;
const PREFIX: &[u8] = b"kachd-native/v1/contact/";
const OWN_KEY: &[u8] = b"kachd-native/v1/own-list";
const DOMAIN: &[u8] = b"kachd/devlist/v1\0";

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignedList {
    pub list_body: String,
    pub list_signature: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Device {
    pub(crate) id: String,
    pub(crate) mls: String,
    pub(crate) auth: String,
    pub(crate) platform: String,
    pub(crate) approve: bool,
    pub(crate) added: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct List {
    pub(crate) v: u8,
    pub(crate) user: String,
    pub(crate) aik: String,
    pub(crate) gen: u32,
    pub(crate) seq: u64,
    pub(crate) prev: String,
    pub(crate) ts: u64,
    pub(crate) devices: Vec<Device>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Conflict {
    reason: String,
    incoming: SignedList,
    #[serde(default, skip_serializing_if="Option::is_none")]
    trusted: Option<SignedList>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Row {
    v: u8,
    user: String,
    aik: String,
    generation: u32,
    sequence: u64,
    head: String,
    current: SignedList,
    conflict: Option<Conflict>,
    #[serde(default, skip_serializing_if = "is_false")]
    self_retired: bool,
}
fn is_false(value: &bool) -> bool { !*value }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Evidence {
    reason: String,
    trusted: SignedList,
    conflicting: SignedList,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PeerIdentity {
    status: &'static str,
    user_id: String,
    /// Only means a cryptographically checked list under the local TOFU pin.
    /// It is NOT permission to send: revocations and roster policy are separate.
    list_verified: bool,
    aik: Option<String>,
    generation: Option<u32>,
    sequence: Option<u64>,
    head: Option<String>,
    devices: Vec<Device>,
    evidence: Option<Evidence>,
    #[serde(skip)]
    self_retired: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OwnIdentity {
    #[serde(flatten)]
    state: PeerIdentity,
    /// Exact local ID + MLS/auth tuple is present in the signed list. This
    /// does not apply revocations and is never permission to send.
    self_listed: bool,
    /// Monotonic local exclusion, including removals within one accepted batch.
    self_retired: bool,
}

pub(crate) struct Verified {
    pub(crate) list: List,
    pub(crate) head: String,
}

pub(crate) fn user_id(text: &str) -> Result<[u8; 16], Code> {
    enrollment::uuid(text)
}

fn key(user: &str) -> Result<Vec<u8>, Code> {
    let mut key = PREFIX.to_vec();
    key.extend_from_slice(&user_id(user)?);
    Ok(key)
}

fn bytes(text: &str, size: usize) -> Result<Vec<u8>, Code> {
    let bytes = codec::b64(text, size)?;
    if bytes.len() != size || codec::to_b64(&bytes) != text {
        return Err(Code::InvalidInput);
    }
    Ok(bytes)
}

pub(crate) fn bounded(input: &SignedList) -> Result<(), Code> {
    let body = codec::b64(&input.list_body, MAX_LIST_BYTES)?;
    if body.is_empty() || codec::to_b64(&body) != input.list_body {
        return Err(Code::InvalidInput);
    }
    bytes(&input.list_signature, 64)?;
    Ok(())
}

pub(crate) fn verify(input: &SignedList, user: &str) -> Result<Verified, Code> {
    bounded(input)?;
    let body = codec::b64(&input.list_body, MAX_LIST_BYTES)?;
    // All v1 strings are ASCII identifiers/base64url/platform tokens. No
    // legal field needs escaping or whitespace. Struct deserialization also
    // rejects duplicate/unknown keys and floating/exponent integer aliases.
    // Key order remains arbitrary; signed bytes are never reserialized.
    if body
        .iter()
        .any(|b| !b.is_ascii() || b.is_ascii_whitespace() || *b == b'\\')
    {
        return Err(Code::InvalidInput);
    }
    let list: List = serde_json::from_slice(&body).map_err(|_| Code::InvalidInput)?;
    if list.user != user { return Err(Code::InvalidInput); }
    verify_parsed(input, body, list, 1, DOMAIN)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrderedListWire {
    v: u8, user: String, aik: String, gen: u32, seq: u64,
    prev: String, ts: u64, devices: Vec<Device>,
    admissions: crate::admission_commitment::Commitment,
}

/// Separate verifier: existing v1 entry points never accept a v2 envelope.
pub(crate) fn verify_ordered(input: &SignedList, user: &str) -> Result<(Verified, crate::admission_commitment::Commitment), Code> {
    bounded(input)?;
    let body = codec::b64(&input.list_body, MAX_LIST_BYTES)?;
    if body.first() != Some(&b'{') || body.iter().any(|b| !b.is_ascii() || b.is_ascii_whitespace() || *b == b'\\')
        || body.windows(2).any(|w| w == b":-") { return Err(Code::InvalidInput); }
    let shape: serde_json::Value = serde_json::from_slice(&body).map_err(|_| Code::InvalidInput)?;
    if !shape.get("admissions").is_some_and(|v| v.is_object()) ||
        !shape.get("devices").and_then(|v| v.as_array()).is_some_and(|ds| ds.iter().all(|d| d.is_object())) { return Err(Code::InvalidInput); }
    let wire: OrderedListWire = serde_json::from_slice(&body).map_err(|_| Code::InvalidInput)?;
    if wire.user != user || wire.seq < 2 { return Err(Code::InvalidInput); }
    crate::admission_commitment::advance(&wire.admissions.root, wire.admissions.count, &[]).map_err(|_| Code::InvalidInput)?;
    let list = List { v: wire.v, user: wire.user, aik: wire.aik, gen: wire.gen, seq: wire.seq,
        prev: wire.prev, ts: wire.ts, devices: wire.devices };
    Ok((verify_parsed(input, body, list, 2, b"kachd/devlist/v2\0")?, wire.admissions))
}

fn ordered_key(raw: &[u8]) -> Result<(), Code> {
    let raw: [u8;32]=raw.try_into().map_err(|_|Code::InvalidInput)?;
    let key=VerifyingKey::from_bytes(&raw).map_err(|_|Code::InvalidInput)?;
    let point=key.to_edwards();
    if key.is_weak() || !point.is_torsion_free() || point.compress().to_bytes()!=raw { return Err(Code::InvalidInput); }
    Ok(())
}

fn verify_parsed(input: &SignedList, body: Vec<u8>, list: List, version: u8, domain: &[u8]) -> Result<Verified, Code> {
    if list.v != version
        || list.gen == 0
        || list.gen > i32::MAX as u32
        || list.seq == 0
        || list.seq > MAX_INTEGER
        || list.ts > MAX_INTEGER
        || list.devices.len() > 32 || (version == 1 && list.devices.is_empty())
    {
        return Err(Code::InvalidInput);
    }
    user_id(&list.user)?;
    let aik: [u8; 32] = bytes(&list.aik, 32)?
        .try_into()
        .map_err(|_| Code::InvalidInput)?;
    let previous = bytes(&list.prev, 32)?;
    if list.gen == 1 && list.seq == 1 && previous.iter().any(|b| *b != 0) {
        return Err(Code::InvalidInput);
    }
    let sig = bytes(&input.list_signature, 64)?;
    let public = VerifyingKey::from_bytes(&aik).map_err(|_| Code::InvalidInput)?;
    if version == 2 { ordered_key(&aik)?; }
    let signature = Signature::from_slice(&sig).map_err(|_| Code::InvalidInput)?;
    let mut signed = domain.to_vec();
    signed.extend_from_slice(&body);
    public
        .verify_strict(&signed, &signature)
        .map_err(|_| Code::CommandFailed)?;
    let mut ids = HashSet::new();
    let mut keys = HashSet::new();
    let mut auth_keys = HashSet::new();
    for device in &list.devices {
        user_id(&device.id)?;
        let mls=bytes(&device.mls, 32)?;
        if version == 2 { ordered_key(&mls)?; }
        let auth = bytes(&device.auth, 65)?;
        if auth[0] != 4
            || p256::PublicKey::from_sec1_bytes(&auth).is_err()
            || !ids.insert(&device.id)
            || !keys.insert(&device.mls)
            || (version == 2 && !auth_keys.insert(&device.auth))
            || device.added > list.ts
            || !matches!(
                device.platform.as_str(),
                "android" | "ios" | "macos" | "windows" | "linux" | "web"
            )
        {
            return Err(Code::InvalidInput);
        }
    }
    let mut hash = Sha256::new();
    hash.update(&body);
    hash.update(&sig);
    Ok(Verified {
        list,
        head: codec::to_b64(&hash.finalize()),
    })
}

fn load(engine: &Engine, user: &str) -> Result<Option<Row>, Code> {
    load_at(engine, user, &key(user)?)
}
fn load_at(engine: &Engine, user: &str, key: &[u8]) -> Result<Option<Row>, Code> {
    load_origin(engine, user, key, false)
}
fn load_origin(engine: &Engine, user: &str, key: &[u8], ordered: bool) -> Result<Option<Row>, Code> {
    let values = engine.storage().values.read().map_err(|_| Code::Internal)?;
    let Some(encoded) = values.get(key) else {
        return Ok(None);
    };
    if encoded.len() > MAX_ROW_BYTES {
        return Err(Code::SnapshotRejected);
    }
    let row: Row = serde_json::from_slice(encoded).map_err(|_| Code::SnapshotRejected)?;
    if !(row.v == 1 || (ordered && row.v == 2)) || row.user != user {
        return Err(Code::SnapshotRejected);
    }
    let current = verify(&row.current, user).map_err(|_| Code::SnapshotRejected)?;
    if row.aik != current.list.aik
        || row.generation != current.list.gen
        || row.sequence != current.list.seq
        || row.head != current.head
    {
        return Err(Code::SnapshotRejected);
    }
    if let Some(conflict) = &row.conflict {
        if !matches!(
            conflict.reason.as_str(),
            "equivocation" | "chain_conflict" | "identity_changed"
        ) {
            return Err(Code::SnapshotRejected);
        }
        verify(&conflict.incoming, user).map_err(|_| Code::SnapshotRejected)?;
        if let Some(trusted) = &conflict.trusted {
            let old=verify(trusted,user).map_err(|_| Code::SnapshotRejected)?;
            let incoming=verify(&conflict.incoming,user).map_err(|_| Code::SnapshotRejected)?;
            if old.list.aik!=row.aik || incoming.list.aik!=row.aik || old.list.gen!=row.generation
                || incoming.list.gen!=row.generation || old.list.seq!=incoming.list.seq || old.head==incoming.head {
                return Err(Code::SnapshotRejected);
            }
        }
    }
    Ok(Some(row))
}

fn view(row: Option<&Row>, user: &str, status: &'static str) -> Result<PeerIdentity, Code> {
    let list_verified = matches!(status, "pinned_first" | "pinned_enrollment" | "updated" | "unchanged" | "pinned")
        && row.is_some_and(|r| r.conflict.is_none());
    Ok(PeerIdentity {
        status,
        user_id: user.to_owned(),
        list_verified,
        aik: row.map(|r| r.aik.clone()),
        generation: row.map(|r| r.generation),
        sequence: row.map(|r| r.sequence),
        head: row.map(|r| r.head.clone()),
        devices: if list_verified {
            verify(&row.ok_or(Code::Internal)?.current, user)?
                .list
                .devices
        } else {
            vec![]
        },
        self_retired: row.is_some_and(|r| r.self_retired),
        evidence: row.and_then(|r| {
            r.conflict.as_ref().map(|c| Evidence {
                reason: c.reason.clone(),
                trusted: c.trusted.clone().unwrap_or_else(|| r.current.clone()),
                conflicting: c.incoming.clone(),
            })
        }),
    })
}

fn put(engine: &Engine, row: &Row) -> Result<Diff, Code> {
    put_at(engine, row, key(&row.user)?, true)
}
fn put_at(engine: &Engine, row: &Row, key: Vec<u8>, peer: bool) -> Result<Diff, Code> {
    let values = engine.storage().values.read().map_err(|_| Code::Internal)?;
    if peer && !values.contains_key(&key)
        && values.keys().filter(|k| k.starts_with(PREFIX)).count() >= MAX_CONTACTS
    {
        return Err(Code::StateTooLarge);
    }
    let encoded = serde_json::to_vec(row).map_err(|_| Code::Internal)?;
    if encoded.len() > MAX_ROW_BYTES {
        return Err(Code::StateTooLarge);
    }
    Ok(Diff {
        puts: vec![(key, encoded)],
        deletes: vec![],
    })
}

pub(crate) fn read(engine: &Engine, user: &str) -> Result<PeerIdentity, Code> {
    let row = load(engine, user)?;
    view(
        row.as_ref(),
        user,
        if row.is_none() {
            "unknown"
        } else if row.as_ref().is_some_and(|r| r.conflict.is_some()) {
            "blocked"
        } else {
            "pinned"
        },
    )
}

/// An own-account pin is created only from the locally confirmed enrollment.
/// The initial signed body is deterministic, including its exact field order.
fn own_row(engine: &Engine, user: &str, device: &str) -> Result<(Option<Row>, Row), Code> {
    let initial = enrollment::confirmed_list(engine, user, device)?;
    let anchor = verify(&initial, user).map_err(|_| Code::SnapshotRejected)?;
    let original = load_at(engine, user, OWN_KEY)?;
    if let Some(row) = &original {
        if row.aik != anchor.list.aik || row.generation != anchor.list.gen
            || (row.sequence == 1 && row.head != anchor.head) {
            return Err(Code::SnapshotRejected);
        }
    }
    Ok((original, Row {
        v: 1, user: user.to_owned(), aik: anchor.list.aik,
        generation: anchor.list.gen, sequence: anchor.list.seq, head: anchor.head,
        current: initial, conflict: None, self_retired: false,
    }))
}

fn local_tuple(anchor: &Row) -> Result<Device, Code> {
    verify(&anchor.current, &anchor.user)?.list.devices.first().cloned().ok_or(Code::SnapshotRejected)
}
fn contains_local(devices: &[Device], local: &Device) -> bool {
    devices.iter().any(|d| d.id == local.id && d.mls == local.mls && d.auth == local.auth)
}
fn own_state(anchor: &Row, state: PeerIdentity) -> Result<OwnIdentity, Code> {
    let local = local_tuple(anchor)?;
    let self_listed = state.list_verified && contains_local(&state.devices, &local);
    let self_retired = state.self_retired;
    Ok(OwnIdentity { state, self_listed, self_retired })
}

pub(crate) fn read_own(engine: &Engine, user: &str, device: &str) -> Result<(Diff, OwnIdentity), Code> {
    if let Some(anchor)=crate::recovery_admission::anchor(engine,user,device)? {
        let (_,policy,blocked)=crate::ordered_history::own_policy(engine,user,device)?;
        let v=policy.view().map_err(|_|Code::CommandFailed)?;
        let (current,_)=verify_ordered(&policy.cached(v.sequence).map_err(|_|Code::CommandFailed)?,user)?;
        let local=anchor.local.ok_or(Code::SnapshotRejected)?;
        let active=!blocked && !anchor.self_retired && v.eligible.iter().any(|d|d.id==local.id&&d.mls==local.mls&&d.auth==local.auth);
        return Ok((Diff::default(),OwnIdentity{self_listed:contains_local(&current.list.devices,&local),self_retired:!active,
            state:PeerIdentity{status:if blocked{"blocked"}else{"ordered_recovered"},user_id:user.into(),list_verified:true,
            aik:Some(current.list.aik),generation:Some(1),sequence:Some(v.sequence),head:Some(v.head),devices:current.list.devices,evidence:None,self_retired:!active}}));
    }
    let (original, anchor) = own_row(engine, user, device)?;
    if let Some(mut row) = original {
        let local = local_tuple(&anchor)?;
        let checks=if row.self_retired {vec![]}else{crate::authority_history::legacy_checks(engine,user,&row.aik,row.generation)?};
        let excluded = !contains_local(&verify(&row.current, user)?.list.devices, &local) || historical_exclusion(&row,&local,&checks)?;
        let diff = if excluded && !row.self_retired {
            row.self_retired = true;
            put_at(engine, &row, OWN_KEY.to_vec(), false)?
        } else { Diff::default() };
        let status = if row.conflict.is_some() { "blocked" } else { "pinned" };
        return Ok((diff, own_state(&anchor, view(Some(&row), user, status)?)?));
    }
    Ok((put_at(engine, &anchor, OWN_KEY.to_vec(), false)?, own_state(&anchor, view(Some(&anchor), user, "pinned_enrollment")?)?))
}

/// Auth uses the same native-owned membership and sticky exclusion facts as
/// own_identity. Checking must not establish a first-use pin or mutate state.
/// Legacy history is inspected even before its retirement marker is migrated.
pub(crate) fn local_auth_allowed(engine: &Engine, user: &str, device: &str) -> Result<bool, Code> {
    if let Some(allowed) = crate::ordered_history::own_auth_allowed(engine, user, device)? {
        return Ok(allowed);
    }
    let (_, own) = read_own(engine, user, device)?;
    Ok(own.state.list_verified && own.self_listed && !own.self_retired)
}

pub(crate) fn update_own(engine: &Engine, user: &str, device: &str, lists: &[SignedList])
    -> Result<(Diff, OwnIdentity), Code>
{
    let (original, anchor) = own_row(engine, user, device)?;
    // Explicitly persist the enrollment anchor with own_identity first. A DS
    // response can never become a first-use anchor, even for migrated states.
    if original.is_none() { return Err(Code::CommandFailed); }
    if original.as_ref().is_some_and(|row| row.conflict.is_some()) {
        return Ok((Diff::default(), own_state(&anchor, view(original.as_ref(), user, "blocked")?)?));
    }
    // Another self-signed AIK has no authority over our locally enrolled
    // identity. It cannot create a permanent account lockout. Verify the
    // entire batch first; no valid prefix is committed on this refusal.
    for signed in lists {
        let incoming = verify(signed, user)?;
        if incoming.list.aik != anchor.aik {
            return Ok((Diff::default(), own_state(&anchor, view(original.as_ref(), user, "foreign_identity")?)?));
        }
    }
    let local = local_tuple(&anchor)?;
    let (diff, state) = update_at(engine, user, lists, false, Some(&local))?;
    Ok((diff, own_state(&anchor, state)?))
}

pub(crate) fn update(
    engine: &Engine,
    user: &str,
    lists: &[SignedList],
    allow_first_use: bool,
) -> Result<(Diff, PeerIdentity), Code> {
    update_at(engine, user, lists, allow_first_use, None)
}
fn update_at(engine: &Engine, user: &str, lists: &[SignedList], allow_first_use: bool, own_local: Option<&Device>)
    -> Result<(Diff, PeerIdentity), Code>
{
    if !(1..=MAX_CHAIN_LISTS).contains(&lists.len()) {
        return Err(Code::InvalidInput);
    }
    let own = own_local.is_some();
    let original = if own { load_at(engine, user, OWN_KEY)? } else { load(engine, user)? };
    let persist = |row: &Row| if own { put_at(engine, row, OWN_KEY.to_vec(), false) } else { put(engine, row) };
    if original.as_ref().is_some_and(|r| r.conflict.is_some()) {
        return Ok((Diff::default(), view(original.as_ref(), user, "blocked")?));
    }
    if original.is_none() && !allow_first_use {
        return Ok((Diff::default(), view(None, user, "unknown")?));
    }
    let known_history = if let Some(row)=&original {
        Some(crate::authority_history::known(engine,user,&row.aik,row.generation)?)
    } else { None };
    let mut candidate = original.clone();
    let mut changed = false;
    if let (Some(local), Some(row)) = (own_local, candidate.as_mut()) {
        if !row.self_retired && !contains_local(&verify(&row.current, user)?.list.devices, local) {
            row.self_retired = true;
            changed = true;
        }
    }
    if let (Some(local),Some(row),Some(archive))=(own_local,candidate.as_mut(),known_history.as_ref()) {
        if !row.self_retired && historical_exclusion(row,local,&archive.retirement_checks)? {
            row.self_retired=true;changed=true;
        }
    }
    for signed in lists {
        let incoming = verify(signed, user)?;
        let Some(current) = candidate.as_mut() else {
            candidate = Some(Row {
                v: 1,
                user: user.to_owned(),
                aik: incoming.list.aik,
                generation: incoming.list.gen,
                sequence: incoming.list.seq,
                head: incoming.head,
                current: signed.clone(),
                conflict: None,
                self_retired: false,
            });
            changed = true;
            continue;
        };
        if incoming.list.gen==current.generation && incoming.list.aik==current.aik {
            if let Some(archive)=&known_history { if let Some(known)=archive.head(incoming.list.seq) {
                if known.head!=incoming.head {
                    let trusted=archive.get(incoming.list.seq)?.ok_or(Code::SnapshotRejected)?;
                    current.conflict=Some(Conflict{reason:"equivocation".into(),incoming:signed.clone(),trusted:Some(trusted.clone())});
                    return Ok((persist(current)?,view(Some(current),user,"equivocation")?));
                }
            }
        } }
        if incoming.list.gen < current.generation
            || (incoming.list.gen == current.generation
                && incoming.list.aik == current.aik
                && incoming.list.seq < current.sequence)
        {
            return Ok((
                Diff::default(),
                view(original.as_ref(), user, "rollback_rejected")?,
            ));
        }
        let conflict =
            if incoming.list.gen != current.generation || incoming.list.aik != current.aik {
                Some("identity_changed")
            } else if incoming.list.seq == current.sequence {
                if incoming.head == current.head {
                    continue;
                }
                Some("equivocation")
            } else if incoming.list.seq != current.sequence + 1 {
                return Ok((
                    Diff::default(),
                    view(original.as_ref(), user, "history_required")?,
                ));
            } else if incoming.list.prev != current.head {
                Some("chain_conflict")
            } else {
                None
            };
        if let Some(reason) = conflict {
            current.conflict = Some(Conflict {
                reason: reason.to_owned(),
                incoming: signed.clone(),
                trusted: None,
            });
            return Ok((persist(current)?, view(Some(current), user, reason)?));
        }
        if let Some(local) = own_local {
            current.self_retired |= !contains_local(&incoming.list.devices, local);
        }
        current.sequence = incoming.list.seq;
        current.head = incoming.head;
        current.current = signed.clone();
        changed = true;
    }
    let row = candidate.as_ref().ok_or(Code::Internal)?;
    let status = if original.is_none() {
        "pinned_first"
    } else if changed {
        "updated"
    } else {
        "unchanged"
    };
    Ok((
        if changed {
            persist(row)?
        } else {
            Diff::default()
        },
        view(Some(row), user, status)?,
    ))
}

pub(crate) struct OrderedAnchor {
    pub signed: SignedList,
    pub active: bool,
    pub blocked: bool,
    pub local: Option<Device>,
    pub self_retired: bool,
}
pub(crate) fn ordered_anchor(engine: &Engine, user: &str, account: &str, device: &str)
    -> Result<Option<OrderedAnchor>, Code> {
    let own = user == account;
    let row = load_origin(engine, user, &if own { OWN_KEY.to_vec() } else { key(user)? }, true)?;
    let Some(row) = row else { return if own { crate::recovery_admission::anchor(engine,account,device) } else { Ok(None) } };
    let local = if own {
        let initial = enrollment::confirmed_list(engine, account, device)?;
        let initial = verify(&initial, account).map_err(|_| Code::SnapshotRejected)?;
        if row.aik != initial.list.aik || row.generation != initial.list.gen
            || (row.sequence == 1 && row.head != initial.head) { return Err(Code::SnapshotRejected); }
        Some(initial.list.devices.first().cloned().ok_or(Code::SnapshotRejected)?)
    } else { None };
    Ok(Some(OrderedAnchor { signed: row.current, active: row.v == 2,
        blocked: row.conflict.is_some(), local, self_retired: row.self_retired }))
}
/// The original signed pin is retained. Storage v2 is a deliberate fence:
/// v1 readers reject it instead of returning obsolete positive authority.
pub(crate) fn activate_ordered(engine: &Engine, user: &str, account: &str, retire: bool) -> Result<Diff, Code> {
    let own = user == account;
    let key = if own { OWN_KEY.to_vec() } else { key(user)? };
    let Some(mut row) = load_origin(engine, user, &key, true)? else {
        return if own {crate::recovery_admission::mark_retired(engine,account,retire)}else{Err(Code::CommandFailed)};
    };
    row.v = 2;
    if own { row.self_retired |= retire; }
    put_at(engine, &row, key, !own)
}

/// Policy may inspect an existing pin, but cannot establish first use.
pub(crate) fn authority_pin(engine: &Engine, user: &str, account: &str, device: &str)
    -> Result<Option<(SignedList, bool)>, Code> {
    if user==account { if let Some(a)=crate::recovery_admission::anchor(engine,account,device)? {return Ok(Some((a.signed,a.blocked)))} }
    let row = if user == account { own_row(engine, user, device)?.0 } else { load(engine,user)? };
    Ok(row.map(|r| (r.current, r.conflict.is_some())))
}

fn historical_exclusion(row:&Row,local:&Device,lists:&[SignedList])->Result<bool,Code> {
    for signed in lists {
        let checked=verify(signed,&row.user)?;
        if checked.list.aik!=row.aik || checked.list.gen!=row.generation || checked.list.seq>row.sequence {return Err(Code::SnapshotRejected)}
        if !contains_local(&checked.list.devices,local){return Ok(true)}
    }
    Ok(false)
}

/// History caller must first authenticate each list's connection to an existing
/// pin. This can recover an exclusion discarded by a previous native binary.
/// The own marker and history rows are committed in the same sealed transaction.
pub(crate) fn retire_from_history(engine:&Engine,user:&str,device:&str,lists:&[SignedList])->Result<Diff,Code> {
    let (original,anchor)=own_row(engine,user,device)?;
    let mut row=original.ok_or(Code::CommandFailed)?;
    if row.self_retired {return Ok(Diff::default())}
    let local=local_tuple(&anchor)?;
    if historical_exclusion(&row,&local,lists)? {
        row.self_retired=true;
        return put_at(engine,&row,OWN_KEY.to_vec(),false)
    }
    Ok(Diff::default())
}

/// Preserve both signed statements at the same historical sequence.
pub(crate) fn history_conflict(engine: &Engine, user: &str, account: &str, device:&str,
    trusted: &SignedList, incoming: &SignedList, checks:&[SignedList]) -> Result<Diff, Code> {
    let own=user==account;
    let mut row=if own {load_at(engine,user,OWN_KEY)?} else {load(engine,user)?}.ok_or(Code::CommandFailed)?;
    if own && !row.self_retired {
        let (_,anchor)=own_row(engine,user,device)?;
        row.self_retired=historical_exclusion(&row,&local_tuple(&anchor)?,checks)?;
    }
    row.conflict=Some(Conflict{reason:"equivocation".into(), incoming:incoming.clone(),trusted:Some(trusted.clone())});
    put_at(engine,&row,if own {OWN_KEY.to_vec()} else {key(user)?},!own)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kachd_secure_core_spike::WirePolicy;
    const PEER: &str = "f829e31a-147e-4a49-8dd5-46b50902350a";
    fn sample() -> SignedList {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/device-lists-v1.json")).unwrap();
        SignedList {
            list_body: fixture["cases"][0]["listBody"].as_str().unwrap().to_owned(),
            list_signature: fixture["cases"][0]["listSignature"]
                .as_str()
                .unwrap()
                .to_owned(),
        }
    }
    #[test]
    fn legacy_retirement_and_fork_have_one_combined_own_row_write() {
        let f:serde_json::Value=serde_json::from_str(include_str!("../tests/fixtures/pre-history-own-v1.json")).unwrap();
        let corpus:serde_json::Value=serde_json::from_str(include_str!("../tests/fixtures/own-sync-v1.json")).unwrap();
        let account=f["accountId"].as_str().unwrap();let device=f["deviceId"].as_str().unwrap();
        let key:[u8;32]=codec::b64(f["syntheticStorageKey"].as_str().unwrap(),32).unwrap().try_into().unwrap();
        let state=crate::snapshot::open(&codec::b64(f["legacyArchiveSnapshot"].as_str().unwrap(),crate::snapshot::MAX_SNAPSHOT_BYTES).unwrap(),&key,account,device).unwrap();
        let engine=Engine::from_rows(&Diff{puts:state.rows.iter().map(|(k,v)|(k.clone(),v.clone())).collect(),deletes:vec![]},WirePolicy::PureCiphertext).unwrap();
        let old=load_at(&engine,account,OWN_KEY).unwrap().unwrap();
        let checks=crate::authority_history::legacy_checks(&engine,account,&old.aik,1).unwrap();
        let trusted:SignedList=serde_json::from_value(corpus["lists"][34].clone()).unwrap();let incoming:SignedList=serde_json::from_value(corpus["fork35"].clone()).unwrap();
        let diff=history_conflict(&engine,account,account,device,&trusted,&incoming,&checks).unwrap();
        assert_eq!(diff.puts.len(),1);assert_eq!(diff.puts[0].0,OWN_KEY);
        let row:serde_json::Value=serde_json::from_slice(&diff.puts[0].1).unwrap();assert_eq!(row["self_retired"],true);assert_eq!(row["conflict"]["trusted"],corpus["lists"][34]);
        assert!(!load_at(&engine,account,OWN_KEY).unwrap().unwrap().self_retired);
    }

    #[test]
    fn contact_capacity_fails_closed_without_evicting_rows() {
        let engine = Engine::new(WirePolicy::PureCiphertext);
        {
            let mut values = engine.storage().values.write().unwrap();
            for i in 0..MAX_CONTACTS {
                let mut k = PREFIX.to_vec();
                k.extend_from_slice(&(i as u128).to_be_bytes());
                values.insert(k, vec![]);
            }
        }
        assert!(matches!(
            update(&engine, PEER, &[sample()], true),
            Err(Code::StateTooLarge)
        ));
        assert_eq!(engine.storage().values.read().unwrap().len(), MAX_CONTACTS);
        assert!(matches!(
            read(&engine, PEER),
            Ok(PeerIdentity {
                status: "unknown",
                ..
            })
        ));
    }
    #[test]
    fn malformed_or_oversized_persisted_contact_never_becomes_a_new_pin() {
        let engine = Engine::new(WirePolicy::PureCiphertext);
        for encoded in [vec![0; MAX_ROW_BYTES + 1], b"{}".to_vec()] {
            engine
                .storage()
                .values
                .write()
                .unwrap()
                .insert(key(PEER).unwrap(), encoded);
            assert!(matches!(read(&engine, PEER), Err(Code::SnapshotRejected)));
            assert!(matches!(
                update(&engine, PEER, &[sample()], true),
                Err(Code::SnapshotRejected)
            ));
        }
    }
}
