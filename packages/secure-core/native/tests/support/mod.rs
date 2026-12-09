//! Shared host store for the integration tests: record storage (snapshot
//! format v2) is the only host mode, so every test host keeps a root and its
//! records, exactly as `prepare` hands them over.
//!
//! The decoders below are independent test code (aes-gcm, hkdf, hmac) over
//! the documented layout in `docs/secure/SNAPSHOT-SPLIT.md`. They let tests
//! inspect sealed state, reseal a deliberately tampered state as a well-formed
//! v2 store, and produce a v1 (`KSN1`/`KSR1`) snapshot of the same state for
//! the one-time migration reader and for captured prior binaries. Nothing in
//! the library writes v1 any more.
#![allow(dead_code)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const DOMAIN: &[u8] = b"kachd-secure-native/records/v2\0";
const V1_DOMAIN: &[u8] = b"kachd-secure-native/snapshot\0";

/// The durable host store of one device: the root (or, before migration, a
/// v1 snapshot) and every sealed record by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Store {
    pub root: Option<String>,
    pub records: BTreeMap<String, String>,
}

impl Store {
    /// A store holding only a v1 snapshot (a committed v1 fixture).
    pub fn v1(snapshot: &str) -> Store {
        Store { root: Some(snapshot.into()), records: BTreeMap::new() }
    }

    /// Adds `snapshot` and `records` to an `open` request.
    pub fn open_fields(&self, r: &mut Value) {
        if let Some(root) = &self.root {
            r["snapshot"] = json!(root);
        }
        r["records"] = json!(self.records.values().collect::<Vec<_>>());
    }

    /// Checks an `open` reply and deletes the stale records it names.
    pub fn opened(&mut self, d: &Value) {
        assert_eq!(d["version"], 2, "record storage is the only host mode: {d}");
        assert!(d["migrationPending"].is_boolean(), "{d}");
        for name in d["stale"].as_array().expect("stale list") {
            assert!(self.records.remove(name.as_str().unwrap()).is_some(), "unknown stale {name}");
        }
    }

    /// The atomic host write: records, then the root, then the deletes.
    pub fn persist(&mut self, p: &Value) {
        for r in p["records"].as_array().expect("records") {
            self.records.insert(r["name"].as_str().unwrap().into(), r["record"].as_str().unwrap().into());
        }
        for n in p["obsolete"].as_array().expect("obsolete") {
            self.records.remove(n.as_str().unwrap());
        }
        self.root = Some(p["snapshot"].as_str().unwrap().into());
    }

    /// Total sealed bytes the host holds.
    pub fn sealed_len(&self) -> usize {
        self.root.iter().chain(self.records.values()).map(|s| URL_SAFE_NO_PAD.decode(s).unwrap().len()).sum()
    }

    /// Every sealed byte the host holds, concatenated (for plaintext scans).
    pub fn sealed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for s in self.root.iter().chain(self.records.values()) {
            out.extend(URL_SAFE_NO_PAD.decode(s).unwrap());
        }
        out
    }
}

/// Scope that the sealing binds.
pub struct Scope<'a> {
    pub key: &'a [u8; 32],
    pub account: &'a str,
    pub device: &'a str,
    pub realm: Option<[u8; 32]>,
}

/// Decrypted contents of a v2 store.
pub struct Plain {
    /// Root plaintext: `str account ‖ str device ‖ u64 revision ‖ u8 tag ‖
    /// manifest ‖ journal` (the tag sits at the same offset as in v1).
    pub root: Vec<u8>,
    pub revision: u64,
    pub tag: u8,
    /// Encoded journal (identical encoding in v1 and v2).
    pub journal: Vec<u8>,
    /// Record name → its sorted rows.
    pub records: BTreeMap<String, Vec<(Vec<u8>, Vec<u8>)>>,
}

impl Plain {
    /// Every row of the state, sorted by key.
    pub fn rows(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut rows: Vec<_> = self.records.values().flatten().cloned().collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    }

    /// Root plaintext followed by every record's rows (for byte scans).
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = self.root.clone();
        for (k, v) in self.records.values().flatten() {
            out.extend_from_slice(&(k.len() as u32).to_be_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(&(v.len() as u32).to_be_bytes());
            out.extend_from_slice(v);
        }
        out
    }
}

fn keys(storage: &[u8; 32], realm: Option<[u8; 32]>) -> [u8; 32] {
    let base = realm_storage(storage, realm);
    let mut seal = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(None, &base).expand(b"kachd/native/records/v2/seal", &mut seal).unwrap();
    seal
}

fn realm_storage(storage: &[u8; 32], realm: Option<[u8; 32]>) -> [u8; 32] {
    match realm {
        Some(id) => {
            let mut d = [0u8; 32];
            hkdf::Hkdf::<Sha256>::new(Some(&id), storage).expand(b"kachd/native/realm-storage/v1", &mut d).unwrap();
            d
        }
        None => *storage,
    }
}

fn aad(kind: &[u8], header: &[u8], s: &Scope<'_>) -> Vec<u8> {
    let mut a = DOMAIN.to_vec();
    a.extend_from_slice(kind);
    a.extend_from_slice(header);
    for id in [s.account, s.device] {
        a.extend_from_slice(&(id.len() as u32).to_be_bytes());
        a.extend_from_slice(id.as_bytes());
    }
    match s.realm {
        None => a.push(0),
        Some(id) => { a.push(1); a.extend_from_slice(&id); }
    }
    a
}

fn take_u32(b: &[u8], at: &mut usize) -> usize {
    let n = u32::from_be_bytes(b[*at..*at + 4].try_into().unwrap()) as usize;
    *at += 4;
    n
}

const ROOT_HEADER: usize = 26;
const RECORD_HEADER: usize = 42;

fn open_sealed(sealed: &[u8], header: usize, kind: &[u8], s: &Scope<'_>) -> Vec<u8> {
    let key = keys(s.key, s.realm);
    Aes256Gcm::new((&key).into())
        .decrypt(Nonce::from_slice(&sealed[header - 12..header]),
                 Payload { msg: &sealed[header..], aad: &aad(kind, &sealed[..header], s) })
        .expect("test store does not decrypt")
}

fn seal_with(header: &[u8], kind: &[u8], plain: &[u8], s: &Scope<'_>) -> Vec<u8> {
    let key = keys(s.key, s.realm);
    let mut header = header.to_vec();
    let n = header.len();
    getrandom::getrandom(&mut header[n - 12..]).unwrap();
    let ct = Aes256Gcm::new((&key).into())
        .encrypt(Nonce::from_slice(&header[n - 12..]), Payload { msg: plain, aad: &aad(kind, &header, s) })
        .unwrap();
    header.extend_from_slice(&ct);
    header
}

/// Decrypts a v2 store (root and every record it references).
pub fn decode(store: &Store, s: &Scope<'_>) -> Plain {
    let root = URL_SAFE_NO_PAD.decode(store.root.as_ref().expect("root")).unwrap();
    assert_eq!(&root[..4], b"KSN2", "not a v2 root");
    let plain = open_sealed(&root, ROOT_HEADER, b"root\0", s);
    let mut at = 0;
    for _ in 0..2 { let n = take_u32(&plain, &mut at); at += n; }
    let revision = u64::from_be_bytes(plain[at..at + 8].try_into().unwrap());
    at += 8;
    let tag = plain[at];
    at += 1;
    let n = take_u32(&plain, &mut at);
    let mut ids = Vec::new();
    for _ in 0..n {
        ids.push((plain[at..at + 16].to_vec(), u64::from_be_bytes(plain[at + 16..at + 24].try_into().unwrap())));
        at += 60;
    }
    let journal = plain[at..].to_vec();
    let mut records = BTreeMap::new();
    for (id, generation) in ids {
        let name = format!("{}-{:016x}", id.iter().map(|b| format!("{b:02x}")).collect::<String>(), generation);
        let sealed = URL_SAFE_NO_PAD.decode(store.records.get(&name).expect("referenced record")).unwrap();
        let body = open_sealed(&sealed, RECORD_HEADER, b"record\0", s);
        let mut at = 0;
        let count = take_u32(&body, &mut at);
        let mut rows = Vec::new();
        for _ in 0..count {
            let kl = take_u32(&body, &mut at);
            let k = body[at..at + kl].to_vec();
            at += kl;
            let vl = take_u32(&body, &mut at);
            let v = body[at..at + vl].to_vec();
            at += vl;
            rows.push((k, v));
        }
        records.insert(name, rows);
    }
    Plain { root: plain, revision, tag, journal, records }
}

// ---- the documented shard function (SNAPSHOT-SPLIT.md "Layout") ----

const SOLO_BYTES: usize = 8 * 1024;
const MLS_GROUP_LABELS: &[&[u8]] = &[
    b"Tree", b"GroupContext", b"InterimTranscriptHash", b"ConfirmationTag",
    b"MlsGroupJoinConfig", b"OwnLeafNodes", b"GroupState", b"QueuedProposal",
    b"ProposalQueueRefs", b"OwnLeafNodeIndex", b"EpochSecrets", b"ResumptionPsk",
    b"MessageSecrets", b"EpochKeyPairs",
];
const NATIVE_GROUP_PREFIXES: &[&[u8]] = &[
    b"kachd-native/v1/dm-candidate/", b"kachd-native/v1/dm-closure/",
    b"kachd-native/v1/dm-admission/", b"kachd-native/v1/dm-proof/",
    b"kachd-native/v1/dm-inbound/",
];

fn mls_group_id(rest: &[u8]) -> Option<Vec<u8>> {
    let rest = rest.strip_prefix(b"[").unwrap_or(rest);
    let mut rest = rest.strip_prefix(b"{\"value\":{\"vec\":[".as_slice())?;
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

/// Opaque record id of the shard a row belongs to.
fn record_id(name_key: &[u8; 32], k: &[u8], v: &[u8]) -> [u8; 16] {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<Sha256> as Mac>::new_from_slice(name_key).unwrap();
    let group = NATIVE_GROUP_PREFIXES.iter().find_map(|p| k.strip_prefix(*p).filter(|g| g.len() == 16).map(|g| g.to_vec()))
        .or_else(|| MLS_GROUP_LABELS.iter().find_map(|l| k.strip_prefix(*l).and_then(mls_group_id)));
    if v.len() >= SOLO_BYTES {
        mac.update(b"s"); mac.update(&(k.len() as u32).to_be_bytes()); mac.update(k);
    } else if let Some(g) = group {
        mac.update(b"g"); mac.update(&(g.len() as u32).to_be_bytes()); mac.update(&g);
    } else {
        let h = k.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ *b as u64).wrapping_mul(0x0000_0100_0000_01b3));
        mac.update(b"b"); mac.update(&[(h % 64) as u8]);
    }
    mac.finalize().into_bytes()[..16].try_into().unwrap()
}

fn name_key(s: &Scope<'_>) -> [u8; 32] {
    let base = realm_storage(s.key, s.realm);
    let mut k = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(None, &base).expand(b"kachd/native/records/v2/name", &mut k).unwrap();
    k
}

/// Seals `rows`, `tag` and the store's journal as a fresh, well-formed v2
/// store (independent encoder; every row placed in its correct record). Used
/// to build deliberately tampered states, so that the engine's refusal at open
/// comes from its semantic checks, not from a malformed store. A sanity test
/// (`records.rs`) shows an unchanged reseal opens and keeps working.
pub fn reseal(store: &Store, s: &Scope<'_>, rows: &[(Vec<u8>, Vec<u8>)], tag: u8) -> Store {
    let plain = decode(store, s);
    let nk = name_key(s);
    let mut shards: BTreeMap<[u8; 16], Vec<(&Vec<u8>, &Vec<u8>)>> = BTreeMap::new();
    let mut sorted: Vec<&(Vec<u8>, Vec<u8>)> = rows.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in sorted {
        shards.entry(record_id(&nk, k, v)).or_default().push((k, v));
    }
    let generation = plain.revision;
    let mut out = Store { root: None, records: BTreeMap::new() };
    let mut manifest = Vec::new();
    for (id, list) in &shards {
        let mut header = b"KSG2".to_vec();
        header.extend_from_slice(&2u16.to_be_bytes());
        header.extend_from_slice(id);
        header.extend_from_slice(&generation.to_be_bytes());
        header.extend_from_slice(&[0u8; 12]);
        let mut body = (list.len() as u32).to_be_bytes().to_vec();
        for (k, v) in list {
            body.extend_from_slice(&(k.len() as u32).to_be_bytes());
            body.extend_from_slice(k);
            body.extend_from_slice(&(v.len() as u32).to_be_bytes());
            body.extend_from_slice(v);
        }
        let sealed = seal_with(&header, b"record\0", &body, s);
        manifest.push((*id, sealed.len() as u32, <[u8; 32]>::from(Sha256::digest(&sealed))));
        let name = format!("{}-{:016x}", id.iter().map(|b| format!("{b:02x}")).collect::<String>(), generation);
        out.records.insert(name, URL_SAFE_NO_PAD.encode(&sealed));
    }
    let mut body = Vec::new();
    for id in [s.account, s.device] {
        body.extend_from_slice(&(id.len() as u32).to_be_bytes());
        body.extend_from_slice(id.as_bytes());
    }
    body.extend_from_slice(&plain.revision.to_be_bytes());
    body.push(tag);
    body.extend_from_slice(&(manifest.len() as u32).to_be_bytes());
    for (id, len, sha) in &manifest {
        body.extend_from_slice(id);
        body.extend_from_slice(&generation.to_be_bytes());
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(sha);
    }
    body.extend_from_slice(&plain.journal);
    let mut header = b"KSN2".to_vec();
    header.extend_from_slice(&2u16.to_be_bytes());
    header.extend_from_slice(&plain.revision.to_be_bytes());
    header.extend_from_slice(&[0u8; 12]);
    out.root = Some(URL_SAFE_NO_PAD.encode(seal_with(&header, b"root\0", &body, s)));
    out
}

/// The same committed state as one v1 snapshot (`KSN1`, or `KSR1` in a
/// realm), as the removed v1 writer produced it. Input for the migration
/// reader and for captured prior binaries only.
pub fn to_v1(store: &Store, s: &Scope<'_>) -> String {
    let plain = decode(store, s);
    let rows = plain.rows();
    let mut body = Vec::new();
    for id in [s.account, s.device] {
        body.extend_from_slice(&(id.len() as u32).to_be_bytes());
        body.extend_from_slice(id.as_bytes());
    }
    body.extend_from_slice(&plain.revision.to_be_bytes());
    body.push(plain.tag);
    body.extend_from_slice(&(rows.len() as u32).to_be_bytes());
    for (k, v) in &rows {
        body.extend_from_slice(&(k.len() as u32).to_be_bytes());
        body.extend_from_slice(k);
        body.extend_from_slice(&(v.len() as u32).to_be_bytes());
        body.extend_from_slice(v);
    }
    body.extend_from_slice(&plain.journal);
    let mut header = Vec::with_capacity(26);
    header.extend_from_slice(if s.realm.is_some() { b"KSR1" } else { b"KSN1" });
    header.extend_from_slice(&1u16.to_be_bytes());
    header.extend_from_slice(&plain.revision.to_be_bytes());
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).unwrap();
    header.extend_from_slice(&nonce);
    let mut a = V1_DOMAIN.to_vec();
    a.extend_from_slice(&header);
    for id in [s.account, s.device] {
        a.extend_from_slice(&(id.len() as u32).to_be_bytes());
        a.extend_from_slice(id.as_bytes());
    }
    if let Some(id) = s.realm { a.extend_from_slice(b"kachd/realm/v1\0"); a.extend_from_slice(&id); }
    let key = realm_storage(s.key, s.realm);
    let ct = Aes256Gcm::new((&key).into()).encrypt(Nonce::from_slice(&nonce), Payload { msg: &body, aad: &a }).unwrap();
    header.extend_from_slice(&ct);
    URL_SAFE_NO_PAD.encode(header)
}

/// Decrypts a v1 snapshot (committed fixtures) with the same scope.
pub fn v1_plaintext(snapshot: &str, s: &Scope<'_>) -> Vec<u8> {
    let sealed = URL_SAFE_NO_PAD.decode(snapshot).unwrap();
    let (header, rest) = sealed.split_at(26);
    let mut a = V1_DOMAIN.to_vec();
    a.extend_from_slice(header);
    for id in [s.account, s.device] {
        a.extend_from_slice(&(id.len() as u32).to_be_bytes());
        a.extend_from_slice(id.as_bytes());
    }
    if let Some(id) = s.realm { a.extend_from_slice(b"kachd/realm/v1\0"); a.extend_from_slice(&id); }
    let key = realm_storage(s.key, s.realm);
    Aes256Gcm::new((&key).into()).decrypt(Nonce::from_slice(&header[14..26]), Payload { msg: rest, aad: &a }).unwrap()
}
