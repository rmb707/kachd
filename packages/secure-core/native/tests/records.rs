//! Record storage (snapshot format v2) through the C ABI against the real
//! OpenMLS engine: per-record writes, crash between record writes, record
//! swap/replay refusal, one-time migration from v1, the refusal of the removed
//! whole-snapshot host mode, and realms.
//! Synthetic data only. See `docs/secure/SNAPSHOT-SPLIT.md`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use kachd_secure::{kachd_secure_call, kachd_secure_free};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};

mod support;

static SERIAL: Mutex<()> = Mutex::new(());
static OP: AtomicU32 = AtomicU32::new(1);

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn call(req: &Value) -> Value {
    let input = req.to_string();
    let mut n = 0usize;
    // SAFETY: `input` is live for the call and `n` is a live usize.
    let p = unsafe { kachd_secure_call(input.as_ptr(), input.len(), &mut n) };
    // SAFETY: `p`/`n` were just returned and are freed once below.
    let out = unsafe { std::slice::from_raw_parts(p, n) }.to_vec();
    // SAFETY: exact pointer/length from `kachd_secure_call`.
    unsafe { kachd_secure_free(p, n) };
    serde_json::from_slice(&out).unwrap()
}

fn data(resp: Value) -> Value {
    assert_eq!(resp["ok"], true, "error {}", resp["error"]);
    resp["data"].clone()
}

fn err_code(resp: &Value) -> String {
    let code = resp["error"]["code"].as_str().unwrap_or_else(|| panic!("not an error: {resp}")).to_owned();
    assert_eq!(resp, &json!({"ok": false, "error": {"code": code}}));
    code
}

fn oid(tag: &str) -> String {
    format!("{tag}-{:08}", OP.fetch_add(1, Ordering::Relaxed))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn b64d(s: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s.as_str().unwrap()).unwrap()
}

fn roster() -> Value {
    json!({"kind": 2, "conversation_id": hex(&[0xC0; 16]), "owner": hex(&[1; 16]),
           "members": [hex(&[1; 16]), hex(&[2; 16])], "meta_commitment": hex(&[0; 32]), "version": 1})
}

/// A host that keeps exactly what `prepare` hands it: a root and its records.
struct Host {
    account: String,
    device: String,
    key: [u8; 32],
    realm: Option<String>,
    root: Option<String>,
    records: BTreeMap<String, String>,
    handle: Option<String>,
    last_open: Value,
}

impl Host {
    fn new(account: &str, device: &str, seed: u8) -> Host {
        let mut h = Host { account: account.into(), device: device.into(), key: [seed; 32], realm: None,
                           root: None, records: BTreeMap::new(), handle: None, last_open: Value::Null };
        h.open();
        h
    }

    fn open_req(&self) -> Value {
        let mut r = json!({"op": "open", "accountId": self.account, "deviceId": self.device,
                           "storageKey": URL_SAFE_NO_PAD.encode(self.key)});
        if let Some(root) = &self.root { r["snapshot"] = json!(root); }
        r["records"] = json!(self.records.values().collect::<Vec<_>>());
        if let Some(realm) = &self.realm { r["realmId"] = json!(realm); }
        r
    }

    fn try_open(&mut self) -> Value {
        let r = call(&self.open_req());
        if r["ok"] == true {
            let d = r["data"].clone();
            self.handle = Some(d["handle"].as_str().unwrap().into());
            assert_eq!(d["version"], 2);
            // The host deletes what the root does not reference.
            for name in d["stale"].as_array().unwrap() {
                assert!(self.records.remove(name.as_str().unwrap()).is_some(), "unknown stale {name}");
            }
            self.last_open = d;
        }
        r
    }

    fn open(&mut self) -> Value {
        data(self.try_open())
    }

    fn close(&mut self) {
        if let Some(h) = self.handle.take() {
            assert_eq!(call(&json!({"op": "close", "accountId": self.account, "deviceId": self.device, "handle": h}))["ok"], true);
        }
    }

    fn reopen(&mut self) -> Value {
        self.close();
        self.open()
    }

    fn req(&self, op: &str, extra: Value) -> Value {
        let mut r = json!({"op": op, "accountId": self.account, "deviceId": self.device, "handle": self.handle.as_ref().unwrap()});
        for (k, v) in extra.as_object().unwrap() { r[k] = v.clone(); }
        r
    }

    fn prepare(&self, op_id: &str, command: Value) -> Value {
        data(call(&self.req("prepare", json!({"operationId": op_id, "command": command}))))
    }

    /// The atomic write: records, then root, then deletion of obsolete names.
    fn persist(&mut self, p: &Value) {
        for r in p["records"].as_array().unwrap() {
            self.records.insert(r["name"].as_str().unwrap().into(), r["record"].as_str().unwrap().into());
        }
        for n in p["obsolete"].as_array().unwrap() {
            self.records.remove(n.as_str().unwrap());
        }
        self.root = Some(p["snapshot"].as_str().unwrap().into());
    }

    fn confirm(&self, p: &Value) -> Value {
        data(call(&self.req("confirm", json!({"transactionId": p["transactionId"], "snapshotSha256": p["snapshotSha256"]}))))
    }

    fn run(&mut self, op_id: &str, command: Value) -> Value {
        let p = self.prepare(op_id, command);
        self.persist(&p);
        let c = self.confirm(&p);
        assert_eq!(c["operationId"], op_id);
        c["result"].clone()
    }

    fn run_ack(&mut self, tag: &str, command: Value) -> Value {
        let id = oid(tag);
        let r = self.run(&id, command);
        assert_eq!(self.run(&oid("ack"), json!({"acknowledge_result": {"targetOperationId": id}}))["removed"], true);
        r
    }

    fn pending(&self) -> Value {
        data(call(&self.req("pending", json!({}))))
    }

    fn revision(&self) -> u64 {
        self.pending()["revision"].as_u64().unwrap()
    }

    fn stored_bytes(&self) -> usize {
        self.root.as_ref().map_or(0, |r| URL_SAFE_NO_PAD.decode(r).unwrap().len())
            + self.records.values().map(|r| URL_SAFE_NO_PAD.decode(r).unwrap().len()).sum::<usize>()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.close();
    }
}

fn encrypt(gid: &str, text: &[u8]) -> Value {
    json!({"encrypt": {"groupId": gid, "plaintext": hex(text), "aad": ""}})
}

fn process(gid: &str, wire: &Value) -> Value {
    json!({"process": {"groupId": gid, "wire": wire, "expectedAad": ""}})
}

/// `alice` creates `gid` and adds `bob`, who joins by Welcome.
fn group(alice: &mut Host, bob: &mut Host, gid: &str) {
    let kp = bob.run_ack("kp", json!({"key_packages": {"count": 1}}))["keyPackages"][0].clone();
    alice.run_ack("grp", json!({"create_group": {"groupId": gid, "roster": roster()}}));
    let c = alice.run_ack("commit", json!({"commit": {"groupId": gid, "adds": [kp]}}));
    alice.run_ack("merge", json!({"merge_pending": {"groupId": gid}}));
    assert_eq!(bob.run_ack("join", json!({"join_welcome": {"wire": c["welcome"]}}))["kind"], "joined");
}

fn send(from: &mut Host, to: &mut Host, gid: &str, text: &[u8]) {
    let wire = from.run_ack("out", encrypt(gid, text))["wire"].clone();
    let got = to.run_ack("in", process(gid, &wire));
    assert_eq!(unhex(got["plaintext"].as_str().unwrap()), text);
}

fn pair() -> (Host, Host) {
    let mut a = Host::new("acct-alice", "dev-a1", 0xA1);
    let mut b = Host::new("acct-bob", "dev-b1", 0xB1);
    a.run_ack("id", json!({"create_identity": {}}));
    b.run_ack("id", json!({"create_identity": {}}));
    (a, b)
}

fn gid(n: u8) -> String {
    hex(&[n; 16])
}

// ------------------------------------------------------------------ tests

#[test]
fn records_mode_messages_and_reopen_write_only_touched_records() {
    let _g = serial();
    let (mut a, mut b) = pair();
    for n in 1..=12 {
        group(&mut a, &mut b, &gid(n));
    }
    let total = a.stored_bytes();
    let records = a.records.len();
    assert!(records >= 12, "{records}");

    // One encrypt in one group: the root plus that group's record only.
    let p = a.prepare(&oid("out"), encrypt(&gid(5), b"hello"));
    let puts = p["records"].as_array().unwrap();
    assert_eq!(puts.len(), 1, "{p}");
    assert_eq!(p["obsolete"].as_array().unwrap().len(), 1);
    let written: usize = b64d(&p["snapshot"]).len() + puts.iter().map(|r| b64d(&r["record"]).len()).sum::<usize>();
    assert!(written * 5 < total, "wrote {written} of {total}");
    a.persist(&p);
    let wire = a.confirm(&p)["result"]["wire"].clone();
    assert_eq!(unhex(b.run_ack("in", process(&gid(5), &wire))["plaintext"].as_str().unwrap()), b"hello");

    // An acknowledgement changes only the journal: the root alone.
    let ack = a.prepare(&oid("ack"), json!({"acknowledge_result": {"targetOperationId": "missing-00000000"}}));
    assert_eq!(ack["records"], json!([]));
    assert_eq!(ack["obsolete"], json!([]));
    a.persist(&ack);
    a.confirm(&ack);

    // Both sides reload from records and keep messaging both ways.
    let rev = a.revision();
    a.reopen();
    b.reopen();
    assert_eq!(a.revision(), rev);
    assert_eq!(a.last_open["stale"], json!([]));
    assert_eq!(a.last_open["migrationPending"], false);
    for n in [1, 7, 12] {
        send(&mut a, &mut b, &gid(n), b"after reload");
        send(&mut b, &mut a, &gid(n), b"reply");
    }
    // A forced path commit in one group still touches only that group.
    let c = a.prepare(&oid("commit"), json!({"commit": {"groupId": gid(3), "forcePath": true}}));
    assert_eq!(c["records"].as_array().unwrap().len(), 1, "{c}");
}

#[test]
fn crash_between_record_writes_reopens_the_old_state_and_retries() {
    let _g = serial();
    let (mut a, mut b) = pair();
    group(&mut a, &mut b, &gid(1));
    group(&mut a, &mut b, &gid(2));
    let rev = a.revision();
    let before = a.records.clone();
    let op = oid("grp");
    let command = json!({"create_group": {"groupId": gid(3), "roster": roster()}});
    let p = a.prepare(&op, command.clone());
    let puts = p["records"].as_array().unwrap().clone();
    assert!(puts.len() >= 2, "the new group's record and the groups-index bucket: {p}");

    // Non-atomic host: the first record lands, then the process dies before
    // the other records and the root. Closing the session is that death:
    // the staged state and its result are gone; only the store remains.
    a.records.insert(puts[0]["name"].as_str().unwrap().into(), puts[0]["record"].as_str().unwrap().into());
    a.close();
    a.open();
    assert_eq!(a.revision(), rev);
    assert_eq!(a.last_open["stale"], json!([puts[0]["name"]]));
    assert_eq!(a.records, before, "orphan deleted, old records intact");
    // The same operation is prepared again (never persisted, so no replay).
    let p2 = a.prepare(&op, command.clone());
    assert!(p2.get("replayed").is_none());
    a.persist(&p2);
    assert_eq!(a.confirm(&p2)["result"]["kind"], "group_created");
    send(&mut a, &mut b, &gid(1), b"still fine");

    // Crash after the root, before the obsolete records were deleted:
    // reopen reports them stale, and the journal replays the exact wire.
    let op = oid("out");
    let p = a.prepare(&op, encrypt(&gid(2), b"journaled"));
    for r in p["records"].as_array().unwrap() {
        a.records.insert(r["name"].as_str().unwrap().into(), r["record"].as_str().unwrap().into());
    }
    a.root = Some(p["snapshot"].as_str().unwrap().into());
    a.close();
    a.open();
    assert_eq!(a.last_open["stale"], p["obsolete"]);
    let pending = a.pending();
    let hit = pending["results"].as_array().unwrap().iter().find(|e| e["operationId"] == op.as_str()).unwrap()["result"].clone();
    assert_eq!(a.prepare(&op, encrypt(&gid(2), b"journaled")), json!({"replayed": true, "revision": a.revision()}));
    assert_eq!(unhex(b.run_ack("in", process(&gid(2), &hit["wire"]))["plaintext"].as_str().unwrap()), b"journaled");
    send(&mut b, &mut a, &gid(2), b"and back");
}

#[test]
fn swapped_replayed_and_foreign_records_are_refused() {
    let _g = serial();
    let (mut a, mut b) = pair();
    group(&mut a, &mut b, &gid(1));
    group(&mut a, &mut b, &gid(2));
    let old_root = a.root.clone().unwrap();
    let old_records = a.records.clone();
    send(&mut a, &mut b, &gid(1), b"advance group 1");
    send(&mut a, &mut b, &gid(2), b"advance group 2");
    let root = a.root.clone().unwrap();
    let current = a.records.clone();
    let changed: Vec<String> = current.keys().filter(|k| !old_records.contains_key(*k)).cloned().collect();
    assert_eq!(changed.len(), 2, "one record per group");
    a.close();

    let try_with = |a: &mut Host, records: BTreeMap<String, String>| {
        a.records = records;
        let r = a.try_open();
        if r["ok"] == true { a.close(); "ok".to_string() } else { err_code(&r) }
    };
    // Replay: the older generation of group 1's record instead of the newer.
    let id1 = &changed[0][..32];
    let older = old_records.iter().find(|(k, _)| k.starts_with(id1)).unwrap();
    let mut replay = current.clone();
    replay.remove(&changed[0]);
    replay.insert(older.0.clone(), older.1.clone());
    assert_eq!(try_with(&mut a, replay), "snapshot_rejected");
    // Swap: group 2's current record bytes stored under group 1's name.
    let mut swap = current.clone();
    let g2 = swap[&changed[1]].clone();
    swap.insert(changed[0].clone(), g2);
    assert_eq!(try_with(&mut a, swap), "snapshot_rejected");
    // Missing record.
    let mut missing = current.clone();
    missing.remove(&changed[1]);
    assert_eq!(try_with(&mut a, missing), "snapshot_rejected");
    // A record from another device's store (bob's) under alice's root.
    let mut foreign = current.clone();
    let (bn, br) = b.records.iter().next().unwrap();
    foreign.insert(bn.clone(), br.clone());
    foreign.remove(&changed[0]);
    assert_eq!(try_with(&mut a, foreign), "snapshot_rejected");
    // Alice's root and records under bob's identity, and under another key.
    let mut c = Host { account: "acct-bob".into(), device: "dev-b1".into(), key: [0xA1; 32], realm: None, root: Some(root.clone()),
                       records: current.clone(), handle: None, last_open: Value::Null };
    assert_eq!(err_code(&c.try_open()), "snapshot_rejected");
    c.account = "acct-alice".into(); c.device = "dev-a1".into(); c.key = [0xA2; 32];
    assert_eq!(err_code(&c.try_open()), "snapshot_rejected");
    // A legacy whole-snapshot host (no `records`) is refused outright, with
    // or without a root: that host mode is removed.
    c.key = [0xA1; 32];
    let mut legacy = c.open_req();
    legacy.as_object_mut().unwrap().remove("records");
    assert_eq!(err_code(&call(&legacy)), "invalid_input");
    legacy.as_object_mut().unwrap().remove("snapshot");
    assert_eq!(err_code(&call(&legacy)), "invalid_input");
    // Records without a root are refused (never a fresh device over them).
    c.root = None; c.records = current.clone();
    assert_eq!(err_code(&c.try_open()), "snapshot_rejected");

    // Known limit: a consistent older root with its own records still opens
    // (rollback is not detected by the engine; see SNAPSHOT-SPLIT.md).
    a.root = Some(old_root);
    assert_eq!(try_with(&mut a, old_records), "ok");
    // The current state still opens and works.
    a.root = Some(root);
    a.records = current;
    a.open();
    send(&mut a, &mut b, &gid(1), b"current");
}

#[test]
fn migration_from_v1_is_one_time_idempotent_and_crash_safe() {
    let _g = serial();
    let (mut a, mut b) = pair();
    group(&mut a, &mut b, &gid(1));
    group(&mut a, &mut b, &gid(2));
    let pending_op = oid("out");
    let wire = a.run(&pending_op, encrypt(&gid(1), b"before migration"))["wire"].clone();
    // The same committed state as a v1 snapshot, as the removed v1 host
    // stored it (independent test encoder; the library writes only v2).
    let store = support::Store { root: a.root.clone(), records: a.records.clone() };
    let v1 = support::to_v1(&store, &support::Scope { key: &a.key, account: &a.account, device: &a.device, realm: None });
    assert_eq!(&b64d(&json!(v1))[..4], b"KSN1");
    let rev = a.revision();
    a.close();
    a.root = Some(v1.clone());
    a.records = BTreeMap::new();

    // Records-mode open of a v1 snapshot: same state, migration pending.
    a.open();
    assert_eq!(a.revision(), rev);
    assert_eq!(a.last_open["migrationPending"], true);
    assert!(a.pending()["results"].as_array().unwrap().iter().any(|e| e["operationId"] == pending_op.as_str()));

    // First v2 transaction writes every record; crash before the root.
    let p = a.prepare(&oid("ack"), json!({"acknowledge_result": {"targetOperationId": pending_op}}));
    let all = p["records"].as_array().unwrap().clone();
    assert!(all.len() >= 3, "{p}");
    assert_eq!(p["obsolete"], json!([]));
    for r in &all[..all.len() - 1] {
        a.records.insert(r["name"].as_str().unwrap().into(), r["record"].as_str().unwrap().into());
    }
    a.close();
    // The store still holds v1 and some orphan records: reopen migrates again.
    a.open();
    assert_eq!(a.revision(), rev);
    assert_eq!(a.last_open["migrationPending"], true);
    assert_eq!(a.last_open["stale"].as_array().unwrap().len(), all.len() - 1);
    assert!(a.records.is_empty(), "stale orphans deleted");
    // Repeating the migration is idempotent: the same operation, the same
    // records (fresh nonces), then committed.
    let p = a.prepare(&oid("ack"), json!({"acknowledge_result": {"targetOperationId": pending_op}}));
    assert_eq!(p["records"].as_array().unwrap().len(), all.len());
    a.persist(&p);
    assert_eq!(a.confirm(&p)["result"]["removed"], true);
    assert_eq!(&b64d(&json!(a.root.clone().unwrap()))[..4], b"KSN2");
    a.reopen();
    assert_eq!(a.last_open["migrationPending"], false);
    assert_eq!(a.revision(), rev + 1);
    // Messaging continues across the migration in both directions.
    assert_eq!(unhex(b.run_ack("in", process(&gid(1), &wire))["plaintext"].as_str().unwrap()), b"before migration");
    send(&mut a, &mut b, &gid(2), b"after migration");
    send(&mut b, &mut a, &gid(1), b"reply after migration");
    // The next transaction writes only what it touches.
    let p = a.prepare(&oid("out"), encrypt(&gid(2), b"small"));
    assert_eq!(p["records"].as_array().unwrap().len(), 1);

    // The original v1 snapshot still migrates on its own (the reader is
    // kept), and a tampered one is refused.
    a.close();
    let mut again = Host { account: a.account.clone(), device: a.device.clone(), key: a.key, realm: None,
                           root: Some(v1.clone()), records: BTreeMap::new(), handle: None, last_open: Value::Null };
    again.open();
    assert_eq!(again.revision(), rev);
    assert_eq!(again.last_open["migrationPending"], true);
    again.close();
    let mut bad = b64d(&json!(v1));
    let last = bad.len() - 1;
    bad[last] ^= 1;
    again.root = Some(URL_SAFE_NO_PAD.encode(bad));
    assert_eq!(err_code(&again.try_open()), "snapshot_rejected");
}

#[test]
fn realm_records_are_bound_to_the_realm() {
    let _g = serial();
    let realm = hex(&[0x5a; 32]);
    let mut a = Host { account: "acct-realm".into(), device: "dev-r1".into(), key: [0x33; 32], realm: Some(realm.clone()),
                       root: None, records: BTreeMap::new(), handle: None, last_open: Value::Null };
    let opened = a.open();
    assert_eq!(opened["realmId"], realm);
    assert_eq!(opened["migrationPending"], true);
    a.run_ack("id", json!({"create_identity": {}}));
    a.run_ack("kp", json!({"key_packages": {"count": 2}}));
    a.reopen();
    assert_eq!(a.last_open["realmId"], realm);
    a.close();
    a.realm = None;
    assert_eq!(err_code(&a.try_open()), "snapshot_rejected");
    a.realm = Some(hex(&[0x5b; 32]));
    assert_eq!(err_code(&a.try_open()), "snapshot_rejected");
}

#[test]
fn version_advertises_record_storage() {
    let v = data(call(&json!({"op": "version"})));
    // 2: record storage is required; the whole-snapshot host mode is gone.
    assert_eq!(v["recordStorageVersion"], 2);
    // v1 snapshots are still read (once, for migration).
    assert_eq!(v["snapshotVersion"], 1);
}

/// The independent test encoders used by other suites to build tampered or
/// v1 states are themselves faithful: an unchanged reseal and a v1 copy of a
/// real state both open and keep working. So a refusal in those suites comes
/// from the engine's checks, not from a malformed store.
#[test]
fn test_encoders_reproduce_a_real_state_that_opens() {
    let _g = serial();
    let (mut a, mut b) = pair();
    group(&mut a, &mut b, &gid(1));
    send(&mut a, &mut b, &gid(1), b"before reseal");
    let rev = a.revision();
    a.close();
    let store = support::Store { root: a.root.clone(), records: a.records.clone() };
    let scope = support::Scope { key: &a.key, account: &a.account, device: &a.device, realm: None };
    let plain = support::decode(&store, &scope);
    let resealed = support::reseal(&store, &scope, &plain.rows(), plain.tag);
    assert_ne!(resealed.root, store.root, "fresh nonces");
    a.root = resealed.root.clone();
    a.records = resealed.records.clone();
    a.open();
    assert_eq!(a.revision(), rev);
    send(&mut a, &mut b, &gid(1), b"after reseal");
    send(&mut b, &mut a, &gid(1), b"reply after reseal");
    // A tampered tag byte in an otherwise well-formed reseal is refused.
    a.close();
    let store = support::Store { root: a.root.clone(), records: a.records.clone() };
    let scope = support::Scope { key: &a.key, account: &a.account, device: &a.device, realm: None };
    let plain = support::decode(&store, &scope);
    let bad = support::reseal(&store, &scope, &plain.rows(), plain.tag ^ 0x80);
    let saved = (a.root.clone(), a.records.clone());
    a.root = bad.root;
    a.records = bad.records;
    assert_eq!(err_code(&a.try_open()), "snapshot_rejected");
    (a.root, a.records) = saved;
    a.open();
    send(&mut a, &mut b, &gid(1), b"still fine");
}
