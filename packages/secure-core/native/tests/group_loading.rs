//! Per-group engine loading through the C ABI against the real OpenMLS
//! engine (`docs/secure/SNAPSHOT-SPLIT.md`, "Per-group loading"): an
//! operation loads only its group; the journal and its limits stay
//! device-wide; a crash at any point of the host write still opens; a
//! partial run that fails is repeated on every row; and the debug shadow
//! check (every partial run repeated in full) runs. The DM policy limits
//! across groups are tested in `enrollment.rs`
//! (`per_group_loading_counts_every_dm_group_for_limits_and_loads_one_conversation`).
//! Synthetic data only.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use kachd_secure::{kachd_secure_call, kachd_secure_free};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};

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
    resp["error"]["code"].as_str().unwrap_or_else(|| panic!("not an error: {resp}")).to_owned()
}

fn oid(tag: &str) -> String {
    format!("{tag}-{:08}", OP.fetch_add(1, Ordering::Relaxed))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn gid(n: u8) -> String {
    hex(&[n; 16])
}

fn roster() -> Value {
    json!({"kind": 2, "conversation_id": hex(&[0xC0; 16]), "owner": hex(&[1; 16]),
           "members": [hex(&[1; 16]), hex(&[2; 16])], "meta_commitment": hex(&[0; 32]), "version": 1})
}

fn stats() -> Value {
    data(call(&json!({"op": "load_stats"})))
}

/// A host that keeps exactly what `prepare` hands it: a root and its records.
struct Host {
    account: String,
    device: String,
    key: [u8; 32],
    root: Option<String>,
    records: BTreeMap<String, String>,
    handle: Option<String>,
}

impl Host {
    fn new(account: &str, device: &str, seed: u8) -> Host {
        let mut h = Host { account: account.into(), device: device.into(), key: [seed; 32], root: None, records: BTreeMap::new(), handle: None };
        h.open();
        h
    }
    fn open(&mut self) -> Value {
        let mut r = json!({"op": "open", "accountId": self.account, "deviceId": self.device, "storageKey": URL_SAFE_NO_PAD.encode(self.key)});
        if let Some(root) = &self.root {
            r["snapshot"] = json!(root);
        }
        r["records"] = json!(self.records.values().collect::<Vec<_>>());
        let d = data(call(&r));
        self.handle = Some(d["handle"].as_str().unwrap().into());
        for name in d["stale"].as_array().unwrap() {
            assert!(self.records.remove(name.as_str().unwrap()).is_some(), "unknown stale {name}");
        }
        d
    }
    fn close(&mut self) {
        if let Some(h) = self.handle.take() {
            call(&json!({"op": "close", "accountId": self.account, "deviceId": self.device, "handle": h}));
        }
    }
    fn reopen(&mut self) -> Value {
        self.close();
        self.open()
    }
    fn req(&self, op: &str, extra: Value) -> Value {
        let mut r = json!({"op": op, "accountId": self.account, "deviceId": self.device, "handle": self.handle.as_ref().unwrap()});
        for (k, v) in extra.as_object().unwrap() {
            r[k] = v.clone();
        }
        r
    }
    fn try_prepare(&self, op_id: &str, command: Value) -> Value {
        call(&self.req("prepare", json!({"operationId": op_id, "command": command})))
    }
    fn prepare(&self, op_id: &str, command: Value) -> Value {
        data(self.try_prepare(op_id, command))
    }
    fn persist(&mut self, p: &Value) {
        for r in p["records"].as_array().unwrap() {
            self.records.insert(r["name"].as_str().unwrap().into(), r["record"].as_str().unwrap().into());
        }
        self.root = Some(p["snapshot"].as_str().unwrap().into());
        for n in p["obsolete"].as_array().unwrap() {
            self.records.remove(n.as_str().unwrap());
        }
    }
    fn confirm(&self, p: &Value) -> Value {
        data(call(&self.req("confirm", json!({"transactionId": p["transactionId"], "snapshotSha256": p["snapshotSha256"]}))))
    }
    /// prepare, persist, confirm; the result stays journaled.
    fn run_keep(&mut self, op_id: &str, command: Value) -> Value {
        let p = self.prepare(op_id, command);
        self.persist(&p);
        self.confirm(&p)["result"].clone()
    }
    fn ack(&mut self, op_id: &str) {
        let p = self.prepare(&oid("ack"), json!({"acknowledge_result": {"targetOperationId": op_id}}));
        self.persist(&p);
        self.confirm(&p);
    }
    fn run(&mut self, tag: &str, command: Value) -> Value {
        let id = oid(tag);
        let r = self.run_keep(&id, command);
        self.ack(&id);
        r
    }
    fn pending(&self) -> Value {
        data(call(&self.req("pending", json!({}))))
    }
    fn stored_rows_bytes(&self) -> usize {
        self.root.iter().chain(self.records.values()).map(|s| URL_SAFE_NO_PAD.decode(s).unwrap().len()).sum()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.close();
    }
}

/// A device in `n` two-member groups (A and a peer device B), one message
/// each way per group.
fn fixture(tag: &str, n: u8) -> (Host, Host) {
    let mut a = Host::new(&format!("acct-a-{tag}"), &format!("dev-a-{tag}"), 0xA1);
    let mut b = Host::new(&format!("acct-b-{tag}"), &format!("dev-b-{tag}"), 0xB1);
    a.run("id", json!({"create_identity": {}}));
    b.run("id", json!({"create_identity": {}}));
    let mut kps: Vec<Value> = Vec::new();
    for g in 1..=n {
        if kps.is_empty() {
            kps = b.run("kp", json!({"key_packages": {"count": 10}}))["keyPackages"].as_array().unwrap().clone();
        }
        a.run("grp", json!({"create_group": {"groupId": gid(g), "roster": roster()}}));
        let c = a.run("commit", json!({"commit": {"groupId": gid(g), "adds": [kps.pop().unwrap()]}}));
        a.run("merge", json!({"merge_pending": {"groupId": gid(g)}}));
        b.run("join", json!({"join_welcome": {"wire": c["welcome"]}}));
        let w = b.run("out", json!({"encrypt": {"groupId": gid(g), "plaintext": hex(b"hello"), "aad": ""}}))["wire"].clone();
        a.run("in", json!({"process": {"groupId": gid(g), "wire": w, "expectedAad": ""}}));
    }
    (a, b)
}

#[test]
fn an_operation_loads_only_its_group_and_the_device_rows() {
    let _g = serial();
    let (mut a, mut b) = fixture("one-group", 8);
    let before = stats();
    let out = a.run("enc", json!({"encrypt": {"groupId": gid(5), "plaintext": hex(b"to five"), "aad": ""}}));
    // The ack after the encrypt builds no engine; read the encrypt's load
    // through a second, unacknowledged encrypt.
    let id = oid("enc");
    let p = a.prepare(&id, json!({"encrypt": {"groupId": gid(3), "plaintext": hex(b"to three"), "aad": ""}}));
    let s = stats();
    assert_eq!(s["lastFull"], false, "{s}");
    assert_eq!(s["lastGroups"], 1, "{s}");
    assert!(s["partial"].as_u64() > before["partial"].as_u64(), "{s}");
    assert_eq!(s["fallback"], before["fallback"], "no partial encrypt fell back: {s}");
    // One group of eight plus the device rows: far below the whole state.
    let total = a.stored_rows_bytes();
    let loaded = s["lastBytes"].as_u64().unwrap() as usize;
    assert!(loaded * 4 < total, "loaded {loaded} of {total}");
    // Only that group's record (and the root) is written.
    assert_eq!(p["records"].as_array().unwrap().len(), 1, "{p}");
    a.persist(&p);
    let wire = a.confirm(&p)["result"]["wire"].clone();
    a.ack(&id);
    // The peer decrypts both, so the partial engine advanced the real group.
    for (g, w) in [(5, &out["wire"]), (3, &wire)] {
        let r = b.run("in", json!({"process": {"groupId": gid(g), "wire": w, "expectedAad": ""}}));
        assert_eq!(r["kind"], "application", "{r}");
    }
    // A full reopen agrees with the partially built state.
    a.reopen();
    let w = b.run("out", json!({"encrypt": {"groupId": gid(3), "plaintext": hex(b"after reopen"), "aad": ""}}))["wire"].clone();
    assert_eq!(a.run("in", json!({"process": {"groupId": gid(3), "wire": w, "expectedAad": ""}}))["kind"], "application");
}

#[test]
fn the_journal_and_its_limits_stay_device_wide_under_per_group_loading() {
    let _g = serial();
    let (mut a, _b) = fixture("journal", 4);
    a.run("grp", json!({"create_group": {"groupId": gid(9), "roster": roster()}}));
    // Fill the journal with unacknowledged results spread over every group.
    let mut kept = Vec::new();
    for i in 0..32u8 {
        let id = oid("keep");
        let g = 1 + i % 4;
        a.run_keep(&id, json!({"encrypt": {"groupId": gid(g), "plaintext": hex(&[i]), "aad": ""}}));
        kept.push((id, g, i));
    }
    // An operation on any group, even one with no journaled result of its
    // own, sees the whole journal.
    assert_eq!(err_code(&a.try_prepare(&oid("full"), json!({"encrypt": {"groupId": gid(9), "plaintext": hex(b"x"), "aad": ""}}))), "journal_full");
    // A journaled operation replays from any group's point of view, and its
    // id cannot be reused for another group's command.
    let (id, g, i) = kept[7].clone();
    let replay = a.try_prepare(&id, json!({"encrypt": {"groupId": gid(g), "plaintext": hex(&[i]), "aad": ""}}));
    assert_eq!(data(replay)["replayed"], true);
    let other = 1 + (g % 4);
    assert_eq!(err_code(&a.try_prepare(&id, json!({"encrypt": {"groupId": gid(other), "plaintext": hex(&[i]), "aad": ""}}))), "operation_conflict");
    assert_eq!(a.pending()["results"].as_array().unwrap().len(), 32);
    // Acknowledging one frees one slot; the journal survives a reopen.
    a.ack(&kept[0].0);
    a.reopen();
    assert_eq!(a.pending()["results"].as_array().unwrap().len(), 31);
    a.run("enc", json!({"encrypt": {"groupId": gid(9), "plaintext": hex(b"x"), "aad": ""}}));
}

#[test]
fn a_crash_at_any_point_of_a_partial_write_still_opens() {
    let _g = serial();
    let (mut a, mut b) = fixture("crash", 6);
    let committed_root = a.root.clone();
    let committed_records = a.records.clone();

    // Crash 1: the new group record is written, the root is not.
    let id = oid("crash-enc");
    let cmd = json!({"encrypt": {"groupId": gid(4), "plaintext": hex(b"crash one"), "aad": ""}});
    let p = a.prepare(&id, cmd.clone());
    assert_eq!(p["records"].as_array().unwrap().len(), 1);
    for r in p["records"].as_array().unwrap() {
        a.records.insert(r["name"].as_str().unwrap().into(), r["record"].as_str().unwrap().into());
    }
    a.close();
    let opened = a.open();
    assert_eq!(opened["stale"].as_array().unwrap().len(), 1, "{opened}");
    assert_eq!((a.root.clone(), a.records.clone()), (committed_root, committed_records));
    assert!(a.pending()["results"].as_array().unwrap().is_empty());

    // Crash 2: the retried operation reaches the root, but the obsolete
    // record is not deleted and confirm never happens.
    let p = a.prepare(&id, cmd.clone());
    for r in p["records"].as_array().unwrap() {
        a.records.insert(r["name"].as_str().unwrap().into(), r["record"].as_str().unwrap().into());
    }
    a.root = Some(p["snapshot"].as_str().unwrap().into());
    a.close();
    let opened = a.open();
    assert_eq!(opened["stale"], p["obsolete"], "{opened}");
    // The exact journaled ciphertext is released after the reopen, and the
    // same operation id replays rather than encrypting again.
    let results = a.pending()["results"].as_array().unwrap().clone();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["operationId"], json!(id));
    let wire = results[0]["result"]["wire"].clone();
    assert_eq!(data(a.try_prepare(&id, cmd))["replayed"], true);
    a.ack(&id);
    assert_eq!(b.run("in", json!({"process": {"groupId": gid(4), "wire": wire, "expectedAad": ""}}))["kind"], "application");

    // Every other group is untouched by either crash.
    for g in [1, 2, 3, 5, 6] {
        let w = b.run("out", json!({"encrypt": {"groupId": gid(g), "plaintext": hex(b"still here"), "aad": ""}}))["wire"].clone();
        assert_eq!(a.run("in", json!({"process": {"groupId": gid(g), "wire": w, "expectedAad": ""}}))["kind"], "application");
    }
}

#[test]
fn a_failed_partial_run_is_repeated_on_every_row_with_the_same_outcome() {
    let _g = serial();
    let (mut a, mut b) = fixture("fallback", 3);
    // B joins the same Welcome twice: the second join fails in the partial
    // engine and is repeated on every row, where it fails the same way.
    let kp = b.run("kp", json!({"key_packages": {"count": 1}}))["keyPackages"][0].clone();
    a.run("grp", json!({"create_group": {"groupId": gid(7), "roster": roster()}}));
    let c = a.run("commit", json!({"commit": {"groupId": gid(7), "adds": [kp]}}));
    a.run("merge", json!({"merge_pending": {"groupId": gid(7)}}));
    b.run("join", json!({"join_welcome": {"wire": c["welcome"]}}));
    let before = stats();
    let again = b.try_prepare(&oid("join-again"), json!({"join_welcome": {"wire": c["welcome"]}}));
    assert_eq!(err_code(&again), "command_failed", "{again}");
    let s = stats();
    assert_eq!(s["fallback"].as_u64().unwrap(), before["fallback"].as_u64().unwrap() + 1, "{s}");
    assert_eq!(s["lastFull"], true, "{s}");
    // Nothing was staged by either run.
    let w = a.run("out", json!({"encrypt": {"groupId": gid(7), "plaintext": hex(b"ok"), "aad": ""}}))["wire"].clone();
    assert_eq!(b.run("in", json!({"process": {"groupId": gid(7), "wire": w, "expectedAad": ""}}))["kind"], "application");
    // An unknown group is the same `command_failed` either way.
    assert_eq!(err_code(&a.try_prepare(&oid("nogroup"), json!({"encrypt": {"groupId": gid(0x55), "plaintext": hex(b"x"), "aad": ""}}))), "command_failed");
}

#[test]
fn the_debug_shadow_check_repeats_partial_runs_on_every_row() {
    let _g = serial();
    // Tests in this file are serialized; nothing reads the environment
    // concurrently.
    std::env::set_var("KACHD_SECURE_SHADOW_LOAD", "1");
    let before = stats();
    let (mut a, _b) = fixture("shadow", 3);
    a.run("enc", json!({"encrypt": {"groupId": gid(2), "plaintext": hex(b"checked"), "aad": ""}}));
    let s = stats();
    assert!(s["shadow"].as_u64().unwrap() > before["shadow"].as_u64().unwrap() + 10, "{s}");
}

#[test]
fn version_advertises_group_loading_and_the_state_cap() {
    let _g = serial();
    let v = data(call(&json!({"op": "version"})));
    assert_eq!(v["groupLoadingVersion"], 1);
    assert_eq!(v["maxStateBytes"], 32 * 1024 * 1024);
    assert_eq!(v["maxRequestBytes"], kachd_secure::MAX_REQUEST_BYTES);
    // An open carrying a full state (base64url) fits in one request.
    assert!(kachd_secure::MAX_REQUEST_BYTES >= 32 * 1024 * 1024 / 3 * 4 + 1024 * 1024);
}
