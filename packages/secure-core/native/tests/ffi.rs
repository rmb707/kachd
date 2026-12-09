//! End-to-end tests through the C ABI against the real spike OpenMLS engine.
//! The host fixture stores ONLY sealed snapshots.
//!
//! The registry is process-global (max 8 sessions), so every test holds
//! `SERIAL` and every `Host` closes its session on drop.

mod support;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use kachd_secure::{kachd_secure_call, kachd_secure_free, MAX_REQUEST_BYTES};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};

static SERIAL: Mutex<()> = Mutex::new(());
static OP: AtomicU32 = AtomicU32::new(1);

const GID: &str = "6b616368642d746573742d67726f7570"; // "kachd-test-group"

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn call_bytes(input: &[u8]) -> Vec<u8> {
    let mut n = usize::MAX;
    // SAFETY: `input` is a live slice and `n` a live usize.
    let p = unsafe { kachd_secure_call(input.as_ptr(), input.len(), &mut n) };
    assert!(!p.is_null());
    assert!(n > 0);
    // SAFETY: `p`/`n` came from `kachd_secure_call` and are freed once below.
    let out = unsafe { std::slice::from_raw_parts(p, n) }.to_vec();
    // SAFETY: as above.
    unsafe { kachd_secure_free(p, n) };
    out
}

fn call(req: &Value) -> Value {
    serde_json::from_slice(&call_bytes(req.to_string().as_bytes())).unwrap()
}

fn data(resp: Value) -> Value {
    assert_eq!(resp["ok"], true, "error {}", resp["error"]);
    resp["data"].clone()
}

/// Asserts the exact error shape (no extra detail) and returns the code.
fn err_code(resp: &Value) -> String {
    let code = resp["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("not an error (ok={})", resp["ok"]))
        .to_owned();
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

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn roster(members: &[u8]) -> Value {
    json!({
        "kind": 2,
        "conversation_id": hex(&[0xC0; 16]),
        "owner": hex(&[members[0]; 16]),
        "members": members.iter().map(|m| hex(&[*m; 16])).collect::<Vec<_>>(),
        "meta_commitment": hex(&[0; 32]),
        "version": 1,
    })
}

/// A host that persists only what `prepare` hands it.
struct Host {
    account: String,
    device: String,
    key: [u8; 32],
    /// Durable store: the sealed root and records (base64url), nothing else.
    stored: support::Store,
    handle: Option<String>,
}

impl Host {
    fn new(account: &str, device: &str, seed: u8) -> Host {
        let mut h = Host {
            account: account.into(),
            device: device.into(),
            key: [seed; 32],
            stored: support::Store::default(),
            handle: None,
        };
        h.open();
        h
    }

    fn key_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.key)
    }

    fn open_req(&self) -> Value {
        let mut r = json!({"op": "open", "accountId": self.account, "deviceId": self.device,
                           "storageKey": self.key_b64()});
        self.stored.open_fields(&mut r);
        r
    }

    fn open(&mut self) -> Value {
        let d = data(call(&self.open_req()));
        let mut keys: Vec<_> = d.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["handle", "migrationPending", "revision", "stale", "version"], "{d}");
        self.stored.opened(&d);
        self.handle = Some(d["handle"].as_str().unwrap().into());
        d
    }

    fn close(&mut self) {
        if let Some(h) = self.handle.take() {
            let r = call(&json!({"op": "close", "accountId": self.account,
                                 "deviceId": self.device, "handle": h}));
            assert_eq!(r["ok"], true);
        }
    }

    fn reopen(&mut self) -> Value {
        self.close();
        self.open()
    }

    fn req(&self, op: &str, extra: Value) -> Value {
        let mut r = json!({"op": op, "accountId": self.account, "deviceId": self.device,
                           "handle": self.handle.as_ref().unwrap()});
        for (k, v) in extra.as_object().unwrap() {
            r[k] = v.clone();
        }
        r
    }

    fn prepare(&self, op_id: &str, command: Value) -> Value {
        call(&self.req("prepare", json!({"operationId": op_id, "command": command})))
    }

    /// Durable write of the root and records (the only things the host keeps).
    fn persist(&mut self, prepared: &Value) {
        self.stored.persist(prepared);
    }

    fn confirm(&self, prepared: &Value) -> Value {
        call(&self.req("confirm", json!({
            "transactionId": prepared["transactionId"],
            "snapshotSha256": prepared["snapshotSha256"],
        })))
    }

    /// prepare → persist → confirm; returns the released result.
    fn run(&mut self, op_id: &str, command: Value) -> Value {
        let p = data(self.prepare(op_id, command));
        assert_prepared_shape(&p);
        self.persist(&p);
        let c = data(self.confirm(&p));
        assert_eq!(c["operationId"], op_id);
        assert_eq!(c["revision"], p["revision"]);
        c["result"].clone()
    }

    fn pending(&self) -> Value {
        data(call(&self.req("pending", json!({}))))
    }

    fn revision(&self) -> u64 {
        self.pending()["revision"].as_u64().unwrap()
    }

    fn pending_result(&self, op_id: &str) -> Option<Value> {
        self.pending()["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["operationId"] == op_id)
            .map(|r| r["result"].clone())
    }

    fn ack(&mut self, target: &str) -> Value {
        self.run(&oid("ack"), json!({"acknowledge_result": {"targetOperationId": target}}))
    }

    fn sealed_bytes(&self) -> Vec<u8> {
        self.stored.sealed_bytes()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.close();
    }
}

/// Prepare must release nothing but the transaction and the sealed state.
fn assert_prepared_shape(p: &Value) {
    let mut keys: Vec<_> = p.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["obsolete", "records", "revision", "snapshot", "snapshotSha256", "transactionId"], "{p}");
}

fn encrypt(plaintext: &[u8], aad: &[u8]) -> Value {
    json!({"encrypt": {"groupId": GID, "plaintext": hex(plaintext), "aad": hex(aad)}})
}

fn process(wire: &Value, expected_aad: &[u8]) -> Value {
    json!({"process": {"groupId": GID, "wire": wire, "expectedAad": hex(expected_aad)}})
}

/// Alice and Bob, each with identity, in one two-member group (epoch 1).
fn pair() -> (Host, Host) {
    let mut alice = Host::new("acct-alice", "dev-a1", 0xA1);
    let mut bob = Host::new("acct-bob", "dev-b1", 0xB1);
    assert_eq!(alice.run(&oid("id"), json!({"create_identity": {}})), json!({"kind": "identity_created"}));
    bob.run(&oid("id"), json!({"create_identity": {}}));
    let kps = bob.run(&oid("kp"), json!({"key_packages": {"count": 1}}));
    assert_eq!(kps["kind"], "key_packages");
    let kp = kps["keyPackages"][0].clone();

    let g = alice.run(&oid("grp"), json!({"create_group": {"groupId": GID, "roster": roster(&[1, 2])}}));
    assert_eq!(g, json!({"kind": "group_created", "groupId": GID, "epoch": 0}));
    let c = alice.run(&oid("commit"), json!({"commit": {"groupId": GID, "adds": [kp], "aad": hex(b"kachd/dh/v1 add")}}));
    assert_eq!(c["kind"], "commit");
    assert_eq!(c["epoch"], 0);
    let welcome = c["welcome"].clone();
    assert!(welcome.is_string());
    // The DS fans our own commit back: recognized as ours, AAD checked, not merged.
    let echo = alice.run(&oid("echo"), process(&c["commit"], b"kachd/dh/v1 add"));
    assert_eq!(echo, json!({"kind": "own_message", "groupId": GID, "epoch": 0, "aad": hex(b"kachd/dh/v1 add")}));

    // Separate merge after (simulated) DS acceptance.
    let m = alice.run(&oid("merge"), json!({"merge_pending": {"groupId": GID}}));
    assert_eq!(m, json!({"kind": "merged", "groupId": GID, "epoch": 1}));
    let j = bob.run(&oid("join"), json!({"join_welcome": {"wire": welcome}}));
    assert_eq!(j, json!({"kind": "joined", "groupId": GID, "epoch": 1}));
    (alice, bob)
}

fn ack_all(h: &mut Host) {
    let ids: Vec<String> = h.pending()["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["operationId"].as_str().unwrap().to_owned())
        .collect();
    for id in ids {
        assert_eq!(h.ack(&id)["removed"], true);
    }
    assert_eq!(h.pending()["results"], json!([]));
}

// ------------------------------------------------------------------ tests

#[test]
fn two_devices_end_to_end_with_reload() {
    let _g = serial();
    let (mut alice, mut bob) = pair();

    let secret = b"hello bob, this is the plaintext marker";
    let aad = b"kachd/dh/v1 hdr-1";
    let outbox = oid("outbox");
    let sent = alice.run(&outbox, encrypt(secret, aad));
    assert_eq!(sent["kind"], "ciphertext");
    assert_eq!(sent["groupId"], GID);
    assert_eq!(sent["epoch"], 1);
    let wire = sent["wire"].clone();

    // Sealed snapshot holds the journaled plaintext/keys only in encrypted form.
    for host in [&alice, &bob] {
        let sealed = host.sealed_bytes();
        assert!(!contains(&sealed, secret));
        assert!(!contains(&sealed, hex(secret).as_bytes()));
        assert!(!contains(&sealed, b"kachd/v1/self"));
        assert!(!contains(&sealed, b"kachd/v1/acct-"));
        assert!(!contains(&sealed, &host.key));
        assert!(!contains(&sealed, URL_SAFE_NO_PAD.encode(host.key).as_bytes()));
    }

    // Sender reload: the outbox entry keeps its exact wire.
    let rev = alice.revision();
    alice.reopen();
    assert_eq!(alice.revision(), rev);
    assert_eq!(alice.pending_result(&outbox).unwrap()["wire"], wire);
    let again = data(alice.prepare(&outbox, encrypt(secret, aad)));
    assert_eq!(again, json!({"replayed": true, "revision": rev}));
    assert_eq!(alice.revision(), rev);

    let got = bob.run(&oid("in"), process(&wire, aad));
    assert_eq!(got["kind"], "application");
    assert_eq!(got["epoch"], 1);
    assert_eq!(got["groupId"], GID);
    assert_eq!(got["aad"], hex(aad));
    assert_eq!(unhex(got["plaintext"].as_str().unwrap()), secret);

    // Receiver reload can decrypt the next message.
    bob.reopen();
    let sent2 = alice.run(&oid("outbox"), encrypt(b"second", b""));
    let got2 = bob.run(&oid("in"), process(&sent2["wire"], b""));
    assert_eq!(unhex(got2["plaintext"].as_str().unwrap()), b"second");

    // And back the other way after both reloaded.
    alice.reopen();
    let back = bob.run(&oid("outbox"), encrypt(b"reply", b""));
    let got3 = alice.run(&oid("in"), process(&back["wire"], b""));
    assert_eq!(unhex(got3["plaintext"].as_str().unwrap()), b"reply");

    ack_all(&mut alice);
    ack_all(&mut bob);
}

#[test]
fn persistence_failure_abort_and_retry() {
    let _g = serial();
    let (mut alice, mut bob) = pair();
    let rev = alice.revision();
    let stored_before = alice.stored.clone();
    let op = oid("outbox");

    let p = data(alice.prepare(&op, encrypt(b"retry me", b"")));
    assert_prepared_shape(&p);
    assert_eq!(p["revision"], rev + 1);

    // One prepare at a time; the committed view is unchanged meanwhile.
    assert_eq!(err_code(&alice.prepare(&oid("other"), encrypt(b"x", b""))), "busy");
    assert_eq!(alice.revision(), rev);
    assert!(alice.pending_result(&op).is_none());

    // Host write failed: abort. Nothing committed, nothing released.
    assert_eq!(data(call(&alice.req("abort", json!({"transactionId": p["transactionId"]})))),
               json!({"aborted": true}));
    assert_eq!(alice.revision(), rev);
    assert!(alice.pending_result(&op).is_none());
    assert_eq!(alice.stored, stored_before);
    assert_eq!(err_code(&alice.confirm(&p)), "stale_transaction");
    assert_eq!(err_code(&call(&alice.req("abort", json!({"transactionId": p["transactionId"]})))),
               "stale_transaction");

    // Retry the same operation ID and persist this time.
    let sent = alice.run(&op, encrypt(b"retry me", b""));
    assert_eq!(alice.revision(), rev + 1);
    let got = bob.run(&oid("in"), process(&sent["wire"], b""));
    assert_eq!(unhex(got["plaintext"].as_str().unwrap()), b"retry me");
}

#[test]
fn crash_after_persist_before_confirm() {
    let _g = serial();
    let (mut alice, mut bob) = pair();
    let op = oid("outbox");
    let p = data(alice.prepare(&op, encrypt(b"survives the crash", b"h")));
    alice.persist(&p);
    // Crash: the process dies before confirm (session gone, snapshot durable).
    alice.close();
    let opened = alice.open();
    assert_eq!(opened["revision"], p["revision"]);
    let result = alice.pending_result(&op).expect("journaled result persisted");
    assert_eq!(result["kind"], "ciphertext");
    // Same ID + same command replays without advancing state.
    let rev = alice.revision();
    assert_eq!(data(alice.prepare(&op, encrypt(b"survives the crash", b"h")))["replayed"], true);
    assert_eq!(alice.revision(), rev);

    let got = bob.run(&oid("in"), process(&result["wire"], b"h"));
    assert_eq!(unhex(got["plaintext"].as_str().unwrap()), b"survives the crash");
}

#[test]
fn snapshot_and_scope_rejection() {
    let _g = serial();
    let (mut alice, _bob) = pair();
    let good = alice.stored.root.clone().unwrap();
    let records: Vec<String> = alice.stored.records.values().cloned().collect();
    let handle = alice.handle.clone().unwrap();

    // Wrong account/device/handle cannot reach the session.
    for (acct, dev, h) in [
        ("acct-bob", "dev-a1", handle.clone()),
        ("acct-alice", "dev-a2", handle.clone()),
        ("acct-alice", "dev-a1", "00".repeat(16)),
    ] {
        let base = json!({"accountId": acct, "deviceId": dev, "handle": h});
        let mut p = base.clone();
        p["op"] = json!("pending");
        assert_eq!(err_code(&call(&p)), "not_open");
        let mut q = base.clone();
        q["op"] = json!("prepare");
        q["operationId"] = json!(oid("x"));
        q["command"] = encrypt(b"x", b"");
        assert_eq!(err_code(&call(&q)), "not_open");
    }

    let rev = alice.revision();
    // Duplicate open of the same scope would fork state.
    assert_eq!(err_code(&call(&alice.open_req())), "busy");
    alice.close();

    let open_with = |acct: &str, dev: &str, key: [u8; 32], snap: &str, records: &[String]| {
        call(&json!({"op": "open", "accountId": acct, "deviceId": dev,
                     "storageKey": URL_SAFE_NO_PAD.encode(key), "snapshot": snap, "records": records}))
    };
    let open = |acct: &str, dev: &str, key: [u8; 32], snap: &str| open_with(acct, dev, key, snap, &records);
    // A tampered record under the good root.
    let mut bad_records = records.clone();
    let mut rec = URL_SAFE_NO_PAD.decode(&bad_records[0]).unwrap();
    let last = rec.len() - 1;
    rec[last] ^= 1;
    bad_records[0] = URL_SAFE_NO_PAD.encode(rec);
    let raw = URL_SAFE_NO_PAD.decode(&good).unwrap();
    let mut flipped = raw.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 1;
    let mut header = raw.clone();
    header[13] ^= 1; // revision
    let cases = [
        open("acct-alice", "dev-a1", [0xA2; 32], &good),
        open("acct-bob", "dev-a1", alice.key, &good),
        open("acct-alice", "dev-a9", alice.key, &good),
        open("acct-alice", "dev-a1", alice.key, &URL_SAFE_NO_PAD.encode(&flipped)),
        open("acct-alice", "dev-a1", alice.key, &URL_SAFE_NO_PAD.encode(&header)),
        open("acct-alice", "dev-a1", alice.key, &URL_SAFE_NO_PAD.encode(&raw[..raw.len() - 1])),
        open("acct-alice", "dev-a1", alice.key, &URL_SAFE_NO_PAD.encode(b"garbage")),
        open_with("acct-alice", "dev-a1", alice.key, &good, &bad_records),
        open_with("acct-alice", "dev-a1", alice.key, &good, &records[1..]),
    ];
    for c in &cases {
        assert_eq!(err_code(c), "snapshot_rejected");
    }
    // Still opens with the right key and scope.
    alice.open();
    assert_eq!(alice.revision(), rev);
}

#[test]
fn stale_and_forged_confirm() {
    let _g = serial();
    let (mut alice, _bob) = pair();
    let p = data(alice.prepare(&oid("outbox"), encrypt(b"m", b"")));
    let forged_sha = json!({"transactionId": p["transactionId"], "snapshotSha256": "00".repeat(32)});
    let forged_tx = json!({"transactionId": "11".repeat(16), "snapshotSha256": p["snapshotSha256"]});
    for f in [forged_sha, forged_tx] {
        assert_eq!(err_code(&call(&alice.req("confirm", f))), "stale_transaction");
    }
    // Forgery leaves the staged work in place; the real confirm still works.
    alice.persist(&p);
    let c = data(alice.confirm(&p));
    assert_eq!(c["result"]["kind"], "ciphertext");
    assert_eq!(err_code(&alice.confirm(&p)), "stale_transaction");
}

#[test]
fn duplicate_operation_with_different_command() {
    let _g = serial();
    let (mut alice, _bob) = pair();
    let op = oid("outbox");
    let first = alice.run(&op, encrypt(b"original", b"a"));
    let rev = alice.revision();
    assert_eq!(err_code(&alice.prepare(&op, encrypt(b"changed", b"a"))), "operation_conflict");
    assert_eq!(err_code(&alice.prepare(&op, encrypt(b"original", b"b"))), "operation_conflict");
    assert_eq!(err_code(&alice.prepare(&op, json!({"key_packages": {"count": 1}}))), "operation_conflict");
    assert_eq!(data(alice.prepare(&op, encrypt(b"original", b"a")))["replayed"], true);
    assert_eq!(alice.revision(), rev);
    assert_eq!(alice.pending_result(&op).unwrap(), first);
}

#[test]
fn replay_and_out_of_order() {
    let _g = serial();
    let (mut alice, mut bob) = pair();
    let m1 = alice.run(&oid("outbox"), encrypt(b"one", b""))["wire"].clone();
    let m2 = alice.run(&oid("outbox"), encrypt(b"two", b""))["wire"].clone();
    // Out of order within the OpenMLS tolerance window.
    let r2 = bob.run(&oid("in"), process(&m2, b""));
    let r1 = bob.run(&oid("in"), process(&m1, b""));
    assert_eq!(unhex(r2["plaintext"].as_str().unwrap()), b"two");
    assert_eq!(unhex(r1["plaintext"].as_str().unwrap()), b"one");

    // Replay of m1 under a new operation ID releases no plaintext.
    bob.reopen();
    let rev = bob.revision();
    // The generation's key was deleted: OpenMLS fails without a state change,
    // so nothing is staged or journaled.
    let p = bob.prepare(&oid("in"), process(&m1, b""));
    assert_eq!(err_code(&p), "command_failed");
    assert_eq!(bob.revision(), rev);
}

#[test]
fn aad_mismatch_persists_advanced_receiver_state() {
    let _g = serial();
    let (mut alice, mut bob) = pair();
    let wire = alice.run(&oid("outbox"), encrypt(b"bound to header A", b"header-A"))["wire"].clone();
    let rev = bob.revision();
    let op = oid("in");
    let rejected = bob.run(&op, process(&wire, b"header-B"));
    assert_eq!(rejected, json!({"kind": "rejected", "groupId": GID, "epoch": 1, "reason": "aad_mismatch"}));
    assert_eq!(bob.revision(), rev + 1);
    // The rejection is journaled before the caller could acknowledge it.
    assert_eq!(bob.pending_result(&op).unwrap()["reason"], "aad_mismatch");
    assert!(!contains(&bob.sealed_bytes(), b"bound to header A"));

    // Reload from the persisted snapshot: the key was burned, so the same
    // wire no longer decrypts even with the right AAD.
    bob.reopen();
    let rev = bob.revision();
    let p = bob.prepare(&oid("in"), process(&wire, b"header-A"));
    assert_eq!(err_code(&p), "command_failed");
    assert_eq!(bob.revision(), rev);
    // The group still works for the next message.
    let next = alice.run(&oid("outbox"), encrypt(b"next", b"header-C"))["wire"].clone();
    let ok = bob.run(&oid("in"), process(&next, b"header-C"));
    assert_eq!(unhex(ok["plaintext"].as_str().unwrap()), b"next");
}

#[test]
fn journal_entry_and_byte_bounds() {
    let _g = serial();
    let mut h = Host::new("acct-journal", "dev-j1", 0x33);
    h.run(&oid("id"), json!({"create_identity": {}}));
    let mut ids = vec![];
    while h.pending()["results"].as_array().unwrap().len() < 32 {
        let id = oid("kp");
        h.run(&id, json!({"key_packages": {"count": 1}}));
        ids.push(id);
    }
    let rev = h.revision();
    assert_eq!(err_code(&h.prepare(&oid("kp"), json!({"key_packages": {"count": 1}}))), "journal_full");
    assert_eq!(h.revision(), rev);
    // Nothing is evicted silently; already-journaled IDs still replay.
    assert_eq!(data(h.prepare(&ids[0], json!({"key_packages": {"count": 1}})))["replayed"], true);
    // Acknowledgement is accepted while full and frees exactly one slot.
    assert_eq!(h.ack(&ids[0]), json!({"kind": "acknowledged", "targetOperationId": ids[0], "removed": true}));
    assert_eq!(h.ack(&ids[0])["removed"], false);
    h.run(&oid("kp"), json!({"key_packages": {"count": 1}}));
    assert_eq!(err_code(&h.prepare(&oid("kp"), json!({"key_packages": {"count": 1}}))), "journal_full");
    ack_all(&mut h);

    // Byte bound: 64 KiB messages in a one-member group.
    h.run(&oid("grp"), json!({"create_group": {"groupId": GID, "roster": roster(&[3])}}));
    let big = vec![0x5a; 64 * 1024];
    let mut n = 0;
    loop {
        let p = h.prepare(&oid("big"), encrypt(&big, b""));
        if p["ok"] == false {
            assert_eq!(err_code(&p), "journal_full");
            break;
        }
        h.persist(&p["data"]);
        data(h.confirm(&p["data"]));
        n += 1;
        assert!(n < 32);
    }
    assert!((5..32).contains(&n), "{n}");
    // A reopen of the near-full journal still works.
    h.reopen();
    assert_eq!(h.pending()["results"].as_array().unwrap().len(), n + 1);
}

#[test]
fn input_validation_and_size_limits() {
    let _g = serial();
    let (alice, _bob) = pair();
    let bad = |cmd: Value| err_code(&alice.prepare(&oid("bad"), cmd));
    assert_eq!(bad(encrypt(&vec![0; 64 * 1024 + 1], b"")), "invalid_input");
    assert_eq!(bad(encrypt(b"x", &[0; 513])), "invalid_input");
    assert_eq!(bad(json!({"key_packages": {"count": 0}})), "invalid_input");
    assert_eq!(bad(json!({"key_packages": {"count": 11}})), "invalid_input");
    assert_eq!(bad(json!({"key_packages": {"count": 1, "lastResort": true}})), "invalid_input");
    assert_eq!(bad(json!({"create_identity": {"identity": "00"}})), "invalid_input");
    assert_eq!(bad(json!({"export_secret": {}})), "invalid_input");
    assert_eq!(bad(json!({"encrypt": {"groupId": GID, "plaintext": "ABCD"}})), "invalid_input");
    assert_eq!(bad(json!({"process": {"groupId": GID, "wire": hex(&vec![0; 64 * 1024 + 1]), "expectedAad": ""}})), "invalid_input");
    assert_eq!(bad(json!({"process": {"groupId": GID, "wire": "00"}})), "invalid_input");
    let adds: Vec<String> = (0..33).map(|_| "00".into()).collect();
    assert_eq!(bad(json!({"commit": {"groupId": GID, "adds": adds}})), "invalid_input");
    let removes: Vec<u32> = (0..33).collect();
    assert_eq!(bad(json!({"commit": {"groupId": GID, "removes": removes}})), "invalid_input");
    assert_eq!(bad(json!({"merge_pending": {"groupId": hex(&[1; 65])}})), "invalid_input");
    assert_eq!(err_code(&alice.prepare("short", encrypt(b"x", b""))), "invalid_input");

    // Unknown top-level field / op, JSON escapes in a borrowed string.
    let mut extra = alice.req("pending", json!({}));
    extra["path"] = json!("/tmp/x");
    assert_eq!(err_code(&call(&extra)), "invalid_input");
    assert_eq!(err_code(&call(&json!({"op": "export"}))), "invalid_input");
    let escaped = format!(
        r#"{{"op":"pending","accountId":"acct\u002dalice","deviceId":"dev-a1","handle":"{}"}}"#,
        alice.handle.as_ref().unwrap()
    );
    assert_eq!(err_code(&serde_json::from_slice(&call_bytes(escaped.as_bytes())).unwrap()), "invalid_input");
    let mut version=data(call(&json!({"op":"version"})));
    assert_eq!(version.as_object_mut().unwrap().remove("independentRealmVersion"),Some(json!(1)));
    assert_eq!(version.as_object_mut().unwrap().remove("recoveryContinuityVersion"),Some(json!(1)));
    assert_eq!(version.as_object_mut().unwrap().remove("recoveryAdmissionVersion"),Some(json!(1)));
    assert_eq!(version, json!({"abiVersion": 1, "snapshotVersion": 1, "enrollmentVersion":1,"deviceListsVersion":1,"ownDeviceListsVersion":1,"ownMembershipVersion":1,"authorityHistoryVersion":1,"ownHistoryMembershipVersion":1,"historyArchiveVersion":1,"revocationIntentInspectionVersion":1,"ownAuthPolicyVersion":1,"orderedAdmissionVersion":1,"revocationIntentCreationVersion":1,"orderedProposalVersion":3,"journalControlCapacityVersion":1,"deviceManagementVersion":2,"dmMembersVersion":1,"dmMessageActionsVersion":1,"dmAttachmentsVersion":1,"groupDmVersion":1,"recipientKeyPackagesVersion":1,"dmGroupPreparationVersion":1,"dmGroupAdmissionVersion":1,"dmGroupClosureVersion":1,"dmCandidateProofVersion":1,"dmInboundJoinVersion":1,"dmTextPreparationVersion":1,"dmTextReceptionVersion":2,"outboundKeyPackagesVersion":1,"recordStorageVersion":2,"webDeviceVersion":1,"groupLoadingVersion":1,"maxStateBytes":33554432,"maxRequestBytes":50331648}));

    // Oversized snapshot is rejected before decoding.
    let huge = "A".repeat(kachd_secure::MAX_SNAPSHOT_BYTES / 3 * 4 + 8);
    let r = call(&json!({"op": "open", "accountId": "acct-huge", "deviceId": "d",
                         "storageKey": URL_SAFE_NO_PAD.encode([1u8; 32]), "snapshot": huge, "records": []}));
    assert_eq!(err_code(&r), "invalid_input");
    assert_eq!(err_code(&call(&json!({"op": "open", "accountId": "acct-k", "deviceId": "d",
                                      "storageKey": URL_SAFE_NO_PAD.encode([1u8; 31]), "records": []}))), "invalid_input");
    // The removed whole-snapshot host mode: an open without `records`.
    assert_eq!(err_code(&call(&json!({"op": "open", "accountId": "acct-k", "deviceId": "d",
                                      "storageKey": URL_SAFE_NO_PAD.encode([1u8; 32])}))), "invalid_input");

    // Raw boundary: bad lengths are rejected without reading the buffer.
    let mut n = 0usize;
    let one = [b'{'];
    for len in [0, MAX_REQUEST_BYTES + 1] {
        // SAFETY: `len` is out of range, so the input is never read.
        let p = unsafe { kachd_secure_call(one.as_ptr(), len, &mut n) };
        // SAFETY: freed once with the returned length.
        let out = unsafe { std::slice::from_raw_parts(p, n) }.to_vec();
        unsafe { kachd_secure_free(p, n) };
        assert_eq!(out, br#"{"ok":false,"error":{"code":"invalid_input"}}"#);
    }
    // SAFETY: null input is checked before use.
    let p = unsafe { kachd_secure_call(std::ptr::null(), 4, &mut n) };
    // SAFETY: freed once with the returned length.
    unsafe { kachd_secure_free(p, n) };
    // SAFETY: a null out_len returns null without touching anything.
    assert!(unsafe { kachd_secure_call(one.as_ptr(), 1, std::ptr::null_mut()) }.is_null());
    // SAFETY: null is a documented no-op.
    unsafe { kachd_secure_free(std::ptr::null_mut(), 0) };
}

#[test]
fn command_failures_do_not_change_state() {
    let _g = serial();
    let mut h = Host::new("acct-fail", "dev-f1", 0x44);
    let rev = h.revision();
    assert_eq!(err_code(&h.prepare(&oid("kp"), json!({"key_packages": {"count": 1}}))), "command_failed");
    h.run(&oid("id"), json!({"create_identity": {}}));
    let rev2 = h.revision();
    assert_eq!(rev2, rev + 1);
    assert_eq!(err_code(&h.prepare(&oid("id"), json!({"create_identity": {}}))), "command_failed");
    assert_eq!(err_code(&h.prepare(&oid("enc"), encrypt(b"x", b""))), "command_failed");
    assert_eq!(err_code(&h.prepare(&oid("merge"), json!({"merge_pending": {"groupId": GID}}))), "command_failed");
    assert_eq!(h.revision(), rev2);
    assert_eq!(h.pending()["results"].as_array().unwrap().len(), 1);
}

#[test]
fn close_isolation_and_capacity() {
    let _g = serial();
    let mut hosts: Vec<Host> = (0..8).map(|i| Host::new(&format!("acct-{i}"), "dev", i)).collect();
    let ninth = call(&json!({"op": "open", "accountId": "acct-9", "deviceId": "dev",
                             "storageKey": URL_SAFE_NO_PAD.encode([9u8; 32]), "records": []}));
    assert_eq!(err_code(&ninth), "capacity");

    // Closing with another account's or device's scope is a no-op.
    let h0 = hosts[0].handle.clone().unwrap();
    for (acct, dev) in [("acct-1", "dev"), ("acct-0", "dev-x")] {
        let r = call(&json!({"op": "close", "accountId": acct, "deviceId": dev, "handle": h0}));
        assert_eq!(data(r), json!({"closed": true}));
    }
    hosts[0].run(&oid("id"), json!({"create_identity": {}}));

    // Closing drops staged work too; the handle is dead afterwards.
    let p = data(hosts[0].prepare(&oid("kp"), json!({"key_packages": {"count": 1}})));
    let dead = hosts[0].req("confirm", json!({"transactionId": p["transactionId"],
                                              "snapshotSha256": p["snapshotSha256"]}));
    hosts[0].close();
    assert_eq!(err_code(&call(&dead)), "not_open");
    // Others are untouched.
    hosts[1].run(&oid("id"), json!({"create_identity": {}}));
    // A slot is free again.
    let mut extra = Host::new("acct-9", "dev", 9);
    extra.close();
}

#[test]
fn wrong_aad_commit_does_not_advance_membership_and_rejected_local_commit_can_be_cleared() {
    let _g = serial();
    let (mut alice, mut bob) = pair();
    let update = alice.run(&oid("update"), json!({"commit": {"groupId": GID, "aad": hex(b"route-A"), "forcePath": true}}));
    let rejected = bob.run(&oid("wrong-route"), process(&update["commit"], b"route-B"));
    assert_eq!(rejected["kind"], "rejected");
    assert_eq!(rejected["reason"], "aad_mismatch");
    assert_eq!(rejected["epoch"], 1);
    bob.reopen();
    // The fixture definitively rejected the commit. Never clear merely
    // because a delivery-service response was lost or timed out.
    let cleared = alice.run(&oid("discard"), json!({"clear_pending": {"groupId": GID}}));
    assert_eq!(cleared["epoch"], 1);
    assert_eq!(cleared["kind"], "pending_cleared");
    let next = alice.run(&oid("outbox"), encrypt(b"still in the original epoch", b"route-C"))["wire"].clone();
    let received = bob.run(&oid("inbox"), process(&next, b"route-C"));
    assert_eq!(unhex(received["plaintext"].as_str().unwrap()), b"still in the original epoch");
}
