//! Real C ABI + sealed snapshot contact trust. All inputs/keys are synthetic.
mod support;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey};
use kachd_secure::{kachd_secure_call, kachd_secure_free};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Mutex,
};

static SERIAL: Mutex<()> = Mutex::new(());
static ID: AtomicU32 = AtomicU32::new(1);
const ACCOUNT: &str = "65e9315d-fdce-4ac6-b16c-37954f78794c";
const DEVICE: &str = "a498e55b-cba1-4dfe-9d5e-46cdba197d97";
const PEER: &str = "f829e31a-147e-4a49-8dd5-46b50902350a";
const FOREIGN: &str = "9719b2ec-eb10-47eb-9410-c9951884a98a";

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
fn oid() -> String {
    format!("trust-op-{:08}", ID.fetch_add(1, Ordering::Relaxed))
}
fn call(input: Value) -> Value {
    let input = serde_json::to_vec(&input).unwrap();
    let mut n = 0;
    // SAFETY: live input slice and valid output length pointer.
    let p = unsafe { kachd_secure_call(input.as_ptr(), input.len(), &mut n) };
    assert!(!p.is_null() && n > 0);
    // SAFETY: returned allocation is live for n bytes until the matching free.
    let out = unsafe { std::slice::from_raw_parts(p, n) }.to_vec();
    // SAFETY: exact allocation and length returned by this same library.
    unsafe { kachd_secure_free(p, n) };
    serde_json::from_slice(&out).unwrap()
}
fn data(value: Value) -> Value {
    assert!(value["ok"] == true, "native error {}", value["error"]);
    value["data"].clone()
}

struct Host {
    handle: String,
    snapshot: support::Store,
}
impl Host {
    fn new() -> Self {
        let mut host = Self {
            handle: String::new(),
            snapshot: support::Store::default(),
        };
        host.open();
        host
    }
    fn open(&mut self) {
        let mut input =
            json!({"op":"open","accountId":ACCOUNT,"deviceId":DEVICE,"storageKey":b64(&[0x21;32])});
        self.snapshot.open_fields(&mut input);
        let opened = data(call(input));
        self.snapshot.opened(&opened);
        self.handle = opened["handle"].as_str().unwrap().to_owned();
    }
    fn request(&self, op: &str, extra: Value) -> Value {
        let mut value = json!({"op":op,"accountId":ACCOUNT,"deviceId":DEVICE,"handle":self.handle});
        for (k, v) in extra.as_object().unwrap() {
            value[k] = v.clone();
        }
        value
    }
    fn close(&self) {
        data(call(self.request("close", json!({}))));
    }
    fn reopen(&mut self) {
        self.close();
        self.open();
    }
    fn run_id(&mut self, id: &str, command: Value) -> Value {
        let prepared = data(call(
            self.request("prepare", json!({"operationId":id,"command":command})),
        ));
        if prepared["replayed"] == true {
            return data(call(self.request("pending", json!({}))))["results"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["operationId"] == id)
                .unwrap()["result"]
                .clone();
        }
        self.snapshot.persist(&prepared);
        data(call(self.request("confirm",json!({"transactionId":prepared["transactionId"],"snapshotSha256":prepared["snapshotSha256"]}))))["result"].clone()
    }
    fn run(&mut self, command: Value) -> Value {
        self.run_id(&oid(), command)
    }
    fn chain(&mut self, lists: Vec<Value>, first: bool) -> Value {
        self.run(json!({"verify_device_chain":{"userId":PEER,"lists":lists,"allowFirstUse":first}}))
    }
    fn peer(&mut self) -> Value {
        self.run(json!({"peer_identity":{"userId":PEER}}))
    }
    fn rejects(&self, command: Value) {
        let before = data(call(self.request("pending", json!({}))));
        let response =
            call(self.request("prepare", json!({"operationId":oid(),"command":command})));
        assert!(response["ok"] == false, "invalid chain accepted");
        assert!(
            data(call(self.request("pending", json!({})))) == before,
            "failed verification changed state"
        );
    }
}
impl Drop for Host {
    fn drop(&mut self) {
        self.close();
    }
}

fn corpus() -> Value {
    serde_json::from_str(include_str!("fixtures/device-lists-v1.json")).unwrap()
}
fn initial() -> Value {
    corpus()["cases"][0].clone()
}
fn signed(mut body: Value, seed: u8) -> Value {
    let signer = SigningKey::from_bytes(&[seed; 32]);
    body["aik"] = json!(b64(&signer.verifying_key().to_bytes()));
    let bytes = serde_json::to_vec(&body).unwrap();
    let mut input = b"kachd/devlist/v1\0".to_vec();
    input.extend_from_slice(&bytes);
    json!({"listBody":b64(&bytes),"listSignature":b64(&signer.sign(&input).to_bytes())})
}
fn body(input: &Value) -> Value {
    serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(input["listBody"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
}
fn dto(input: &Value) -> Value {
    json!({"listBody":input["listBody"],"listSignature":input["listSignature"]})
}
fn head(input: &Value) -> String {
    let mut h = Sha256::new();
    h.update(
        URL_SAFE_NO_PAD
            .decode(input["listBody"].as_str().unwrap())
            .unwrap(),
    );
    h.update(
        URL_SAFE_NO_PAD
            .decode(input["listSignature"].as_str().unwrap())
            .unwrap(),
    );
    b64(&h.finalize())
}
fn successor(input: &Value, seq: u64) -> Value {
    let mut b = body(input);
    b["seq"] = json!(seq);
    b["prev"] = json!(head(input));
    signed(b, 0x71)
}

#[test]
fn actual_typescript_wire_corpus_matches_native_and_rejects_foreign_context() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(data(call(json!({"op":"version"})))["deviceListsVersion"], 1);
    assert_eq!(corpus()["cases"].as_array().unwrap().len(), 25);
    for case in corpus()["cases"].as_array().unwrap() {
        let mut host = Host::new();
        let command =
            json!({"verify_device_chain":{"userId":PEER,"lists":[dto(case)],"allowFirstUse":true}});
        if case["nativeValid"] == true {
            let result = host.run(command);
            assert_eq!(result["status"], "pinned_first", "{}", case["name"]);
            assert_eq!(result["head"], case["head"], "{}", case["name"]);
            assert_eq!(result["listVerified"], true);
        } else {
            host.rejects(command);
            assert_eq!(host.peer()["status"], "unknown", "{}", case["name"]);
        }
    }
}

#[test]
fn explicit_tofu_pin_survives_native_reopen_and_unrelated_engine_mutation() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut host = Host::new();
    let list = dto(&initial());
    assert_eq!(host.chain(vec![list.clone()], false)["status"], "unknown");
    let first = host.chain(vec![list.clone()], true);
    assert_eq!(first["status"], "pinned_first");
    host.run(json!({"create_identity":{}}));
    host.reopen();
    let cached = host.peer();
    assert_eq!(cached["head"], first["head"]);
    assert_eq!(cached["devices"], first["devices"]);
    assert_eq!(host.chain(vec![list], false)["status"], "unchanged");
    host.rejects(json!({"peer_identity":{"userId":ACCOUNT}}));
    assert_eq!(
        host.run(json!({"peer_identity":{"userId":FOREIGN}}))["status"],
        "unknown"
    );
}

#[test]
fn contiguous_chain_and_same_aik_recovery_advance_but_gap_and_rollback_do_not() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut host = Host::new();
    let first = dto(&initial());
    let second = successor(&first, 2);
    let mut b = body(&second);
    b["seq"] = json!(3);
    b["prev"] = json!(head(&second));
    b["devices"][0]["id"] = json!("5838f426-72ec-4ecb-9347-07758b41adf8");
    b["devices"][0]["mls"] = json!(b64(&[0x51; 32]));
    let replacement = signed(b, 0x71);
    host.chain(vec![first.clone()], true);
    let gap = host.chain(vec![replacement.clone()], false);
    assert_eq!(gap["status"], "history_required");
    assert_eq!(gap["devices"], json!([]));
    assert_eq!(host.peer()["head"], head(&first));
    let fourth = successor(&replacement, 4);
    assert_eq!(
        host.chain(vec![second.clone(), fourth], false)["status"],
        "history_required"
    );
    assert_eq!(host.peer()["head"], head(&first));
    let advanced = host.chain(vec![second, replacement.clone()], false);
    assert_eq!(advanced["status"], "updated");
    assert_eq!(advanced["head"], head(&replacement));
    let rollback = host.chain(vec![first], true);
    assert_eq!(rollback["status"], "rollback_rejected");
    assert_eq!(rollback["listVerified"], false);
    host.reopen();
    assert_eq!(host.peer()["head"], head(&replacement));
}

#[test]
fn same_sequence_fork_is_sticky_with_both_signed_artifacts_after_reopen() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut host = Host::new();
    let first = dto(&initial());
    let original_id = oid();
    let original_command =
        json!({"verify_device_chain":{"userId":PEER,"lists":[first.clone()],"allowFirstUse":true}});
    let original_receipt = host.run_id(&original_id, original_command.clone());
    let mut b = body(&first);
    b["ts"] = json!(1760000000001u64);
    let fork = signed(b, 0x71);
    let conflict = host.chain(vec![fork.clone()], false);
    assert_eq!(conflict["status"], "equivocation");
    assert_eq!(conflict["listVerified"], false);
    assert_eq!(conflict["head"], head(&first));
    assert_eq!(conflict["devices"], json!([]));
    assert_eq!(conflict["evidence"]["trusted"], first);
    assert_eq!(conflict["evidence"]["conflicting"], fork);
    host.reopen();
    assert_eq!(
        host.run_id(&original_id, original_command),
        original_receipt
    );
    // A historical journal receipt must never be treated as live authority.
    assert_eq!(host.peer()["status"], "blocked");
    let retry = host.chain(vec![successor(&first, 2)], true);
    assert_eq!(retry["status"], "blocked");
    assert_eq!(retry["evidence"], conflict["evidence"]);
}

#[test]
fn broken_link_and_identity_change_never_replace_pin_or_erase_evidence() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for kind in ["link", "key", "generation"] {
        let mut host = Host::new();
        let first = dto(&initial());
        host.chain(vec![first.clone()], true);
        let next = successor(&first, 2);
        let mut b = body(&next);
        let seed = match kind {
            "link" => {
                b["prev"] = json!(b64(&[0x66; 32]));
                0x71
            }
            "generation" => {
                b["gen"] = json!(2);
                0x71
            }
            _ => 0x72,
        };
        let altered = signed(b, seed);
        let result = host.chain(vec![altered.clone()], true);
        assert_eq!(
            result["status"],
            if kind == "link" {
                "chain_conflict"
            } else {
                "identity_changed"
            }
        );
        assert_eq!(result["aik"], body(&first)["aik"]);
        assert_eq!(result["head"], head(&first));
        assert_eq!(result["devices"], json!([]));
        host.reopen();
        assert_eq!(host.peer()["evidence"]["conflicting"], altered);
    }
}

#[test]
fn invalid_batch_is_atomic_and_digest_binds_all_signed_bytes_and_tofu_intent() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut host = Host::new();
    let first = dto(&initial());
    host.chain(vec![first.clone()], true);
    let second = successor(&first, 2);
    let mut bad = successor(&second, 3);
    bad["listSignature"] = json!(b64(&[0; 64]));
    host.rejects(json!({"verify_device_chain":{"userId":PEER,"lists":[second.clone(),bad]}}));
    assert_eq!(host.peer()["head"], head(&first));
    let op = oid();
    let command = json!({"verify_device_chain":{"userId":PEER,"lists":[second.clone()],"allowFirstUse":false}});
    let result = host.run_id(&op, command.clone());
    host.reopen();
    assert_eq!(host.run_id(&op, command), result);
    let changed =
        json!({"verify_device_chain":{"userId":PEER,"lists":[second],"allowFirstUse":true}});
    let replay = call(host.request("prepare", json!({"operationId":op,"command":changed})));
    assert_eq!(replay["error"]["code"], "operation_conflict");
    let mut signature_change = dto(&initial());
    signature_change["listSignature"] = json!(b64(&[0; 64]));
    for changed in [
        json!({"verify_device_chain":{"userId":PEER,"lists":[signature_change]}}),
        json!({"verify_device_chain":{"userId":FOREIGN,"lists":[dto(&initial())]}}),
        json!({"verify_device_chain":{"userId":PEER,"lists":[dto(&initial()),successor(&dto(&initial()),2)]}}),
    ] {
        let response = call(host.request("prepare", json!({"operationId":op,"command":changed})));
        assert_eq!(response["error"]["code"], "operation_conflict");
    }
    host.rejects(json!({"verify_device_chain":{"userId":PEER,"lists":[]}}));
    host.rejects(json!({"verify_device_chain":{"userId":PEER,"lists":vec![first;33]}}));
    host.rejects(json!({"peer_identity":{"userId":PEER,"allowFirstUse":true}}));
}

#[test]
fn abort_never_commits_the_first_pin_or_releases_a_verified_device_set() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut host = Host::new();
    let command = json!({"verify_device_chain":{"userId":PEER,"lists":[dto(&initial())],"allowFirstUse":true}});
    let prepared = data(call(
        host.request("prepare", json!({"operationId":oid(),"command":command})),
    ));
    assert!(prepared.get("result").is_none() && prepared.get("devices").is_none());
    data(call(host.request(
        "abort",
        json!({"transactionId":prepared["transactionId"]}),
    )));
    assert_eq!(host.peer()["status"], "unknown");
    host.reopen();
    assert_eq!(host.peer()["status"], "unknown");
}

#[test]
fn existing_native_enrollment_public_vector_is_accepted_without_wire_changes() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut host = Host::new();
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/enrollment-public-v1.json")).unwrap();
    let result = host.run(json!({"verify_device_chain":{"userId":fixture["accountId"],"lists":[dto(&fixture)],"allowFirstUse":true}}));
    assert_eq!(result["status"], "pinned_first");
    assert_eq!(result["head"], head(&fixture));
    host.reopen();
    assert_eq!(
        host.run(json!({"peer_identity":{"userId":fixture["accountId"]}}))["head"],
        result["head"]
    );
}

fn intent_corpus() -> Value {
    serde_json::from_str(include_str!("fixtures/revocation-intents-v1.json")).unwrap()
}
fn inspect_intent_command(case: &Value, sequence: u64) -> Value {
    json!({"inspect_revocation_intent":{"userId":PEER,"referenceSequence":sequence,"intent":case["input"]}})
}
#[test]
fn intent_inspection_requires_native_pin_complete_history_and_confirmed_transaction() {
    let _serial=SERIAL.lock().unwrap_or_else(|e|e.into_inner());
    let f=intent_corpus();let case=&f["cases"][0];let reference=case["reference"].clone();
    let mut host=Host::new();let command=inspect_intent_command(case,1);
    host.rejects(command.clone()); // no TOFU through an intent
    assert_eq!(host.chain(vec![reference.clone()],true)["status"],"pinned_first");
    host.rejects(command.clone()); // a pin alone is not cached complete history
    assert_eq!(host.run(json!({"authority_history":{"userId":PEER}}))["status"],"ready");
    let before=host.peer();let id=oid();
    let prepared=data(call(host.request("prepare",json!({"operationId":id,"command":command}))));
    assert!(prepared.get("result").is_none());
    data(call(host.request("abort",json!({"transactionId":prepared["transactionId"]}))));
    let result=host.run_id(&id,command.clone());
    assert_eq!(result["kind"],"revocation_intent");assert_eq!(result["status"],"pending_admission");assert_eq!(result["effective"],false);
    assert_eq!(result["intent"],case["expected"]);assert_eq!(host.peer(),before);
    assert_eq!(host.run_id(&id,command.clone()),result);
    host.reopen();assert_eq!(host.run_id(&id,command.clone()),result);
    let conflict=inspect_intent_command(&f["cases"][1],1);
    assert_eq!(call(host.request("prepare",json!({"operationId":id,"command":conflict})))["error"]["code"],"operation_conflict");
    host.rejects(inspect_intent_command(case,2));
    host.rejects(json!({"inspect_revocation_intent":{"userId":PEER,"referenceSequence":1,"intent":case["input"],"reference":reference}}));
    for case in f["cases"].as_array().unwrap().iter().filter(|c|c["valid"]==true) {
        let r=host.run(inspect_intent_command(case,1));assert_eq!(r["intent"],case["expected"]);assert_eq!(r["effective"],false);
    }
    for case in f["cases"].as_array().unwrap().iter().filter(|c|c["valid"]==false&&c["context"]==f["cases"][0]["context"]) {
        host.rejects(inspect_intent_command(case,1));
    }
}
#[test]
fn intent_inspection_uses_archived_reference_and_stops_on_a_pinned_fork() {
    let _serial=SERIAL.lock().unwrap_or_else(|e|e.into_inner());
    let f=intent_corpus();let case=&f["cases"][0];let reference=case["reference"].clone();
    let mut body:Value=serde_json::from_slice(&URL_SAFE_NO_PAD.decode(reference["listBody"].as_str().unwrap()).unwrap()).unwrap();
    body["seq"]=json!(2);body["prev"]=case["expected"]["reference"].clone();
    body["devices"].as_array_mut().unwrap().remove(0); // old signer absent now; old reference remains an inspectable intent
    let sign=|body:&Value| {let raw=serde_json::to_vec(body).unwrap();let mut bytes=b"kachd/devlist/v1\0".to_vec();bytes.extend_from_slice(&raw);json!({"listBody":b64(&raw),"listSignature":b64(&SigningKey::from_bytes(&[0x11;32]).sign(&bytes).to_bytes())})};
    let second=sign(&body);let mut host=Host::new();
    assert_eq!(host.chain(vec![second.clone()],true)["status"],"pinned_first");
    assert_eq!(host.run(json!({"authority_history":{"userId":PEER}}))["status"],"history_required");
    host.rejects(inspect_intent_command(case,1));
    assert_eq!(host.run(json!({"verify_device_history":{"userId":PEER,"lists":[reference.clone()]}}))["status"],"ready");
    assert_eq!(host.run(inspect_intent_command(case,1))["intent"],case["expected"]);
    body["ts"]=json!(1760000000001u64);let fork=sign(&body);
    assert_eq!(host.chain(vec![fork],false)["status"],"equivocation");
    host.rejects(inspect_intent_command(case,1));host.reopen();host.rejects(inspect_intent_command(case,1));
}
