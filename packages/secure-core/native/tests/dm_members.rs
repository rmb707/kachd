//! Stage 5: device changes in an existing one-to-one DM; Stage 5b late
//! creation joins; Stage 6 edit, delete and reactions; Stage 7 files.
//!
//! A real second device of the account (recovery admission, as Stage 3) is
//! added to a DM that existed before it, then revoked and removed. The DS is
//! modelled by the test: it orders log entries and hands each device the
//! same entries in sequence order.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use kachd_secure::{kachd_secure_call, kachd_secure_free};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
mod support;
use support::Store;

const ALICE: &str = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const A1: &str = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
const W: &str = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5f";
const BOB: &str = "7a1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const B1: &str = "2b2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
const CID: &str = "21a9edb0-23cd-4436-8648-b10bb5641091";
const TS: u64 = 1760000000000;

/// The native registry has a small open-session cap; tests run one at a time.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn call(value: Value) -> Value {
    let input = value.to_string().into_bytes();
    let mut length = 0;
    // SAFETY: live initialized input and writable length, freed exactly once.
    let ptr = unsafe { kachd_secure_call(input.as_ptr(), input.len(), &mut length) };
    assert!(!ptr.is_null());
    // SAFETY: buffer and size are the native-owned result of the preceding call.
    let result = serde_json::from_slice(unsafe { std::slice::from_raw_parts(ptr, length) }).unwrap();
    // SAFETY: this exact returned pointer/size has not been freed before.
    unsafe { kachd_secure_free(ptr, length) };
    result
}
fn data(value: Value) -> Value {
    assert!(value["ok"] == true, "native operation failed: {value}");
    value["data"].clone()
}
fn b64(v: &Value) -> Vec<u8> { URL_SAFE_NO_PAD.decode(v.as_str().unwrap()).unwrap() }
fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
fn head_of(list: &Value) -> String {
    let mut h = b64(&list["listBody"]);
    h.extend(b64(&list["listSignature"]));
    URL_SAFE_NO_PAD.encode(Sha256::digest(&h))
}

struct Host { realm: String, account: String, device: String, handle: String, snapshot: Store, next: u32, tag: &'static str }
impl Host {
    fn open(realm: &str, account: &str, device: &str, tag: &'static str, mut snapshot: Store) -> Self {
        let mut request = json!({"op":"open","accountId":account,"deviceId":device,
            "storageKey":URL_SAFE_NO_PAD.encode([7u8;32]),"realmId":realm});
        snapshot.open_fields(&mut request);
        let response = data(call(request));
        snapshot.opened(&response);
        Self { realm: realm.into(), account: account.into(), device: device.into(), handle: response["handle"].as_str().unwrap().into(), snapshot, next: 0, tag }
    }
    fn request(&self, op: &str) -> Value { json!({"op":op,"accountId":self.account,"deviceId":self.device,"handle":self.handle}) }
    fn op(&mut self) -> String { self.next += 1; format!("{}-{:08}", self.tag, self.next) }
    fn prepare(&mut self, command: Value) -> (String, Value) {
        let operation = self.op();
        let mut request = self.request("prepare");
        request["operationId"] = json!(operation);
        request["command"] = command;
        (operation, call(request))
    }
    fn confirm(&mut self, p: &Value) -> Value {
        let mut confirm = self.request("confirm");
        confirm["transactionId"] = p["transactionId"].clone();
        confirm["snapshotSha256"] = p["snapshotSha256"].clone();
        data(call(confirm))["result"].clone()
    }
    /// Runs one command to completion. Returns the result, or the error.
    fn execute(&mut self, command: Value) -> Value {
        let (operation, prepared) = self.prepare(command);
        if prepared["ok"] != true { return prepared; }
        let p = data(prepared);
        if p["replayed"] == true {
            let pending = data(call(self.request("pending")));
            return pending["results"].as_array().unwrap().iter().find(|e| e["operationId"] == operation).unwrap()["result"].clone();
        }
        self.snapshot.persist(&p);
        self.confirm(&p)
    }
    fn run(&mut self, command: Value) -> Value {
        let r = self.execute(command.clone());
        assert!(r.get("ok").is_none() && r.get("error").is_none(), "{} refused {command}: {r}", self.tag);
        r
    }
    fn fails(&mut self, command: Value) -> String {
        let r = self.execute(command);
        r["error"]["code"].as_str().unwrap_or_else(|| panic!("{} accepted: {r}", self.tag)).to_owned()
    }
    fn enroll(&mut self) -> (String, Value) {
        let draft = self.run(json!({"create_enrollment_draft":{"platform":"linux","timestamp":TS}}));
        let phrase = draft["phrase"].as_str().unwrap().to_owned();
        let words: Vec<_> = phrase.split(' ').collect();
        let answers: Vec<_> = draft["challenge"].as_array().unwrap().iter().map(|n| words[n.as_u64().unwrap() as usize]).collect();
        let bundle = self.run(json!({"confirm_enrollment":{"words":answers}}));
        (phrase, bundle)
    }
    fn close(&self) { assert!(call(self.request("close"))["ok"] == true); }
}
/// A panicking test must not leave its sessions open for the next one.
impl Drop for Host {
    fn drop(&mut self) { if std::thread::panicking() { let _ = call(self.request("close")); } }
}
impl Host {
    /// Close and reopen from the stored records (a reload).
    fn reopen(&mut self) {
        self.close();
        let next = self.next;
        *self = Host::open(&self.realm.clone(), &self.account.clone(), &self.device.clone(), self.tag, self.snapshot.clone());
        self.next = next;
    }
}

fn package_binding(wire: &str) -> (String, u64) {
    let decoder = kachd_secure_core_spike::Engine::new(kachd_secure_core_spike::WirePolicy::PureCiphertext);
    let b = decoder.key_package_binding(&unhex(wire)).unwrap();
    (URL_SAFE_NO_PAD.encode(b.reference), b.expires_at)
}
fn acceptance(candidate: &Value) -> Value {
    let b = &candidate["candidate"]["body"];
    let mut a = json!({"conversationId":b["conversationId"],"groupId":b["groupId"],"reservationId":"4c7c28ee-702f-41f3-a54e-a147fe18cd68",
        "candidateHash":candidate["candidate"]["hash"],"epoch":1,"sequence":1,"acceptanceHash":""});
    let mut h = Sha256::new();
    h.update(b"kachd/ds/dm-acceptance/v1\0"); h.update(1u64.to_be_bytes()); h.update(1u64.to_be_bytes());
    for v in [&a["conversationId"], &a["groupId"], &a["reservationId"], &a["candidateHash"], &b["creatorUserId"], &b["creatorDeviceId"]] {
        let v = v.as_str().unwrap(); h.update((v.len() as u32).to_be_bytes()); h.update(v.as_bytes());
    }
    a["acceptanceHash"] = json!(URL_SAFE_NO_PAD.encode(h.finalize()));
    a
}

/// The DS: one ordered log per conversation.
#[derive(Default)]
struct Log { entries: Vec<Value> }
impl Log {
    /// Sequence of the next entry (texts start at 2).
    fn next(&self) -> u64 { self.entries.len() as u64 + 2 }
    fn append(&mut self, m: &Value) -> u64 { self.entries.push(m.clone()); self.next() - 1 }
    fn at(&self, n: u64) -> &Value { &self.entries[(n - 2) as usize] }
}
fn receive(h: &mut Host, log: &Log, n: u64) -> Value {
    h.run(json!({"receive_dm_text":{"sequence":n,"message":log.at(n)}}))
}
fn drain(h: &mut Host, log: &Log, gid: &str) -> Vec<Value> {
    let through = h.run(json!({"read_dm_text_cursor":{"conversationId":CID,"groupId":gid}}))["through"].as_u64().unwrap();
    (through + 1..log.next()).map(|n| receive(h, log, n)).collect()
}
fn text(gid: &str, id: &str, body: &str) -> Value {
    json!({"prepare_dm_text":{"conversationId":CID,"groupId":gid,"text":{"t":"text","id":id,"ts":TS,"body":body,"mentions":[]}}})
}
fn members(gid: &str) -> Value { json!({"dm_members":{"conversationId":CID,"groupId":gid}}) }
fn commit(gid: &str, id: &str, packages: Vec<Value>) -> Value {
    json!({"prepare_dm_members":{"conversationId":CID,"groupId":gid,"commitId":id,"keyPackages":packages}})
}

struct World {
    realm: String, a1: Host, bob: Host, gid: String, candidate: Value, log: Log,
    phrase: String, bundle: Value, alice_head: String, initial: Value, bob_list: Value,
}
/// Alice (one app device) and Bob (one device) share a DM with two texts.
fn world(seed: &str) -> World {
    let realm = seed.repeat(32);
    let mut a1 = Host::open(&realm, ALICE, A1, "a1", Store::default());
    let (phrase, bundle) = a1.enroll();
    let initial = json!({"listBody":bundle["listBody"],"listSignature":bundle["listSignature"]});
    let alice_head = head_of(&initial);
    a1.run(json!({"own_identity":{}}));
    a1.run(json!({"verify_device_history":{"userId":ALICE,"lists":[initial]}}));
    let mut bob = Host::open(&realm, BOB, B1, "b1", Store::default());
    let (_, bob_bundle) = bob.enroll();
    let bob_list = json!({"listBody":bob_bundle["listBody"],"listSignature":bob_bundle["listSignature"]});
    bob.run(json!({"own_identity":{}}));
    bob.run(json!({"authority_history":{"userId":BOB}}));
    bob.run(json!({"verify_device_chain":{"userId":ALICE,"lists":[initial],"allowFirstUse":true}}));
    bob.run(json!({"authority_history":{"userId":ALICE}}));
    a1.run(json!({"verify_device_chain":{"userId":BOB,"lists":[bob_list],"allowFirstUse":true}}));
    a1.run(json!({"authority_history":{"userId":BOB}}));
    let kp = bob.run(json!({"key_packages":{"count":1}}))["keyPackages"][0].clone();
    let candidate = a1.run(json!({"prepare_dm_group":{"conversationId":CID,"peerUserId":BOB,"expectedOwnHead":alice_head,
        "expectedPeerHead":head_of(&bob_list),"keyPackages":[kp]}}));
    let mut proof = a1.run(json!({"dm_candidate_proof":{"conversationId":CID,"groupId":candidate["candidate"]["body"]["groupId"],
        "candidateHash":candidate["candidate"]["hash"]}}));
    proof.as_object_mut().unwrap().remove("kind");
    let accepted = acceptance(&candidate);
    a1.run(json!({"admit_dm_group":accepted}));
    let (reference, expires) = package_binding(kp.as_str().unwrap());
    bob.run(json!({"join_dm_group":{"candidate":candidate["candidate"],"creatorProof":proof,"acceptance":accepted,
        "keyPackage":{"wire":kp,"keyPackageRef":reference,"expiresAt":expires}}}));
    let gid = candidate["candidate"]["body"]["groupId"].as_str().unwrap().to_owned();
    let mut log = Log::default();
    let m = a1.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000001", "before any change"))["message"].clone();
    log.append(&m);
    let m = bob.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000002", "reply before any change"))["message"].clone();
    log.append(&m);
    for h in [&mut a1, &mut bob] { drain(h, &log, &gid); }
    World { realm, a1, bob, gid, candidate: candidate["candidate"].clone(), log, phrase, bundle, alice_head, initial, bob_list }
}
/// A browser `W` joins Alice's account by recovery; both existing devices
/// verify the new list. Returns W and the admission batch.
fn add_browser(w: &mut World) -> (Host, Value) {
    let list: Value = serde_json::from_slice(&b64(&w.bundle["listBody"])).unwrap();
    let input = json!({"phrase":w.phrase,"expectedAik":list["aik"],"expectedHead":w.alice_head,"expectedSequence":1,
        "wrap":w.bundle["wrap"],"baseHistory":[w.initial],"orderedBatches":[]});
    let mut web = Host::open(&w.realm, ALICE, W, "w", Store::default());
    web.run(json!({"verify_recovery_continuity":input}));
    let operation = format!("w-{:08}", web.next + 1);
    let challenge = json!({"v":1,"realmId":w.realm,"user":ALICE,"operationId":operation,"nonce":URL_SAFE_NO_PAD.encode([6u8;32]),
        "parentHead":w.alice_head,"parentSequence":1,"issuedAt":TS+1000,"expiresAt":TS+301000});
    let prepared = web.run(json!({"prepare_recovered_device":{"recovery":input,"challenge":challenge,"platform":"web"}}));
    let receipt = json!({"v":1,"published":true,"realmId":w.realm,"operationId":operation,"payloadHash":prepared["payloadHash"],"payload":prepared["payload"]});
    web.run(json!({"admit_recovered_device":{"receipt":receipt}}));
    let batch = prepared["payload"]["batch"].clone();
    w.a1.run(json!({"verify_ordered_admission":{"userId":ALICE,"batch":batch}}));
    w.bob.run(json!({"verify_ordered_admission":{"userId":ALICE,"batch":batch}}));
    // The browser pins Bob like any new device (first use of a contact).
    web.run(json!({"verify_device_chain":{"userId":BOB,"lists":[w.bob_list],"allowFirstUse":true}}));
    web.run(json!({"authority_history":{"userId":BOB}}));
    (web, batch)
}
fn browser_package(web: &mut Host, batch: &Value) -> Value {
    web.run(json!({"outbound_key_packages":{"expectedHead":head_of(&batch["list"]),"count":1}}))["keyPackages"][0]["wire"].clone()
}
fn join_input(w: &World, n: u64, prepared: &Value, kp: &Value) -> Value {
    let (reference, expires) = package_binding(kp.as_str().unwrap());
    json!({"join_dm_members":{"candidate":w.candidate,"sequence":n,"message":prepared["commit"]["message"],
        "welcome":prepared["commit"]["welcome"],"groupInfo":prepared["commit"]["groupInfo"],
        "keyPackage":{"wire":kp,"keyPackageRef":reference,"expiresAt":expires}}})
}
fn decrypts(h: &Host, m: &Value) -> bool {
    let rows = support::decode(&h.snapshot, &support::Scope { account: &h.account, device: &h.device, key: &[7u8; 32], realm: Some(unhex(&h.realm).try_into().unwrap()) }).rows();
    let e = kachd_secure_core_spike::Engine::from_rows(&kachd_secure_core_spike::Diff { puts: rows, deletes: vec![] }, kachd_secure_core_spike::WirePolicy::PureCiphertext).unwrap();
    let gid: Vec<u8> = unhex(&m["groupId"].as_str().unwrap().replace('-', ""));
    let mut aad = b"kachd/dh/v1".to_vec(); aad.extend_from_slice(&Sha256::digest(b64(&m["header"])));
    matches!(e.process_checked(&gid, &unhex(m["wire"].as_str().unwrap()), &aad).0, Ok(kachd_secure_core_spike::Processed::App { .. }))
}

#[test]
fn added_browser_joins_existing_dm_and_text_continues_both_ways_at_the_new_epoch() {
    let _g = serial();
    let mut w = world("51");
    let gid = w.gid.clone();
    let (mut web, batch) = add_browser(&mut w);
    // Frozen as in Stage 4 until a commit lands, for sending only.
    assert_eq!(w.a1.fails(text(&gid, "019a2b3c-4d5e-7000-8000-000000000003", "blocked")), "command_failed");
    assert_eq!(w.a1.run(members(&gid))["status"], "stale");
    assert_eq!(w.bob.run(members(&gid))["status"], "stale");
    let kp = browser_package(&mut web, &batch);
    let prepared = w.a1.run(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000c1", vec![kp.clone()]));
    assert_eq!(prepared["kind"], "dm_members"); assert_eq!(prepared["status"], "pending");
    let header: Value = serde_json::from_slice(&b64(&prepared["commit"]["message"]["header"])).unwrap();
    assert_eq!(header["kind"], "members"); assert_eq!(header["epoch"], 1);
    assert_eq!(header["adds"], json!([{"u":ALICE,"d":W}])); assert_eq!(header["removes"], json!([]));
    assert!(prepared["commit"]["welcome"].is_string());
    // Idempotent replay; another id while pending is refused.
    assert_eq!(w.a1.run(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000c1", vec![kp.clone()]))["commit"], prepared["commit"]);
    assert_eq!(w.a1.fails(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000c9", vec![kp.clone()])), "command_failed");
    let n = w.log.append(&prepared["commit"]["message"]);
    // The committer merges only when it reads its own commit back.
    assert_eq!(receive(&mut w.a1, &w.log, n)["entry"]["status"], "commit");
    assert_eq!(receive(&mut w.bob, &w.log, n)["entry"]["status"], "commit");
    for h in [&mut w.a1, &mut w.bob] { let s = h.run(members(&gid)); assert_eq!(s["status"], "current"); assert_eq!(s["epoch"], 2); }
    assert_eq!(web.run(json!({"dm_members_joined":{"conversationId":CID}}))["status"], "none");
    let joined = web.run(join_input(&w, n, &prepared, &kp));
    assert_eq!(joined["status"], "joined"); assert_eq!(joined["epoch"], 2);
    let read = web.run(json!({"dm_members_joined":{"conversationId":CID}}));
    assert_eq!([&read["groupId"], &read["sequence"]], [&json!(gid), &json!(n)]);
    assert_eq!(web.run(json!({"read_dm_text_cursor":{"conversationId":CID,"groupId":gid}}))["through"], n);
    // No history before the join sequence.
    assert_eq!(web.fails(json!({"receive_dm_text":{"sequence":2,"message":w.log.at(2)}})), "command_failed");
    // Text at epoch 2, all three ways.
    for (who, id) in [("a1", "019a2b3c-4d5e-7000-8000-000000000011"), ("bob", "019a2b3c-4d5e-7000-8000-000000000012"), ("w", "019a2b3c-4d5e-7000-8000-000000000013")] {
        let h = match who { "a1" => &mut w.a1, "bob" => &mut w.bob, _ => &mut web };
        let m = h.run(text(&gid, id, &format!("from {who} at epoch 2")))["message"].clone();
        assert_eq!(m["epoch"], 2);
        w.log.append(&m);
    }
    for h in [&mut w.a1, &mut w.bob, &mut web] {
        let got = drain(h, &w.log, &gid);
        let statuses: Vec<_> = got.iter().map(|r| r["entry"]["status"].as_str().unwrap().to_owned()).collect();
        assert_eq!(statuses.iter().filter(|s| *s == "own").count(), 1, "{statuses:?}");
        assert_eq!(statuses.iter().filter(|s| *s == "received").count(), 2, "{statuses:?}");
    }
    let from_web = w.bob.run(json!({"read_dm_received_text":{"conversationId":CID,"groupId":gid,"sequence":n+3}}));
    assert_eq!(from_web["entry"]["senderDeviceId"], W); assert_eq!(from_web["entry"]["text"]["body"], "from w at epoch 2");
    // Everything survives a reload from the stored records.
    web.reopen(); w.a1.reopen(); w.bob.reopen();
    for h in [&mut w.a1, &mut w.bob, &mut web] { assert_eq!(h.run(members(&gid))["epoch"], 2); }
    assert_eq!(web.run(json!({"read_dm_received_text":{"conversationId":CID,"groupId":gid,"sequence":n+1}}))["entry"]["text"]["body"], "from a1 at epoch 2");
    for h in [w.a1, w.bob, web] { h.close(); }
}

#[test]
fn racing_commits_one_wins_and_the_other_rebases_without_a_fork() {
    let _g = serial();
    let mut w = world("52");
    let gid = w.gid.clone();
    // Bob prepared a text before the browser existed; it is stored late.
    let old = w.bob.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000020", "old epoch"));
    let (mut web, batch) = add_browser(&mut w);
    let kp1 = browser_package(&mut web, &batch);
    let kp2 = browser_package(&mut web, &batch);
    let mine = w.a1.run(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000a1", vec![kp1]));
    let theirs = w.bob.run(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000b1", vec![kp2.clone()]));
    // The old-epoch text is ordered first: both read it while their
    // commits are pending, and nobody sends until the epoch settles.
    assert_eq!(old["message"]["epoch"], 1);
    let t = w.log.append(&old["message"]);
    assert_eq!(w.bob.fails(text(&gid, "019a2b3c-4d5e-7000-8000-000000000029", "blocked while pending")), "command_failed");
    assert_eq!(receive(&mut w.a1, &w.log, t)["entry"]["text"]["body"], "old epoch");
    assert_eq!(receive(&mut w.bob, &w.log, t)["entry"]["status"], "own");
    // The DS orders Bob's commit next; Alice's is refused (same epoch).
    let n = w.log.append(&theirs["commit"]["message"]);
    let rebased = receive(&mut w.a1, &w.log, n);
    assert_eq!(rebased["entry"]["status"], "commit");
    assert_eq!(rebased["entry"]["senderDeviceId"], B1);
    receive(&mut w.bob, &w.log, n);
    // Alice's pending commit is gone; nothing more to commit.
    let s = w.a1.run(members(&gid));
    assert_eq!(s["status"], "current"); assert_eq!(s["epoch"], 2); assert!(s["commit"].is_null());
    // Her old commit cannot be applied by anyone now.
    let mut stale = Log::default(); for e in &w.log.entries { stale.append(e); }
    stale.append(&mine["commit"]["message"]);
    assert_eq!(w.bob.fails(json!({"receive_dm_text":{"sequence":n+1,"message":stale.at(n+1)}})), "command_failed");
    assert_eq!(w.bob.run(json!({"read_dm_text_cursor":{"conversationId":CID,"groupId":gid}}))["through"], n);
    // The browser joins from the winner's Welcome; one group, one epoch.
    web.run(join_input(&w, n, &theirs, &kp2));
    let m = w.a1.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000021", "after the race"))["message"].clone();
    let n2 = w.log.append(&m);
    for h in [&mut w.bob, &mut web] { assert_eq!(receive(h, &w.log, n2)["entry"]["text"]["body"], "after the race"); }
    for h in [w.a1, w.bob, web] { h.close(); }
}

#[test]
fn a_text_prepared_before_the_commit_is_prepared_again_only_when_never_stored() {
    let _g = serial();
    let mut w = world("53");
    let gid = w.gid.clone();
    // Bob prepares a text, which the DS never stores (it moved on).
    let lost = w.bob.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000031", "prepared at epoch 1"))["message"].clone();
    let kept = w.bob.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000032", "stored at epoch 1"))["message"].clone();
    let n = w.log.append(&kept);
    let (mut web, batch) = add_browser(&mut w);
    let kp = browser_package(&mut web, &batch);
    for h in [&mut w.a1, &mut w.bob] { receive(h, &w.log, n); }
    let prepared = w.a1.run(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000c2", vec![kp]));
    let c = w.log.append(&prepared["commit"]["message"]);
    for h in [&mut w.a1, &mut w.bob] { receive(h, &w.log, c); }
    let again = w.bob.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000031", "prepared at epoch 1"))["message"].clone();
    assert_eq!(again["epoch"], 2); assert_ne!(again["wire"], lost["wire"]); assert_eq!(again["messageId"], lost["messageId"]);
    // Replays now return the new copy; a stored one is never replaced.
    assert_eq!(w.bob.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000031", "prepared at epoch 1"))["message"], again);
    assert_eq!(w.bob.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000032", "stored at epoch 1"))["message"], kept);
    let m = w.log.append(&again);
    assert_eq!(receive(&mut w.a1, &w.log, m)["entry"]["text"]["body"], "prepared at epoch 1");
    for h in [w.a1, w.bob, web] { h.close(); }
}

#[test]
fn revoked_browser_is_removed_and_cannot_read_anything_after() {
    let _g = serial();
    let mut w = world("54");
    let gid = w.gid.clone();
    let (mut web, batch) = add_browser(&mut w);
    let kp = browser_package(&mut web, &batch);
    let added = w.a1.run(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000c3", vec![kp.clone()]));
    let n = w.log.append(&added["commit"]["message"]);
    for h in [&mut w.a1, &mut w.bob] { receive(h, &w.log, n); }
    web.run(join_input(&w, n, &added, &kp));
    // The app revokes the browser; both accounts' devices verify the batch.
    let head = head_of(&batch["list"]);
    let revoke = w.a1.run(json!({"create_revocation_intent":{"targetDeviceId":W,"expectedHead":head,"timestamp":TS+3000}}));
    let removal = w.a1.run(json!({"create_ordered_proposal":{"expectedHead":head,"timestamp":TS+4000,"admissions":[{"referenceSequence":2,"intent":revoke["intent"]}]}}));
    for h in [&mut w.a1, &mut w.bob] { h.run(json!({"verify_ordered_admission":{"userId":ALICE,"batch":removal["batch"]}})); }
    assert_eq!(w.bob.run(members(&gid))["status"], "stale");
    // Bob commits the removal: no key packages for a removal.
    let removed = w.bob.run(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000c4", vec![]));
    let header: Value = serde_json::from_slice(&b64(&removed["commit"]["message"]["header"])).unwrap();
    assert_eq!(header["removes"], json!([{"u":ALICE,"d":W}])); assert!(removed["commit"]["welcome"].is_null());
    let r = w.log.append(&removed["commit"]["message"]);
    for h in [&mut w.a1, &mut w.bob] { receive(h, &w.log, r); assert_eq!(h.run(members(&gid))["status"], "current"); }
    // The browser, not yet aware of its revocation, refuses the commit that
    // removes it and does not advance.
    assert_eq!(web.fails(json!({"receive_dm_text":{"sequence":r,"message":w.log.at(r)}})), "command_failed");
    let m = w.a1.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000041", "after removal"))["message"].clone();
    assert_eq!(m["epoch"], 3);
    let after = w.log.append(&m);
    assert_eq!(receive(&mut w.bob, &w.log, after)["entry"]["text"]["body"], "after removal");
    // The removed device holds no key for the new epoch.
    assert!(!decrypts(&web, &m));
    // Once it verifies its own revocation it can commit nothing.
    web.run(json!({"verify_ordered_admission":{"userId":ALICE,"batch":removal["batch"]}}));
    assert_eq!(web.fails(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000c9", vec![])), "command_failed");
    assert_eq!(web.fails(text(&gid, "019a2b3c-4d5e-7000-8000-000000000049", "from a revoked device")), "command_failed");
    for h in [w.a1, w.bob, web] { h.close(); }
}

#[test]
fn an_offline_device_catches_up_through_several_commits_in_order() {
    let _g = serial();
    let mut w = world("55");
    let gid = w.gid.clone();
    let (mut web, batch) = add_browser(&mut w);
    let kp = browser_package(&mut web, &batch);
    // Bob is offline for the add, a text, the removal and another text.
    let added = w.a1.run(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000c5", vec![kp.clone()]));
    let n = w.log.append(&added["commit"]["message"]);
    receive(&mut w.a1, &w.log, n);
    let m = w.a1.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000051", "while bob is away"))["message"].clone();
    w.log.append(&m); drain(&mut w.a1, &w.log, &gid);
    let head = head_of(&batch["list"]);
    let revoke = w.a1.run(json!({"create_revocation_intent":{"targetDeviceId":W,"expectedHead":head,"timestamp":TS+3000}}));
    let removal = w.a1.run(json!({"create_ordered_proposal":{"expectedHead":head,"timestamp":TS+4000,"admissions":[{"referenceSequence":2,"intent":revoke["intent"]}]}}));
    w.a1.run(json!({"verify_ordered_admission":{"userId":ALICE,"batch":removal["batch"]}}));
    let removed = w.a1.run(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000c6", vec![]));
    w.log.append(&removed["commit"]["message"]); drain(&mut w.a1, &w.log, &gid);
    let m = w.a1.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000052", "after the removal"))["message"].clone();
    w.log.append(&m); drain(&mut w.a1, &w.log, &gid);
    // Bob comes back knowing of the browser but not of its removal. He
    // applies the add and the text, then refuses the removal of a device
    // that is live in his view, without advancing.
    assert_eq!(receive(&mut w.bob, &w.log, n)["entry"]["status"], "commit");
    assert_eq!(receive(&mut w.bob, &w.log, n + 1)["entry"]["text"]["body"], "while bob is away");
    assert_eq!(w.bob.fails(json!({"receive_dm_text":{"sequence":n+2,"message":w.log.at(n+2)}})), "command_failed");
    assert_eq!(w.bob.run(json!({"read_dm_text_cursor":{"conversationId":CID,"groupId":gid}}))["through"], n + 1);
    // After the policy sync the rest applies in order.
    w.bob.run(json!({"verify_ordered_admission":{"userId":ALICE,"batch":removal["batch"]}}));
    let got = drain(&mut w.bob, &w.log, &gid);
    let statuses: Vec<_> = got.iter().map(|r| r["entry"]["status"].as_str().unwrap().to_owned()).collect();
    assert_eq!(statuses, ["commit", "received"]);
    assert_eq!(got[1]["entry"]["text"]["body"], "after the removal");
    assert_eq!(w.bob.run(members(&gid))["epoch"], 3);
    for h in [w.a1, w.bob, web] { h.close(); }
}

#[test]
fn a_crash_after_persist_recovers_the_same_commit_and_merges_it_from_the_log() {
    let _g = serial();
    let mut w = world("56");
    let gid = w.gid.clone();
    let (mut web, batch) = add_browser(&mut w);
    let kp = browser_package(&mut web, &batch);
    let command = commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000c7", vec![kp.clone()]);
    // Prepared and persisted, then the process dies before confirm.
    let (_, staged) = w.a1.prepare(command.clone());
    let staged = data(staged);
    w.a1.snapshot.persist(&staged);
    w.a1.reopen();
    let recovered = w.a1.run(members(&gid));
    assert_eq!(recovered["status"], "pending");
    // The journal returns the same bytes; republishing them is a replay.
    assert_eq!(w.a1.run(command)["commit"], recovered["commit"]);
    let n = w.log.append(&recovered["commit"]["message"]);
    receive(&mut w.a1, &w.log, n); receive(&mut w.bob, &w.log, n);
    let join = join_input(&w, n, &recovered, &kp);
    web.run(join);
    w.a1.reopen();
    assert_eq!(w.a1.run(members(&gid))["status"], "current");
    for h in [w.a1, w.bob, web] { h.close(); }
}

#[test]
fn receivers_refuse_unverified_adds_and_tampered_commits_without_any_change() {
    let _g = serial();
    let mut w = world("57");
    let gid = w.gid.clone();
    // Bob keeps a copy of his state from before he learned of the browser.
    let stale = w.bob.snapshot.clone();
    let (mut web, batch) = add_browser(&mut w);
    let kp = browser_package(&mut web, &batch);
    let prepared = w.a1.run(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000c8", vec![kp]));
    let m = prepared["commit"]["message"].clone();
    let n = w.log.append(&m);
    // A header that names another device than the commit adds is refused
    // at the boundary or by the commit check, never applied.
    let mut header: Value = serde_json::from_slice(&b64(&m["header"])).unwrap();
    header["adds"] = json!([{"u":ALICE,"d":"1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c60"}]);
    let mut forged = m.clone(); forged["header"] = json!(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()));
    let code = w.bob.fails(json!({"receive_dm_text":{"sequence":n,"message":forged}}));
    assert!(code == "invalid_input" || code == "command_failed", "{code}");
    // Same header bytes, re-hashed: framing passes, the commit check refuses.
    let mut rehashed = forged.clone(); rehashed["wireHash"] = json!("");
    let code = w.bob.fails(json!({"receive_dm_text":{"sequence":n,"message":rehashed}}));
    assert!(code == "invalid_input" || code == "command_failed", "{code}");
    assert_eq!(w.bob.run(json!({"read_dm_text_cursor":{"conversationId":CID,"groupId":gid}}))["through"], n - 1);
    // Bob before he verified the new list: the device is unknown to him.
    w.bob.close();
    let mut old_bob = Host::open(&w.realm, BOB, B1, "b1old", stale);
    old_bob.next = 1000;
    assert_eq!(old_bob.fails(json!({"receive_dm_text":{"sequence":n,"message":m}})), "command_failed");
    assert_eq!(old_bob.run(json!({"read_dm_text_cursor":{"conversationId":CID,"groupId":gid}}))["through"], n - 1);
    // After the policy sync the same commit applies.
    old_bob.run(json!({"verify_ordered_admission":{"userId":ALICE,"batch":batch}}));
    assert_eq!(receive(&mut old_bob, &w.log, n)["entry"]["status"], "commit");
    // Nothing to commit when the members already match: a no-op.
    receive(&mut w.a1, &w.log, n);
    assert_eq!(w.a1.run(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000d1", vec![]))["status"], "current");
    // A key package that is not for a missing device is refused.
    assert_eq!(w.a1.fails(json!({"prepare_dm_members":{"conversationId":CID,"groupId":gid,"commitId":"019a2b3c-4d5e-7000-8000-0000000000d2","keyPackages":["00"]}})), "command_failed");
    for h in [w.a1, old_bob, web] { h.close(); }
}

#[test]
fn a_pending_commit_is_replaced_only_once_its_devices_are_no_longer_current() {
    let _g = serial();
    let mut w = world("58");
    let gid = w.gid.clone();
    let (mut web, batch) = add_browser(&mut w);
    let kp = browser_package(&mut web, &batch);
    let old = w.a1.run(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000e1", vec![kp]));
    // While the devices it installs are still current, no second attempt.
    assert_eq!(w.a1.fails(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000e2", vec![])), "command_failed");
    // The browser is revoked before the commit was ever stored.
    let head = head_of(&batch["list"]);
    let revoke = w.a1.run(json!({"create_revocation_intent":{"targetDeviceId":W,"expectedHead":head,"timestamp":TS+3000}}));
    let removal = w.a1.run(json!({"create_ordered_proposal":{"expectedHead":head,"timestamp":TS+4000,"admissions":[{"referenceSequence":2,"intent":revoke["intent"]}]}}));
    w.a1.run(json!({"verify_ordered_admission":{"userId":ALICE,"batch":removal["batch"]}}));
    // Now the old commit can never be ordered: a new attempt drops it, and
    // with nothing left to change the group is current at the same epoch.
    let r = w.a1.run(commit(&gid, "019a2b3c-4d5e-7000-8000-0000000000e3", vec![]));
    assert_eq!(r["status"], "current"); assert_eq!(r["epoch"], 1);
    assert_eq!(w.a1.run(members(&gid))["status"], "current");
    let m = w.a1.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000061", "after the dropped commit"))["message"].clone();
    assert_eq!(m["epoch"], 1);
    let n = w.log.append(&m);
    assert_eq!(receive(&mut w.bob, &w.log, n)["entry"]["text"]["body"], "after the dropped commit");
    // Had it been stored, its own echo now refuses (never applied blindly).
    let mut stale = Log::default(); stale.entries = w.log.entries.clone(); stale.append(&old["commit"]["message"]);
    w.a1.reopen();
    receive(&mut w.a1, &w.log, n);
    assert_eq!(w.a1.fails(json!({"receive_dm_text":{"sequence":n+1,"message":stale.at(n+1)}})), "command_failed");
    for h in [w.a1, w.bob, web] { h.close(); }
}

#[test]
fn version_advertises_dm_members() {
    let _g = serial();
    assert_eq!(data(call(json!({"op":"version"})))["dmMembersVersion"], 1);
}

// ---------------------------------------------------------------- Stage 5b

const X: &str = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c60";
/// A further own device of Alice by recovery (as `add_browser`), verified by
/// every listed host. Returns it and its admission batch.
fn add_device(w: &mut World, id: &str, tag: &'static str, parent: (&str, u64), base: Vec<Value>, batches: Vec<Value>, others: &mut [&mut Host]) -> (Host, Value) {
    let list: Value = serde_json::from_slice(&b64(&w.bundle["listBody"])).unwrap();
    let input = json!({"phrase":w.phrase,"expectedAik":list["aik"],"expectedHead":parent.0,"expectedSequence":parent.1,
        "wrap":w.bundle["wrap"],"baseHistory":base,"orderedBatches":batches});
    let mut h = Host::open(&w.realm, ALICE, id, tag, Store::default());
    h.run(json!({"verify_recovery_continuity":input}));
    let operation = format!("{tag}-{:08}", h.next + 1);
    let challenge = json!({"v":1,"realmId":w.realm,"user":ALICE,"operationId":operation,"nonce":URL_SAFE_NO_PAD.encode([5u8;32]),
        "parentHead":parent.0,"parentSequence":parent.1,"issuedAt":TS+5000,"expiresAt":TS+305000});
    let prepared = h.run(json!({"prepare_recovered_device":{"recovery":input,"challenge":challenge,"platform":"linux"}}));
    let receipt = json!({"v":1,"published":true,"realmId":w.realm,"operationId":operation,"payloadHash":prepared["payloadHash"],"payload":prepared["payload"]});
    h.run(json!({"admit_recovered_device":{"receipt":receipt}}));
    let batch = prepared["payload"]["batch"].clone();
    w.a1.run(json!({"verify_ordered_admission":{"userId":ALICE,"batch":batch}}));
    w.bob.run(json!({"verify_ordered_admission":{"userId":ALICE,"batch":batch}}));
    for o in others.iter_mut() { o.run(json!({"verify_ordered_admission":{"userId":ALICE,"batch":batch}})); }
    h.run(json!({"verify_device_chain":{"userId":BOB,"lists":[w.bob_list],"allowFirstUse":true}}));
    h.run(json!({"authority_history":{"userId":BOB}}));
    (h, batch)
}

/// Alice has A1 and the browser W before the DM is created, so W is listed
/// at creation. W first opens the DM only after a later device change.
#[test]
fn a_device_listed_at_creation_joins_after_a_later_change_and_catches_up() {
    let _g = serial();
    let mut w = world("5b");
    // Replace the world's DM: a new conversation that lists W at creation.
    let (mut web, batch) = add_browser(&mut w);
    let cid = "31a9edb0-23cd-4436-8648-b10bb5641092";
    let head = head_of(&batch["list"]);
    let kp_b = w.bob.run(json!({"key_packages":{"count":1}}))["keyPackages"][0].clone();
    let kp_w = browser_package(&mut web, &batch);
    let candidate = w.a1.run(json!({"prepare_dm_group":{"conversationId":cid,"peerUserId":BOB,"expectedOwnHead":head,
        "expectedPeerHead":head_of(&w.bob_list),"keyPackages":[kp_b,kp_w]}}));
    let gid = candidate["candidate"]["body"]["groupId"].as_str().unwrap().to_owned();
    let mut proof = w.a1.run(json!({"dm_candidate_proof":{"conversationId":cid,"groupId":gid,"candidateHash":candidate["candidate"]["hash"]}}));
    proof.as_object_mut().unwrap().remove("kind");
    let accepted = acceptance(&candidate);
    w.a1.run(json!({"admit_dm_group":accepted}));
    let join = |kp: &Value| { let (r, e) = package_binding(kp.as_str().unwrap());
        json!({"join_dm_group":{"candidate":candidate["candidate"],"creatorProof":proof,"acceptance":accepted,"keyPackage":{"wire":kp,"keyPackageRef":r,"expiresAt":e}}}) };
    w.bob.run(join(&kp_b));
    let mut log = Log::default();
    let t = |gid: &str, id: &str, body: &str| json!({"prepare_dm_text":{"conversationId":cid,"groupId":gid,"text":{"t":"text","id":id,"ts":TS,"body":body,"mentions":[]}}});
    let m = w.a1.run(t(&gid, "019a2b3c-4d5e-7000-8000-000000000b01", "epoch 1 from a1"))["message"].clone(); log.append(&m);
    let rx = |h: &mut Host, log: &Log, n: u64| h.run(json!({"receive_dm_text":{"sequence":n,"message":log.at(n)}}));
    for h in [&mut w.a1, &mut w.bob] { rx(h, &log, 2); }
    // A later change: Alice adds device X; A1 commits it (W still absent).
    let parent = (head.clone(), 2u64);
    let (mut x, xbatch) = { let i = w.initial.clone(); add_device(&mut w, X, "x", (&parent.0, parent.1), vec![i], vec![batch.clone()], &mut [&mut web]) };
    let kp_x = x.run(json!({"outbound_key_packages":{"expectedHead":head_of(&xbatch["list"]),"count":1}}))["keyPackages"][0]["wire"].clone();
    let mems = json!({"dm_members":{"conversationId":cid,"groupId":gid}});
    assert_eq!(w.a1.run(mems.clone())["status"], "stale");
    let c = w.a1.run(json!({"prepare_dm_members":{"conversationId":cid,"groupId":gid,"commitId":"019a2b3c-4d5e-7000-8000-000000000bc1","keyPackages":[kp_x]}}));
    let header: Value = serde_json::from_slice(&b64(&c["commit"]["message"]["header"])).unwrap();
    assert_eq!(header["adds"], json!([{"u":ALICE,"d":X}])); assert_eq!(header["removes"], json!([]));
    let n = log.append(&c["commit"]["message"]);
    for h in [&mut w.a1, &mut w.bob] { assert_eq!(rx(h, &log, n)["entry"]["status"], "commit"); }
    let m = w.bob.run(t(&gid, "019a2b3c-4d5e-7000-8000-000000000b02", "epoch 2 from bob"))["message"].clone();
    assert_eq!(m["epoch"], 2); let n2 = log.append(&m);
    for h in [&mut w.a1, &mut w.bob] { rx(h, &log, n2); }
    // W opens the DM now: its heads moved since creation. It joins the
    // creation epoch from its own Welcome and catches up in order.
    let joined = web.run(join(&kp_w));
    assert_eq!(joined["status"], "joined");
    assert_eq!(rx(&mut web, &log, 2)["entry"]["text"]["body"], "epoch 1 from a1");
    // Not current yet: W sends nothing before it applied the commit.
    assert_eq!(web.fails(t(&gid, "019a2b3c-4d5e-7000-8000-000000000b09", "too early")), "command_failed");
    assert_eq!(rx(&mut web, &log, n)["entry"]["status"], "commit");
    assert_eq!(rx(&mut web, &log, n2)["entry"]["text"]["body"], "epoch 2 from bob");
    assert_eq!(web.run(mems.clone())["status"], "current");
    let m = web.run(t(&gid, "019a2b3c-4d5e-7000-8000-000000000b03", "from w after catch-up"))["message"].clone();
    let n3 = log.append(&m);
    for h in [&mut w.a1, &mut w.bob] { assert_eq!(rx(h, &log, n3)["entry"]["text"]["body"], "from w after catch-up"); }
    web.reopen();
    assert_eq!(web.run(mems)["epoch"], 2);
    for h in [w.a1, w.bob, web, x] { h.close(); }
}

/// The creation-catch-up join still refuses creation members its newer
/// views do not know: a W that never verified Alice's own new list.
#[test]
fn a_late_creation_join_refuses_members_its_views_do_not_verify() {
    let _g = serial();
    let mut w = world("5c");
    let (mut web, batch) = add_browser(&mut w);
    let cid = "31a9edb0-23cd-4436-8648-b10bb5641093";
    let head = head_of(&batch["list"]);
    let kp_b = w.bob.run(json!({"key_packages":{"count":1}}))["keyPackages"][0].clone();
    let kp_w = browser_package(&mut web, &batch);
    // W's copy from before X existed: it does not know X.
    let stale = web.snapshot.clone();
    let (mut x, xbatch) = { let i = w.initial.clone(); add_device(&mut w, X, "x", (&head, 2), vec![i], vec![batch.clone()], &mut [&mut web]) };
    let xhead = head_of(&xbatch["list"]);
    let kp_x = x.run(json!({"outbound_key_packages":{"expectedHead":xhead,"count":1}}))["keyPackages"][0]["wire"].clone();
    x.close();
    let candidate = w.a1.run(json!({"prepare_dm_group":{"conversationId":cid,"peerUserId":BOB,"expectedOwnHead":xhead,
        "expectedPeerHead":head_of(&w.bob_list),"keyPackages":[kp_b,kp_w.clone(),kp_x]}}));
    let gid = candidate["candidate"]["body"]["groupId"].as_str().unwrap().to_owned();
    let mut proof = w.a1.run(json!({"dm_candidate_proof":{"conversationId":cid,"groupId":gid,"candidateHash":candidate["candidate"]["hash"]}}));
    proof.as_object_mut().unwrap().remove("kind");
    let accepted = acceptance(&candidate);
    w.a1.run(json!({"admit_dm_group":accepted}));
    let (r, e) = package_binding(kp_w.as_str().unwrap());
    let join = json!({"join_dm_group":{"candidate":candidate["candidate"],"creatorProof":proof,"acceptance":accepted,"keyPackage":{"wire":kp_w,"keyPackageRef":r,"expiresAt":e}}});
    web.close();
    let mut old = Host::open(&w.realm, ALICE, W, "wold", stale);
    old.next = 1000;
    assert_eq!(old.fails(join.clone()), "command_failed");
    // Once it verifies X, the same Welcome joins.
    old.run(json!({"verify_ordered_admission":{"userId":ALICE,"batch":xbatch}}));
    assert_eq!(old.run(join)["status"], "joined");
    for h in [w.a1, w.bob, old] { h.close(); }
}

// ---------------------------------------------------------------- Stage 6

const T1: &str = "019a2b3c-4d5e-7000-8000-000000000001"; // a1's text in world()
const T2: &str = "019a2b3c-4d5e-7000-8000-000000000002"; // bob's text in world()
fn act(gid: &str, inner: Value) -> Value { json!({"prepare_dm_text":{"conversationId":CID,"groupId":gid,"text":inner}}) }
fn edit(id: &str, target: &str, ts: u64, body: &str) -> Value { json!({"t":"edit","id":id,"ts":ts,"target":target,"body":body}) }
fn del(id: &str, target: &str) -> Value { json!({"t":"delete","id":id,"ts":TS+2,"target":target}) }
fn react(id: &str, target: &str, emoji: &str, on: bool) -> Value { json!({"t":"react","id":id,"ts":TS+3,"target":target,"emoji":emoji,"on":on}) }
fn entry(h: &mut Host, gid: &str, n: u64) -> Value {
    h.run(json!({"read_dm_received_text":{"conversationId":CID,"groupId":gid,"sequence":n}}))["entry"].clone()
}
/// Messages Bob's real MLS state encrypts outside his engine's policy (as a
/// modified client could): any inner values, Bob's identity, in order.
fn forged(bob: &Host, gid: &str, items: Vec<(&str, kachd_secure::dm_message_envelope::Inner)>) -> Vec<Value> {
    let rows = support::decode(&bob.snapshot, &support::Scope { account: &bob.account, device: &bob.device, key: &[7u8; 32], realm: Some(unhex(&bob.realm).try_into().unwrap()) }).rows();
    let mut e = kachd_secure_core_spike::Engine::from_rows(&kachd_secure_core_spike::Diff { puts: rows, deletes: vec![] }, kachd_secure_core_spike::WirePolicy::PureCiphertext).unwrap();
    let g: [u8; 16] = unhex(&gid.replace('-', "")).try_into().unwrap();
    let mut out = Vec::new();
    for (id, inner) in items {
        let p = kachd_secure::dm_message_envelope::prepare(&g, BOB, 1, &inner).unwrap();
        let (wire, diff) = e.encrypt(&g, &p.plaintext, &p.aad).unwrap();
        e.load_rows(&diff).unwrap();
        let header = URL_SAFE_NO_PAD.encode(&p.header);
        let mut h = Sha256::new();
        h.update(b"kachd/native/dm-text-wire/v1\0"); h.update(1u64.to_be_bytes());
        for s in [CID, gid, id, BOB, B1, &header, &wire] { h.update((s.len() as u32).to_be_bytes()); h.update(s.as_bytes()); }
        out.push(json!({"conversationId":CID,"groupId":gid,"messageId":id,"senderUserId":BOB,"senderDeviceId":B1,"epoch":1,"header":header,"wire":wire,"wireHash":URL_SAFE_NO_PAD.encode(h.finalize())}));
    }
    out
}

#[test]
fn edit_react_and_delete_apply_on_every_member_and_delete_removes_content() {
    let _g = serial();
    let mut w = world("61");
    let gid = w.gid.clone();
    // Only the author edits; within 15 minutes of the text.
    assert_eq!(w.bob.fails(act(&gid, edit("019a2b3c-4d5e-7000-8000-000000000601", T1, TS + 1, "not mine"))), "command_failed");
    assert_eq!(w.a1.fails(act(&gid, edit("019a2b3c-4d5e-7000-8000-000000000602", T1, TS + 15 * 60_000 + 1, "too late"))), "command_failed");
    assert_eq!(w.a1.fails(act(&gid, edit("019a2b3c-4d5e-7000-8000-000000000603", "019a2b3c-4d5e-7000-8000-0000000006ff", TS + 1, "no such text"))), "command_failed");
    let e = w.a1.run(act(&gid, edit("019a2b3c-4d5e-7000-8000-000000000604", T1, TS + 1, "edited once")))["message"].clone();
    let header: Value = serde_json::from_slice(&b64(&e["header"])).unwrap();
    assert_eq!(header["notify"], false); assert!(header.get("purge").is_none());
    w.log.append(&e);
    // Reactions from both accounts, toggled on and off.
    for (h, id, on) in [("bob", "019a2b3c-4d5e-7000-8000-000000000605", true), ("a1", "019a2b3c-4d5e-7000-8000-000000000606", true), ("bob", "019a2b3c-4d5e-7000-8000-000000000607", false)] {
        let host = if h == "bob" { &mut w.bob } else { &mut w.a1 };
        let m = host.run(act(&gid, react(id, T1, "\u{2764}\u{fe0f}", on)))["message"].clone();
        w.log.append(&m);
    }
    assert_eq!(w.bob.fails(act(&gid, react("019a2b3c-4d5e-7000-8000-000000000608", T1, "\u{1f600}", true))), "invalid_input");
    for h in [&mut w.a1, &mut w.bob] {
        let got = drain(h, &w.log, &gid);
        assert_eq!(got.len(), 4);
        assert_eq!(got[0]["entry"]["text"]["t"], "edit"); assert_eq!(got[0]["entry"]["text"]["body"], "edited once");
        assert_eq!(got[0]["entry"]["text"]["target"], T1);
        assert_eq!(got[1]["entry"]["text"]["on"], true); assert_eq!(got[3]["entry"]["text"]["on"], false);
        assert!(got.iter().all(|g| g["entry"]["status"] == "own" || g["entry"]["status"] == "received"));
    }
    // Only the author deletes. The delete names its target for the DS.
    assert_eq!(w.bob.fails(act(&gid, del("019a2b3c-4d5e-7000-8000-000000000609", T1))), "command_failed");
    let d = w.a1.run(act(&gid, del("019a2b3c-4d5e-7000-8000-00000000060a", T1)))["message"].clone();
    let header: Value = serde_json::from_slice(&b64(&d["header"])).unwrap();
    assert_eq!(header["purge"], T1); assert_eq!(header["notify"], false);
    let dn = w.log.append(&d);
    for h in [&mut w.a1, &mut w.bob] {
        assert_eq!(receive(h, &w.log, dn)["entry"]["text"]["t"], "delete");
        // The text and its edit are gone; the reactions stay, pointing at nothing.
        let t = entry(h, &gid, 2); assert_eq!(t["status"], "deleted"); assert!(t["text"].is_null());
        let e = entry(h, &gid, 4); assert_eq!(e["status"], "deleted"); assert!(e["text"].is_null());
        assert_eq!(entry(h, &gid, 3)["text"]["body"], "reply before any change");
        h.reopen();
        assert_eq!(entry(h, &gid, 2)["status"], "deleted");
    }
    // The author's own retained copies are gone too.
    assert_eq!(w.a1.run(json!({"read_dm_text":{"messageId":T1}}))["status"], "none");
    assert_eq!(w.a1.run(json!({"read_dm_text":{"messageId":"019a2b3c-4d5e-7000-8000-000000000604"}}))["status"], "none");
    // Nothing more can refer to it, and its id can never be sent again.
    assert_eq!(w.a1.fails(act(&gid, edit("019a2b3c-4d5e-7000-8000-00000000060b", T1, TS + 2, "after delete"))), "command_failed");
    assert_eq!(w.bob.fails(act(&gid, react("019a2b3c-4d5e-7000-8000-00000000060c", T1, "\u{1f44d}", true))), "command_failed");
    assert_eq!(w.a1.fails(text(&gid, T1, "same id again")), "command_failed");
    // Text continues.
    let m = w.bob.run(text(&gid, "019a2b3c-4d5e-7000-8000-00000000060d", "still talking"))["message"].clone();
    let n = w.log.append(&m);
    assert_eq!(receive(&mut w.a1, &w.log, n)["entry"]["text"]["body"], "still talking");
    for h in [w.a1, w.bob] { h.close(); }
}

#[test]
fn a_delete_read_after_the_ds_purged_its_target_marks_it_deleted() {
    let _g = serial();
    let mut w = world("62");
    let gid = w.gid.clone();
    let m = w.a1.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000621", "soon gone"))["message"].clone();
    let n = w.log.append(&m);
    receive(&mut w.a1, &w.log, n);
    let d = w.a1.run(act(&gid, del("019a2b3c-4d5e-7000-8000-000000000622", "019a2b3c-4d5e-7000-8000-000000000621")))["message"].clone();
    let dn = w.log.append(&d);
    // The DS drops the target's ciphertext once the delete is ordered.
    w.log.entries[(n - 2) as usize]["wire"] = json!("");
    // Bob was offline for both: he never decrypts the purged text.
    let got = drain(&mut w.bob, &w.log, &gid);
    assert_eq!(got[0]["entry"]["status"], "purged"); assert!(got[0]["entry"]["text"].is_null());
    assert_eq!(got[1]["entry"]["status"], "received");
    assert_eq!(entry(&mut w.bob, &gid, n)["status"], "deleted");
    receive(&mut w.a1, &w.log, dn);
    assert_eq!(entry(&mut w.a1, &gid, n)["status"], "deleted");
    // A commit is never accepted purged.
    w.bob.reopen();
    assert_eq!(entry(&mut w.bob, &gid, dn)["text"]["t"], "delete");
    let m = w.a1.run(text(&gid, "019a2b3c-4d5e-7000-8000-000000000623", "after"))["message"].clone();
    let n2 = w.log.append(&m);
    assert_eq!(receive(&mut w.bob, &w.log, n2)["entry"]["text"]["body"], "after");
    for h in [w.a1, w.bob] { h.close(); }
}

#[test]
fn a_non_author_edit_or_delete_made_outside_the_engine_is_refused_by_receivers() {
    let _g = serial();
    use kachd_secure::dm_message_envelope::{Delete, DeleteKind, Edit, EditKind, Inner};
    let mut w = world("63");
    let gid = w.gid.clone();
    let (e, d) = ("019a2b3c-4d5e-7000-8000-000000000631", "019a2b3c-4d5e-7000-8000-000000000632");
    let ms = forged(&w.bob, &gid, vec![
        (e, Inner::Edit(Edit { t: EditKind::Edit, id: e.into(), ts: TS + 1, target: T1.into(), body: "hijacked".into() })),
        (d, Inner::Delete(Delete { t: DeleteKind::Delete, id: d.into(), ts: TS + 2, target: T1.into() })),
    ]);
    for m in ms {
        let n = w.log.append(&m);
        let r = receive(&mut w.a1, &w.log, n);
        assert_eq!(r["entry"]["status"], "rejected"); assert_eq!(r["entry"]["reason"], "not_author"); assert!(r["entry"]["text"].is_null());
    }
    assert_eq!(entry(&mut w.a1, &gid, 2)["text"]["body"], "before any change");
    w.a1.reopen();
    assert_eq!(entry(&mut w.a1, &gid, 2)["status"], "own");
    for h in [w.a1, w.bob] { h.close(); }
}

#[test]
fn version_advertises_dm_message_actions() {
    let _g = serial();
    assert_eq!(data(call(json!({"op":"version"})))["dmMessageActionsVersion"], 1);
}

/// Stage 5b (found end to end): the browser W, a member, commits the removal
/// of a revoked sibling X; Bob and Alice's app apply it.
#[test]
fn a_browser_member_commits_the_removal_of_a_revoked_sibling() {
    let _g = serial();
    let mut w = world("5d");
    let gid = w.gid.clone();
    let (mut web, batch) = add_browser(&mut w);
    let kp = browser_package(&mut web, &batch);
    let added = w.a1.run(commit(&gid, "019a2b3c-4d5e-7000-8000-000000000d01", vec![kp.clone()]));
    let n = w.log.append(&added["commit"]["message"]);
    for h in [&mut w.a1, &mut w.bob] { receive(h, &w.log, n); }
    web.run(join_input(&w, n, &added, &kp));
    let head = head_of(&batch["list"]);
    let (mut x, xbatch) = { let i = w.initial.clone(); add_device(&mut w, X, "x", (&head, 2), vec![i], vec![batch.clone()], &mut [&mut web]) };
    let kx = x.run(json!({"outbound_key_packages":{"expectedHead":head_of(&xbatch["list"]),"count":1}}))["keyPackages"][0]["wire"].clone();
    let addx = w.a1.run(commit(&gid, "019a2b3c-4d5e-7000-8000-000000000d02", vec![kx]));
    let n2 = w.log.append(&addx["commit"]["message"]);
    for h in [&mut w.a1, &mut w.bob, &mut web] { assert_eq!(receive(h, &w.log, n2)["entry"]["status"], "commit"); }
    x.close();
    // Revoke X (it was admitted at sequence 3).
    let xhead = head_of(&xbatch["list"]);
    let revoke = w.a1.run(json!({"create_revocation_intent":{"targetDeviceId":X,"expectedHead":xhead,"timestamp":TS+6000}}));
    let removal = w.a1.run(json!({"create_ordered_proposal":{"expectedHead":xhead,"timestamp":TS+7000,"admissions":[{"referenceSequence":3,"intent":revoke["intent"]}]}}));
    for h in [&mut w.a1, &mut w.bob, &mut web] { h.run(json!({"verify_ordered_admission":{"userId":ALICE,"batch":removal["batch"]}})); }
    let r = web.run(commit(&gid, "019a2b3c-4d5e-7000-8000-000000000d03", vec![]));
    let header: Value = serde_json::from_slice(&b64(&r["commit"]["message"]["header"])).unwrap();
    assert_eq!(header["removes"], json!([{"u":ALICE,"d":X}]));
    let n3 = w.log.append(&r["commit"]["message"]);
    for h in [&mut w.bob, &mut w.a1, &mut web] {
        let got = h.execute(json!({"receive_dm_text":{"sequence":n3,"message":w.log.at(n3)}}));
        assert!(got.get("error").is_none(), "{} refused the browser's removal: {got}", h.tag);
    }
    for h in [w.a1, w.bob, web] { h.close(); }
}

// ---------------------------------------------------------------- Stage 7

/// The same vector the browser's WebCrypto produces (apps/secure
/// tests/run-stage7.mjs checks it there): key 0x01*32, nonce 0x02*12.
const GOLDEN_FILE: &[u8] = b"kachd attachment golden vector v1";
const GOLDEN_CH: &str = "PIzBLbjx8CU28Dz4QjpdMV0YIjhVqW6aMlHXmg78fws";
const GOLDEN_PH: &str = "C_UfR_t3ZFcKaaTJzsvAeuGlXDQ2IUY7rMZFDcQ-qzk";

#[test]
fn attachment_crypto_matches_the_web_vector_and_refuses_every_substitution() {
    let _g = serial();
    let (ct, ch, ph) = kachd_secure::dm_attachment::seal_with(&[1; 32], &[2; 12], GOLDEN_FILE).unwrap();
    assert_eq!(ct.len(), 52);
    assert_eq!(URL_SAFE_NO_PAD.encode(ch), GOLDEN_CH);
    assert_eq!(URL_SAFE_NO_PAD.encode(ph), GOLDEN_PH);
    // Through the JSON ABI (the app's bridge): fresh key and nonce each time.
    let file = URL_SAFE_NO_PAD.encode(b"a small file".repeat(50));
    let a = data(call(json!({"op":"attachment_seal","plaintext":file})));
    let b = data(call(json!({"op":"attachment_seal","plaintext":file})));
    assert_ne!(a["k"], b["k"]); assert_ne!(a["n"], b["n"]); assert_ne!(a["ciphertext"], b["ciphertext"]);
    assert_eq!(a["ph"], b["ph"]); assert_eq!(a["size"], 600);
    assert_eq!(b64(&a["ciphertext"]).len(), 608 + 16);
    let open = |s: &Value, ct: &str| call(json!({"op":"attachment_open","k":s["k"],"n":s["n"],"ch":s["ch"],"ph":s["ph"],"size":s["size"],"ciphertext":ct}));
    assert_eq!(data(open(&a, a["ciphertext"].as_str().unwrap()))["plaintext"], file);
    // Another file's ciphertext, a flipped byte, or another key: refused.
    assert_eq!(open(&a, b["ciphertext"].as_str().unwrap())["error"]["code"], "command_failed");
    let mut flipped = b64(&a["ciphertext"]); flipped[9] ^= 1;
    assert_eq!(open(&a, &URL_SAFE_NO_PAD.encode(&flipped))["error"]["code"], "command_failed");
    let mut wrong = a.clone(); wrong["k"] = b["k"].clone();
    assert_eq!(open(&wrong, a["ciphertext"].as_str().unwrap())["error"]["code"], "command_failed");
    // Size limit and canonical input.
    assert_eq!(call(json!({"op":"attachment_seal","plaintext":""}))["error"]["code"], "invalid_input");
    assert_eq!(call(json!({"op":"attachment_seal","plaintext":URL_SAFE_NO_PAD.encode(vec![0u8; 10 * 1024 * 1024 + 1])}))["error"]["code"], "invalid_input");
    assert_eq!(call(json!({"op":"attachment_seal","plaintext":"AA=="}))["error"]["code"], "invalid_input");
    assert_eq!(call(json!({"op":"attachment_seal","plaintext":file,"extra":1}))["error"]["code"], "invalid_input");
}

fn attached(gid: &str, id: &str, sealed: &Value, blob: &str, mime: &str, name: &str) -> Value {
    json!({"prepare_dm_text":{"conversationId":CID,"groupId":gid,"text":{"t":"text","id":id,"ts":TS,"body":"","mentions":[],
        "att":[{"id":blob,"k":sealed["k"],"n":sealed["n"],"ch":sealed["ch"],"ph":sealed["ph"],"size":sealed["size"],"mime":mime,"name":name}]}}})
}

#[test]
fn a_file_reaches_every_member_inside_mls_and_a_delete_removes_its_key() {
    let _g = serial();
    let mut w = world("71");
    let gid = w.gid.clone();
    let file = URL_SAFE_NO_PAD.encode(b"\x89PNG\r\n\x1a\n not really an image".repeat(20));
    let sealed = data(call(json!({"op":"attachment_seal","plaintext":file})));
    let blob = "40000000-0000-4000-8000-000000000071";
    let id = "019a2b3c-4d5e-7000-8000-000000000701";
    let m = w.a1.run(attached(&gid, id, &sealed, blob, "image/png", "photo.png"))["message"].clone();
    // The public header is a text's: no file name, type, size or key.
    let header = String::from_utf8(b64(&m["header"])).unwrap();
    assert!(header.contains("\"notify\":true") && !header.contains("png") && !header.contains(sealed["k"].as_str().unwrap()));
    let n = w.log.append(&m);
    let got = receive(&mut w.bob, &w.log, n)["entry"].clone();
    assert_eq!(got["status"], "received");
    assert_eq!(got["text"]["body"], "");
    let att = &got["text"]["att"][0];
    assert_eq!([&att["id"], &att["mime"], &att["name"], &att["size"]], [&json!(blob), &json!("image/png"), &json!("photo.png"), &sealed["size"]]);
    // Bob decrypts with what he received (the blob store is the host's).
    let opened = data(call(json!({"op":"attachment_open","k":att["k"],"n":att["n"],"ch":att["ch"],"ph":att["ph"],"size":att["size"],"ciphertext":sealed["ciphertext"]})));
    assert_eq!(opened["plaintext"], file);
    assert_eq!(receive(&mut w.a1, &w.log, n)["entry"]["status"], "own");
    assert_eq!(entry(&mut w.a1, &gid, n)["text"]["att"][0]["k"], sealed["k"]);
    // A file and a reaction to it; an edit adds a caption.
    let r = w.bob.run(act(&gid, react("019a2b3c-4d5e-7000-8000-000000000702", id, "\u{1f44d}", true)))["message"].clone();
    w.log.append(&r);
    let e = w.a1.run(act(&gid, edit("019a2b3c-4d5e-7000-8000-000000000703", id, TS + 1, "a caption")))["message"].clone();
    w.log.append(&e);
    for h in [&mut w.a1, &mut w.bob] { drain(h, &w.log, &gid); }
    // The author deletes it: the key is gone from every member's copy.
    let d = w.a1.run(act(&gid, del("019a2b3c-4d5e-7000-8000-000000000704", id)))["message"].clone();
    assert_eq!(serde_json::from_slice::<Value>(&b64(&d["header"])).unwrap()["purge"], id);
    let dn = w.log.append(&d);
    for h in [&mut w.a1, &mut w.bob] {
        receive(h, &w.log, dn);
        let t = entry(h, &gid, n);
        assert_eq!(t["status"], "deleted"); assert!(t["text"].is_null());
        h.reopen();
        assert!(entry(h, &gid, n)["text"].is_null());
    }
    assert_eq!(w.a1.run(json!({"read_dm_text":{"messageId":id}}))["status"], "none");
    // A file the engine's schema refuses is never prepared.
    let mut bad = sealed.clone(); bad["size"] = json!(0);
    assert_eq!(w.a1.fails(attached(&gid, "019a2b3c-4d5e-7000-8000-000000000705", &bad, blob, "image/png", "x.png")), "invalid_input");
    assert_eq!(w.a1.fails(attached(&gid, "019a2b3c-4d5e-7000-8000-000000000706", &sealed, blob, "text/html", "x.html")), "invalid_input");
    for h in [w.a1, w.bob] { h.close(); }
}

#[test]
fn version_advertises_dm_attachments() {
    let _g = serial();
    assert_eq!(data(call(json!({"op":"version"})))["dmAttachmentsVersion"], 1);
}
