//! Group DMs: a roster of 3 to 10 users with all their devices, the
//! creator the owner. Owner-only roster changes (add and remove a user) are
//! MLS commits in the conversation's ordered log, applied in order by every
//! member (drain then merge, G0 C1); receivers enforce the roster themselves.
//!
//! The DS is modelled by the test: it orders log entries and hands each
//! device the same entries in sequence order.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use kachd_secure::{kachd_secure_call, kachd_secure_free};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
mod support;
use support::Store;

const ALICE: &str = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const A1: &str = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
const BOB: &str = "7a1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const B1: &str = "2b2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
const CAROL: &str = "8a1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const C1: &str = "3c2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
const DAVE: &str = "9a1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const D1: &str = "4d2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
const CID: &str = "31a9edb0-23cd-4436-8648-b10bb5641091";
const TS: u64 = 1760000000000;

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

struct Host { account: String, device: String, realm: String, handle: String, snapshot: Store, next: u32, tag: &'static str }
impl Host {
    fn open(realm: &str, account: &str, device: &str, tag: &'static str) -> Self {
        let mut snapshot = Store::default();
        let mut request = json!({"op":"open","accountId":account,"deviceId":device,
            "storageKey":URL_SAFE_NO_PAD.encode([7u8;32]),"realmId":realm});
        snapshot.open_fields(&mut request);
        let response = data(call(request));
        snapshot.opened(&response);
        Self { account: account.into(), device: device.into(), realm: realm.into(), handle: response["handle"].as_str().unwrap().into(), snapshot, next: 0, tag }
    }
    fn request(&self, op: &str) -> Value { json!({"op":op,"accountId":self.account,"deviceId":self.device,"handle":self.handle}) }
    fn execute(&mut self, command: Value) -> Value {
        self.next += 1;
        let operation = format!("{}-{:08}", self.tag, self.next);
        let mut request = self.request("prepare");
        request["operationId"] = json!(operation);
        request["command"] = command;
        let prepared = call(request);
        if prepared["ok"] != true { return prepared; }
        let p = data(prepared);
        self.snapshot.persist(&p);
        let mut confirm = self.request("confirm");
        confirm["transactionId"] = p["transactionId"].clone();
        confirm["snapshotSha256"] = p["snapshotSha256"].clone();
        data(call(confirm))["result"].clone()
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
    fn enroll(&mut self) -> Value {
        let draft = self.run(json!({"create_enrollment_draft":{"platform":"linux","timestamp":TS}}));
        let phrase = draft["phrase"].as_str().unwrap().to_owned();
        let words: Vec<_> = phrase.split(' ').collect();
        let answers: Vec<_> = draft["challenge"].as_array().unwrap().iter().map(|n| words[n.as_u64().unwrap() as usize]).collect();
        let bundle = self.run(json!({"confirm_enrollment":{"words":answers}}));
        json!({"listBody":bundle["listBody"],"listSignature":bundle["listSignature"]})
    }
    fn close(&self) { assert!(call(self.request("close"))["ok"] == true); }
    fn reopen(&mut self) {
        self.close();
        let mut request = json!({"op":"open","accountId":self.account,"deviceId":self.device,
            "storageKey":URL_SAFE_NO_PAD.encode([7u8;32]),"realmId":self.realm});
        self.snapshot.open_fields(&mut request);
        let response = data(call(request));
        self.snapshot.opened(&response);
        self.handle = response["handle"].as_str().unwrap().into();
    }
    fn rows(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        support::decode(&self.snapshot, &support::Scope { account: &self.account, device: &self.device, key: &[7u8; 32], realm: Some(unhex(&self.realm).try_into().unwrap()) }).rows()
    }
}
impl Drop for Host {
    fn drop(&mut self) { if std::thread::panicking() { let _ = call(self.request("close")); } }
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

#[derive(Default)]
struct Log { entries: Vec<Value> }
impl Log {
    fn next(&self) -> u64 { self.entries.len() as u64 + 2 }
    fn append(&mut self, m: &Value) -> u64 { self.entries.push(m.clone()); self.next() - 1 }
    fn at(&self, n: u64) -> &Value { &self.entries[(n - 2) as usize] }
}
fn receive(h: &mut Host, log: &Log, n: u64) -> Value { h.run(json!({"receive_dm_text":{"sequence":n,"message":log.at(n)}})) }
fn drain(h: &mut Host, log: &Log, gid: &str) -> Vec<Value> {
    let through = h.run(json!({"read_dm_text_cursor":{"conversationId":CID,"groupId":gid}}))["through"].as_u64().unwrap();
    (through + 1..log.next()).map(|n| receive(h, log, n)).collect()
}
fn text(gid: &str, id: &str, body: &str) -> Value {
    json!({"prepare_dm_text":{"conversationId":CID,"groupId":gid,"text":{"t":"text","id":id,"ts":TS,"body":body,"mentions":[]}}})
}
fn members(gid: &str) -> Value { json!({"dm_members":{"conversationId":CID,"groupId":gid}}) }
fn roster_commit(gid: &str, id: &str, packages: Vec<Value>, add: &[&str], remove: &[&str]) -> Value {
    json!({"prepare_dm_members":{"conversationId":CID,"groupId":gid,"commitId":id,"keyPackages":packages,"roster":{"add":add,"remove":remove}}})
}
fn id(n: u32) -> String { format!("019a2b3c-4d5e-7000-8000-{n:012x}") }
fn decrypts(h: &Host, m: &Value) -> bool {
    let e = kachd_secure_core_spike::Engine::from_rows(&kachd_secure_core_spike::Diff { puts: h.rows(), deletes: vec![] }, kachd_secure_core_spike::WirePolicy::PureCiphertext).unwrap();
    let gid: Vec<u8> = unhex(&m["groupId"].as_str().unwrap().replace('-', ""));
    let mut aad = b"kachd/dh/v1".to_vec(); aad.extend_from_slice(&Sha256::digest(b64(&m["header"])));
    matches!(e.process_checked(&gid, &unhex(m["wire"].as_str().unwrap()), &aad).0, Ok(kachd_secure_core_spike::Processed::App { .. }))
}

struct World { hosts: Vec<Host>, lists: Vec<Value>, gid: String, candidate: Value, log: Log }
const USERS: [(&str, &str, &str); 4] = [(ALICE, A1, "a1"), (BOB, B1, "b1"), (CAROL, C1, "c1"), (DAVE, D1, "d1")];
/// Alice, Bob, Carol and Dave, each with one device, each pinning the
/// others. Alice creates a group DM with Bob and Carol; Dave is not in it.
fn world(seed: &str) -> World {
    let realm = seed.repeat(32);
    let mut hosts: Vec<Host> = USERS.iter().map(|(u, d, t)| Host::open(&realm, u, d, t)).collect();
    let lists: Vec<Value> = hosts.iter_mut().map(|h| h.enroll()).collect();
    for (i, h) in hosts.iter_mut().enumerate() {
        h.run(json!({"own_identity":{}}));
        h.run(json!({"authority_history":{"userId":USERS[i].0}}));
        for (j, (u, _, _)) in USERS.iter().enumerate() {
            if i == j { continue }
            h.run(json!({"verify_device_chain":{"userId":u,"lists":[lists[j]],"allowFirstUse":true}}));
            h.run(json!({"authority_history":{"userId":u}}));
        }
    }
    let kps: Vec<Value> = hosts.iter_mut().map(|h| h.run(json!({"key_packages":{"count":2}}))["keyPackages"].clone()).collect();
    let roster = |n: usize| (0..n).map(|i| json!({"userId":USERS[i].0,"expectedHead":head_of(&lists[i])})).collect::<Vec<_>>();
    // The server adds a ghost: a key package of a device of a user not in
    // the roster the person chose. The engine refuses the whole creation.
    assert_eq!(hosts[0].fails(json!({"prepare_group_dm":{"conversationId":CID,"members":roster(3),"keyPackages":[kps[1][0],kps[2][0],kps[3][0]]}})), "command_failed");
    // A two-person roster is not a group DM.
    assert_eq!(hosts[0].fails(json!({"prepare_group_dm":{"conversationId":CID,"members":roster(2),"keyPackages":[kps[1][0]]}})), "invalid_input");
    let candidate = hosts[0].run(json!({"prepare_group_dm":{"conversationId":CID,"members":roster(3),"keyPackages":[kps[1][0],kps[2][0]]}}));
    let body = &candidate["candidate"]["body"];
    assert_eq!(body["peerUserId"], ""); assert_eq!(body["roster"].as_array().unwrap().len(), 3);
    let gid = body["groupId"].as_str().unwrap().to_owned();
    let mut proof = hosts[0].run(json!({"dm_candidate_proof":{"conversationId":CID,"groupId":gid,"candidateHash":candidate["candidate"]["hash"]}}));
    proof.as_object_mut().unwrap().remove("kind");
    let accepted = acceptance(&candidate);
    hosts[0].run(json!({"admit_dm_group":accepted}));
    for i in [1, 2] {
        let kp = kps[i][0].as_str().unwrap();
        let (reference, expires) = package_binding(kp);
        let joined = hosts[i].run(json!({"join_dm_group":{"candidate":candidate["candidate"],"creatorProof":proof,"acceptance":accepted,
            "keyPackage":{"wire":kp,"keyPackageRef":reference,"expiresAt":expires}}}));
        assert_eq!(joined["status"], "joined");
    }
    // Dave is not on the roster: his engine refuses the creation Welcome.
    World { hosts, lists, gid, candidate: candidate["candidate"].clone(), log: Log::default() }
}

#[test]
fn a_group_dm_is_created_with_every_device_and_texts_reach_every_member() {
    let _g = serial();
    let mut w = world("61");
    let gid = w.gid.clone();
    for (i, n) in [(0, 1), (1, 2), (2, 3)] {
        let m = w.hosts[i].run(text(&gid, &id(n), &format!("hello from {}", USERS[i].2)))["message"].clone();
        assert_eq!(m["epoch"], 1);
        w.log.append(&m);
    }
    for i in 0..3 {
        let got = drain(&mut w.hosts[i], &w.log, &gid);
        let statuses: Vec<_> = got.iter().map(|r| r["entry"]["status"].as_str().unwrap().to_owned()).collect();
        assert_eq!(statuses, (0..3).map(|j| if j == i { "own" } else { "received" }).collect::<Vec<_>>());
        assert_eq!(got[(i + 1) % 3]["entry"]["text"]["body"], format!("hello from {}", USERS[(i + 1) % 3].2));
        assert_eq!(got[0]["peerUserId"], "");
        let s = w.hosts[i].run(members(&gid));
        assert_eq!(s["status"], "current");
        assert_eq!(s["roster"], json!({"owner":ALICE,"users":[ALICE,BOB,CAROL],"version":1}));
    }
    // Mentions may name any roster user, never someone outside it.
    let m = w.hosts[1].run(json!({"prepare_dm_text":{"conversationId":CID,"groupId":gid,"text":{"t":"text","id":id(4),"ts":TS,"body":"@carol","mentions":[CAROL]}}}));
    assert_eq!(m["status"], "prepared");
    assert_eq!(w.hosts[1].fails(json!({"prepare_dm_text":{"conversationId":CID,"groupId":gid,"text":{"t":"text","id":id(5),"ts":TS,"body":"@dave","mentions":[DAVE]}}})), "command_failed");
    // Dave cannot decrypt anything of the group.
    assert!(!decrypts(&w.hosts[3], w.log.at(2)));
    // Everything survives a reload.
    for h in w.hosts.iter_mut() { h.reopen(); }
    assert_eq!(w.hosts[2].run(members(&gid))["roster"]["users"], json!([ALICE, BOB, CAROL]));
    for h in w.hosts { h.close(); }
}

#[test]
fn only_the_owner_adds_and_removes_users_and_every_member_applies_it_in_order() {
    let _g = serial();
    let mut w = world("62");
    let gid = w.gid.clone();
    let m = w.hosts[1].run(text(&gid, &id(1), "before Dave"))["message"].clone();
    w.log.append(&m);
    let dave_kp = w.hosts[3].run(json!({"key_packages":{"count":1}}))["keyPackages"][0].clone();
    // A member who is not the owner cannot change the roster (R3).
    assert_eq!(w.hosts[1].fails(roster_commit(&gid, &id(0xc0), vec![dave_kp.clone()], &[DAVE], &[])), "command_failed");
    // Over ten users is refused at the input.
    let eleven: Vec<String> = (0..11).map(|n| format!("9a1c2a7e-3b4d-4e5f-8a9b-{n:012x}")).collect();
    let eleven: Vec<&str> = eleven.iter().map(String::as_str).collect();
    assert_eq!(w.hosts[0].fails(roster_commit(&gid, &id(0xc1), vec![], &eleven, &[])), "invalid_input");
    // The owner cannot remove itself, nor go below three users.
    assert_eq!(w.hosts[0].fails(roster_commit(&gid, &id(0xc2), vec![], &[], &[ALICE])), "command_failed");
    assert_eq!(w.hosts[0].fails(roster_commit(&gid, &id(0xc3), vec![], &[], &[CAROL])), "command_failed");
    // The owner adds Dave. It has not read Bob's text yet: the commit waits
    // in its journal and is merged only when read back in log order, after
    // Bob's text (drain then merge, G0 C1).
    let prepared = w.hosts[0].run(roster_commit(&gid, &id(0xc4), vec![dave_kp.clone()], &[DAVE], &[]));
    assert_eq!(prepared["status"], "pending");
    let header: Value = serde_json::from_slice(&b64(&prepared["commit"]["message"]["header"])).unwrap();
    assert_eq!(header["acl"], json!({"add":[DAVE],"remove":[]})); assert_eq!(header["rv"], 2);
    assert_eq!(header["adds"], json!([{"u":DAVE,"d":D1}]));
    assert_eq!(header["heads"].as_array().unwrap().len(), 4);
    let n = w.log.append(&prepared["commit"]["message"]);
    for i in 0..3 {
        let got = drain(&mut w.hosts[i], &w.log, &gid);
        assert_eq!(got[0]["entry"]["status"], if i == 1 { "own" } else { "received" });
        assert_eq!(got[1]["entry"]["status"], "commit");
        let s = w.hosts[i].run(members(&gid));
        assert_eq!(s["epoch"], 2); assert_eq!(s["status"], "current");
        assert_eq!(s["roster"], json!({"owner":ALICE,"users":[ALICE,BOB,CAROL,DAVE],"version":2}));
    }
    // Dave joins from the commit's Welcome and has no earlier history.
    let (reference, expires) = package_binding(dave_kp.as_str().unwrap());
    let joined = w.hosts[3].run(json!({"join_dm_members":{"candidate":w.candidate,"sequence":n,"message":prepared["commit"]["message"],
        "welcome":prepared["commit"]["welcome"],"groupInfo":prepared["commit"]["groupInfo"],
        "keyPackage":{"wire":dave_kp,"keyPackageRef":reference,"expiresAt":expires}}}));
    assert_eq!(joined["status"], "joined"); assert_eq!(joined["epoch"], 2);
    assert_eq!(w.hosts[3].fails(json!({"receive_dm_text":{"sequence":2,"message":w.log.at(2)}})), "command_failed");
    assert_eq!(w.hosts[3].run(members(&gid))["roster"]["users"], json!([ALICE, BOB, CAROL, DAVE]));
    for i in 0..4 {
        let m = w.hosts[i].run(text(&gid, &id(0x10 + i as u32), &format!("{} at epoch 2", USERS[i].2)))["message"].clone();
        assert_eq!(m["epoch"], 2);
        w.log.append(&m);
    }
    for h in w.hosts.iter_mut() {
        let got = drain(h, &w.log, &gid);
        assert_eq!(got.iter().filter(|r| r["entry"]["status"] == "received").count(), 3);
    }
    // The owner removes Carol: every leaf of hers goes, and nothing sent
    // after it can be decrypted with her state.
    let prepared = w.hosts[0].run(roster_commit(&gid, &id(0xc5), vec![], &[], &[CAROL]));
    let header: Value = serde_json::from_slice(&b64(&prepared["commit"]["message"]["header"])).unwrap();
    assert_eq!(header["removes"], json!([{"u":CAROL,"d":C1}])); assert_eq!(header["rv"], 3);
    let n = w.log.append(&prepared["commit"]["message"]);
    for i in [0, 1, 3] {
        assert_eq!(drain(&mut w.hosts[i], &w.log, &gid)[0]["entry"]["status"], "commit");
        assert_eq!(w.hosts[i].run(members(&gid))["roster"]["users"], json!([ALICE, BOB, DAVE]));
    }
    // Carol's own engine refuses to apply her removal (the DS stops
    // delivering to her anyway) and keeps what she had.
    assert_eq!(w.hosts[2].fails(json!({"receive_dm_text":{"sequence":n,"message":w.log.at(n)}})), "command_failed");
    let after = w.hosts[1].run(text(&gid, &id(0x20), "Carol is gone"))["message"].clone();
    assert_eq!(after["epoch"], 3);
    w.log.append(&after);
    assert!(!decrypts(&w.hosts[2], &after));
    assert!(decrypts(&w.hosts[3], &after));
    assert_eq!(w.hosts[2].run(json!({"read_dm_received_text":{"conversationId":CID,"groupId":gid,"sequence":2}}))["entry"]["status"], "received");
    for h in w.hosts { h.close(); }
}

/// A members header in the engine's field order (serde_json sorts keys).
fn canonical(h: Value) -> Vec<u8> {
    let mut out = String::from("{");
    for k in ["v", "epoch", "kind", "notify", "creatorHead", "peerHead", "adds", "removes", "heads", "rv", "acl"] {
        if let Some(v) = h.get(k) {
            if out.len() > 1 { out.push(','); }
            let pairs = |v: &Value, a: &str, b: &str| format!("[{}]", v.as_array().unwrap().iter()
                .map(|x| format!("{{\"{a}\":{},\"{b}\":{}}}", x[a], x[b])).collect::<Vec<_>>().join(","));
            let v = match k {
                "acl" => format!("{{\"add\":{},\"remove\":{}}}", v["add"], v["remove"]),
                "adds" | "removes" => pairs(v, "u", "d"),
                "heads" => pairs(v, "u", "h"),
                _ => v.to_string(),
            };
            out.push_str(&format!("\"{k}\":{v}"));
        }
    }
    out.push('}');
    out.into_bytes()
}
/// A commit Bob's real MLS state makes outside his engine's policy (as a
/// modified client could): adding Dave with a roster change.
fn rogue_roster_add(bob: &Host, gid: &str, dave_kp: &str, lists: &[Value], sender: (&str, &str), forged_header: Option<Value>) -> Value {
    let mut e = kachd_secure_core_spike::Engine::from_rows(&kachd_secure_core_spike::Diff { puts: bob.rows(), deletes: vec![] }, kachd_secure_core_spike::WirePolicy::PureCiphertext).unwrap();
    let g: [u8; 16] = unhex(&gid.replace('-', "")).try_into().unwrap();
    let hexid = |u: &str| u.replace('-', "");
    let mut members: Vec<String> = [ALICE, BOB, CAROL, DAVE].iter().map(|u| hexid(u)).collect();
    members.sort();
    let roster = kachd_secure_core_spike::roster::KachdRosterV1::try_from(&kachd_secure_core_spike::roster::RosterJson {
        kind: 2, conversation_id: hexid(CID), owner: hexid(ALICE), members, meta_commitment: "00".repeat(32), version: 2 }).unwrap().encode().unwrap();
    let heads: Vec<Value> = (0..4).map(|i| json!({"u":USERS[i].0,"h":head_of(&lists[i])})).collect();
    let header = canonical(forged_header.unwrap_or_else(|| json!({"v":1,"epoch":1,"kind":"members","notify":false,"creatorHead":"","peerHead":"",
        "adds":[{"u":DAVE,"d":D1}],"removes":[],"heads":heads,"rv":2,"acl":{"add":[DAVE],"remove":[]}})));
    let mut aad = b"kachd/dh/v1".to_vec(); aad.extend_from_slice(&Sha256::digest(&header));
    let (out, diff) = e.commit(&g, &[unhex(dave_kp)], &[], Some(&roster), &aad, true).unwrap();
    e.load_rows(&diff).unwrap();
    let header = URL_SAFE_NO_PAD.encode(&header);
    let mid = id(0xbad);
    let mut h = Sha256::new();
    h.update(b"kachd/native/dm-members-wire/v1\0"); h.update(1u64.to_be_bytes());
    for s in [CID, gid, &mid, sender.0, sender.1, &header, &out.commit] { h.update((s.len() as u32).to_be_bytes()); h.update(s.as_bytes()); }
    json!({"conversationId":CID,"groupId":gid,"messageId":mid,"senderUserId":sender.0,"senderDeviceId":sender.1,"epoch":1,"header":header,"wire":out.commit,"wireHash":URL_SAFE_NO_PAD.encode(h.finalize())})
}

#[test]
fn receivers_refuse_a_ghost_user_added_by_anyone_but_the_owner() {
    let _g = serial();
    let mut w = world("63");
    let gid = w.gid.clone();
    let dave_kp = w.hosts[3].run(json!({"key_packages":{"count":1}}))["keyPackages"][0].as_str().unwrap().to_owned();
    // Bob (a member, not the owner) adds Dave with a well-formed roster change.
    let rogue = rogue_roster_add(&w.hosts[1], &gid, &dave_kp, &w.lists, (BOB, B1), None);
    let n = w.log.append(&rogue);
    for i in [0, 2] {
        let before = w.hosts[i].rows();
        assert_eq!(w.hosts[i].fails(json!({"receive_dm_text":{"sequence":n,"message":w.log.at(n)}})), "command_failed");
        assert!(w.hosts[i].rows() == before, "a refused commit changes nothing");
        assert_eq!(w.hosts[i].run(members(&gid))["roster"]["users"], json!([ALICE, BOB, CAROL]));
    }
    // A header that hides the roster change (no acl) does not match the MLS
    // commit, which installs a new roster: refused as well.
    let mut w2 = World { log: Log::default(), ..w };
    let heads: Vec<Value> = (0..3).map(|i| json!({"u":USERS[i].0,"h":head_of(&w2.lists[i])})).collect();
    let hidden = json!({"v":1,"epoch":1,"kind":"members","notify":false,"creatorHead":"","peerHead":"",
        "adds":[],"removes":[],"heads":heads,"rv":1});
    let rogue = rogue_roster_add(&w2.hosts[1], &gid, &dave_kp, &w2.lists, (BOB, B1), Some(hidden));
    let n = w2.log.append(&rogue);
    // (Its public framing already fails: a members commit with no change.)
    let before = w2.hosts[0].rows();
    assert!(["command_failed", "invalid_input"].contains(&w2.hosts[0].fails(json!({"receive_dm_text":{"sequence":n,"message":w2.log.at(n)}})).as_str()));
    assert!(w2.hosts[0].rows() == before);
    // The same hidden change with Dave's device listed: framing passes only
    // with an acl, so without one it is refused too.
    let heads: Vec<Value> = (0..3).map(|i| json!({"u":USERS[i].0,"h":head_of(&w2.lists[i])})).collect();
    let listed = json!({"v":1,"epoch":1,"kind":"members","notify":false,"creatorHead":"","peerHead":"",
        "adds":[{"u":DAVE,"d":D1}],"removes":[],"heads":heads,"rv":1});
    let rogue = rogue_roster_add(&w2.hosts[1], &gid, &dave_kp, &w2.lists, (BOB, B1), Some(listed));
    let mut log2 = Log::default();
    let n = log2.append(&rogue);
    assert!(["command_failed", "invalid_input"].contains(&w2.hosts[2].fails(json!({"receive_dm_text":{"sequence":n,"message":log2.at(n)}})).as_str()));
    // The group still works for its real members.
    let mut log = Log::default();
    let m = w2.hosts[0].run(text(&gid, &id(1), "still three"))["message"].clone();
    log.append(&m);
    assert_eq!(drain(&mut w2.hosts[2], &log, &gid)[0]["entry"]["status"], "received");
    assert!(!decrypts(&w2.hosts[3], &m));
    for h in w2.hosts { h.close(); }
}

/// G0 C1, drain then merge: the owner's own roster commit is merged only when
/// its device reads it back in log order, after every earlier entry. A text
/// another member sent at the old epoch, ordered before the commit, is read
/// first and stays readable.
#[test]
fn the_owner_merges_its_roster_commit_only_after_every_earlier_entry() {
    let _g = serial();
    let mut w = world("64");
    let gid = w.gid.clone();
    let dave_kp = w.hosts[3].run(json!({"key_packages":{"count":1}}))["keyPackages"][0].clone();
    let prepared = w.hosts[0].run(roster_commit(&gid, &id(0xd1), vec![dave_kp], &[DAVE], &[]));
    // Bob's text at epoch 1 is ordered first, then the owner's commit.
    let m = w.hosts[1].run(text(&gid, &id(0xd2), "ordered before the commit"))["message"].clone();
    let t = w.log.append(&m);
    let n = w.log.append(&prepared["commit"]["message"]);
    // The commit cannot be merged out of order (the earlier text first).
    assert_eq!(w.hosts[0].fails(json!({"receive_dm_text":{"sequence":n,"message":w.log.at(n)}})), "command_failed");
    assert_eq!(w.hosts[0].run(members(&gid))["status"], "pending");
    let got = drain(&mut w.hosts[0], &w.log, &gid);
    assert_eq!((got[0]["entry"]["sequence"].as_u64(), got[0]["entry"]["status"].as_str()), (Some(t), Some("received")));
    assert_eq!(got[0]["entry"]["text"]["body"], "ordered before the commit");
    assert_eq!(got[1]["entry"]["status"], "commit");
    let s = w.hosts[0].run(members(&gid));
    assert_eq!((s["status"].as_str(), s["epoch"].as_u64()), (Some("current"), Some(2)));
    for h in w.hosts { h.close(); }
}

#[test]
fn version_advertises_group_dms() {
    assert_eq!(data(call(json!({"op":"version"})))["groupDmVersion"], 1);
}
