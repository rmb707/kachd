//! First-enrollment ceremony through the C ABI. Every check uses independent
//! library code (ed25519-dalek, p256, hkdf, aes-gcm, bip39) on the public
//! output. Synthetic scopes only.
//!
//! Secrets (phrase, entropy, seeds) are never formatted into a failure
//! message: those checks use `assert!(cond, "<fixed text>")`.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use kachd_secure::{kachd_secure_call, kachd_secure_free};
use p256::ecdsa::signature::Verifier as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};

mod support;
use support::Store;

static SERIAL: Mutex<()> = Mutex::new(());
static OP: AtomicU32 = AtomicU32::new(1);

const ACCOUNT: &str = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const DEVICE: &str = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
const TS: u64 = 1_760_000_000_000;

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn call(req: &Value) -> Value {
    let input = req.to_string().into_bytes();
    let mut n = usize::MAX;
    // SAFETY: `input` is a live slice and `n` a live usize.
    let p = unsafe { kachd_secure_call(input.as_ptr(), input.len(), &mut n) };
    assert!(!p.is_null() && n > 0);
    // SAFETY: `p`/`n` came from `kachd_secure_call` and are freed once below.
    let out = unsafe { std::slice::from_raw_parts(p, n) }.to_vec();
    // SAFETY: as above.
    unsafe { kachd_secure_free(p, n) };
    serde_json::from_slice(&out).unwrap()
}

/// Never prints the payload (it may hold the phrase); only the error code.
fn data(resp: Value) -> Value {
    assert!(resp["ok"] == true, "error {}", resp["error"]);
    resp["data"].clone()
}

fn err_code(resp: &Value) -> String {
    let code = resp["error"]["code"].as_str().expect("not an error").to_owned();
    assert!(resp == &json!({"ok": false, "error": {"code": code}}), "error carries detail");
    code
}

fn oid(tag: &str) -> String {
    format!("{tag}-{:08}", OP.fetch_add(1, Ordering::Relaxed))
}

fn b64(s: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s.as_str().unwrap()).unwrap()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

fn uuid_raw(s: &str) -> [u8; 16] {
    let h: String = s.chars().filter(|c| *c != '-').collect();
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn keys(v: &Value) -> Vec<String> {
    let mut k: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
    k.sort();
    k
}

struct Host {
    account: String,
    device: String,
    key: [u8; 32],
    /// The durable store: root and records (or a v1 fixture before its
    /// first write). `None` is a fresh device.
    stored: Option<Store>,
    handle: Option<String>,
}

impl Host {
    fn new(account: &str, device: &str) -> Host {
        let mut h = Host {
            account: account.into(),
            device: device.into(),
            key: [0x5E; 32],
            stored: None,
            handle: None,
        };
        h.open();
        h
    }

    fn open(&mut self) {
        let mut r = json!({"op": "open", "accountId": self.account, "deviceId": self.device,
                           "storageKey": URL_SAFE_NO_PAD.encode(self.key)});
        match &self.stored {
            Some(s) => s.open_fields(&mut r),
            None => r["records"] = json!([]),
        }
        let d = data(call(&r));
        if let Some(s) = &mut self.stored {
            s.opened(&d);
        }
        self.handle = Some(d["handle"].as_str().unwrap().into());
    }

    /// The host's atomic write of a prepared transaction.
    fn persist(&mut self, p: &Value) {
        self.stored.get_or_insert_with(Store::default).persist(p);
    }

    fn scope(&self) -> support::Scope<'_> {
        support::Scope { key: &self.key, account: &self.account, device: &self.device, realm: None }
    }

    /// The same committed state as a v1 snapshot, for captured prior binaries
    /// (which only read v1). A store still holding a v1 fixture is returned as is.
    fn v1(&self) -> String {
        let s = self.stored.as_ref().unwrap();
        let root = s.root.as_ref().unwrap();
        if &URL_SAFE_NO_PAD.decode(root).unwrap()[..4] != b"KSN2" {
            return root.clone();
        }
        support::to_v1(s, &self.scope())
    }

    fn sealed_len(&self) -> usize {
        self.stored.as_ref().unwrap().sealed_len()
    }

    fn close(&mut self) {
        if let Some(h) = self.handle.take() {
            call(&json!({"op": "close", "accountId": self.account, "deviceId": self.device, "handle": h}));
        }
    }

    fn reopen(&mut self) {
        self.close();
        self.open();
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

    fn run(&mut self, op_id: &str, command: Value) -> Value {
        let kind=command.as_object().and_then(|m|m.keys().next()).cloned().unwrap_or_default();
        let prepared=self.prepare(op_id,command);
        assert_eq!(prepared["ok"],true,"operation {op_id} command {kind}: {}",prepared["error"]);
        let p = data(prepared);
        self.persist(&p);
        let c = data(call(&self.req("confirm", json!({
            "transactionId": p["transactionId"], "snapshotSha256": p["snapshotSha256"]}))));
        c["result"].clone()
    }

    /// Error code of a prepare; asserts nothing was staged or committed.
    fn fails(&self, command: Value) -> String {
        let before = self.pending();
        let code = err_code(&self.prepare(&oid("bad"), command));
        assert!(self.pending() == before, "a failed prepare changed state");
        code
    }

    fn pending(&self) -> Value {
        data(call(&self.req("pending", json!({}))))
    }

    /// Decrypts the whole stored state with the host's own key: the root
    /// plaintext (account, device, revision, then the tag byte at the same
    /// offset as v1) followed by every record's rows. A store still holding a
    /// v1 fixture is decrypted as v1.
    fn snapshot_plaintext(&self) -> Vec<u8> {
        let s = self.stored.as_ref().unwrap();
        let root = s.root.as_ref().unwrap();
        if &URL_SAFE_NO_PAD.decode(root).unwrap()[..4] != b"KSN2" {
            return support::v1_plaintext(root, &self.scope());
        }
        support::decode(s, &self.scope()).bytes()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.close();
    }
}

fn draft_cmd() -> Value {
    json!({"create_enrollment_draft": {"platform": "macos", "timestamp": TS}})
}

/// The challenged words, in challenge order, from the released draft.
fn answers(draft: &Value) -> Vec<String> {
    let words: Vec<&str> = draft["phrase"].as_str().unwrap().split(' ').collect();
    draft["challenge"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| words[i.as_u64().unwrap() as usize].to_owned())
        .collect()
}

fn confirm_cmd(words: &[String]) -> Value {
    json!({"confirm_enrollment": {"words": words}})
}

fn wrong(words: &[String]) -> Vec<String> {
    let mut w = words.to_vec();
    w[1] = if w[1] == "zoo" { "abandon".into() } else { "zoo".into() };
    w
}

/// Decodes and checks the bundle; returns (list JSON, list bytes, AIK, auth key bytes).
fn verify_bundle(bundle: &Value, entropy: &[u8]) -> (Value, Vec<u8>, VerifyingKey, Vec<u8>) {
    assert_eq!(keys(bundle), ["kind", "listBody", "listSignature", "wrap"]);
    assert_eq!(bundle["kind"], "enrollment_bundle");
    let body = b64(&bundle["listBody"]);
    let list: Value = serde_json::from_slice(&body).unwrap();
    let aik_pub: [u8; 32] = b64(&list["aik"]).try_into().unwrap();
    let mls = b64(&list["devices"][0]["mls"]);
    let auth = b64(&list["devices"][0]["auth"]);
    assert_eq!((mls.len(), auth.len(), auth[0]), (32, 65, 4));

    // Exact bytes, field order and no extra fields.
    let expected = format!(
        r#"{{"v":1,"user":"{ACCOUNT}","aik":"{}","gen":1,"seq":1,"prev":"{}","ts":{TS},"devices":[{{"id":"{DEVICE}","mls":"{}","auth":"{}","platform":"macos","approve":false,"added":{TS}}}]}}"#,
        URL_SAFE_NO_PAD.encode(aik_pub),
        URL_SAFE_NO_PAD.encode([0u8; 32]),
        URL_SAFE_NO_PAD.encode(&mls),
        URL_SAFE_NO_PAD.encode(&auth),
    );
    assert_eq!(std::str::from_utf8(&body).unwrap(), expected);

    // Ed25519(AIK, "kachd/devlist/v1\0" ‖ body).
    let aik = VerifyingKey::from_bytes(&aik_pub).unwrap();
    let sig = Signature::from_slice(&b64(&bundle["listSignature"])).unwrap();
    let mut signed = b"kachd/devlist/v1\0".to_vec();
    signed.extend_from_slice(&body);
    aik.verify_strict(&signed, &sig).unwrap();
    assert!(aik.verify_strict(&body, &sig).is_err());

    // Phrase wrap decrypts to the seed of exactly this AIK.
    let wrap = &bundle["wrap"];
    assert_eq!(keys(wrap), ["generation", "kdfSalt", "kind", "nonce", "v", "wrapped"]);
    assert_eq!((wrap["v"].clone(), wrap["kind"].clone(), wrap["generation"].clone()), (json!(1), json!("phrase"), json!(1)));
    let salt = b64(&wrap["kdfSalt"]);
    let nonce = b64(&wrap["nonce"]);
    let wrapped = b64(&wrap["wrapped"]);
    assert_eq!((salt.len(), nonce.len(), wrapped.len()), (32, 12, 48));
    let user = uuid_raw(ACCOUNT);
    let mut info = b"kachd/v1/aik-wrap/phrase".to_vec();
    info.extend_from_slice(&user);
    let mut kek = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt[..]), entropy).expand(&info, &mut kek).unwrap();
    let mut aad = b"kachd/v1/aik-wrap".to_vec();
    aad.extend_from_slice(&user);
    aad.extend_from_slice(&1u32.to_be_bytes());
    aad.extend_from_slice(&aik_pub);
    let cipher = Aes256Gcm::new((&kek).into());
    let seed = cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: &wrapped, aad: &aad })
        .expect("wrap does not open under the phrase");
    let seed = <[u8; 32]>::try_from(&seed[..]).ok().expect("wrap plaintext is not 32 bytes");
    assert!(SigningKey::from_bytes(&seed).verifying_key() == aik, "wrap holds a different AIK");
    let mut bad_aad = aad.clone();
    bad_aad[17] ^= 1;
    assert!(cipher.decrypt(Nonce::from_slice(&nonce), Payload { msg: &wrapped, aad: &bad_aad }).is_err());
    (list, body, aik, auth)
}

fn verify_proof(proof: &Value, nonce: &[u8; 32], auth: &[u8]) {
    assert_eq!(keys(proof), ["kind", "signature"]);
    assert_eq!(proof["kind"], "device_proof");
    let raw = b64(&proof["signature"]);
    assert_eq!(raw.len(), 64);
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(auth).unwrap();
    let sig = p256::ecdsa::Signature::from_slice(&raw).unwrap();
    let mut msg = b"kachd/ds-auth/v1".to_vec();
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&uuid_raw(DEVICE));
    key.verify(&msg, &sig).unwrap();
    let mut other = msg.clone();
    *other.last_mut().unwrap() ^= 1;
    assert!(key.verify(&other, &sig).is_err());
}

fn challenge_cmd(nonce: &[u8]) -> Value {
    json!({"sign_device_challenge": {"nonce": URL_SAFE_NO_PAD.encode(nonce)}})
}

/// Sealed plaintext after a clean first enrollment (draft, right answers) on
/// a separate synthetic device, and that device's phrase.
fn control_ceremony(n: u32) -> (Vec<u8>, String) {
    let account = format!("6f1c2a7e-3b4d-4e5f-8a9b-{:012x}", 0x00c0_0000 + n);
    let device = format!("1a2b3c4d-5e6f-4a7b-8c9d-{:012x}", 0x00c0_0000 + n);
    let mut h = Host::new(&account, &device);
    let draft = h.run(&oid("control-draft"), draft_cmd());
    let phrase = draft["phrase"].as_str().unwrap().to_owned();
    h.run(&oid("control-confirm"), confirm_cmd(&answers(&draft)));
    (h.snapshot_plaintext(), phrase)
}

// ------------------------------------------------------------------ tests

#[test]
fn full_ceremony_draft_wrong_answers_confirm_and_proof_after_cold_reopen() {
    let _g = serial();
    let mut h = Host::new(ACCOUNT, DEVICE);

    // Not enrolled yet: no proof.
    assert_eq!(h.fails(challenge_cmd(&[7; 32])), "command_failed");

    let draft_op = oid("draft");
    let draft = h.run(&draft_op, draft_cmd());
    assert_eq!(keys(&draft), ["challenge", "kind", "phrase"]);
    assert_eq!(draft["kind"], "enrollment_draft");
    let idx: Vec<u64> = draft["challenge"].as_array().unwrap().iter().map(|i| i.as_u64().unwrap()).collect();
    assert!(idx.len() == 3 && idx[0] < idx[1] && idx[1] < idx[2] && idx[2] < 12);

    // Real BIP-39 English phrase: 12 words, valid checksum, 128-bit entropy.
    let phrase = draft["phrase"].as_str().unwrap().to_owned();
    assert!(phrase.split(' ').count() == 12, "phrase is not 12 words");
    let m = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &phrase)
        .expect("phrase fails the BIP-39 checksum");
    let (ent, n) = m.to_entropy_array();
    assert!(n == 16, "entropy is not 128 bits");
    let entropy = ent[..16].to_vec();
    let before = h.snapshot_plaintext();
    assert!(contains(&before, &entropy) && contains(&before, phrase.as_bytes()), "draft state lacks the phrase");

    // Crash after the draft persisted: reopen, the phrase is recoverable once.
    h.reopen();
    let pend = h.pending();
    assert!(pend["results"].as_array().unwrap().iter().any(|r| r["operationId"] == draft_op.as_str() && r["result"] == draft));
    // Same operation replays instead of regenerating.
    assert_eq!(data(h.prepare(&draft_op, draft_cmd()))["replayed"], true);

    // Wrong, partial and malformed answers: generic errors, no state change.
    let right = answers(&draft);
    assert_eq!(h.fails(confirm_cmd(&wrong(&right))), "command_failed");
    let mut swapped = right.clone();
    swapped.swap(0, 2);
    if swapped != right {
        assert_eq!(h.fails(confirm_cmd(&swapped)), "command_failed");
    }
    assert_eq!(h.fails(confirm_cmd(&right[..2])), "invalid_input");
    assert_eq!(h.fails(json!({"confirm_enrollment": {"words": [&right[0], &right[1], &right[2], &right[0]]}})), "invalid_input");
    assert_eq!(h.fails(json!({"confirm_enrollment": {"words": [&right[0], &right[1], "a".repeat(33)]}})), "invalid_input");
    assert_eq!(h.fails(json!({"confirm_enrollment": {"words": right, "extra": 1}})), "invalid_input");
    assert_eq!(h.fails(challenge_cmd(&[7; 32])), "command_failed");

    // Correct answers, with ASCII case and surrounding whitespace tolerated.
    let typed: Vec<String> = right.iter().enumerate().map(|(i, w)| if i == 0 { format!("  {}  ", w.to_uppercase()) } else { w.clone() }).collect();
    let confirm_op = oid("confirm");
    let bundle = h.run(&confirm_op, confirm_cmd(&typed));
    let (_list, _body, _aik, auth) = verify_bundle(&bundle, &entropy);

    // The draft is gone from the journal and from the sealed state.
    let pend = h.pending();
    let results = pend["results"].as_array().unwrap();
    assert!(results.iter().all(|r| r["result"]["kind"] != "enrollment_draft"), "draft still pending");
    assert!(results.iter().any(|r| r["operationId"] == confirm_op.as_str() && r["result"] == bundle));
    let after = h.snapshot_plaintext();
    assert!(!contains(&after, &entropy), "entropy survived confirmation");
    assert!(!contains(&after, phrase.as_bytes()), "phrase survived confirmation");
    // No phrase word survives as a JSON string. OpenMLS state legitimately
    // holds fixed strings that are also BIP-39 words, so the baseline is the
    // same ceremony on another device whose phrase shares none of these
    // words: a surviving word occurs here more often than there. A word that
    // is not structural must occur zero times, exactly as before.
    let words: Vec<&str> = phrase.split(' ').filter(|w| w.len() >= 5).collect();
    let control = (0..8u32)
        .map(control_ceremony)
        .find(|(_, p)| !p.split(' ').any(|c| words.contains(&c)))
        .map(|(state, _)| state)
        .expect("no control phrase disjoint from the subject's in 8 tries");
    for w in &words {
        let q = format!("\"{w}\"");
        assert!(count(&after, q.as_bytes()) <= count(&control, q.as_bytes()), "a phrase word survived confirmation");
    }
    // The detector is not blind: one injected quoted word is caught.
    if let Some(w) = words.first() {
        let q = format!("\"{w}\"");
        let mut injected = after.clone();
        injected.extend_from_slice(q.as_bytes());
        assert!(count(&injected, q.as_bytes()) > count(&control, q.as_bytes()), "phrase-word detector is blind");
    }

    // Bundle is idempotent under its operationId; never re-minted.
    assert_eq!(data(h.prepare(&confirm_op, confirm_cmd(&right)))["replayed"], true);
    assert_eq!(h.fails(confirm_cmd(&right)), "command_failed");
    // The purged draft operation cannot regenerate keys either.
    assert_eq!(err_code(&h.prepare(&draft_op, draft_cmd())), "command_failed");
    assert_eq!(h.fails(draft_cmd()), "command_failed");
    // The draft created the MLS identity; it cannot be replaced.
    assert_eq!(h.fails(json!({"create_identity": {}})), "command_failed");

    // Cold reopen from the sealed snapshot only: the device still proves itself.
    h.reopen();
    let nonce: [u8; 32] = std::array::from_fn(|i| i as u8 ^ 0xA5);
    let proof = h.run(&oid("proof"), challenge_cmd(&nonce));
    verify_proof(&proof, &nonce, &auth);
    // A fresh process sees the same journaled bundle.
    assert!(h.pending()["results"].as_array().unwrap().iter().any(|r| r["result"] == bundle));
}

#[test]
fn existing_mls_identity_is_reused_in_the_signed_list() {
    let _g = serial();
    let mut h = Host::new(ACCOUNT, DEVICE);
    h.run(&oid("id"), json!({"create_identity": {}}));
    let kp = h.run(&oid("kp"), json!({"key_packages": {"count": 1}}));
    let kp = kp["keyPackages"][0].as_str().unwrap();
    let kp: Vec<u8> = (0..kp.len()).step_by(2).map(|i| u8::from_str_radix(&kp[i..i + 2], 16).unwrap()).collect();

    let draft = h.run(&oid("draft"), draft_cmd());
    let m = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, draft["phrase"].as_str().unwrap()).unwrap();
    let (ent, _) = m.to_entropy_array();
    let bundle = h.run(&oid("confirm"), confirm_cmd(&answers(&draft)));
    let (list, _, aik, _) = verify_bundle(&bundle, &ent[..16]);
    let mls = b64(&list["devices"][0]["mls"]);
    assert!(contains(&kp, &mls), "list mls is not the existing credential key");
    assert!(mls != aik.to_bytes(), "AIK reused as the MLS key");
}

#[test]
fn scopes_must_be_canonical_uuids_and_bound_to_the_session() {
    let _g = serial();
    // Legacy-style scopes still open, but cannot enroll.
    let legacy = Host::new("acct-alice", "dev-a1");
    assert_eq!(err_code(&legacy.prepare(&oid("d"), draft_cmd())), "invalid_input");
    assert_eq!(err_code(&legacy.prepare(&oid("c"), confirm_cmd(&["a".into(), "b".into(), "c".into()]))), "invalid_input");
    assert_eq!(err_code(&legacy.prepare(&oid("s"), challenge_cmd(&[1; 32]))), "invalid_input");
    drop(legacy);
    let upper = Host::new(&ACCOUNT.to_uppercase(), DEVICE);
    assert_eq!(err_code(&upper.prepare(&oid("d"), draft_cmd())), "invalid_input");
    drop(upper);
    for unsupported in ["6f1c2a7e-3b4d-7e5f-8a9b-0c1d2e3f4a5b", "6f1c2a7e-3b4d-4e5f-7a9b-0c1d2e3f4a5b"] {
        let invalid = Host::new(unsupported, DEVICE);
        assert_eq!(invalid.fails(draft_cmd()), "invalid_input");
        assert_eq!(invalid.fails(json!({"own_identity":{}})), "invalid_input");
    }

    // Enroll one device; another account or device cannot use its session or state.
    let mut h = Host::new(ACCOUNT, DEVICE);
    let draft = h.run(&oid("draft"), draft_cmd());
    h.run(&oid("confirm"), confirm_cmd(&answers(&draft)));
    let other_device = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5e";
    let other_account = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5c";
    for (a, d) in [(ACCOUNT, other_device), (other_account, DEVICE)] {
        let mut req = h.req("prepare", json!({"operationId": oid("x"), "command": challenge_cmd(&[1; 32])}));
        req["accountId"] = json!(a);
        req["deviceId"] = json!(d);
        assert_eq!(err_code(&call(&req)), "not_open");
        let mut open = json!({"op": "open", "accountId": a, "deviceId": d, "storageKey": URL_SAFE_NO_PAD.encode(h.key)});
        if let Some(st) = &h.stored { st.open_fields(&mut open); }
        let open = call(&open);
        assert_eq!(err_code(&open), "snapshot_rejected");
    }
    // A fresh device of the same account starts unenrolled (no shared state).
    let fresh = Host::new(ACCOUNT, other_device);
    assert_eq!(err_code(&fresh.prepare(&oid("s"), challenge_cmd(&[1; 32]))), "command_failed");
}

#[test]
fn malformed_and_out_of_bounds_commands() {
    let _g = serial();
    let h = Host::new(ACCOUNT, DEVICE);
    let bad = [
        json!({"create_enrollment_draft": {"platform": "web", "timestamp": TS}}),
        json!({"create_enrollment_draft": {"platform": "MacOS", "timestamp": TS}}),
        json!({"create_enrollment_draft": {"platform": "macos", "timestamp": 1u64 << 53}}),
        json!({"create_enrollment_draft": {"platform": "macos", "timestamp": -1}}),
        json!({"create_enrollment_draft": {"platform": "macos", "timestamp": 1.5}}),
        json!({"create_enrollment_draft": {"platform": "macos"}}),
        json!({"create_enrollment_draft": {"platform": "macos", "timestamp": TS, "seed": "AA"}}),
        json!({"confirm_enrollment": {"words": []}}),
        json!({"confirm_enrollment": {}}),
        json!({"sign_device_challenge": {"nonce": URL_SAFE_NO_PAD.encode([1u8; 31])}}),
        json!({"sign_device_challenge": {"nonce": URL_SAFE_NO_PAD.encode([1u8; 33])}}),
        json!({"sign_device_challenge": {"nonce": format!("{}=", URL_SAFE_NO_PAD.encode([1u8; 32]))}}),
        json!({"sign_device_challenge": {"nonce": URL_SAFE_NO_PAD.encode([1u8; 32]).replace('A', "+")}}),
        json!({"sign_device_challenge": {"nonce": URL_SAFE_NO_PAD.encode([1u8; 32]), "payload": "AA"}}),
    ];
    for c in bad {
        assert_eq!(h.fails(c), "invalid_input");
    }
    // Upper bound itself is accepted; every platform name is accepted.
    for (i, p) in ["android", "ios", "macos", "windows", "linux"].iter().enumerate() {
        let d = Host::new(ACCOUNT, &format!("1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c{:02x}", i));
        let r = data(d.prepare(&oid("d"), json!({"create_enrollment_draft": {"platform": p, "timestamp": (1u64 << 53) - 1}})));
        assert!(r["snapshot"].is_string());
    }
}

/// Public-only golden vectors captured from one real FFI run (no phrase,
/// no private key). Guards the exact wire shapes the TS verifier consumes.
#[test]
fn golden_public_fixture_verifies() {
    let f: Value = serde_json::from_str(include_str!("fixtures/enrollment-public-v1.json")).unwrap();
    let body = b64(&f["listBody"]);
    let list: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(list["user"], f["accountId"]);
    assert_eq!(list["devices"][0]["id"], f["deviceId"]);
    let aik = VerifyingKey::from_bytes(&b64(&list["aik"]).try_into().unwrap()).unwrap();
    let sig_bytes = b64(&f["listSignature"]);
    let mut signed = b"kachd/devlist/v1\0".to_vec();
    signed.extend_from_slice(&body);
    aik.verify_strict(&signed, &Signature::from_slice(&sig_bytes).unwrap()).unwrap();
    let mut head = body.clone();
    head.extend_from_slice(&sig_bytes);
    assert_eq!(URL_SAFE_NO_PAD.encode(Sha256::digest(&head)), f["headSha256"].as_str().unwrap());
    let wrap = &f["wrap"];
    assert_eq!((b64(&wrap["kdfSalt"]).len(), b64(&wrap["nonce"]).len(), b64(&wrap["wrapped"]).len()), (32, 12, 48));
    let auth = b64(&list["devices"][0]["auth"]);
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&auth).unwrap();
    let mut msg = b"kachd/ds-auth/v1".to_vec();
    msg.extend_from_slice(&b64(&f["proof"]["nonce"]));
    msg.extend_from_slice(&uuid_raw(f["deviceId"].as_str().unwrap()));
    let sig = p256::ecdsa::Signature::from_slice(&b64(&f["proof"]["signature"])).unwrap();
    key.verify(&msg, &sig).unwrap();
}

/// Regenerates the public fixture: `cargo test --test enrollment -- --ignored --nocapture`.
/// Prints public values only.
#[test]
#[ignore]
fn print_public_fixture() {
    let _g = serial();
    let mut h = Host::new(ACCOUNT, DEVICE);
    let draft = h.run(&oid("draft"), draft_cmd());
    let bundle = h.run(&oid("confirm"), confirm_cmd(&answers(&draft)));
    drop(draft);
    let nonce: [u8; 32] = std::array::from_fn(|i| i as u8);
    let proof = h.run(&oid("proof"), challenge_cmd(&nonce));
    let mut head = b64(&bundle["listBody"]);
    head.extend_from_slice(&b64(&bundle["listSignature"]));
    let f = json!({
        "accountId": ACCOUNT, "deviceId": DEVICE,
        "listBody": bundle["listBody"], "listSignature": bundle["listSignature"], "wrap": bundle["wrap"],
        "headSha256": URL_SAFE_NO_PAD.encode(Sha256::digest(&head)),
        "proof": {"nonce": URL_SAFE_NO_PAD.encode(nonce), "signature": proof["signature"]},
    });
    println!("{}", serde_json::to_string_pretty(&f).unwrap());
}


// The synthetic host independently unwraps its phrase backup so it can sign
// later lists. The product never exposes this seed through the C ABI.
fn own_fixture() -> (Host, Value, SigningKey) {
    enrollment_fixture(ACCOUNT, DEVICE)
}
fn enrollment_fixture(account:&str, device:&str) -> (Host, Value, SigningKey) {
    let mut h = Host::new(account, device);
    let draft = h.run(&oid("own-draft"), draft_cmd());
    let (entropy, entropy_len) = bip39::Mnemonic::parse_in_normalized(bip39::Language::English,
        draft["phrase"].as_str().unwrap()).unwrap().to_entropy_array();
    let bundle = h.run(&oid("own-confirm"), confirm_cmd(&answers(&draft)));
    let list: Value = serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();
    let wrap = &bundle["wrap"];
    let mut info = b"kachd/v1/aik-wrap/phrase".to_vec(); info.extend_from_slice(&uuid_raw(account));
    let mut kek = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&b64(&wrap["kdfSalt"])), &entropy[..entropy_len]).expand(&info, &mut kek).unwrap();
    let mut aad = b"kachd/v1/aik-wrap".to_vec(); aad.extend_from_slice(&uuid_raw(account));
    aad.extend_from_slice(&1u32.to_be_bytes()); aad.extend_from_slice(&b64(&list["aik"]));
    let seed = Aes256Gcm::new((&kek).into()).decrypt(Nonce::from_slice(&b64(&wrap["nonce"])),
        Payload { msg: &b64(&wrap["wrapped"]), aad: &aad }).expect("synthetic backup failed");
    let seed: [u8;32] = seed.try_into().ok().expect("synthetic seed length");
    (h, bundle, SigningKey::from_bytes(&seed))
}
fn signed_own(list: &Value, key: &SigningKey) -> Value {
    let raw = serde_json::to_vec(list).unwrap();
    let mut bytes = b"kachd/devlist/v1\0".to_vec(); bytes.extend_from_slice(&raw);
    json!({"listBody":URL_SAFE_NO_PAD.encode(raw),"listSignature":URL_SAFE_NO_PAD.encode(key.sign(&bytes).to_bytes())})
}
fn list_head(signed: &Value) -> String {
    let mut h=Sha256::new();h.update(b64(&signed["listBody"]));h.update(b64(&signed["listSignature"]));
    URL_SAFE_NO_PAD.encode(h.finalize())
}
fn list_devices(signed: &Value) -> Vec<Value> {
    let body:Value=serde_json::from_slice(&b64(&signed["listBody"])).unwrap();
    body["devices"].as_array().unwrap().clone()
}
fn own_chain(list: Value) -> Value { json!({"verify_own_device_chain":{"lists":[list]}}) }
fn public_list(bundle: &Value) -> Value { json!({"listBody":bundle["listBody"],"listSignature":bundle["listSignature"]}) }

#[test]
fn own_pin_requires_confirmed_enrollment_and_exact_local_anchor_before_ds_updates() {
    let _g = serial();
    {
        let mut h=Host::new(ACCOUNT,DEVICE);
        assert_eq!(h.fails(json!({"own_identity":{}})),"command_failed");
        h.run(&oid("own-draft"),draft_cmd());
        assert_eq!(h.fails(json!({"own_identity":{}})),"command_failed");
    }
    let (mut h,bundle,_)=own_fixture();
    assert_eq!(h.fails(own_chain(public_list(&bundle))),"command_failed");
    assert_eq!(h.fails(json!({"own_identity":{"userId":ACCOUNT}})),"invalid_input");
    assert_eq!(h.fails(json!({"peer_identity":{"userId":ACCOUNT}})),"invalid_input");
    assert_eq!(h.fails(json!({"verify_own_device_chain":{"lists":[public_list(&bundle)],"allowFirstUse":true}})),"invalid_input");
    assert_eq!(h.fails(json!({"verify_device_chain":{"userId":ACCOUNT,"lists":[public_list(&bundle)],"allowFirstUse":true}})),"invalid_input");
    h.reopen(); // confirmed state before any own row existed, including a cold process boundary
    let pin=h.run(&oid("own-pin"),json!({"own_identity":{}}));
    let initial:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();
    assert_eq!(pin["kind"],"own_identity");assert_eq!(pin["status"],"pinned_enrollment");
    assert_eq!(pin["head"],list_head(&bundle));assert_eq!(pin["aik"],initial["aik"]);
    assert_eq!(pin["devices"],initial["devices"]);assert_eq!(pin["userId"],ACCOUNT);
    h.reopen();let current=h.run(&oid("own-current"),json!({"own_identity":{}}));
    assert_eq!(current["status"],"pinned");assert_eq!(current["head"],pin["head"]);
}

#[test]
fn own_chain_enforces_links_rollback_and_sticky_forks_across_reopen_and_replay() {
    let _g=serial();let (mut h,bundle,key)=own_fixture();
    let pin_op=oid("own-pin");let pin=h.run(&pin_op,json!({"own_identity":{}}));
    let mut second:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();
    second["seq"]=json!(2);second["prev"]=json!(list_head(&bundle));second["ts"]=json!(TS+1);
    let second_signed=signed_own(&second,&key);
    let mut third=second.clone();third["seq"]=json!(3);third["prev"]=json!(list_head(&second_signed));
    let gap=h.run(&oid("own-gap"),own_chain(signed_own(&third,&key)));
    assert_eq!(gap["status"],"history_required");assert_eq!(gap["head"],pin["head"]);assert_eq!(gap["devices"],json!([]));
    let updated=h.run(&oid("own-next"),own_chain(second_signed.clone()));
    assert_eq!(updated["status"],"updated");assert_eq!(updated["head"],list_head(&second_signed));
    let rollback=h.run(&oid("own-old"),own_chain(public_list(&bundle)));
    assert_eq!(rollback["status"],"rollback_rejected");assert_eq!(rollback["head"],updated["head"]);
    h.reopen();let current=h.run(&oid("own-current"),json!({"own_identity":{}}));assert_eq!(current["head"],updated["head"]);
    second["ts"]=json!(TS+2);let fork=signed_own(&second,&key);
    let conflict=h.run(&oid("own-fork"),own_chain(fork.clone()));assert_eq!(conflict["status"],"equivocation");
    h.reopen();let replay=data(h.prepare(&pin_op,json!({"own_identity":{}})));assert_eq!(replay["replayed"],true);
    let blocked=h.run(&oid("own-blocked"),json!({"own_identity":{}}));
    assert_eq!(blocked["status"],"blocked");assert_eq!(blocked["listVerified"],false);assert_eq!(blocked["devices"],json!([]));
    assert_eq!(blocked["evidence"]["trusted"],second_signed);assert_eq!(blocked["evidence"]["conflicting"],fork);
}

#[test]
fn own_ds_foreign_aik_is_refused_without_permanent_lockout_or_replacement() {
    let _g=serial();let (mut h,bundle,own_key)=own_fixture();
    let pin=h.run(&oid("own-pin"),json!({"own_identity":{}}));
    let key=SigningKey::from_bytes(&[0x69;32]);
    let mut replacement:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();
    replacement["aik"]=json!(URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()));
    for generation in [1,2] {
        replacement["gen"]=json!(generation);replacement["seq"]=json!(1);
        let response=h.run(&oid("own-new-aik"),own_chain(signed_own(&replacement,&key)));
        assert_eq!(response["status"],"foreign_identity");assert_eq!(response["head"],pin["head"]);assert_eq!(response["aik"],pin["aik"]);
        assert_eq!(response["listVerified"],false);assert_eq!(response["devices"],json!([]));assert_eq!(response["evidence"],Value::Null);
    }
    let mut valid:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();
    valid["seq"]=json!(2);valid["prev"]=json!(list_head(&bundle));
    let prefix=signed_own(&valid,&own_key);
    let response=h.run(&oid("own-atomic"),json!({"verify_own_device_chain":{"lists":[prefix,signed_own(&replacement,&key)]}}));
    assert_eq!(response["status"],"foreign_identity");assert_eq!(response["head"],pin["head"]);
    h.reopen();assert_eq!(h.run(&oid("own-current"),json!({"own_identity":{}}))["status"],"pinned");
}

#[test]
fn aborted_own_anchor_is_not_persisted_or_released_and_digests_bind_own_commands() {
    let _g=serial();let (mut h,bundle,_)=own_fixture();
    let before=h.pending();let op=oid("own-abort");let prepared=data(h.prepare(&op,json!({"own_identity":{}})));
    assert!(prepared.get("result").is_none());
    data(call(&h.req("abort",json!({"transactionId":prepared["transactionId"]}))));
    assert!(h.pending()==before);
    assert_eq!(h.fails(own_chain(public_list(&bundle))),"command_failed");
    let pin_op=oid("own-pin");h.run(&pin_op,json!({"own_identity":{}}));
    assert_eq!(err_code(&h.prepare(&pin_op,own_chain(public_list(&bundle)))),"operation_conflict");
    let chain_op=oid("own-chain");h.run(&chain_op,own_chain(public_list(&bundle)));
    let mut altered=public_list(&bundle);altered["listSignature"]=json!(URL_SAFE_NO_PAD.encode([0u8;64]));
    assert_eq!(err_code(&h.prepare(&chain_op,own_chain(altered))),"operation_conflict");
}

#[test]
fn previous_binary_confirmed_snapshot_anchors_exact_original_head_without_migration() {
    let _g=serial();let f:Value=serde_json::from_str(include_str!("fixtures/confirmed-pre-own-v1.json")).unwrap();
    assert_eq!(f["syntheticOnly"],true);assert!(f["producerCapabilities"].get("ownDeviceListsVersion").is_none());
    let mut h=Host { account:f["accountId"].as_str().unwrap().into(),device:f["deviceId"].as_str().unwrap().into(),
        key:b64(&f["syntheticStorageKey"]).try_into().unwrap(),stored:Some(Store::v1(f["snapshot"].as_str().unwrap())),handle:None };
    h.open();let pin=h.run(&oid("old-own-pin"),json!({"own_identity":{}}));
    let list:Value=serde_json::from_slice(&b64(&f["initial"]["listBody"])).unwrap();
    assert_eq!(pin["status"],"pinned_enrollment");assert_eq!(pin["head"],f["head"]);assert_eq!(pin["aik"],list["aik"]);
    assert_eq!(pin["devices"],list["devices"]);
    h.reopen();assert_eq!(h.run(&oid("old-own-current"),json!({"own_identity":{}}))["head"],f["head"]);
    assert_eq!(h.run(&oid("old-own-chain"),own_chain(f["initial"].clone()))["status"],"unchanged");
}

#[test]
fn own_chain_conflict_is_atomic_on_abort_and_sticky_only_after_confirm() {
    let _g=serial();let (mut h,bundle,key)=own_fixture();h.run(&oid("own-pin"),json!({"own_identity":{}}));
    let mut second:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();second["seq"]=json!(2);
    // A validly AIK-signed next list with an incorrect previous head.
    let conflict=own_chain(signed_own(&second,&key));let before=h.pending();
    let prepared=data(h.prepare(&oid("own-conflict-abort"),conflict.clone()));
    assert!(prepared.get("result").is_none());
    data(call(&h.req("abort",json!({"transactionId":prepared["transactionId"]}))));assert!(h.pending()==before);
    assert_eq!(h.run(&oid("own-current"),json!({"own_identity":{}}))["status"],"pinned");
    assert_eq!(h.run(&oid("own-conflict"),conflict)["status"],"chain_conflict");
    h.reopen();assert_eq!(h.run(&oid("own-blocked"),json!({"own_identity":{}}))["status"],"blocked");
}

#[test]
fn own_membership_requires_exact_local_id_mls_and_auth_tuple() {
    let _g=serial();
    for changed in ["id","mls","auth"] {
        let (mut h,bundle,key)=own_fixture();
        assert_eq!(h.run(&oid("own-pin"),json!({"own_identity":{}}))["selfListed"],true);
        let mut next:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();
        next["seq"]=json!(2);next["prev"]=json!(list_head(&bundle));
        next["devices"][0][changed]=match changed {
            "id"=>json!("b53bc122-ab90-4f56-b80f-a70b3f41dd14"),
            "mls"=>json!(URL_SAFE_NO_PAD.encode(SigningKey::from_bytes(&[8;32]).verifying_key().to_bytes())),
            "auth"=>json!(URL_SAFE_NO_PAD.encode(p256::ecdsa::SigningKey::from_slice(&[8;32]).unwrap().verifying_key().to_encoded_point(false).as_bytes())),
            _=>unreachable!(),
        };
        let result=h.run(&oid("own-membership-change"),own_chain(signed_own(&next,&key)));
        assert_eq!(result["listVerified"],true);assert_eq!(result["selfListed"],false);
        h.reopen();let current=h.run(&oid("own-current"),json!({"own_identity":{}}));
        assert_eq!(current["status"],"pinned");assert_eq!(current["selfListed"],false);
    }
}

#[test]
fn own_removal_then_readd_in_one_batch_is_permanent_only_after_confirm() {
    let _g=serial();let (mut h,bundle,key)=own_fixture();
    let initial=h.run(&oid("own-pin"),json!({"own_identity":{}}));
    assert_eq!(initial["selfRetired"],false);
    let mut body:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();
    let local=body["devices"][0].clone();
    body["seq"]=json!(2);body["prev"]=json!(list_head(&bundle));
    body["devices"][0]["id"]=json!("b53bc122-ab90-4f56-b80f-a70b3f41dd14");
    let removed=signed_own(&body,&key);
    body["seq"]=json!(3);body["prev"]=json!(list_head(&removed));body["devices"][0]=local;
    let command=json!({"verify_own_device_chain":{"lists":[removed,signed_own(&body,&key)]}});
    let prepared=data(h.prepare(&oid("own-retire-abort"),command.clone()));
    data(call(&h.req("abort",json!({"transactionId":prepared["transactionId"]}))));
    assert_eq!(h.run(&oid("own-after-abort"),json!({"own_identity":{}}))["selfRetired"],false);
    let op=oid("own-retire");let result=h.run(&op,command.clone());
    assert_eq!(result["selfListed"],true);assert_eq!(result["selfRetired"],true);
    h.reopen();
    let replay=data(h.prepare(&op,command));
    assert_eq!(replay["replayed"],true);
    let current=h.run(&oid("own-current"),json!({"own_identity":{}}));
    assert_eq!(current["selfListed"],true);assert_eq!(current["selfRetired"],true);
}

// Synthetic public wire corpus + an encrypted test-only starting state.
// Regenerate explicitly; never load live app keys or accounts.
#[test]
#[ignore]
fn print_sync_fixture() {
    let _g=serial();let (h,bundle,key)=own_fixture();
    let mut body:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();
    let mut lists=vec![public_list(&bundle)];
    for sequence in 2..=70u64 {
        body["seq"]=json!(sequence);body["ts"]=json!(TS+sequence);
        body["prev"]=json!(list_head(lists.last().unwrap()));
        lists.push(signed_own(&body,&key));
    }
    let mut fork:Value=serde_json::from_slice(&b64(&lists[34]["listBody"])).unwrap();
    fork["ts"]=json!(TS+1000);
    let mut removed:Value=serde_json::from_slice(&b64(&lists[35]["listBody"])).unwrap();
    removed["devices"][0]["id"]=json!("b53bc122-ab90-4f56-b80f-a70b3f41dd14");
    let removed_signed=signed_own(&removed,&key);
    let mut readded:Value=serde_json::from_slice(&b64(&lists[36]["listBody"])).unwrap();
    readded["prev"]=json!(list_head(&removed_signed));
    let mut foreign=body.clone();let foreign_key=SigningKey::from_bytes(&[9;32]);
    foreign["aik"]=json!(URL_SAFE_NO_PAD.encode(foreign_key.verifying_key().to_bytes()));
    let fixture=json!({"syntheticOnly":true,"accountId":ACCOUNT,"deviceId":DEVICE,
        "syntheticStorageKey":URL_SAFE_NO_PAD.encode(h.key),"snapshot":h.v1(),
        "revision":h.pending()["revision"],"lists":lists,"fork35":signed_own(&fork,&key),
        "removed36":removed_signed,"readded37":signed_own(&readded,&key),"foreign70":signed_own(&foreign,&foreign_key)});
    println!("{}",serde_json::to_string(&fixture).unwrap());
}

const B_ID:&str="a34873d6-7a96-40ac-a5c8-f5063ff49689";
const C_ID:&str="8344117c-5163-494e-a612-d2be9d895e42";
const D_ID:&str="897a2100-5c42-4777-bcb1-66c48bc50746";
fn sibling(id:&str,seed:u8)->(Value,SigningKey) {
    let key=SigningKey::from_bytes(&[seed;32]);
    let auth=p256::ecdsa::SigningKey::from_slice(&[seed;32]).unwrap();
    (json!({"id":id,"mls":URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
        "auth":URL_SAFE_NO_PAD.encode(auth.verifying_key().to_encoded_point(false).as_bytes()),
        "platform":"android","approve":false,"added":TS}),key)
}
fn historical_fixture()->(Host,Vec<Value>,SigningKey,Value,SigningKey,Value,SigningKey) {
    let (mut h,bundle,aik)=own_fixture();
    h.run(&oid("history-own-pin"),json!({"own_identity":{}}));
    let mut body:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();
    let a=body["devices"][0].clone();let (b,bkey)=sibling(B_ID,17);let(c,ckey)=sibling(C_ID,19);let(d,_)=sibling(D_ID,23);
    let mut lists=vec![public_list(&bundle)];
    for devices in [json!([a,b,c]),json!([a,c]),json!([a,c,d]),json!([a,b,c,d])] {
        body["seq"]=json!(lists.len()+1);body["prev"]=json!(list_head(lists.last().unwrap()));body["devices"]=devices;
        lists.push(signed_own(&body,&aik));
    }
    let result=h.run(&oid("history-own-chain"),json!({"verify_own_device_chain":{"lists":lists[1..]}}));
    assert_eq!(result["sequence"],5);
    (h,lists,aik,b,bkey,c,ckey)
}
fn history(lists:&[Value])->Value {json!({"verify_device_history":{"userId":ACCOUNT,"lists":lists}})}
fn history_state()->Value {json!({"authority_history":{"userId":ACCOUNT}})}

#[test]
fn history_is_anchored_complete_and_backward_pageable() {
    let _g=serial();let(mut h,lists,_,_,_,_,_)=historical_fixture();
    let initial=h.run(&oid("history-state"),history_state());
    assert_eq!(initial["status"],"history_required");assert_eq!(initial["cachedLists"],1);
    let disconnected=h.run(&oid("history-disconnected"),history(&lists[..2]));
    assert_eq!(disconnected["status"],"history_required");assert_eq!(disconnected["cachedLists"],1);
    let partial=h.run(&oid("history-tail"),history(&lists[2..]));
    assert_eq!(partial["missingBefore"],3);assert_eq!(partial["cachedLists"],3);
    h.reopen();
    let complete=h.run(&oid("history-prefix"),history(&lists[..2]));
    assert_eq!(complete["status"],"ready");assert_eq!(complete["cachedLists"],5);
}

#[test]
fn historical_signed_fork_preserves_both_artifacts_and_blocks_after_reopen() {
    let _g=serial();let(mut h,lists,aik,_,_,_,_)=historical_fixture();h.run(&oid("history-all"),history(&lists));
    let mut fork:Value=serde_json::from_slice(&b64(&lists[1]["listBody"])).unwrap();fork["ts"]=json!(TS+1);
    let signed=signed_own(&fork,&aik);let command=history(&[signed.clone()]);
    let before=h.pending();let staged=data(h.prepare(&oid("fork-abort"),command.clone()));
    data(call(&h.req("abort",json!({"transactionId":staged["transactionId"]}))));assert!(h.pending()==before);
    assert_eq!(h.run(&oid("history-fork"),command)["status"],"blocked");
    h.reopen();let state=h.run(&oid("blocked-own"),json!({"own_identity":{}}));assert_eq!(state["status"],"blocked");
    assert_eq!(state["evidence"]["trusted"],lists[1]);assert_eq!(state["evidence"]["conflicting"],signed);
    assert_eq!(h.run(&oid("blocked-history"),history_state())["status"],"blocked");
}


#[test]
fn historical_proofs_cannot_create_own_or_peer_first_use() {
    let _g=serial();let(mut h,bundle,_)=own_fixture();
    let response=h.run(&oid("no-own-pin"),history(&[public_list(&bundle)]));assert_eq!(response["status"],"unknown");
    let response=h.run(&oid("no-peer-pin"),json!({"verify_device_history":{"userId":B_ID,"lists":[public_list(&bundle)]}}));assert_eq!(response["status"],"unknown");
    assert_eq!(h.run(&oid("still-no-peer"),json!({"peer_identity":{"userId":B_ID}}))["status"],"unknown");
    assert_eq!(h.run(&oid("real-own-anchor"),json!({"own_identity":{}}))["status"],"pinned_enrollment");
}

#[test]
fn invalid_historical_batches_never_cache_a_prefix_or_poison_a_pin() {
    let _g=serial();let(mut h,lists,aik,_,_,_,_)=historical_fixture();
    h.run(&oid("history-seed"),history_state());
    assert_eq!(h.fails(history(&vec![lists[0].clone();33])),"invalid_input");
    let mut bad=lists.clone();bad[0]["listSignature"]=json!(URL_SAFE_NO_PAD.encode([0u8;64]));
    assert_eq!(h.fails(history(&bad)),"command_failed");
    assert_eq!(h.run(&oid("cache-count"),history_state())["cachedLists"],1);
    let mut crossed:Value=serde_json::from_slice(&b64(&lists[3]["listBody"])).unwrap();crossed["user"]=json!(B_ID);
    assert_eq!(h.fails(history(&[signed_own(&crossed,&aik),lists[4].clone()])),"invalid_input");
    assert_eq!(h.fails(history(&[lists[1].clone(),lists[3].clone(),lists[4].clone()])),"command_failed");
    for generation in [2,3] {
        let mut wrong:Value=serde_json::from_slice(&b64(&lists[3]["listBody"])).unwrap();wrong["gen"]=json!(generation);
        assert_eq!(h.fails(history(&[signed_own(&wrong,&aik),lists[4].clone()])),"command_failed");
    }
    assert_eq!(h.run(&oid("still-pinned"),json!({"own_identity":{}}))["status"],"pinned");
}

#[test]
fn seventy_list_backward_proof_pages_complete_without_replacing_the_pin() {
    let _g=serial();let(mut h,bundle,aik)=own_fixture();h.run(&oid("own-pin"),json!({"own_identity":{}}));
    let mut body:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();let mut lists=vec![public_list(&bundle)];
    for sequence in 2..=70 {body["seq"]=json!(sequence);body["prev"]=json!(list_head(lists.last().unwrap()));lists.push(signed_own(&body,&aik));}
    for page in lists[1..].chunks(32) {h.run(&oid("advance-page"),json!({"verify_own_device_chain":{"lists":page}}));}
    assert_eq!(h.run(&oid("history-initial"),history_state())["missingBefore"],70);
    assert_eq!(h.run(&oid("history-39"),history(&lists[38..]))["missingBefore"],39);
    h.reopen();assert_eq!(h.run(&oid("history-7"),history(&lists[6..38]))["missingBefore"],7);
    let result=h.run(&oid("history-1"),history(&lists[..6]));assert_eq!(result["status"],"ready");assert_eq!(result["cachedLists"],70);
    assert_eq!(result["head"],list_head(lists.last().unwrap()));
    let old=oid("read-history");h.run(&old,history_state());h.reopen();assert_eq!(data(h.prepare(&old,history_state()))["replayed"],true);
    assert_eq!(h.run(&oid("fresh-history"),history_state())["status"],"ready");
}

#[test]
fn ordinary_chain_updates_also_detect_cached_historical_equivocation() {
    let _g=serial();let(mut h,lists,aik,_,_,_,_)=historical_fixture();h.run(&oid("history-all"),history(&lists));
    let mut fork:Value=serde_json::from_slice(&b64(&lists[1]["listBody"])).unwrap();fork["ts"]=json!(TS+7);
    let signed=signed_own(&fork,&aik);
    let result=h.run(&oid("normal-old-fork"),own_chain(signed.clone()));assert_eq!(result["status"],"equivocation");
    assert_eq!(result["evidence"]["trusted"],lists[1]);assert_eq!(result["evidence"]["conflicting"],signed);
    h.reopen();assert_eq!(h.run(&oid("normal-old-fork-sticky"),history_state())["status"],"blocked");
}

#[test]
fn peer_history_and_historical_fork_are_scoped_away_from_own_trust() {
    let _g=serial();let(mut h,bundle,aik)=own_fixture();
    let mut body:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();body["user"]=json!(B_ID);
    let signed=signed_own(&body,&aik);
    h.run(&oid("peer-first"),json!({"verify_device_chain":{"userId":B_ID,"lists":[signed.clone()],"allowFirstUse":true}}));
    let result=h.run(&oid("peer-history"),json!({"authority_history":{"userId":B_ID}}));assert_eq!(result["status"],"ready");assert_eq!(result["cachedLists"],1);
    body["ts"]=json!(TS+5);let fork=signed_own(&body,&aik);
    assert_eq!(h.run(&oid("peer-history-fork"),json!({"verify_device_history":{"userId":B_ID,"lists":[fork.clone()]}}))["status"],"blocked");
    h.reopen();let result=h.run(&oid("peer-history-blocked"),json!({"peer_identity":{"userId":B_ID}}));
    assert_eq!(result["evidence"]["trusted"],signed);assert_eq!(result["evidence"]["conflicting"],fork);
    assert_eq!(h.run(&oid("own-unaffected"),json!({"own_identity":{}}))["status"],"pinned_enrollment");
    assert_eq!(h.run(&oid("own-auth-peer-fork-unaffected"),challenge_cmd(&[0x56;32]))["kind"],"device_proof");
}

#[test]
fn backward_history_recovers_discarded_own_exclusion_atomically_without_reset() {
    let _g=serial();let f:Value=serde_json::from_str(include_str!("fixtures/pre-history-own-v1.json")).unwrap();
    assert_eq!(f["syntheticOnly"],true);assert_eq!(f["producerKind"],"synthetic-old-row-serialization-not-old-binary");
    let mut h=Host{account:f["accountId"].as_str().unwrap().into(),device:f["deviceId"].as_str().unwrap().into(),
        key:b64(&f["syntheticStorageKey"]).try_into().unwrap(),stored:Some(Store::v1(f["snapshot"].as_str().unwrap())),handle:None};h.open();
    let initial=h.run(&oid("old-current"),json!({"own_identity":{}}));
    assert_eq!(initial["selfListed"],true);assert_eq!(initial["selfRetired"],false);assert_eq!(initial["head"],f["head"]);
    let lists=f["history"].as_array().unwrap();let tail=&lists[5..];
    let command=history(tail);let before=h.pending();let p=data(h.prepare(&oid("history-abort"),command.clone()));
    assert!(p.get("result").is_none());data(call(&h.req("abort",json!({"transactionId":p["transactionId"]}))));assert!(h.pending()==before);
    assert_eq!(h.run(&oid("after-abort"),json!({"own_identity":{}}))["selfRetired"],false);
    let mut bad=tail.to_vec();bad[0]["listSignature"]=json!(URL_SAFE_NO_PAD.encode([0u8;64]));assert_eq!(h.fails(history(&bad)),"command_failed");
    assert_eq!(h.run(&oid("after-bad"),json!({"own_identity":{}}))["selfRetired"],false);
    assert_eq!(h.run(&oid("recover-retirement"),command)["status"],"history_required");
    h.reopen();let current=h.run(&oid("recovered-current"),json!({"own_identity":{}}));
    assert_eq!(current["selfListed"],true);assert_eq!(current["selfRetired"],true);assert_eq!(current["head"],f["head"]);
    assert_eq!(h.run(&oid("readd-still-retired"),own_chain(lists[36].clone()))["selfRetired"],true);
}

#[test]
fn previously_exhausting_full_history_now_completes_without_eviction_or_reset() {
    let _g=serial();let(mut h,bundle,aik)=own_fixture();h.run(&oid("capacity-own-pin"),json!({"own_identity":{}}));
    let mut body:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();
    let mut devices=vec![body["devices"][0].clone()];
    for i in 0..31u8 {let id=format!("10000000-0000-4000-8000-{:012x}",i);devices.push(sibling(&id,70+i).0);}
    body["devices"]=json!(devices);let mut lists=vec![public_list(&bundle)];
    for sequence in 2..=300 {body["seq"]=json!(sequence);body["prev"]=json!(list_head(lists.last().unwrap()));lists.push(signed_own(&body,&aik));}
    for page in lists[1..].chunks(32) {h.run(&oid("capacity-forward"),json!({"verify_own_device_chain":{"lists":page}}));}
    h.run(&oid("capacity-history-seed"),history_state());
    let mut end:usize=299;let mut refused=false;
    while end>0 {
        let start=end.saturating_sub(32);let op=oid("capacity-history");let before=h.pending();
        let prepared=h.prepare(&op,history(&lists[start..end]));
        if prepared["ok"]==false {
            assert_eq!(err_code(&prepared),"state_too_large");assert!(h.pending()==before);refused=true;break;
        }
        let p=data(prepared);h.persist(&p);
        data(call(&h.req("confirm",json!({"transactionId":p["transactionId"],"snapshotSha256":p["snapshotSha256"]}))));
        end=start;
    }
    assert!(!refused,"the previous byte-exhaustion profile must now complete");
    h.reopen();let current=h.run(&oid("capacity-own-current"),json!({"own_identity":{}}));
    assert_eq!(current["sequence"],300);assert_eq!(current["head"],list_head(lists.last().unwrap()));assert_eq!(current["selfRetired"],false);
    let remaining=h.run(&oid("capacity-history-current"),history_state());assert_eq!(remaining["status"],"ready");
    assert_eq!(remaining["cachedLists"],300);
}

#[test]
fn actual_pre_archive_binary_snapshot_migrates_losslessly_then_retains_fork_evidence() {
    let _g=serial();let f:Value=serde_json::from_str(include_str!("fixtures/pre-archive-v1.json")).unwrap();
    assert_eq!(f["syntheticOnly"],true);assert_eq!(f["producerKind"],"actual-pre-archive-bundled-native-binary");assert!(f["producerCapabilities"].get("historyArchiveVersion").is_none());
    let mut h=Host{account:f["accountId"].as_str().unwrap().into(),device:f["deviceId"].as_str().unwrap().into(),key:b64(&f["syntheticStorageKey"]).try_into().unwrap(),stored:Some(Store::v1(f["snapshot"].as_str().unwrap())),handle:None};h.open();
    let before=h.pending();let prepared=data(h.prepare(&oid("archive-migration-abort"),history_state()));
    data(call(&h.req("abort",json!({"transactionId":prepared["transactionId"]}))));assert!(h.pending()==before);
    let migrated=h.run(&oid("archive-migrate"),history_state());assert_eq!(migrated["status"],"ready");assert_eq!(migrated["cachedLists"],70);assert_eq!(migrated["head"],f["head"]);
    h.reopen();let current=h.run(&oid("archive-current"),history_state());assert_eq!(current["cachedLists"],70);
    let corpus:Value=serde_json::from_str(include_str!("fixtures/own-sync-v1.json")).unwrap();
    let fork=corpus["fork35"].clone();let blocked=h.run(&oid("archive-old-fork"),own_chain(fork.clone()));
    assert_eq!(blocked["status"],"equivocation");assert_eq!(blocked["evidence"]["trusted"],corpus["lists"][34]);assert_eq!(blocked["evidence"]["conflicting"],fork);
}

#[test]
fn archive_supports_4096_signed_revisions_with_32_devices_and_changing_keys() {
    let _g=serial();let(mut h,bundle,aik)=own_fixture();
    fn run_ack(h:&mut Host,command:Value)->Value {
        let id=oid("scale");let label=command.as_object().unwrap().keys().next().unwrap().clone();
        let prepared=h.prepare(&id,command);
        assert_eq!(prepared["ok"],true,"phase={} previousSealedBytes={} error={}",label,h.stored.as_ref().map(|s|s.sealed_len()).unwrap_or(0),prepared["error"]);
        let p=data(prepared);h.persist(&p);
        let result=data(call(&h.req("confirm",json!({"transactionId":p["transactionId"],"snapshotSha256":p["snapshotSha256"]}))))["result"].clone();
        h.run(&oid("scale-ack"),json!({"acknowledge_result":{"targetOperationId":id}}));result
    }
    run_ack(&mut h,json!({"own_identity":{}}));
    let mut body:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();let mut devices=vec![body["devices"][0].clone()];
    fn changing_device(i:u32)->Value {
        let mut scalar=[0u8;32];scalar[28..].copy_from_slice(&(i+1).to_be_bytes());
        let mls=SigningKey::from_bytes(&Sha256::digest(i.to_be_bytes()).into());let auth=p256::ecdsa::SigningKey::from_slice(&scalar).unwrap();
        json!({"id":format!("10000000-0000-4000-8000-{:012x}",i),"mls":URL_SAFE_NO_PAD.encode(mls.verifying_key().to_bytes()),"auth":URL_SAFE_NO_PAD.encode(auth.verifying_key().to_encoded_point(false).as_bytes()),"platform":"android","approve":false,"added":TS})
    }
    for i in 0..31 {devices.push(changing_device(i));}
    let mut lists=vec![public_list(&bundle)];
    for sequence in 2..=4096u32 {
        devices[1+(sequence as usize%31)]=changing_device(100+sequence);
        body["devices"]=json!(devices);body["seq"]=json!(sequence);body["prev"]=json!(list_head(lists.last().unwrap()));lists.push(signed_own(&body,&aik));
    }
    for page in lists[1..4095].chunks(32){run_ack(&mut h,json!({"verify_own_device_chain":{"lists":page}}));}
    let mut end:usize=4095;
    while end>0 {let start=end.saturating_sub(32);run_ack(&mut h,history(&lists[start..end]));end=start;}
    assert_eq!(run_ack(&mut h,history_state())["status"],"ready");
    let ordered_base=h.stored.clone(); // isolated synthetic persisted4095 fixture
    run_ack(&mut h,own_chain(lists[4095].clone()));run_ack(&mut h,history(&lists[4095..]));
    let result=run_ack(&mut h,history_state());assert_eq!(result["status"],"ready");assert_eq!(result["cachedLists"],4096);
    let sealed_bytes=h.sealed_len();assert!(sealed_bytes<4*1024*1024,"measured supported profile must fit comfortably below global8MiB");
    h.reopen();assert_eq!(run_ack(&mut h,history_state())["status"],"ready");
    let mut fork:Value=serde_json::from_slice(&b64(&lists[31]["listBody"])).unwrap();fork["ts"]=json!(TS+1);
    let signed=signed_own(&fork,&aik);let conflict=run_ack(&mut h,own_chain(signed.clone()));assert_eq!(conflict["status"],"equivocation");assert_eq!(conflict["evidence"]["trusted"],lists[31]);assert_eq!(conflict["evidence"]["conflicting"],signed);
    println!("archive-scale: revisions=4096 devices=32 sealedBytes={sealed_bytes}");
    // Reopen the saved synthetic4095 state to qualify the actual aggregate
    // native snapshot after replacing, rather than duplicating, its archive.
    h.close();h.stored=ordered_base;h.open();
    body["seq"]=json!(4096);body["prev"]=json!(list_head(&lists[4094]));
    let last=signed_ordered(&body,&aik);
    let ordered_result=run_ack(&mut h,ordered(ACCOUNT,&json!({"list":last,"admissions":[]})));
    assert_eq!(ordered_result["status"],"ordered");assert_eq!(ordered_result["sequence"],4096);
    let mixed_bytes=h.sealed_len();assert!(mixed_bytes<4*1024*1024);
    assert_eq!(h.snapshot_plaintext().windows(b"kachd-native/v1/authority-history/".len()).filter(|w|*w==b"kachd-native/v1/authority-history/").count(),1);
    h.reopen();assert_eq!(run_ack(&mut h,ordered_read(ACCOUNT))["head"],ordered_result["head"]);
    body["seq"]=json!(4097);body["prev"]=json!(list_head(&last));
    assert_eq!(h.fails(ordered(ACCOUNT,&json!({"list":signed_ordered(&body,&aik),"admissions":[]}))),"state_too_large");
    let blocked=run_ack(&mut h,ordered(ACCOUNT,&json!({"list":signed,"admissions":[]})));
    assert_eq!(blocked["status"],"blocked");assert_eq!(blocked["evidence"]["trusted"],lists[31]);
    h.reopen();assert_eq!(run_ack(&mut h,ordered_read(ACCOUNT))["status"],"blocked");
    println!("ordered-engine-scale: revisions=4096 devices=32 sealedBytes={mixed_bytes}");
}

#[test]
fn legacy_exclusion_survives_read_and_both_historical_fork_entry_points() {
    let _g=serial();let f:Value=serde_json::from_str(include_str!("fixtures/pre-history-own-v1.json")).unwrap();
    let corpus:Value=serde_json::from_str(include_str!("fixtures/own-sync-v1.json")).unwrap();
    for mode in ["read","history-fork","own-fork"] {
        let mut h=Host{account:f["accountId"].as_str().unwrap().into(),device:f["deviceId"].as_str().unwrap().into(),key:b64(&f["syntheticStorageKey"]).try_into().unwrap(),stored:Some(Store::v1(f["legacyArchiveSnapshot"].as_str().unwrap())),handle:None};h.open();
        let command=match mode {"read"=>json!({"own_identity":{}}),"history-fork"=>history(&[corpus["fork35"].clone()]),_=>own_chain(corpus["fork35"].clone())};
        let result=h.run(&oid("legacy-fact"),command);
        if mode!="history-fork" {assert_eq!(result["selfRetired"],true,"{mode}");}
        h.reopen();let own=h.run(&oid("legacy-fresh"),json!({"own_identity":{}}));assert_eq!(own["selfRetired"],true);
        if mode!="read" {assert_eq!(own["status"],"blocked");assert_eq!(own["evidence"]["trusted"],corpus["lists"][34]);assert_eq!(own["evidence"]["conflicting"],corpus["fork35"]);}
    }
}

/// Authentication consumes committed native exclusion facts, never the latest
/// DS membership alone. A removal/re-add in one transaction remains retired.
#[test]
fn authentication_retirement_fences_new_and_journaled_proofs_after_confirm_and_reopen() {
    let _g=serial();let(mut h,bundle,key)=own_fixture();
    let nonce=[0x57;32];let proof_op=oid("auth-before-retirement");
    let initial:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();
    let auth=b64(&initial["devices"][0]["auth"]);
    let proof=h.run(&proof_op,challenge_cmd(&nonce));verify_proof(&proof,&nonce,&auth);
    // Checking auth may use confirmed enrollment but cannot create a DS pin.
    assert_eq!(h.run(&oid("auth-no-tofu"),history_state())["status"],"unknown");
    h.run(&oid("auth-own-pin"),json!({"own_identity":{}}));
    let mut body=initial.clone();let local=body["devices"][0].clone();
    body["seq"]=json!(2);body["prev"]=json!(list_head(&bundle));
    body["devices"][0]["id"]=json!(B_ID);let removed=signed_own(&body,&key);
    body["seq"]=json!(3);body["prev"]=json!(list_head(&removed));body["devices"][0]=local;
    let command=json!({"verify_own_device_chain":{"lists":[removed,signed_own(&body,&key)]}});
    let before=h.pending();let prepared=data(h.prepare(&oid("auth-abort-removal"),command.clone()));
    assert!(prepared.get("result").is_none());assert_eq!(h.pending(),before);
    data(call(&h.req("abort",json!({"transactionId":prepared["transactionId"]}))));
    h.reopen();assert!(h.pending()["results"].as_array().unwrap().iter().any(|r|r["operationId"]==proof_op));
    verify_proof(&h.run(&oid("auth-after-abort"),challenge_cmd(&nonce)),&nonce,&auth);
    let result=h.run(&oid("auth-retirement-confirm"),command);assert_eq!(result["selfListed"],true);assert_eq!(result["selfRetired"],true);
    for _ in 0..2 {
        assert_eq!(h.fails(challenge_cmd(&[0x58;32])),"command_failed");
        let pending=h.pending();assert!(pending["results"].as_array().unwrap().iter().all(|r|r["result"]["kind"]!="device_proof"));
        assert!(pending["results"].as_array().unwrap().iter().any(|r|r["result"]["selfRetired"]==true));
        assert_eq!(err_code(&h.prepare(&proof_op,challenge_cmd(&nonce))),"command_failed");
        h.reopen();
    }
    // A suppressed receipt remains explicitly acknowledgeable; denial does not
    // destroy state or silently reset the device's enrollment.
    assert_eq!(h.run(&oid("auth-ack-old"),json!({"acknowledge_result":{"targetOperationId":proof_op}}))["removed"],true);
    assert_eq!(h.run(&oid("auth-still-retired"),json!({"own_identity":{}}))["selfRetired"],true);
}

#[test]
fn authentication_conflict_is_atomic_and_suppresses_old_proofs_without_hiding_evidence() {
    let _g=serial();let(mut h,bundle,key)=own_fixture();
    h.run(&oid("conflict-own-pin"),json!({"own_identity":{}}));
    let nonce=[0x59;32];let old=oid("auth-before-fork");h.run(&old,challenge_cmd(&nonce));
    let mut body:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();body["seq"]=json!(2);
    let command=own_chain(signed_own(&body,&key));
    let prepared=data(h.prepare(&oid("auth-fork-abort"),command.clone()));
    data(call(&h.req("abort",json!({"transactionId":prepared["transactionId"]}))));
    h.run(&oid("auth-fork-aborted-ok"),challenge_cmd(&nonce));
    assert_eq!(h.run(&oid("auth-commit-fork"),command)["status"],"chain_conflict");
    h.reopen();assert_eq!(h.fails(challenge_cmd(&nonce)),"command_failed");
    assert_eq!(err_code(&h.prepare(&old,challenge_cmd(&nonce))),"command_failed");
    let pending=h.pending();assert!(pending["results"].as_array().unwrap().iter().all(|r|r["result"]["kind"]!="device_proof"));
    let own=h.run(&oid("auth-fork-evidence"),json!({"own_identity":{}}));assert_eq!(own["status"],"blocked");assert!(own["evidence"].is_object());
}

#[test]
fn authentication_checks_legacy_history_exclusion_before_retirement_marker_migration() {
    let _g=serial();let f:Value=serde_json::from_str(include_str!("fixtures/pre-history-own-v1.json")).unwrap();
    let mut h=Host{account:f["accountId"].as_str().unwrap().into(),device:f["deviceId"].as_str().unwrap().into(),key:b64(&f["syntheticStorageKey"]).try_into().unwrap(),stored:Some(Store::v1(f["legacyArchiveSnapshot"].as_str().unwrap())),handle:None};h.open();
    let stored=h.stored.clone();assert_eq!(h.fails(challenge_cmd(&[0x5a;32])),"command_failed");assert!(h.stored==stored);
    h.reopen();assert_eq!(h.fails(challenge_cmd(&[0x5b;32])),"command_failed");
    let own=h.run(&oid("auth-legacy-migrate"),json!({"own_identity":{}}));assert_eq!(own["selfListed"],true);assert_eq!(own["selfRetired"],true);
    h.reopen();assert_eq!(h.fails(challenge_cmd(&[0x5c;32])),"command_failed");
}

fn ordered(user:&str,batch:&Value)->Value {json!({"verify_ordered_admission":{"userId":user,"batch":batch}})}
fn ordered_read(user:&str)->Value {json!({"ordered_authority":{"userId":user}})}
fn ordered_corpus()->Value {serde_json::from_str(include_str!("fixtures/ordered-admission-v2.json")).unwrap()}
fn seed_ordered_peer(h:&mut Host,row:&Value) {
    let user=row["user"].as_str().unwrap();let base=row["base"].as_array().unwrap();
    h.run(&oid("ordered-existing-pin"),json!({"verify_device_chain":{"userId":user,"lists":base,"allowFirstUse":true}}));
    assert_eq!(h.run(&oid("ordered-complete-prefix"),json!({"verify_device_history":{"userId":user,"lists":base}}))["status"],"ready");
}
fn signed_ordered(body:&Value,key:&SigningKey)->Value {
    let mut body=body.clone();body["v"]=json!(2);
    body["admissions"]=serde_json::to_value(kachd_secure::admission_commitment::initial()).unwrap();
    let raw=serde_json::to_vec(&body).unwrap();let mut bytes=b"kachd/devlist/v2\0".to_vec();bytes.extend_from_slice(&raw);
    json!({"listBody":URL_SAFE_NO_PAD.encode(raw),"listSignature":URL_SAFE_NO_PAD.encode(key.sign(&bytes).to_bytes())})
}
#[test]
fn ordered_policy_corpus_runs_against_native_pins_and_sealed_reopen() {
    let _g=serial();let corpus=ordered_corpus();
    for row in corpus["policyCases"].as_array().unwrap() {
        if row["invalidBase"]==true {continue} // host cannot supply a base head through this ABI
        let mut h=Host::new(ACCOUNT,DEVICE);let user=row["user"].as_str().unwrap();seed_ordered_peer(&mut h,row);
        for action in row["actions"].as_array().unwrap() {
            let command=ordered(user,&action["batch"]);
            if action["accept"]==true {
                let result=h.run(&oid("ordered-case"),command);assert_eq!(result["status"],"ordered","{}",row["name"]);
                if let Some(ds)=action["eligible"].as_array() {assert_eq!(result["eligibleCount"],ds.len(),"{}",row["name"]);}
                if let Some(cs)=action["cutoffs"].as_object() {assert_eq!(result["cutoffCount"],cs.len(),"{}",row["name"]);}
                h.reopen();let reopened=h.run(&oid("ordered-reopen"),ordered_read(user));assert_eq!(reopened,result);
                assert_eq!(h.fails(json!({"peer_identity":{"userId":user}})),"snapshot_rejected");
            } else if action["error"]=="Fork" {
                let result=h.run(&oid("ordered-fork"),command);assert_eq!(result["status"],"blocked");assert_eq!(result["eligibleCount"],0);
                assert_eq!(result["evidence"]["conflicting"],action["batch"]["list"]);
                h.reopen();assert_eq!(h.run(&oid("ordered-sticky"),ordered_read(user)),result);
            } else {
                let code=h.fails(command);assert!(code=="command_failed"||code=="invalid_input","{}: {}",row["name"],code);
            }
        }
    }
}
#[test]
fn ordered_transactions_abort_recover_lost_confirm_bind_batches_and_keep_fork_evidence() {
    let _g=serial();let corpus=ordered_corpus();let row=&corpus["policyCases"][20];let user=row["user"].as_str().unwrap();
    let mut h=Host::new(ACCOUNT,DEVICE);let command=ordered(user,&row["actions"][0]["batch"]);
    assert_eq!(h.fails(command.clone()),"command_failed"); // no TOFU
    // A native pin without its complete history also cannot activate.
    h.run(&oid("ordered-pin-only"),json!({"verify_device_chain":{"userId":user,"lists":row["base"],"allowFirstUse":true}}));
    assert_eq!(h.fails(command.clone()),"command_failed");
    h.run(&oid("ordered-history"),json!({"verify_device_history":{"userId":user,"lists":row["base"]}}));
    let before=h.pending();let prepared=data(h.prepare(&oid("ordered-abort"),command.clone()));assert!(prepared.get("result").is_none());assert_eq!(h.pending(),before);
    data(call(&h.req("abort",json!({"transactionId":prepared["transactionId"]}))));
    h.reopen();assert_eq!(h.run(&oid("ordered-not-active"),ordered_read(user))["status"],"not_activated");
    let op=oid("ordered-lost-confirm");let prepared=data(h.prepare(&op,command.clone()));
    // The host durably wrote the snapshot but crashed before confirm/result.
    h.persist(&prepared);h.reopen();
    let recovered=h.pending();assert!(recovered["results"].as_array().unwrap().iter().any(|r|r["operationId"]==op&&r["result"]["status"]=="ordered"));
    assert_eq!(data(h.prepare(&op,command.clone()))["replayed"],true);
    let mut changed=command.clone();changed["verify_ordered_admission"]["batch"]["admissions"]=json!([]);
    assert_eq!(err_code(&h.prepare(&op,changed)),"operation_conflict");
    for field in ["referenceSequence","statementBody","statementSignature"] {
        let mut changed=command.clone();let entry=&mut changed["verify_ordered_admission"]["batch"]["admissions"][0];
        if field=="referenceSequence" {entry[field]=json!(2);} else {
            let value=entry["intent"][field].as_str().unwrap().to_owned();
            entry["intent"][field]=json!(format!("{}{}",if value.starts_with('A'){"B"}else{"A"},&value[1..]));
        }
        assert_eq!(err_code(&h.prepare(&op,changed)),"operation_conflict");
    }
    for legacy in [json!({"peer_identity":{"userId":user}}),json!({"authority_history":{"userId":user}}),json!({"verify_device_history":{"userId":user,"lists":row["base"]}}),json!({"verify_device_chain":{"userId":user,"lists":row["base"],"allowFirstUse":true}})] {
        assert_eq!(h.fails(legacy),"snapshot_rejected");
    }
    let fork=ordered(user,&row["actions"][1]["batch"]);let prepared=data(h.prepare(&oid("ordered-fork-abort"),fork.clone()));
    data(call(&h.req("abort",json!({"transactionId":prepared["transactionId"]}))));
    assert_eq!(h.run(&oid("ordered-unblocked"),ordered_read(user))["status"],"ordered");
    let blocked=h.run(&oid("ordered-fork-confirm"),fork);assert_eq!(blocked["status"],"blocked");assert_eq!(blocked["evidence"]["trusted"],row["actions"][0]["batch"]["list"]);
    h.reopen();assert_eq!(h.run(&oid("ordered-still-blocked"),command)["status"],"blocked");
    assert_eq!(h.run(&oid("ordered-block-evidence"),ordered_read(user)),blocked);
}
#[test]
fn ordered_own_history_controls_auth_without_resurrecting_a_removed_tuple() {
    let _g=serial();let(mut h,bundle,key)=own_fixture();h.run(&oid("ordered-own-pin"),json!({"own_identity":{}}));h.run(&oid("ordered-own-history"),history_state());
    let old=oid("ordered-auth-before");h.run(&old,challenge_cmd(&[0x72;32]));
    let mut body:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();body["seq"]=json!(2);body["prev"]=json!(list_head(&bundle));
    let second=signed_ordered(&body,&key);let command=ordered(ACCOUNT,&json!({"list":second,"admissions":[]}));
    let result=h.run(&oid("ordered-own-activate"),command);assert_eq!(result["selfRetired"],false);
    h.reopen();assert_eq!(h.run(&oid("ordered-auth-valid"),challenge_cmd(&[0x73;32]))["kind"],"device_proof");
    assert_eq!(h.fails(json!({"own_identity":{}})),"snapshot_rejected");
    let local=body["devices"].clone();body["seq"]=json!(3);body["prev"]=json!(list_head(&second));body["devices"]=json!([]);
    let removed=signed_ordered(&body,&key);let command=ordered(ACCOUNT,&json!({"list":removed,"admissions":[]}));
    let prepared=data(h.prepare(&oid("ordered-own-remove-abort"),command.clone()));data(call(&h.req("abort",json!({"transactionId":prepared["transactionId"]}))));
    h.run(&oid("ordered-auth-aborted-remove"),challenge_cmd(&[0x74;32]));
    assert_eq!(h.run(&oid("ordered-own-remove"),command)["selfRetired"],true);
    h.reopen();assert_eq!(h.fails(challenge_cmd(&[0x75;32])),"command_failed");assert_eq!(err_code(&h.prepare(&old,challenge_cmd(&[0x72;32]))),"command_failed");
    assert!(h.pending()["results"].as_array().unwrap().iter().all(|r|r["result"]["kind"]!="device_proof"));
    body["seq"]=json!(4);body["prev"]=json!(list_head(&removed));body["devices"]=local;
    let result=h.run(&oid("ordered-own-readd"),ordered(ACCOUNT,&json!({"list":signed_ordered(&body,&key),"admissions":[]})));
    assert_eq!(result["selfRetired"],true);assert_eq!(result["eligibleCount"],0);h.reopen();assert_eq!(h.fails(challenge_cmd(&[0x76;32])),"command_failed");
}

fn create_intent(target:&str,head:&str)->Value {
    json!({"create_revocation_intent":{"targetDeviceId":target,"expectedHead":head,"timestamp":TS+200}})
}
fn check_created_intent(result:&Value,reference:&Value,target:&str) {
    assert_eq!(keys(result),vec!["effective","hash","intent","kind","referenceSequence"]);
    assert_eq!(result["kind"],"revocation_intent_created");assert_eq!(result["effective"],false);
    let list:Value=serde_json::from_slice(&b64(&reference["listBody"])).unwrap();
    assert_eq!(result["referenceSequence"],list["seq"]);
    let intent=&result["intent"];let body:Value=serde_json::from_slice(&b64(&intent["statementBody"])).unwrap();
    assert_eq!(keys(&body),vec!["aik","gen","reference","signer","target","ts","user","v"]);
    assert_eq!(body["user"],ACCOUNT);assert_eq!(body["aik"],list["aik"]);assert_eq!(body["gen"],1);
    assert_eq!(body["reference"],list_head(reference));assert_eq!(body["ts"],TS+200);
    let wanted=list["devices"].as_array().unwrap().iter().find(|d|d["id"]==target).unwrap();
    for field in ["id","mls","auth"] {assert_eq!(body["target"][field],wanted[field]);assert_eq!(body["signer"][field],list["devices"][0][field]);}
    assert_eq!(body["signer"]["kind"],"device");
    let key=VerifyingKey::from_bytes(&b64(&body["signer"]["mls"]).try_into().unwrap()).unwrap();
    let mut signed=b"kachd/revoke/v1\0".to_vec();signed.extend_from_slice(&b64(&intent["statementBody"]));
    key.verify_strict(&signed,&Signature::from_slice(&b64(&intent["statementSignature"])).unwrap()).expect("synthetic intent signature failed");
    signed.extend_from_slice(&b64(&intent["statementSignature"]));
    assert_eq!(result["hash"],URL_SAFE_NO_PAD.encode(Sha256::digest(&signed)));
}
#[test]
fn native_intent_creation_is_pending_scoped_signed_and_recoverable_without_policy_change() {
    let _g=serial();let(mut h,bundle,_)=own_fixture();
    h.run(&oid("intent-own-anchor"),json!({"own_identity":{}}));h.run(&oid("intent-history"),history_state());
    let head=list_head(&bundle);let command=create_intent(DEVICE,&head);
    let before=h.pending();let aborted=data(h.prepare(&oid("intent-abort"),command.clone()));
    assert!(aborted.get("result").is_none(),"prepare released signing result");
    data(call(&h.req("abort",json!({"transactionId":aborted["transactionId"]}))));assert!(h.pending()==before);
    let op=oid("intent-crash");let staged=data(h.prepare(&op,command.clone()));
    h.persist(&staged);h.reopen();
    let result=h.pending()["results"].as_array().unwrap().iter().find(|r|r["operationId"]==op).unwrap()["result"].clone();
    check_created_intent(&result,&bundle,DEVICE);
    assert_eq!(data(h.prepare(&op,command.clone()))["replayed"],true);
    for field in ["targetDeviceId","expectedHead","timestamp"] {
        let mut changed=command.clone();changed["create_revocation_intent"][field]=match field {
            "targetDeviceId"=>json!(B_ID),"expectedHead"=>json!(URL_SAFE_NO_PAD.encode([0u8;32])),_=>json!(TS+201)};
        assert_eq!(err_code(&h.prepare(&op,changed)),"operation_conflict");
    }
    let own=h.run(&oid("intent-pending-own"),json!({"own_identity":{}}));assert_eq!(own["head"],head);assert_eq!(own["selfRetired"],false);
    assert_eq!(h.run(&oid("intent-still-auth"),challenge_cmd(&[0x43;32]))["kind"],"device_proof");
    h.run(&oid("intent-ack"),json!({"acknowledge_result":{"targetOperationId":op}}));
    assert!(h.pending()["results"].as_array().unwrap().iter().all(|r|r["operationId"]!=op));
}
#[test]
fn native_intent_creation_requires_existing_complete_own_proof_and_strict_input() {
    let _g=serial();let(mut h,bundle,_)=own_fixture();let head=list_head(&bundle);let command=create_intent(DEVICE,&head);
    assert_eq!(h.fails(command.clone()),"command_failed");
    h.run(&oid("intent-anchor-only"),json!({"own_identity":{}}));assert_eq!(h.fails(command.clone()),"command_failed");
    h.run(&oid("intent-complete"),history_state());
    for bad in [
        create_intent(B_ID,&head),create_intent(DEVICE,&URL_SAFE_NO_PAD.encode([0u8;32])),
    ] {assert_eq!(h.fails(bad),"command_failed");}
    for (field,value) in [("targetDeviceId",json!("bad")),("expectedHead",json!(format!("{head}="))),("timestamp",json!(1u64<<53)),("timestamp",json!(-1)),("timestamp",json!(1.5)),("aik",json!(head)),("reference",json!(head)),("target",json!({}))] {
        let mut bad=command.clone();bad["create_revocation_intent"][field]=value;assert_eq!(h.fails(bad),"invalid_input");
    }
    check_created_intent(&h.run(&oid("intent-correct"),command),&bundle,DEVICE);
}
#[test]
fn native_intent_creation_uses_ordered_reference_and_stops_after_admitted_self_revocation() {
    let _g=serial();let(mut h,bundle,key)=own_fixture();h.run(&oid("intent-v2-pin"),json!({"own_identity":{}}));h.run(&oid("intent-v2-history"),history_state());
    let mut body:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();body["seq"]=json!(2);body["prev"]=json!(list_head(&bundle));
    let second=signed_ordered(&body,&key);h.run(&oid("intent-ordered-activate"),ordered(ACCOUNT,&json!({"list":second,"admissions":[]})));
    let op=oid("intent-v2-create");let command=create_intent(DEVICE,&list_head(&second));let created=h.run(&op,command.clone());check_created_intent(&created,&second,DEVICE);
    let root=kachd_secure::admission_commitment::initial();let commitment=kachd_secure::admission_commitment::advance(&root.root,0,&[created["hash"].as_str().unwrap().into()]).unwrap();
    body["v"]=json!(2);body["seq"]=json!(3);body["prev"]=json!(list_head(&second));body["admissions"]=serde_json::to_value(commitment).unwrap();
    let raw=serde_json::to_vec(&body).unwrap();let mut message=b"kachd/devlist/v2\0".to_vec();message.extend_from_slice(&raw);
    let third=json!({"listBody":URL_SAFE_NO_PAD.encode(&raw),"listSignature":URL_SAFE_NO_PAD.encode(key.sign(&message).to_bytes())});
    assert_eq!(h.run(&oid("intent-v2-admit"),ordered(ACCOUNT,&json!({"list":third,"admissions":[{"referenceSequence":2,"intent":created["intent"]}]})))["selfRetired"],true);
    h.reopen();assert_eq!(h.fails(create_intent(DEVICE,&list_head(&third))),"command_failed");
    // Already signed pre-cutoff negative authority remains a pending artifact;
    // it is never retroactively promoted to effective by a creation receipt.
    assert!(h.pending()["results"].as_array().unwrap().iter().any(|r|r["operationId"]==op&&r["result"]["effective"]==false));
    assert_eq!(data(h.prepare(&op,command))["replayed"],true);
}
#[test]
fn native_intent_creation_rejects_readded_target_and_blocked_own_identity() {
    let _g=serial();let(mut h,lists,key,_,_,_,_)=historical_fixture();let head=list_head(lists.last().unwrap());
    assert_eq!(h.fails(create_intent(C_ID,&head)),"command_failed");
    h.run(&oid("intent-full-v1-history"),history(&lists));
    assert_eq!(h.fails(create_intent(B_ID,&head)),"command_failed");
    check_created_intent(&h.run(&oid("intent-eligible-target"),create_intent(C_ID,&head)),lists.last().unwrap(),C_ID);
    let mut fork:Value=serde_json::from_slice(&b64(&lists.last().unwrap()["listBody"])).unwrap();fork["ts"]=json!(TS+1);
    assert_eq!(h.run(&oid("intent-own-fork"),own_chain(signed_own(&fork,&key)))["status"],"equivocation");
    h.reopen();assert_eq!(h.fails(create_intent(C_ID,&head)),"command_failed");
}

fn proposal_cmd(head:&str,timestamp:u64,admissions:Value)->Value {
    json!({"create_ordered_proposal":{"expectedHead":head,"timestamp":timestamp,"admissions":admissions}})
}
fn read_proposal()->Value {json!({"own_ordered_proposal":{}})}
fn prepared_proposal_fixture()->(Host,Value,SigningKey) {
    let(mut h,bundle,key)=own_fixture();h.run(&oid("proposal-own-pin"),json!({"own_identity":{}}));h.run(&oid("proposal-history"),history_state());(h,bundle,key)
}
fn verify_proposal(result:&Value,reference:&Value,sequence:u64) {
    assert_eq!(keys(result),vec!["batch","kind","parentHead","status"]);
    assert_eq!(result["kind"],"ordered_proposal");assert_eq!(result["status"],"queued");
    assert_eq!(result["parentHead"],list_head(reference));
    let proof=&result["batch"]["list"];let body:Value=serde_json::from_slice(&b64(&proof["listBody"])).unwrap();
    let parent:Value=serde_json::from_slice(&b64(&reference["listBody"])).unwrap();
    assert_eq!(body["v"],2);assert_eq!(body["user"],ACCOUNT);assert_eq!(body["aik"],parent["aik"]);assert_eq!(body["gen"],1);
    assert_eq!(body["seq"],sequence);assert_eq!(body["prev"],list_head(reference));assert_eq!(body["devices"],parent["devices"]);
    let key=VerifyingKey::from_bytes(&b64(&body["aik"]).try_into().unwrap()).unwrap();
    let mut message=b"kachd/devlist/v2\0".to_vec();message.extend_from_slice(&b64(&proof["listBody"]));
    key.verify_strict(&message,&Signature::from_slice(&b64(&proof["listSignature"])).unwrap()).expect("synthetic proposal signature failed");
}
#[test]
fn ordered_proposal_reserves_one_parent_through_abort_ack_and_sealed_recovery() {
    let _g=serial();let(mut h,bundle,_)=prepared_proposal_fixture();let head=list_head(&bundle);
    let command=proposal_cmd(&head,TS+10,json!([]));let before=h.pending();
    let aborted=data(h.prepare(&oid("proposal-abort"),command.clone()));assert!(aborted.get("result").is_none());
    data(call(&h.req("abort",json!({"transactionId":aborted["transactionId"]}))));assert!(h.pending()==before);
    assert_eq!(h.run(&oid("proposal-none"),read_proposal())["status"],"none");
    let op=oid("proposal-lost-confirm");let staged=data(h.prepare(&op,command.clone()));
    h.persist(&staged);h.reopen();
    let recovered=h.run(&oid("proposal-recover"),read_proposal());verify_proposal(&recovered,&bundle,2);
    assert_eq!(data(h.prepare(&op,command.clone()))["replayed"],true);
    assert_eq!(h.run(&oid("proposal-identical"),command.clone()),recovered);
    let altered=proposal_cmd(&head,TS+11,json!([]));assert_eq!(err_code(&h.prepare(&op,altered.clone())),"operation_conflict");
    assert_eq!(h.fails(altered.clone()),"command_failed");
    h.run(&oid("proposal-ack-receipt"),json!({"acknowledge_result":{"targetOperationId":op}}));h.reopen();
    assert_eq!(h.fails(altered),"command_failed");assert_eq!(h.run(&oid("proposal-row-retained"),read_proposal()),recovered);
    assert_eq!(h.run(&oid("proposal-v1-unmoved"),json!({"own_identity":{}}))["head"],head);
    assert_eq!(h.run(&oid("proposal-not-active"),ordered_read(ACCOUNT))["status"],"not_activated");
}
#[test]
fn ordered_proposal_self_revocation_only_applies_when_native_observes_the_batch() {
    let _g=serial();let(mut h,bundle,_)=prepared_proposal_fixture();let head=list_head(&bundle);
    let intent=h.run(&oid("proposal-self-intent"),create_intent(DEVICE,&head));
    let proposal=h.run(&oid("proposal-self-create"),proposal_cmd(&head,TS+10,json!([{"referenceSequence":1,"intent":intent["intent"]}])));
    verify_proposal(&proposal,&bundle,2);assert_eq!(h.run(&oid("proposal-auth-before"),challenge_cmd(&[0x81;32]))["kind"],"device_proof");
    let observation=h.run(&oid("proposal-self-observed"),ordered(ACCOUNT,&proposal["batch"]));assert_eq!(observation["selfRetired"],true);
    h.reopen();let observed=h.run(&oid("proposal-self-state"),read_proposal());assert_eq!(observed["status"],"observed");assert_eq!(observed["batch"],proposal["batch"]);
    assert_eq!(h.fails(proposal_cmd(&list_head(&proposal["batch"]["list"]),TS+20,json!([]))),"command_failed");
    assert_eq!(h.fails(challenge_cmd(&[0x82;32])),"command_failed");
}
#[test]
fn ordered_proposal_signed_sibling_is_a_sticky_native_fork_not_an_overwrite() {
    let _g=serial();let(mut h,bundle,key)=prepared_proposal_fixture();let head=list_head(&bundle);
    let proposal=h.run(&oid("proposal-fork-create"),proposal_cmd(&head,TS+10,json!([])));
    let mut body:Value=serde_json::from_slice(&b64(&bundle["listBody"])).unwrap();body["seq"]=json!(2);body["prev"]=json!(head);body["ts"]=json!(TS+11);
    let other=signed_ordered(&body,&key);let command=ordered(ACCOUNT,&json!({"list":other,"admissions":[]}));
    let mut foreign=body.clone();let foreign_key=SigningKey::from_bytes(&[0x84;32]);foreign["aik"]=json!(URL_SAFE_NO_PAD.encode(foreign_key.verifying_key().to_bytes()));
    assert_eq!(h.fails(ordered(ACCOUNT,&json!({"list":signed_ordered(&foreign,&foreign_key),"admissions":[]}))),"command_failed");
    let aborted=data(h.prepare(&oid("proposal-fork-abort"),command.clone()));data(call(&h.req("abort",json!({"transactionId":aborted["transactionId"]}))));
    assert_eq!(h.run(&oid("proposal-fork-not-saved"),read_proposal())["status"],"queued");
    let blocked=h.run(&oid("proposal-fork-confirm"),command);assert_eq!(blocked["status"],"blocked");
    assert_eq!(blocked["evidence"]["trusted"],proposal["batch"]["list"]);assert_eq!(blocked["evidence"]["conflicting"],other);
    h.reopen();assert_eq!(h.run(&oid("proposal-sticky"),ordered_read(ACCOUNT))["status"],"blocked");
    let saved=h.run(&oid("proposal-blocked-row"),read_proposal());assert_eq!(saved["status"],"blocked");assert_eq!(saved["batch"],proposal["batch"]);
    assert_eq!(h.fails(proposal_cmd(&list_head(&other),TS+20,json!([]))),"command_failed");
}
#[test]
fn ordered_proposal_can_advance_only_after_its_exact_batch_is_observed() {
    let _g=serial();let(mut h,bundle,_)=prepared_proposal_fixture();let head=list_head(&bundle);
    let first=h.run(&oid("proposal-first"),proposal_cmd(&head,TS+10,json!([])));
    let observed=h.run(&oid("proposal-first-observe"),ordered(ACCOUNT,&first["batch"]));assert_eq!(observed["selfRetired"],false);
    let second_head=list_head(&first["batch"]["list"]);
    let second=h.run(&oid("proposal-next"),proposal_cmd(&second_head,TS+20,json!([])));
    verify_proposal(&second,&first["batch"]["list"],3);
    assert_eq!(h.fails(proposal_cmd(&head,TS+10,json!([]))),"command_failed");
    assert_eq!(h.fails(proposal_cmd(&second_head,TS+21,json!([]))),"command_failed");
    h.reopen();assert_eq!(h.run(&oid("proposal-next-recover"),read_proposal()),second);
    assert_eq!(h.run(&oid("proposal-current-policy"),ordered_read(ACCOUNT))["sequence"],2);
}
#[test]
fn ordered_proposal_rejects_unpinned_incomplete_malformed_or_invalid_requests_atomically() {
    let _g=serial();let(mut h,bundle,_)=own_fixture();let head=list_head(&bundle);let command=proposal_cmd(&head,TS+10,json!([]));
    assert_eq!(h.fails(command.clone()),"command_failed");h.run(&oid("proposal-pin-only"),json!({"own_identity":{}}));assert_eq!(h.fails(command.clone()),"command_failed");
    h.run(&oid("proposal-proof-ready"),history_state());
    assert_eq!(h.fails(json!({"create_ordered_proposal":[head,TS+10,[]]})),"invalid_input");
    assert_eq!(h.fails(json!({"own_ordered_proposal":[]})),"invalid_input");
    assert_eq!(h.fails(json!({"create_revocation_intent":[DEVICE,head,TS+200]})),"invalid_input");
    for (field,value) in [("expectedHead",json!(format!("{head}="))),("timestamp",json!(1u64<<53)),("timestamp",json!(-1)),("devices",json!([])),("aik",json!(head)),("userId",json!(ACCOUNT)),("sequence",json!(2))] {
        let mut bad=command.clone();bad["create_ordered_proposal"][field]=value;assert_eq!(h.fails(bad),"invalid_input");
    }
    let intent=h.run(&oid("proposal-invalid-intent"),create_intent(DEVICE,&head));
    let entry=json!({"referenceSequence":1,"intent":intent["intent"]});
    assert_eq!(h.fails(proposal_cmd(&head,TS+10,json!(vec![entry.clone();33]))),"invalid_input");
    let mut invalid=entry.clone();invalid["intent"]["statementSignature"]=json!(URL_SAFE_NO_PAD.encode([0u8;64]));
    assert_eq!(h.fails(proposal_cmd(&head,TS+10,json!([entry,invalid]))),"command_failed");
    assert_eq!(h.run(&oid("proposal-invalid-no-row"),read_proposal())["status"],"none");
    assert_eq!(h.fails(proposal_cmd(&URL_SAFE_NO_PAD.encode([0u8;32]),TS+10,json!([]))),"command_failed");
}
#[test]
fn ordered_proposal_canonicalizes_batches_and_preserves_native_cutoffs_and_replay_guards() {
    let _g=serial();let(mut h,lists,_,_,_,_,_)=historical_fixture();h.run(&oid("proposal-complete-history"),history(&lists));
    let base=lists.last().unwrap();let head=list_head(base);
    let a=h.run(&oid("proposal-intent-c"),create_intent(C_ID,&head));let b=h.run(&oid("proposal-intent-d"),create_intent(D_ID,&head));
    let mut entries=vec![(b64(&a["hash"]),json!({"referenceSequence":5,"intent":a["intent"]})),(b64(&b["hash"]),json!({"referenceSequence":5,"intent":b["intent"]}))];entries.sort_by(|a,b|a.0.cmp(&b.0));
    let canonical=json!([entries[0].1,entries[1].1]);let reverse=json!([entries[1].1,entries[0].1]);
    let op=oid("proposal-canonical");let proposal=h.run(&op,proposal_cmd(&head,TS+10,reverse));verify_proposal(&proposal,base,6);
    assert_eq!(proposal["batch"]["admissions"],canonical);
    assert_eq!(h.run(&oid("proposal-sorted-retry"),proposal_cmd(&head,TS+10,canonical.clone())),proposal);
    assert_eq!(err_code(&h.prepare(&op,proposal_cmd(&head,TS+10,canonical))),"operation_conflict");
    let observed=h.run(&oid("proposal-canonical-observe"),ordered(ACCOUNT,&proposal["batch"]));assert_eq!(observed["eligibleCount"],1);assert_eq!(observed["cutoffCount"],9);
    let next=list_head(&proposal["batch"]["list"]);
    assert_eq!(h.fails(proposal_cmd(&next,TS+20,json!([entries[0].1]))),"command_failed");
    assert_eq!(h.run(&oid("proposal-replay-no-overwrite"),read_proposal())["status"],"observed");
    assert_eq!(h.run(&oid("proposal-after-invalid"),proposal_cmd(&next,TS+20,json!([])))["status"],"queued");
}

#[cfg(target_os="windows")]
#[test]
#[ignore = "requires the captured owning-project pre-fence native DLL"]
fn ordered_proposal_actual_prior_decoder_rejects_fenced_snapshot() {
    use std::{ffi::c_void,os::windows::ffi::OsStrExt};
    #[link(name="kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(path:*const u16)->*mut c_void;
        fn GetProcAddress(handle:*mut c_void,name:*const u8)->*mut c_void;
        fn FreeLibrary(handle:*mut c_void)->i32;
    }
    struct Library(*mut c_void);
    impl Drop for Library {fn drop(&mut self){unsafe{FreeLibrary(self.0);}}}
    type Call=unsafe extern "C" fn(*const u8,usize,*mut usize)->*mut u8;
    type Free=unsafe extern "C" fn(*mut u8,usize);
    let _g=serial();
    let path=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../artifacts/native-live-20261024/pre-proposal-fence-kachd-secure-346a0c2.dll").canonicalize().expect("captured prior binary required");
    let bytes=std::fs::read(&path).expect("captured prior binary unreadable");
    let hash=Sha256::digest(&bytes).iter().map(|b|format!("{b:02x}")).collect::<String>();
    assert_eq!(hash,"50364f282ba2afacd5f156b8201ae1a2b877c692ffa99acb36edbdb99110c331","prior binary digest differs");
    let wide=path.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
    // Test-only load of an explicitly captured/hash-bound owning-project binary.
    // Production NativeMlsBridge retains its code-assets-only loader.
    let library=Library(unsafe{LoadLibraryW(wide.as_ptr())});assert!(!library.0.is_null(),"prior binary load failed");
    let call_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_call\0".as_ptr())};
    let free_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_free\0".as_ptr())};
    assert!(!call_ptr.is_null()&&!free_ptr.is_null(),"prior binary ABI absent");
    let prior_call:Call=unsafe{std::mem::transmute(call_ptr)};
    let prior_free:Free=unsafe{std::mem::transmute(free_ptr)};
    let old=|request:&Value|->Value {
        let input=serde_json::to_vec(request).unwrap();let mut length=0usize;
        let output=unsafe{prior_call(input.as_ptr(),input.len(),&mut length)};
        assert!(!output.is_null()&&length>0&&length<=16*1024*1024,"prior binary output invalid");
        let value=serde_json::from_slice(unsafe{std::slice::from_raw_parts(output,length)}).expect("prior binary response malformed");
        unsafe{prior_free(output,length)};value
    };
    assert_eq!(data(old(&json!({"op":"version"})))["orderedProposalVersion"],1);
    let(mut h,bundle,_)=prepared_proposal_fixture();
    let before=h.v1();
    let storage_key=URL_SAFE_NO_PAD.encode(h.key);
    let open=|snapshot:&str|json!({"op":"open","accountId":ACCOUNT,"deviceId":DEVICE,"storageKey":storage_key,"snapshot":snapshot});
    let legacy=data(old(&open(&before)));
    data(old(&json!({"op":"close","accountId":ACCOUNT,"deviceId":DEVICE,"handle":legacy["handle"]})));
    // No proposal fence yet: old32-count decoder accepts the legacy journal,
    // rejects a real33-result snapshot solely at its bound, and accepts again
    // after explicit control ACK. The new decoder preserves every artifact.
    for entry in h.pending()["results"].as_array().unwrap().clone() {
        h.run(&oid("prior-clear-fixture"),json!({"acknowledge_result":{"targetOperationId":entry["operationId"]}}));
    }
    let head=list_head(&bundle);
    for _ in 0..32 {h.run(&oid("prior-capacity-intent"),create_intent(DEVICE,&head));}
    let control=oid("prior-capacity-control");h.run(&control,json!({"own_identity":{}}));
    assert_eq!(h.pending()["results"].as_array().unwrap().len(),33);
    assert_eq!(err_code(&old(&open(&h.v1()))),"snapshot_rejected");
    h.reopen();h.run(&oid("prior-capacity-ack"),json!({"acknowledge_result":{"targetOperationId":control}}));
    let compatible=data(old(&open(&h.v1())));
    data(old(&json!({"op":"close","accountId":ACCOUNT,"deviceId":DEVICE,"handle":compatible["handle"]})));
    // Free fixture-only receipts for the independent retained-proposal fence.
    for entry in h.pending()["results"].as_array().unwrap().clone() {
        h.run(&oid("prior-clear-intents"),json!({"acknowledge_result":{"targetOperationId":entry["operationId"]}}));
    }
    h.run(&oid("proposal-fenced-binary"),proposal_cmd(&list_head(&bundle),TS+10,json!([])));
    let plain=h.snapshot_plaintext();assert_eq!(plain[4+ACCOUNT.len()+4+DEVICE.len()+8],3);
    assert_eq!(err_code(&old(&json!({"op":"open","accountId":ACCOUNT,"deviceId":DEVICE,"storageKey":URL_SAFE_NO_PAD.encode(h.key),"snapshot":h.v1()}))),"snapshot_rejected");
    h.reopen();assert_eq!(h.run(&oid("proposal-new-decoder"),read_proposal())["status"],"queued");
}

#[test]
fn ordered_proposal_hash_guard_refuses_before_reservation_and_binds_replay() {
    let _g=serial();let(mut h,bundle,_)=prepared_proposal_fixture();let head=list_head(&bundle);
    // Synthetic independent store copy supplies a known signed body. This is
    // not a distributed-lock or whole-checkpoint rollback protection claim.
    h.close();let mut reference=Host{account:h.account.clone(),device:h.device.clone(),key:h.key,stored:h.stored.clone(),handle:None};reference.open();
    let command=proposal_cmd(&head,TS+10,json!([]));
    let known=reference.run(&oid("guard-reference"),command.clone());reference.close();h.open();
    let body=b64(&known["batch"]["list"]["listBody"]);let hash=URL_SAFE_NO_PAD.encode(Sha256::digest(&body));
    let mut guarded=command.clone();guarded["create_ordered_proposal"]["expectedBodyHash"]=json!(URL_SAFE_NO_PAD.encode([0u8;32]));
    assert_eq!(h.fails(guarded.clone()),"command_failed");
    assert_eq!(h.run(&oid("guard-refused-row"),read_proposal())["status"],"none");
    for bad in [Value::Null,json!(false),json!(2),json!("bad"),json!(format!("{hash}="))] {
        guarded["create_ordered_proposal"]["expectedBodyHash"]=bad;
        assert_eq!(h.fails(guarded.clone()),"invalid_input");
    }
    guarded["create_ordered_proposal"]["expectedBodyHash"]=json!(hash);
    let op=oid("guard-matching");let result=h.run(&op,guarded.clone());verify_proposal(&result,&bundle,2);assert!(result==known);
    let mut wrong=guarded.clone();wrong["create_ordered_proposal"]["expectedBodyHash"]=json!(URL_SAFE_NO_PAD.encode([0u8;32]));
    assert_eq!(err_code(&h.prepare(&op,wrong.clone())),"operation_conflict");assert_eq!(h.fails(wrong),"command_failed");
    h.reopen();assert!(h.run(&oid("guard-reopened"),guarded)==known);
    assert!(h.run(&oid("guard-legacy-compatible"),command)==known);
}

#[test]
fn control_reserve_preserves_32_artifacts_through_abort_persist_reopen_and_ack() {
    let _g=serial();let(mut h,bundle,_)=prepared_proposal_fixture();let head=list_head(&bundle);
    for entry in h.pending()["results"].as_array().unwrap().clone() {
        h.run(&oid("clear-fixture"),json!({"acknowledge_result":{"targetOperationId":entry["operationId"]}}));
    }
    let mut artifacts=Vec::new();
    for _ in 0..32 {
        let id=oid("capacity-intent");h.run(&id,create_intent(DEVICE,&head));artifacts.push(id);
    }
    let before=h.pending();assert_eq!(before["results"].as_array().unwrap().len(),32);
    assert_eq!(h.fails(create_intent(DEVICE,&head)),"journal_full");
    let read=json!({"own_identity":{}});
    let aborted=data(h.prepare(&oid("capacity-abort"),read.clone()));
    data(call(&h.req("abort",json!({"transactionId":aborted["transactionId"]}))));
    assert!(h.pending()==before);
    let control=oid("capacity-crash");let prepared=data(h.prepare(&control,read.clone()));
    assert!(prepared.get("result").is_none());assert!(h.pending()==before);
    // Persistence succeeded, process exits before confirm. New handle recovers
    // exactly the sealed33-result state; no receipt is implicitly acknowledged.
    h.persist(&prepared);h.reopen();
    let pending=h.pending();assert_eq!(pending["results"].as_array().unwrap().len(),33);
    for id in &artifacts {assert!(pending["results"].as_array().unwrap().iter().any(|r|r["operationId"]==*id));}
    assert_eq!(data(h.prepare(&control,read.clone()))["replayed"],true);
    assert_eq!(h.fails(read.clone()),"journal_full");
    assert_eq!(h.fails(create_intent(DEVICE,&head)),"journal_full");
    h.run(&oid("capacity-ack-control"),json!({"acknowledge_result":{"targetOperationId":control}}));
    assert_eq!(h.pending()["results"].as_array().unwrap().len(),32);
    let proof=oid("capacity-proof");let nonce=URL_SAFE_NO_PAD.encode([0x34;32]);
    h.run(&proof,json!({"sign_device_challenge":{"nonce":nonce}}));
    h.reopen();assert_eq!(h.pending()["results"].as_array().unwrap().len(),33);
    h.run(&oid("capacity-ack-proof"),json!({"acknowledge_result":{"targetOperationId":proof}}));
    let proposal_op=oid("capacity-proposal");let proposal=h.run(&proposal_op,proposal_cmd(&head,TS+10,json!([])));
    h.reopen();assert_eq!(h.pending()["results"].as_array().unwrap().len(),33);
    h.run(&oid("capacity-ack-proposal"),json!({"acknowledge_result":{"targetOperationId":proposal_op}}));
    let observed_op=oid("capacity-admit");let observed=h.run(&observed_op,ordered(ACCOUNT,&proposal["batch"]));
    assert_eq!(observed["status"],"ordered");
    h.run(&oid("capacity-ack-admit"),json!({"acknowledge_result":{"targetOperationId":observed_op}}));
    h.reopen();let pending=h.pending();assert_eq!(pending["results"].as_array().unwrap().len(),32);
    for id in &artifacts {assert!(pending["results"].as_array().unwrap().iter().any(|r|r["operationId"]==*id));}
}

#[test]
fn device_management_reads_only_complete_effective_own_policy_without_recipient_keys() {
    let _g=serial();let(mut h,lists,_,_,_,_,_)=historical_fixture();
    let command=json!({"own_device_management":{}});
    assert_eq!(h.fails(command.clone()),"command_failed");
    h.run(&oid("management-history"),history(&lists));
    let observed=h.run(&oid("management-read"),command.clone());
    assert_eq!(keys(&observed),vec!["devices","head","kind","sequence","userId"]);
    assert_eq!(observed["kind"],"own_device_management");assert_eq!(observed["userId"],ACCOUNT);
    assert_eq!(observed["head"],list_head(lists.last().unwrap()));assert_eq!(observed["sequence"],5);
    let devices=observed["devices"].as_array().unwrap();assert_eq!(devices.len(),3);
    assert!(devices.iter().all(|d|keys(d)==vec!["deviceId","isThisDevice","platform"]));
    // Each platform is the signed token of that device in the verified list.
    let listed=list_devices(lists.last().unwrap());
    for d in devices {
        let entry=listed.iter().find(|e|e["id"]==d["deviceId"]).expect("listed");
        assert_eq!(d["platform"],entry["platform"]);
    }
    let platforms:Vec<_>=devices.iter().map(|d|(d["deviceId"].as_str().unwrap(),d["platform"].as_str().unwrap())).collect();
    assert!(platforms.contains(&(DEVICE,"macos")) && platforms.iter().filter(|(_,p)|*p=="android").count()==2,"{platforms:?}");
    assert!(devices.iter().all(|d|d["deviceId"]!=B_ID),"re-added revoked tuple was exposed");
    assert_eq!(devices.iter().filter(|d|d["isThisDevice"]==true).count(),1);
    assert!(devices.iter().any(|d|d["deviceId"]==DEVICE && d["isThisDevice"]==true));
    h.reopen();assert_eq!(h.run(&oid("management-reopen"),command.clone()),observed);
    for input in [json!([]),Value::Null,json!({"userId":ACCOUNT}),json!({"targetDeviceId":DEVICE})] {
        assert_eq!(h.fails(json!({"own_device_management":input})),"invalid_input");
    }
}
#[test]
fn device_management_keeps_pending_removal_visible_but_refuses_after_self_retirement() {
    let _g=serial();let(mut h,bundle,_)=prepared_proposal_fixture();let head=list_head(&bundle);
    let command=json!({"own_device_management":{}});
    assert_eq!(h.run(&oid("management-before"),command.clone())["devices"].as_array().unwrap().len(),1);
    let intent=h.run(&oid("management-intent"),create_intent(DEVICE,&head));
    assert_eq!(h.run(&oid("management-pending"),command.clone())["devices"].as_array().unwrap().len(),1);
    let proposal=h.run(&oid("management-proposal"),proposal_cmd(&head,TS+210,json!([{"referenceSequence":1,"intent":intent["intent"]}])));
    h.run(&oid("management-observe"),ordered(ACCOUNT,&proposal["batch"]));
    assert_eq!(h.fails(command.clone()),"command_failed");h.reopen();assert_eq!(h.fails(command),"command_failed");
}

const RECIPIENT_USER:&str="f71c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const RECIPIENT_DEVICE:&str="fa2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
fn recipient_fixture()->(Host,Host,Value,Value,SigningKey,SigningKey) {
    let(mut own,own_bundle,own_aik)=own_fixture();
    own.run(&oid("rec-own-pin"),json!({"own_identity":{}}));
    own.run(&oid("rec-own-history"),history_state());
    let(peer,peer_bundle,peer_aik)=enrollment_fixture(RECIPIENT_USER,RECIPIENT_DEVICE);
    own.run(&oid("rec-peer-pin"),json!({"verify_device_chain":{"userId":RECIPIENT_USER,
        "lists":[public_list(&peer_bundle)],"allowFirstUse":true}}));
    own.run(&oid("rec-peer-history"),json!({"authority_history":{"userId":RECIPIENT_USER}}));
    (own,peer,own_bundle,peer_bundle,own_aik,peer_aik)
}
fn package(h:&mut Host)->Value {
    h.run(&oid("rec-package"),json!({"key_packages":{"count":1}}))["keyPackages"][0].clone()
}
fn inspect_recipients(own_head:Value,peer_head:Value,packages:Value)->Value {
    json!({"inspect_dm_recipients":{"peerUserId":RECIPIENT_USER,"expectedOwnHead":own_head,
        "expectedPeerHead":peer_head,"keyPackages":packages}})
}
#[test]
fn recipient_packages_bind_real_native_credentials_keys_and_complete_histories() {
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();
    let kp=package(&mut peer);
    let command=inspect_recipients(json!(list_head(&own)),json!(list_head(&remote)),json!([kp]));
    let result=h.run(&oid("rec-valid"),command.clone());
    assert_eq!(keys(&result),vec!["devices","kind","localDeviceId","ownHead","peerHead"]);
    assert_eq!(result["kind"],"dm_recipients");assert_eq!(result["localDeviceId"],DEVICE);
    assert_eq!(result["devices"].as_array().unwrap().len(),1);
    let target=&result["devices"][0];assert_eq!(target["userId"],RECIPIENT_USER);
    assert_eq!(target["deviceId"],RECIPIENT_DEVICE);assert_eq!(b64(&target["keyPackageRef"]).len(),32);
    h.reopen();assert_eq!(h.run(&oid("rec-reopen"),command),result);
}
#[test]
fn recipient_packages_reject_substitutions_missing_extra_duplicate_and_invalid_tls() {
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();
    let kp=package(&mut peer);let(oh,ph)=(json!(list_head(&own)),json!(list_head(&remote)));
    peer.close();
    let(mut rogue,_,_)=enrollment_fixture(RECIPIENT_USER,RECIPIENT_DEVICE);
    let rogue_kp=package(&mut rogue); // valid signature/credential, wrong pinned MLS key
    rogue.close();peer.open();
    assert_eq!(h.fails(inspect_recipients(oh.clone(),ph.clone(),json!([rogue_kp]))),"command_failed");
    let own_kp=package(&mut h);
    for packages in [json!([own_kp]),json!([kp,kp]),json!([format!("{}00",kp.as_str().unwrap())])] {
        assert_eq!(h.fails(inspect_recipients(oh.clone(),ph.clone(),packages)),"command_failed");
    }
    let mut broken=kp.as_str().unwrap().to_owned();let end=broken.len();
    let replacement=if &broken[end-2..]=="00" {"01"}else{"00"};broken.replace_range(end-2..,replacement);
    assert_eq!(h.fails(inspect_recipients(oh.clone(),ph.clone(),json!([broken]))),"command_failed");
    assert_eq!(h.fails(inspect_recipients(json!(URL_SAFE_NO_PAD.encode([0u8;32])),ph.clone(),json!([kp]))),"command_failed");
    assert_eq!(h.fails(inspect_recipients(oh.clone(),json!(URL_SAFE_NO_PAD.encode([0u8;32])),json!([kp]))),"command_failed");
    for packages in [json!([]),json!(vec!["ff";64]),json!(["FF"]),json!(["00".repeat(16385)])] {
        assert_eq!(h.fails(inspect_recipients(oh.clone(),ph.clone(),packages)),"invalid_input");
    }
    let mut extra=inspect_recipients(oh.clone(),ph.clone(),json!([kp]));extra["inspect_dm_recipients"]["allowFirstUse"]=json!(true);
    assert_eq!(h.fails(extra),"invalid_input");
    assert_eq!(h.fails(json!({"inspect_dm_recipients":[]})),"invalid_input");
    let mut same=inspect_recipients(oh,ph,json!([kp]));same["inspect_dm_recipients"]["peerUserId"]=json!(ACCOUNT);
    assert_eq!(h.fails(same),"command_failed");
}
#[test]
fn recipient_packages_require_every_other_own_device_and_exclude_permanent_removal() {
    let _g=serial();let(mut h,mut peer,own,remote,aik,_)=recipient_fixture();
    let(mut other,other_bundle,_)=enrollment_fixture(ACCOUNT,B_ID);
    let own_kp=package(&mut other);let peer_kp=package(&mut peer);
    let mut body:Value=serde_json::from_slice(&b64(&own["listBody"])).unwrap();
    let first=body["devices"][0].clone();let second:Value=serde_json::from_slice(&b64(&other_bundle["listBody"])).unwrap();
    let second=second["devices"][0].clone();
    body["seq"]=json!(2);body["prev"]=json!(list_head(&own));body["devices"]=json!([first,second]);
    let added=signed_own(&body,&aik);h.run(&oid("rec-add-own"),own_chain(added.clone()));
    h.run(&oid("rec-add-own-history"),history(&[public_list(&own),added.clone()]));
    let command=inspect_recipients(json!(list_head(&added)),json!(list_head(&remote)),json!([peer_kp]));
    assert_eq!(h.fails(command),"command_failed");
    assert_eq!(h.fails(inspect_recipients(json!(list_head(&added)),json!(list_head(&remote)),json!([peer_kp,peer_kp]))),"command_failed");
    let result=h.run(&oid("rec-all"),inspect_recipients(json!(list_head(&added)),json!(list_head(&remote)),json!([peer_kp,own_kp])));
    assert_eq!(result["devices"].as_array().unwrap().len(),2);
    body["seq"]=json!(3);body["prev"]=json!(list_head(&added));body["devices"]=json!([first]);
    let removed=signed_own(&body,&aik);h.run(&oid("rec-remove"),own_chain(removed.clone()));
    body["seq"]=json!(4);body["prev"]=json!(list_head(&removed));body["devices"]=json!([first,second]);
    let readded=signed_own(&body,&aik);h.run(&oid("rec-readd"),own_chain(readded.clone()));
    h.run(&oid("rec-full-history"),history(&[public_list(&own),added,removed,readded.clone()]));
    let valid=inspect_recipients(json!(list_head(&readded)),json!(list_head(&remote)),json!([peer_kp]));
    assert_eq!(h.run(&oid("rec-no-resurrection"),valid.clone())["devices"].as_array().unwrap().len(),1);
    assert_eq!(h.fails(inspect_recipients(json!(list_head(&readded)),json!(list_head(&remote)),json!([peer_kp,own_kp]))),"command_failed");
    h.reopen();assert_eq!(h.run(&oid("rec-no-resurrection-reopen"),valid)["devices"].as_array().unwrap().len(),1);
}
#[test]
fn recipient_packages_block_unknown_incomplete_conflicted_and_retired_authority() {
    let _g=serial();let(mut h,mut peer,own,remote,_aik,peer_aik)=recipient_fixture();let kp=package(&mut peer);
    let command=inspect_recipients(json!(list_head(&own)),json!(list_head(&remote)),json!([kp]));
    h.close();
    let(mut unknown,unknown_bundle,_)=own_fixture();assert_eq!(unknown.fails(command.clone()),"command_failed");
    unknown.run(&oid("rec-unknown-own-pin"),json!({"own_identity":{}}));
    unknown.run(&oid("rec-unknown-own-history"),history_state());
    assert_eq!(unknown.fails(inspect_recipients(json!(list_head(&unknown_bundle)),json!(list_head(&remote)),json!([kp]))),"command_failed");
    unknown.close();h.open();
    let mut body:Value=serde_json::from_slice(&b64(&remote["listBody"])).unwrap();
    body["seq"]=json!(2);body["prev"]=json!(list_head(&remote));let second=signed_own(&body,&peer_aik);
    body["seq"]=json!(3);body["prev"]=json!(list_head(&second));let third=signed_own(&body,&peer_aik);
    // New peer pin at seq3 has no complete proof back to genesis.
    h.close();let(mut gap,gap_bundle,_)=prepared_proposal_fixture();
    gap.run(&oid("rec-gap-pin"),json!({"verify_device_chain":{"userId":RECIPIENT_USER,"lists":[third.clone()],"allowFirstUse":true}}));
    assert_eq!(gap.fails(inspect_recipients(json!(list_head(&gap_bundle)),json!(list_head(&third)),json!([kp]))),"command_failed");
    gap.close();h.open();
    let mut conflict:Value=serde_json::from_slice(&b64(&remote["listBody"])).unwrap();conflict["devices"][0]["platform"]=json!("ios");
    let fork=signed_own(&conflict,&peer_aik);
    h.run(&oid("rec-peer-fork"),json!({"verify_device_chain":{"userId":RECIPIENT_USER,"lists":[fork]}}));
    assert_eq!(h.fails(command.clone()),"command_failed");h.reopen();assert_eq!(h.fails(command),"command_failed");
    drop(h);drop(peer);
    // Independently prove local retirement refuses otherwise-valid peer bytes.
    let(mut retired,mut remote_host,own2,peer2,aik2,_)=recipient_fixture();let kp2=package(&mut remote_host);
    let mut body:Value=serde_json::from_slice(&b64(&own2["listBody"])).unwrap();body["seq"]=json!(2);body["prev"]=json!(list_head(&own2));body["devices"]=json!([sibling(B_ID,79).0]);
    let removed=signed_own(&body,&aik2);retired.run(&oid("rec-self-remove"),own_chain(removed.clone()));
    retired.run(&oid("rec-self-remove-history"),history(&[public_list(&own2),removed.clone()]));
    let cmd=inspect_recipients(json!(list_head(&removed)),json!(list_head(&peer2)),json!([kp2]));
    assert_eq!(retired.fails(cmd.clone()),"command_failed");retired.reopen();assert_eq!(retired.fails(cmd),"command_failed");
}
#[test]
fn recipient_packages_follow_both_ordered_heads_and_bind_receipt_digest() {
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    peer.run(&oid("rec-remote-own-pin"),json!({"own_identity":{}}));
    peer.run(&oid("rec-remote-history"),json!({"authority_history":{"userId":RECIPIENT_USER}}));
    let proposal=peer.run(&oid("rec-remote-proposal"),proposal_cmd(&list_head(&remote),TS+210,json!([])));
    peer.run(&oid("rec-remote-activate"),ordered(RECIPIENT_USER,&proposal["batch"]));
    h.run(&oid("rec-admit-peer"),ordered(RECIPIENT_USER,&proposal["batch"]));
    let local=h.run(&oid("rec-local-proposal"),proposal_cmd(&list_head(&own),TS+211,json!([])));
    h.run(&oid("rec-admit-local"),ordered(ACCOUNT,&local["batch"]));
    let oh=list_head(&local["batch"]["list"]);let ph=list_head(&proposal["batch"]["list"]);
    let command=inspect_recipients(json!(oh),json!(ph),json!([kp]));
    let op=oid("rec-ordered-inspection");let result=h.run(&op,command.clone());
    assert_eq!(result["ownHead"],oh);assert_eq!(result["peerHead"],ph);
    let mut changed=command.clone();changed["inspect_dm_recipients"]["expectedPeerHead"]=json!(list_head(&remote));
    assert_eq!(err_code(&h.prepare(&op,changed)),"operation_conflict");
    h.reopen();assert_eq!(h.run(&oid("rec-ordered-reopen"),command),result);
    assert_eq!(h.fails(inspect_recipients(json!(list_head(&own)),json!(list_head(&remote)),json!([kp]))),"command_failed");
}

const DM_CONVERSATION:&str="21a9edb0-23cd-4436-8648-b10bb5641091";
fn prepare_dm(conversation:&str,own:&Value,peer:&Value,packages:Value)->Value {
    json!({"prepare_dm_group":{"conversationId":conversation,"peerUserId":RECIPIENT_USER,
        "expectedOwnHead":list_head(own),"expectedPeerHead":list_head(peer),"keyPackages":packages}})
}
fn read_dm(conversation:&str)->Value {json!({"dm_group_candidate":{"conversationId":conversation}})}
fn candidate_hash(body:&Value)->String {
    let mut hash=Sha256::new();hash.update(b"kachd/native/dm-candidate/v1\0");hash.update(body["epoch"].as_u64().unwrap().to_be_bytes());
    for field in ["conversationId","peerUserId","creatorUserId","creatorDeviceId","groupId","ownHead","peerHead","header","commit","welcome","groupInfo"] {
        let bytes=body[field].as_str().unwrap().as_bytes();hash.update((bytes.len() as u32).to_be_bytes());hash.update(bytes);
    }
    let refs=body["keyPackageRefs"].as_array().unwrap();hash.update((refs.len() as u32).to_be_bytes());
    for r in refs {let bytes=r.as_str().unwrap().as_bytes();hash.update((bytes.len() as u32).to_be_bytes());hash.update(bytes);}
    URL_SAFE_NO_PAD.encode(hash.finalize())
}
#[test]
fn dm_group_preparation_uses_verified_recipients_retains_exact_artifact_and_interoperates() {
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    assert_eq!(h.run(&oid("dm-empty"),read_dm(DM_CONVERSATION))["status"],"none");
    let command=prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp]));
    let id=oid("dm-create");let result=h.run(&id,command.clone());
    assert_eq!(result["kind"],"dm_group_candidate");assert_eq!(result["status"],"pending");
    let body=&result["candidate"]["body"];
    assert_eq!(body["conversationId"],DM_CONVERSATION);assert_eq!(body["peerUserId"],RECIPIENT_USER);
    assert_eq!(body["creatorUserId"],ACCOUNT);assert_eq!(body["creatorDeviceId"],DEVICE);assert_eq!(body["epoch"],0);
    assert_eq!(result["candidate"]["hash"],candidate_hash(body));
    assert_eq!(uuid_raw(body["groupId"].as_str().unwrap())[6]>>4,4);
    let header:Value=serde_json::from_slice(&b64(&body["header"])).unwrap();
    assert_eq!(header,json!({"v":1,"epoch":0,"kind":"commit","notify":false,"adds":[{"u":RECIPIENT_USER,"d":RECIPIENT_DEVICE}],"removes":[]}));
    assert_eq!(body["keyPackageRefs"].as_array().unwrap().len(),1);
    assert_eq!(h.run(&oid("dm-identical-request"),command),result);
    h.run(&oid("dm-consume-result"),json!({"acknowledge_result":{"targetOperationId":id}}));
    h.reopen();assert_eq!(h.run(&oid("dm-recover"),read_dm(DM_CONVERSATION)),result);
    // A real independent OpenMLS recipient can use the generated Welcome.
    let joined=peer.run(&oid("dm-peer-welcome"),json!({"join_welcome":{"wire":body["welcome"]}}));
    assert_eq!(joined["epoch"],1);assert_eq!(joined["groupId"],body["groupId"].as_str().unwrap().replace('-',""));
}
#[test]
fn dm_group_preparation_cannot_be_advanced_by_prototype_commands_or_retargeted() {
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let result=h.run(&oid("dm-prototype-fence"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));
    let gid=result["candidate"]["body"]["groupId"].as_str().unwrap().replace('-',"");
    for command in [json!({"merge_pending":{"groupId":gid}}),json!({"clear_pending":{"groupId":gid}}),
        json!({"encrypt":{"groupId":gid,"plaintext":"00","aad":""}}),
        json!({"process":{"groupId":gid,"wire":"00","expectedAad":""}}),
        json!({"commit":{"groupId":gid,"adds":[],"removes":[],"aad":""}})] {
        assert_eq!(h.fails(command),"command_failed");
    }
    let next_package=package(&mut peer);
    assert_eq!(h.fails(prepare_dm(DM_CONVERSATION,&own,&remote,json!([next_package]))),"command_failed");
    assert_eq!(h.fails(prepare_dm("21a9edb0-23cd-4436-8648-b10bb5641092",&own,&remote,json!([kp]))),"command_failed");
    h.reopen();assert_eq!(h.run(&oid("dm-preserved"),read_dm(DM_CONVERSATION)),result);
}
#[test]
fn dm_group_preparation_aborts_atomically_and_never_releases_before_confirm() {
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let command=prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp]));let before=h.stored.clone();let pending=h.pending();
    let staged=data(h.prepare(&oid("dm-abort"),command.clone()));
    assert!(staged.get("result").is_none());assert!(h.pending()==pending);
    data(call(&h.req("abort",json!({"transactionId":staged["transactionId"]}))));
    assert!(h.stored==before);h.reopen();assert_eq!(h.run(&oid("dm-after-abort"),read_dm(DM_CONVERSATION))["status"],"none");
    assert_eq!(h.run(&oid("dm-after-abort-create"),command)["status"],"pending");
}
#[test]
fn dm_group_preparation_rejects_stale_authority_and_preserves_queued_bytes_after_retirement() {
    let _g=serial();let(mut h,mut peer,own,remote,aik,_)=recipient_fixture();let kp=package(&mut peer);
    let mut bad=prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp]));bad["prepare_dm_group"]["expectedOwnHead"]=json!(URL_SAFE_NO_PAD.encode([0u8;32]));
    assert_eq!(h.fails(bad),"command_failed");
    assert_eq!(h.run(&oid("dm-no-state-after-error"),read_dm(DM_CONVERSATION))["status"],"none");
    let queued=h.run(&oid("dm-before-retire"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));
    let mut body:Value=serde_json::from_slice(&b64(&own["listBody"])).unwrap();body["seq"]=json!(2);body["prev"]=json!(list_head(&own));body["devices"]=json!([sibling(B_ID,91).0]);
    let removed=signed_own(&body,&aik);h.run(&oid("dm-retire-own"),own_chain(removed.clone()));
    h.run(&oid("dm-retire-history"),history(&[public_list(&own),removed.clone()]));
    assert_eq!(h.fails(prepare_dm(DM_CONVERSATION,&removed,&remote,json!([kp]))),"command_failed");
    h.reopen();assert_eq!(h.run(&oid("dm-retired-recovery"),read_dm(DM_CONVERSATION)),queued);
    // Recovery is already-created public wire, never fresh signing or delivery permission.
}
#[test]
fn dm_group_preparation_schema_does_not_accept_host_rosters_headers_or_ids() {
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    for (field,value) in [("roster",json!({})),("header",json!("00")),("groupId",json!(DM_CONVERSATION)),("notify",json!(true))] {
        let mut command=prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp]));command["prepare_dm_group"][field]=value;
        assert_eq!(h.fails(command),"invalid_input");
    }
    assert_eq!(h.fails(json!({"prepare_dm_group":[]})),"invalid_input");
    assert_eq!(h.fails(read_dm("invalid")),"invalid_input");
    assert_eq!(h.run(&oid("dm-schema-unchanged"),read_dm(DM_CONVERSATION))["status"],"none");
}

#[cfg(target_os="windows")]
#[test]
#[ignore = "requires captured hash-bound pre-DM native library on owning Windows host"]
fn dm_group_actual_prior_decoder_rejects_policy_state_without_affecting_legacy_snapshots() {
    use std::{ffi::c_void,os::windows::ffi::OsStrExt};
    #[link(name="kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(path:*const u16)->*mut c_void;
        fn GetProcAddress(handle:*mut c_void,name:*const u8)->*mut c_void;
        fn FreeLibrary(handle:*mut c_void)->i32;
    }
    struct Library(*mut c_void);
    impl Drop for Library {fn drop(&mut self){unsafe{FreeLibrary(self.0);}}}
    type Call=unsafe extern "C" fn(*const u8,usize,*mut usize)->*mut u8;
    type Free=unsafe extern "C" fn(*mut u8,usize);
    let _g=serial();
    let path=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../artifacts/native-live-20261024/pre-dm-preparation-kachd-secure-ceba384.dll").canonicalize().expect("captured prior binary required");
    let bytes=std::fs::read(&path).expect("captured prior binary unreadable");
    let hash=Sha256::digest(&bytes).iter().map(|b|format!("{b:02x}")).collect::<String>();
    assert_eq!(hash,"9b3176c296c9e44135a019cabbeb5c06c234935d03e6b9131a0ae85656808add","prior binary digest differs");
    let wide=path.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
    // Test-only load of an explicitly captured/hash-bound owning-project binary.
    // Production NativeMlsBridge retains its code-assets-only loader.
    let library=Library(unsafe{LoadLibraryW(wide.as_ptr())});assert!(!library.0.is_null(),"prior binary load failed");
    let call_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_call\0".as_ptr())};
    let free_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_free\0".as_ptr())};
    assert!(!call_ptr.is_null()&&!free_ptr.is_null(),"prior binary ABI absent");
    let prior_call:Call=unsafe{std::mem::transmute(call_ptr)};
    let prior_free:Free=unsafe{std::mem::transmute(free_ptr)};
    let old=|request:&Value|->Value {
        let input=serde_json::to_vec(request).unwrap();let mut length=0usize;
        let output=unsafe{prior_call(input.as_ptr(),input.len(),&mut length)};
        assert!(!output.is_null()&&length>0&&length<=16*1024*1024,"prior binary output invalid");
        let value=serde_json::from_slice(unsafe{std::slice::from_raw_parts(output,length)}).expect("prior binary response malformed");
        unsafe{prior_free(output,length)};value
    };
    let version=data(old(&json!({"op":"version"})));assert_eq!(version["recipientKeyPackagesVersion"],1);assert!(version.get("dmGroupPreparationVersion").is_none());

    let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let storage_key=URL_SAFE_NO_PAD.encode(h.key);
    let open=|snapshot:&str|json!({"op":"open","accountId":ACCOUNT,"deviceId":DEVICE,"storageKey":storage_key,"snapshot":snapshot});
    let accepted=data(old(&open(&h.v1())));
    data(old(&json!({"op":"close","accountId":ACCOUNT,"deviceId":DEVICE,"handle":accepted["handle"]})));
    let result=h.run(&oid("dm-fence-create"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));
    let offset=4+ACCOUNT.len()+4+DEVICE.len()+8;
    assert_eq!(h.snapshot_plaintext()[offset],5);
    assert_eq!(err_code(&old(&open(&h.v1()))),"snapshot_rejected");
    h.reopen();assert_eq!(h.run(&oid("dm-fence-read"),read_dm(DM_CONVERSATION)),result);
    h.run(&oid("dm-combined-proposal-fence"),proposal_cmd(&list_head(&own),TS+222,json!([])));
    assert_eq!(h.snapshot_plaintext()[offset],7);
    assert_eq!(err_code(&old(&open(&h.v1()))),"snapshot_rejected");
    h.reopen();assert_eq!(h.run(&oid("dm-combined-fence-read"),read_dm(DM_CONVERSATION)),result);
}

#[test]
fn dm_group_preparation_adds_every_other_own_and_peer_device_in_canonical_order() {
    let _g=serial();let(mut h,mut peer,own,remote,aik,_)=recipient_fixture();
    let(mut other,other_bundle,_)=enrollment_fixture(ACCOUNT,B_ID);let other_kp=package(&mut other);let peer_kp=package(&mut peer);
    let mut list:Value=serde_json::from_slice(&b64(&own["listBody"])).unwrap();
    let second:Value=serde_json::from_slice(&b64(&other_bundle["listBody"])).unwrap();
    list["seq"]=json!(2);list["prev"]=json!(list_head(&own));list["devices"]=json!([list["devices"][0],second["devices"][0]]);
    let added=signed_own(&list,&aik);h.run(&oid("dm-own-device-add"),own_chain(added.clone()));h.run(&oid("dm-own-device-history"),history(&[public_list(&own),added.clone()]));
    // Input order is deliberately the opposite of canonical recipient order.
    let queued=h.run(&oid("dm-multiple-recipients"),prepare_dm(DM_CONVERSATION,&added,&remote,json!([peer_kp,other_kp])));
    let body=&queued["candidate"]["body"];let header:Value=serde_json::from_slice(&b64(&body["header"])).unwrap();
    assert_eq!(header["adds"],json!([{"u":ACCOUNT,"d":B_ID},{"u":RECIPIENT_USER,"d":RECIPIENT_DEVICE}]));
    for (recipient,tag) in [(&mut other,"dm-other-welcome"),(&mut peer,"dm-peer-multi-welcome")] {
        let joined=recipient.run(&oid(tag),json!({"join_welcome":{"wire":body["welcome"]}}));
        assert_eq!(joined["epoch"],1);assert_eq!(joined["groupId"],body["groupId"].as_str().unwrap().replace('-',""));
    }
    h.reopen();assert_eq!(h.run(&oid("dm-multi-reopen"),read_dm(DM_CONVERSATION)),queued);
}

fn outbound_packages(head:&str,count:u8)->Value {
    json!({"outbound_key_packages":{"expectedHead":head,"count":count}})
}
#[test]
fn outbound_packages_are_native_bound_and_survive_journal_recovery() {
    let _g=serial();let(mut h,bundle,_)=prepared_proposal_fixture();
    let head=list_head(&bundle);let command=outbound_packages(&head,2);let id=oid("outbound-issue");
    let result=h.run(&id,command.clone());
    assert_eq!(keys(&result),vec!["deviceId","head","keyPackages","kind","userId"]);
    assert_eq!(result["userId"],ACCOUNT);assert_eq!(result["deviceId"],DEVICE);assert_eq!(result["head"],head);
    assert_eq!(result["kind"],"outbound_key_packages");
    let decoder=kachd_secure_core_spike::Engine::new(kachd_secure_core_spike::WirePolicy::PureCiphertext);
    let mut refs=std::collections::BTreeSet::new();
    for package in result["keyPackages"].as_array().unwrap() {
        assert_eq!(keys(package),vec!["expiresAt","keyPackageRef","wire"]);
        let wire=package["wire"].as_str().unwrap();
        let bytes=(0..wire.len()).step_by(2).map(|i|u8::from_str_radix(&wire[i..i+2],16).unwrap()).collect::<Vec<_>>();
        let binding=decoder.key_package_binding(&bytes).unwrap();
        assert_eq!(binding.identity,format!("kachd/v1/{ACCOUNT}/{DEVICE}").as_bytes());
        assert_eq!(URL_SAFE_NO_PAD.encode(binding.reference),package["keyPackageRef"]);
        assert_eq!(binding.expires_at,package["expiresAt"].as_u64().unwrap());
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        assert!(binding.expires_at>now && binding.expires_at<=now+30*24*3600);
        assert!(refs.insert(package["keyPackageRef"].as_str().unwrap()));
    }
    assert_eq!(refs.len(),2);
    h.reopen();let replay=data(h.prepare(&id,command.clone()));assert_eq!(replay["replayed"],true);
    assert_eq!(h.pending()["results"].as_array().unwrap().iter().find(|r|r["operationId"]==id).unwrap()["result"],result);
    assert_eq!(err_code(&h.prepare(&id,outbound_packages(&head,1))),"operation_conflict");
}
#[test]
fn outbound_packages_abort_without_releasing_material_or_changing_committed_state() {
    let _g=serial();let(mut h,bundle,_)=prepared_proposal_fixture();
    let before=h.stored.clone();let pending=h.pending();
    let prepared=data(h.prepare(&oid("outbound-abort"),outbound_packages(&list_head(&bundle),1)));
    assert!(prepared.get("result").is_none());assert_eq!(h.pending(),pending);
    data(call(&h.req("abort",json!({"transactionId":prepared["transactionId"]}))));
    assert_eq!(h.stored,before);h.reopen();assert_eq!(h.pending(),pending);
}
#[test]
fn outbound_packages_require_complete_current_eligible_own_authority_and_exact_input() {
    let _g=serial();let(mut h,bundle,_)=own_fixture();let head=list_head(&bundle);
    assert_eq!(h.fails(outbound_packages(&head,1)),"command_failed");
    h.run(&oid("outbound-pin"),json!({"own_identity":{}}));
    h.run(&oid("outbound-history"),history_state());
    assert_eq!(h.fails(outbound_packages(&URL_SAFE_NO_PAD.encode([0u8;32]),1)),"command_failed");
    for input in [json!([]),Value::Null,json!({"count":0,"expectedHead":head}),
        json!({"count":11,"expectedHead":head}),json!({"count":1,"expectedHead":""}),
        json!({"count":1,"expectedHead":head,"userId":ACCOUNT}),
        json!({"count":1,"expectedHead":head,"lastResort":true})] {
        assert_eq!(h.fails(json!({"outbound_key_packages":input})),"invalid_input");
    }
    let intent=h.run(&oid("outbound-retire-intent"),create_intent(DEVICE,&head));
    let proposal=h.run(&oid("outbound-retire-proposal"),proposal_cmd(&head,TS+210,json!([{"referenceSequence":1,"intent":intent["intent"]}])));
    h.run(&oid("outbound-retire-admit"),ordered(ACCOUNT,&proposal["batch"]));
    assert_eq!(h.fails(outbound_packages(&list_head(&proposal["batch"]["list"]),1)),"command_failed");
    h.reopen();assert_eq!(h.fails(outbound_packages(&head,1)),"command_failed");
}


fn dm_acceptance_command(result:&Value)->Value {
    let b=&result["candidate"]["body"];
    let mut a=json!({"conversationId":b["conversationId"],"groupId":b["groupId"],
        "reservationId":"4c7c28ee-702f-41f3-a54e-a147fe18cd68","candidateHash":result["candidate"]["hash"],
        "acceptanceHash":"", "sequence":1,"epoch":1});
    dm_acceptance_rehash(&mut a);
    json!({"admit_dm_group":a})
}
fn dm_acceptance_rehash(a:&mut Value){
    let mut h=Sha256::new();h.update(b"kachd/ds/dm-acceptance/v1\0");h.update(a["sequence"].as_u64().unwrap().to_be_bytes());h.update(a["epoch"].as_u64().unwrap().to_be_bytes());
    for field in [a["conversationId"].as_str().unwrap(),a["groupId"].as_str().unwrap(),a["reservationId"].as_str().unwrap(),a["candidateHash"].as_str().unwrap(),ACCOUNT,DEVICE]{
        h.update((field.len() as u32).to_be_bytes());h.update(field.as_bytes());
    }
    a["acceptanceHash"]=json!(URL_SAFE_NO_PAD.encode(h.finalize()));
}
fn dm_admission_read()->Value {json!({"dm_group_admission":{"conversationId":DM_CONVERSATION}})}
#[test]
fn dm_admission_merges_exact_candidate_recovers_after_persist_without_confirm_and_ack(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let pending=h.run(&oid("dm-admission-prepare"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));
    assert_eq!(h.run(&oid("dm-admission-empty"),dm_admission_read())["status"],"none");
    let command=dm_acceptance_command(&pending);let operation=oid("dm-admission-lost-confirm");
    let p=data(h.prepare(&operation,command.clone()));assert!(p.get("result").is_none());
    // Persist, then simulate losing confirm and all in-memory caller objects.
    h.persist(&p);h.reopen();
    let journal=h.pending();let result=journal["results"].as_array().unwrap().iter().find(|x|x["operationId"]==operation).unwrap()["result"].clone();
    assert_eq!(result["kind"],"dm_group_admission");assert_eq!(result["status"],"admitted");
    assert_eq!(result["admission"]["acceptance"],command["admit_dm_group"]);
    assert_eq!(result["admission"]["creatorUserId"],ACCOUNT);assert_eq!(result["admission"]["creatorDeviceId"],DEVICE);
    h.run(&oid("dm-admission-ack"),json!({"acknowledge_result":{"targetOperationId":operation}}));h.reopen();
    assert_eq!(h.run(&oid("dm-admission-durable-reader"),dm_admission_read()),result);
    assert_eq!(h.run(&oid("dm-admission-new-op-replay"),command.clone()),result);
    let read=h.run(&oid("dm-admission-public-candidate"),read_dm(DM_CONVERSATION));assert_eq!(read["status"],"admitted");assert_eq!(read["candidate"],pending["candidate"]);
    let gid=pending["candidate"]["body"]["groupId"].as_str().unwrap().replace('-',"");
    for cmd in [json!({"merge_pending":{"groupId":gid}}),json!({"clear_pending":{"groupId":gid}}),json!({"encrypt":{"groupId":gid,"plaintext":"00","aad":""}}),json!({"commit":{"groupId":gid,"adds":[],"removes":[],"aad":""}}),json!({"process":{"groupId":gid,"wire":"00","expectedAad":""}})] {assert_eq!(h.fails(cmd),"command_failed");}
    assert_eq!(h.fails(prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp]))),"command_failed");
    let joined=peer.run(&oid("dm-admission-peer-welcome"),json!({"join_welcome":{"wire":pending["candidate"]["body"]["welcome"]}}));assert_eq!(joined["epoch"],1);
}
#[test]
fn dm_admission_aborts_without_advancing_and_rejects_scope_hash_and_rebinding(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let pending=h.run(&oid("dm-admission-abort-base"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));
    let command=dm_acceptance_command(&pending);let before=h.stored.clone();let q=data(h.prepare(&oid("dm-admission-abort"),command.clone()));
    data(call(&h.req("abort",json!({"transactionId":q["transactionId"]}))));assert!(h.stored==before);h.reopen();
    assert_eq!(h.run(&oid("dm-still-pending"),read_dm(DM_CONVERSATION))["status"],"pending");
    for field in ["conversationId","groupId","candidateHash","acceptanceHash"] {
        let mut bad=command.clone();bad["admit_dm_group"][field]=json!(if field.ends_with("Id"){DM_CONVERSATION.to_string()}else{URL_SAFE_NO_PAD.encode([0u8;32])});
        if field=="conversationId"{bad["admit_dm_group"][field]=json!("21a9edb0-23cd-4436-8648-b10bb5641092");}
        if field!="acceptanceHash"{dm_acceptance_rehash(&mut bad["admit_dm_group"]);}
        assert_eq!(h.fails(bad),"command_failed");
    }
    let operation=oid("dm-admit-once");let result=h.run(&operation,command.clone());
    let mut changed=command.clone();changed["admit_dm_group"]["reservationId"]=json!(DM_CONVERSATION);dm_acceptance_rehash(&mut changed["admit_dm_group"]);
    assert_eq!(err_code(&h.prepare(&operation,changed.clone())),"operation_conflict");assert_eq!(h.fails(changed),"command_failed");
    assert_eq!(h.run(&oid("dm-rebinding-preserved"),dm_admission_read()),result);
}
#[test]
fn dm_admission_schema_rejects_extra_missing_nonobject_invalid_and_non_uuid_scope(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let pending=h.run(&oid("dm-schema-admission-base"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));let command=dm_acceptance_command(&pending);
    for (field,value) in [("epoch",json!(0)),("sequence",json!(2)),("groupId",json!("x")),("candidateHash",json!("AA==")),("roster",json!({})),("creatorUserId",json!(ACCOUNT))]{
        let mut c=command.clone();c["admit_dm_group"][field]=value;assert_eq!(h.fails(c),"invalid_input");
    }
    let mut missing=command.clone();missing["admit_dm_group"].as_object_mut().unwrap().remove("reservationId");assert_eq!(h.fails(missing),"invalid_input");
    assert_eq!(h.fails(json!({"admit_dm_group":[]})),"invalid_input");assert_eq!(h.fails(json!({"dm_group_admission":[]})),"invalid_input");
    let mut bad=command.clone();bad["admit_dm_group"]["epoch"]=json!(1.0);assert_eq!(h.fails(bad),"invalid_input");
    assert_eq!(h.run(&oid("dm-schema-admission-final"),read_dm(DM_CONVERSATION))["status"],"pending");
}
#[test]
fn dm_admission_survives_local_retirement_without_granting_fresh_authority(){
    let _g=serial();let(mut h,mut peer,own,remote,aik,_)=recipient_fixture();let kp=package(&mut peer);
    let pending=h.run(&oid("dm-admission-retire-base"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));let command=dm_acceptance_command(&pending);
    let mut body:Value=serde_json::from_slice(&b64(&own["listBody"])).unwrap();body["seq"]=json!(2);body["prev"]=json!(list_head(&own));body["devices"]=json!([sibling(B_ID,91).0]);
    let removed=signed_own(&body,&aik);h.run(&oid("dm-admission-retire-own"),own_chain(removed.clone()));h.run(&oid("dm-admission-retire-history"),history(&[public_list(&own),removed]));
    let result=h.run(&oid("dm-admission-after-retirement"),command.clone());h.reopen();assert_eq!(h.run(&oid("dm-admission-retired-recovery"),dm_admission_read()),result);
    assert_eq!(h.run(&oid("dm-admission-retired-replay"),command),result);
}
#[cfg(target_os="windows")]
#[test]
#[ignore = "requires captured hash-bound pre-admission native library on owning Windows host"]
fn dm_admission_actual_prior_decoder_accepts_pending_and_refuses_admitted_snapshots() {
    use std::{ffi::c_void,os::windows::ffi::OsStrExt};
    #[link(name="kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(path:*const u16)->*mut c_void;
        fn GetProcAddress(handle:*mut c_void,name:*const u8)->*mut c_void;
        fn FreeLibrary(handle:*mut c_void)->i32;
    }
    struct Library(*mut c_void);
    impl Drop for Library {fn drop(&mut self){unsafe{FreeLibrary(self.0);}}}
    type Call=unsafe extern "C" fn(*const u8,usize,*mut usize)->*mut u8;
    type Free=unsafe extern "C" fn(*mut u8,usize);
    let _g=serial();
    let path=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../artifacts/native-live-20261024/pre-dm-admission-kachd-secure-a39dec2.dll").canonicalize().expect("captured prior binary required");
    let bytes=std::fs::read(&path).expect("captured prior binary unreadable");
    let hash=Sha256::digest(&bytes).iter().map(|b|format!("{b:02x}")).collect::<String>();
    assert_eq!(hash,"36998013d7db29277f962c0ef83d4b5c9191a036ecab31a958463bdbece819fc","prior binary digest differs");
    let wide=path.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
    // Test-only load of an explicitly captured/hash-bound owning-project binary.
    // Production NativeMlsBridge retains its code-assets-only loader.
    let library=Library(unsafe{LoadLibraryW(wide.as_ptr())});assert!(!library.0.is_null(),"prior binary load failed");
    let call_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_call\0".as_ptr())};
    let free_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_free\0".as_ptr())};
    assert!(!call_ptr.is_null()&&!free_ptr.is_null(),"prior binary ABI absent");
    let prior_call:Call=unsafe{std::mem::transmute(call_ptr)};
    let prior_free:Free=unsafe{std::mem::transmute(free_ptr)};
    let old=|request:&Value|->Value {
        let input=serde_json::to_vec(request).unwrap();let mut length=0usize;
        let output=unsafe{prior_call(input.as_ptr(),input.len(),&mut length)};
        assert!(!output.is_null()&&length>0&&length<=16*1024*1024,"prior binary output invalid");
        let value=serde_json::from_slice(unsafe{std::slice::from_raw_parts(output,length)}).expect("prior binary response malformed");
        unsafe{prior_free(output,length)};value
    };
    let version=data(old(&json!({"op":"version"})));assert_eq!(version["recipientKeyPackagesVersion"],1);assert_eq!(version["dmGroupPreparationVersion"],1);assert_eq!(version["outboundKeyPackagesVersion"],1);assert!(version.get("dmGroupAdmissionVersion").is_none());


    let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let storage_key=URL_SAFE_NO_PAD.encode(h.key);
    let open=|snapshot:&str|json!({"op":"open","accountId":ACCOUNT,"deviceId":DEVICE,"storageKey":storage_key,"snapshot":snapshot});
    let old_accepts=|snapshot:&str|{let accepted=data(old(&open(snapshot)));data(old(&json!({"op":"close","accountId":ACCOUNT,"deviceId":DEVICE,"handle":accepted["handle"]})));};
    old_accepts(&h.v1());
    let result=h.run(&oid("dm-admission-fence-prepare"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));
    let offset=4+ACCOUNT.len()+4+DEVICE.len()+8;assert_eq!(h.snapshot_plaintext()[offset],5);
    old_accepts(&h.v1());
    h.run(&oid("dm-admission-fence-merge"),dm_acceptance_command(&result));assert_eq!(h.snapshot_plaintext()[offset],13);
    assert_eq!(err_code(&old(&open(&h.v1()))),"snapshot_rejected");
    h.reopen();assert_eq!(h.run(&oid("dm-admission-fence-read"),dm_admission_read())["status"],"admitted");
    h.run(&oid("dm-admission-combined-proposal"),proposal_cmd(&list_head(&own),TS+222,json!([])));
    assert_eq!(h.snapshot_plaintext()[offset],15);assert_eq!(err_code(&old(&open(&h.v1()))),"snapshot_rejected");
    h.reopen();assert_eq!(h.run(&oid("dm-admission-combined-read"),dm_admission_read())["status"],"admitted");
}

#[test]
fn dm_admission_uses_reserved_control_slot_without_consuming_or_overwriting_artifacts(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let pending=h.run(&oid("dm-capacity-candidate"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));let command=dm_acceptance_command(&pending);
    for entry in h.pending()["results"].as_array().unwrap().clone(){h.run(&oid("dm-capacity-clear-fixture"),json!({"acknowledge_result":{"targetOperationId":entry["operationId"]}}));}
    let mut artifacts=vec![];for _ in 0..32{let id=oid("dm-capacity-artifact");h.run(&id,create_intent(DEVICE,&list_head(&own)));artifacts.push(id);}
    let control=oid("dm-capacity-accept");let result=h.run(&control,command.clone());assert_eq!(result["status"],"admitted");h.reopen();
    let entries=h.pending()["results"].as_array().unwrap().clone();assert_eq!(entries.len(),33);
    for id in &artifacts{assert!(entries.iter().any(|e|e["operationId"]==*id));}
    assert_eq!(data(h.prepare(&control,command))["replayed"],true);assert_eq!(h.fails(dm_admission_read()),"journal_full");
    h.run(&oid("dm-capacity-ack-control"),json!({"acknowledge_result":{"targetOperationId":control}}));
    assert_eq!(h.run(&oid("dm-capacity-read-control"),dm_admission_read()),result);
}


fn dm_closure_command(result:&Value)->Value{
    let b=&result["candidate"]["body"];let mut r=json!({"conversationId":b["conversationId"],"groupId":b["groupId"],"reservationId":"4c7c28ee-702f-41f3-a54e-a147fe18cd68","candidateHash":result["candidate"]["hash"],"reason":"expired","resolutionHash":""});dm_closure_rehash(&mut r);json!({"close_dm_group":r})
}
fn dm_closure_rehash(r:&mut Value){
    let mut h=Sha256::new();h.update(b"kachd/ds/dm-resolution/v1\0");
    for text in [r["conversationId"].as_str().unwrap(),r["groupId"].as_str().unwrap(),r["reservationId"].as_str().unwrap(),r["candidateHash"].as_str().unwrap(),ACCOUNT,DEVICE,r["reason"].as_str().unwrap()]{h.update((text.len() as u32).to_be_bytes());h.update(text.as_bytes());}r["resolutionHash"]=json!(URL_SAFE_NO_PAD.encode(h.finalize()));
}
fn dm_closure_read()->Value{json!({"dm_group_closure":{"conversationId":DM_CONVERSATION}})}
#[test]
fn dm_closure_retains_wire_and_keys_excludes_admission_and_allows_only_fresh_package_replacement(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let first=h.run(&oid("dm-close-first-prepare"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));
    let command=dm_closure_command(&first);let operation=oid("dm-close-first");let closed=h.run(&operation,command.clone());assert_eq!(closed["status"],"closed");assert_eq!(closed["closure"]["order"],1);assert_eq!(closed["closure"]["resolution"],command["close_dm_group"]);
    h.run(&oid("dm-close-ack"),json!({"acknowledge_result":{"targetOperationId":operation}}));h.reopen();assert_eq!(h.run(&oid("dm-close-reader"),dm_closure_read()),closed);assert_eq!(h.run(&oid("dm-close-replay"),command.clone()),closed);
    let retained=h.run(&oid("dm-close-retained"),read_dm(DM_CONVERSATION));assert_eq!(retained["status"],"closed");assert_eq!(retained["candidate"],first["candidate"]);
    assert_eq!(h.fails(dm_acceptance_command(&first)),"command_failed");
    assert_eq!(h.fails(prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp]))),"command_failed");
    let gid=first["candidate"]["body"]["groupId"].as_str().unwrap().replace('-',"");
    for cmd in [json!({"merge_pending":{"groupId":gid}}),json!({"clear_pending":{"groupId":gid}}),json!({"encrypt":{"groupId":gid,"plaintext":"00","aad":""}}),json!({"commit":{"groupId":gid,"adds":[],"removes":[],"aad":""}}),json!({"process":{"groupId":gid,"wire":"00","expectedAad":""}})]{assert_eq!(h.fails(cmd),"command_failed");}
    let fresh=package(&mut peer);let second=h.run(&oid("dm-close-second-prepare"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([fresh])));
    assert_eq!(second["status"],"pending");assert_ne!(second["candidate"]["body"]["groupId"],first["candidate"]["body"]["groupId"]);assert_eq!(h.run(&oid("dm-close-prefers-active"),read_dm(DM_CONVERSATION)),second);
    let second_closed=h.run(&oid("dm-close-second"),dm_closure_command(&second));assert_eq!(second_closed["closure"]["order"],2);h.reopen();assert_eq!(h.run(&oid("dm-close-latest-reader"),dm_closure_read()),second_closed);assert_eq!(h.run(&oid("dm-close-latest-candidate"),read_dm(DM_CONVERSATION))["candidate"],second["candidate"]);
}
#[test]
fn dm_closure_abort_and_persist_without_confirm_keep_exact_independent_recovery(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);let first=h.run(&oid("dm-close-crash-base"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));let command=dm_closure_command(&first);
    let before=h.stored.clone();let staged=data(h.prepare(&oid("dm-close-abort"),command.clone()));assert!(staged.get("result").is_none());data(call(&h.req("abort",json!({"transactionId":staged["transactionId"]}))));assert!(h.stored==before);h.reopen();assert_eq!(h.run(&oid("dm-close-abort-read"),read_dm(DM_CONVERSATION))["status"],"pending");
    let operation=oid("dm-close-lost-confirm");let p=data(h.prepare(&operation,command.clone()));h.persist(&p);h.reopen();let pending=h.pending();let recovered=pending["results"].as_array().unwrap().iter().find(|e|e["operationId"]==operation).unwrap()["result"].clone();assert_eq!(recovered["status"],"closed");assert_eq!(h.run(&oid("dm-close-crash-reader"),dm_closure_read()),recovered);
}
#[test]
fn dm_closure_schema_hash_scope_and_immutable_rebinding_are_enforced(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);let first=h.run(&oid("dm-close-schema-base"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));let command=dm_closure_command(&first);
    for(field,value)in[("reason",json!("cancelled")),("groupId",json!("x")),("resolutionHash",json!("AA==")),("order",json!(1)),("creatorUserId",json!(ACCOUNT))]{let mut bad=command.clone();bad["close_dm_group"][field]=value;assert_eq!(h.fails(bad),"invalid_input");}
    assert_eq!(h.fails(json!({"close_dm_group":[]})),"invalid_input");assert_eq!(h.fails(json!({"dm_group_closure":[]})),"invalid_input");
    for field in ["conversationId","groupId","candidateHash","resolutionHash"]{
        let mut bad=command.clone();bad["close_dm_group"][field]=json!(if field.ends_with("Id"){ "21a9edb0-23cd-4436-8648-b10bb5641092".to_string()}else{URL_SAFE_NO_PAD.encode([0u8;32])});if field!="resolutionHash"{dm_closure_rehash(&mut bad["close_dm_group"]);}assert_eq!(h.fails(bad),"command_failed");
    }
    let operation=oid("dm-close-schema-valid");let result=h.run(&operation,command.clone());let mut changed=command.clone();changed["close_dm_group"]["reason"]=json!("superseded");dm_closure_rehash(&mut changed["close_dm_group"]);
    assert_eq!(err_code(&h.prepare(&operation,changed.clone())),"operation_conflict");assert_eq!(h.fails(changed),"command_failed");assert_eq!(h.run(&oid("dm-close-schema-preserved"),dm_closure_read()),result);
}
#[test]
fn dm_closure_refuses_admitted_group_but_recovers_prepared_state_after_own_retirement(){
    let _g=serial();let(mut h,mut peer,own,remote,aik,_)=recipient_fixture();let kp=package(&mut peer);let first=h.run(&oid("dm-close-admit-base"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));h.run(&oid("dm-close-admitted"),dm_acceptance_command(&first));assert_eq!(h.fails(dm_closure_command(&first)),"command_failed");
    let other="21a9edb0-23cd-4436-8648-b10bb5641092";let kp=package(&mut peer);let pending=h.run(&oid("dm-close-retire-base"),prepare_dm(other,&own,&remote,json!([kp])));
    let mut body:Value=serde_json::from_slice(&b64(&own["listBody"])).unwrap();body["seq"]=json!(2);body["prev"]=json!(list_head(&own));body["devices"]=json!([sibling(B_ID,91).0]);let removed=signed_own(&body,&aik);h.run(&oid("dm-close-retire-own"),own_chain(removed.clone()));h.run(&oid("dm-close-retire-history"),history(&[public_list(&own),removed]));
    let result=h.run(&oid("dm-close-after-retire"),dm_closure_command(&pending));h.reopen();assert_eq!(h.run(&oid("dm-close-retired-reader"),json!({"dm_group_closure":{"conversationId":other}})),result);
}
#[test]
fn dm_closure_uses_reserved_control_capacity_without_consuming_any_ordinary_artifact(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);let first=h.run(&oid("dm-close-capacity-base"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));
    for e in h.pending()["results"].as_array().unwrap().clone(){h.run(&oid("dm-close-clear-fixture"),json!({"acknowledge_result":{"targetOperationId":e["operationId"]}}));}
    let mut artifacts=vec![];for _ in 0..32{let op=oid("dm-close-capacity-intent");h.run(&op,create_intent(DEVICE,&list_head(&own)));artifacts.push(op);}
    let operation=oid("dm-close-capacity-control");let result=h.run(&operation,dm_closure_command(&first));h.reopen();let entries=h.pending()["results"].as_array().unwrap().clone();assert_eq!(entries.len(),33);for id in artifacts{assert!(entries.iter().any(|e|e["operationId"]==id));}
    assert_eq!(h.fails(dm_closure_read()),"journal_full");h.run(&oid("dm-close-capacity-ack"),json!({"acknowledge_result":{"targetOperationId":operation}}));assert_eq!(h.run(&oid("dm-close-capacity-read"),dm_closure_read()),result);
}
#[cfg(target_os="windows")]
#[test]
#[ignore = "requires captured hash-bound pre-closure native library on owning Windows host"]
fn dm_closure_actual_prior_decoder_accepts_unclosed_state_and_refuses_all_closed_tags() {
    use std::{ffi::c_void,os::windows::ffi::OsStrExt};
    #[link(name="kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(path:*const u16)->*mut c_void;
        fn GetProcAddress(handle:*mut c_void,name:*const u8)->*mut c_void;
        fn FreeLibrary(handle:*mut c_void)->i32;
    }
    struct Library(*mut c_void);
    impl Drop for Library {fn drop(&mut self){unsafe{FreeLibrary(self.0);}}}
    type Call=unsafe extern "C" fn(*const u8,usize,*mut usize)->*mut u8;
    type Free=unsafe extern "C" fn(*mut u8,usize);
    let _g=serial();
    let path=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../artifacts/native-live-20261024/pre-dm-closure-kachd-secure-13eec5c.dll").canonicalize().expect("captured prior binary required");
    let bytes=std::fs::read(&path).expect("captured prior binary unreadable");
    let hash=Sha256::digest(&bytes).iter().map(|b|format!("{b:02x}")).collect::<String>();
    assert_eq!(hash,"64035228d7194d3be10142a2f99cca6bf21fb6135b7f2302240597d6c9eb82e0","prior binary digest differs");
    let wide=path.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
    // Test-only load of an explicitly captured/hash-bound owning-project binary.
    // Production NativeMlsBridge retains its code-assets-only loader.
    let library=Library(unsafe{LoadLibraryW(wide.as_ptr())});assert!(!library.0.is_null(),"prior binary load failed");
    let call_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_call\0".as_ptr())};
    let free_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_free\0".as_ptr())};
    assert!(!call_ptr.is_null()&&!free_ptr.is_null(),"prior binary ABI absent");
    let prior_call:Call=unsafe{std::mem::transmute(call_ptr)};
    let prior_free:Free=unsafe{std::mem::transmute(free_ptr)};
    let old=|request:&Value|->Value {
        let input=serde_json::to_vec(request).unwrap();let mut length=0usize;
        let output=unsafe{prior_call(input.as_ptr(),input.len(),&mut length)};
        assert!(!output.is_null()&&length>0&&length<=16*1024*1024,"prior binary output invalid");
        let value=serde_json::from_slice(unsafe{std::slice::from_raw_parts(output,length)}).expect("prior binary response malformed");
        unsafe{prior_free(output,length)};value
    };
    let version=data(old(&json!({"op":"version"})));assert_eq!(version["recipientKeyPackagesVersion"],1);assert_eq!(version["dmGroupPreparationVersion"],1);assert_eq!(version["outboundKeyPackagesVersion"],1);assert_eq!(version["dmGroupAdmissionVersion"],1);assert!(version.get("dmGroupClosureVersion").is_none());



    for admitted in [false,true]{
        let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);let storage_key=URL_SAFE_NO_PAD.encode(h.key);
        let open=|snapshot:&str|json!({"op":"open","accountId":ACCOUNT,"deviceId":DEVICE,"storageKey":storage_key,"snapshot":snapshot});
        let accepts=|snapshot:&str|{let accepted=data(old(&open(snapshot)));data(old(&json!({"op":"close","accountId":ACCOUNT,"deviceId":DEVICE,"handle":accepted["handle"]})));};
        accepts(&h.v1());let first=h.run(&oid("dm-close-prior-base"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));accepts(&h.v1());
        let pending=if admitted{h.run(&oid("dm-close-prior-admit"),dm_acceptance_command(&first));accepts(&h.v1());let kp=package(&mut peer);let next=h.run(&oid("dm-close-prior-next"),prepare_dm("21a9edb0-23cd-4436-8648-b10bb5641092",&own,&remote,json!([kp])));accepts(&h.v1());next}else{first};
        h.run(&oid("dm-close-prior-closed"),dm_closure_command(&pending));let offset=4+ACCOUNT.len()+4+DEVICE.len()+8;assert_eq!(h.snapshot_plaintext()[offset],if admitted{29}else{21});assert_eq!(err_code(&old(&open(&h.v1()))),"snapshot_rejected");
        h.run(&oid("dm-close-prior-proposal"),proposal_cmd(&list_head(&own),TS+222,json!([])));assert_eq!(h.snapshot_plaintext()[offset],if admitted{31}else{23});assert_eq!(err_code(&old(&open(&h.v1()))),"snapshot_rejected");
        h.reopen();assert_eq!(h.run(&oid("dm-close-prior-current"),json!({"dm_group_closure":{"conversationId":pending["candidate"]["body"]["conversationId"]}}))["status"],"closed");
    }
}

#[test]
fn dm_closure_releases_only_pending_quota_and_keeps_one_use_markers(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();
    for e in h.pending()["results"].as_array().unwrap().clone(){h.run(&oid("dm-close-quota-fixture-ack"),json!({"acknowledge_result":{"targetOperationId":e["operationId"]}}));}
    let mut first=None;
    for n in 1..=32{
        let kp=package(&mut peer);for e in peer.pending()["results"].as_array().unwrap().clone(){peer.run(&oid("dm-close-quota-peer-ack"),json!({"acknowledge_result":{"targetOperationId":e["operationId"]}}));}
        let conversation=format!("21a9edb0-23cd-4436-8648-{n:012x}");let operation=oid("dm-close-quota-candidate");let pending=h.run(&operation,prepare_dm(&conversation,&own,&remote,json!([kp])));if n==1{first=Some(pending);}
        h.run(&oid("dm-close-quota-candidate-ack"),json!({"acknowledge_result":{"targetOperationId":operation}}));
    }
    let kp=package(&mut peer);let next="21a9edb0-23cd-4436-8648-000000000033";assert_eq!(h.fails(prepare_dm(next,&own,&remote,json!([kp]))),"state_too_large");
    h.run(&oid("dm-close-quota-close-one"),dm_closure_command(&first.unwrap()));let fresh=h.run(&oid("dm-close-quota-new-one"),prepare_dm(next,&own,&remote,json!([kp])));assert_eq!(fresh["status"],"pending");h.reopen();assert_eq!(h.run(&oid("dm-close-quota-reopened"),read_dm(next))["candidate"],fresh["candidate"]);
}

fn dm_proof_command(result:&Value)->Value{
    let b=&result["candidate"]["body"];
    json!({"dm_candidate_proof":{"conversationId":b["conversationId"],"groupId":b["groupId"],"candidateHash":result["candidate"]["hash"]}})
}
fn check_candidate_proof(proof:&Value,candidate:&Value,own:&Value){
    let b=&candidate["candidate"]["body"];
    assert_eq!(keys(proof),vec!["candidateHash","conversationId","groupId","kind","signature"]);
    assert_eq!(proof["kind"],"dm_candidate_proof");assert_eq!(proof["candidateHash"],candidate["candidate"]["hash"]);
    assert_eq!(proof["conversationId"],b["conversationId"]);assert_eq!(proof["groupId"],b["groupId"]);
    let list:Value=serde_json::from_slice(&URL_SAFE_NO_PAD.decode(own["listBody"].as_str().unwrap()).unwrap()).unwrap();
    let public:[u8;32]=URL_SAFE_NO_PAD.decode(list["devices"][0]["mls"].as_str().unwrap()).unwrap().try_into().unwrap();
    let signature=ed25519_dalek::Signature::from_slice(&URL_SAFE_NO_PAD.decode(proof["signature"].as_str().unwrap()).unwrap()).unwrap();
    let mut message=b"kachd/native/dm-candidate-proof/v1\0".to_vec();message.extend_from_slice(&URL_SAFE_NO_PAD.decode(proof["candidateHash"].as_str().unwrap()).unwrap());
    let key=ed25519_dalek::VerifyingKey::from_bytes(&public).unwrap();key.verify_strict(&message,&signature).unwrap();
    message[0]^=1;assert!(key.verify_strict(&message,&signature).is_err());
}
#[test]
fn dm_candidate_proof_signs_exact_retained_wire_and_recovers_independently_after_ack(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let candidate=h.run(&oid("proof-prepare"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));
    let command=dm_proof_command(&candidate);let id=oid("proof-sign");let proof=h.run(&id,command.clone());check_candidate_proof(&proof,&candidate,&own);
    h.run(&oid("proof-ack"),json!({"acknowledge_result":{"targetOperationId":id}}));h.reopen();
    assert_eq!(h.run(&oid("proof-reread"),command),proof);assert_eq!(h.run(&oid("proof-wire"),read_dm(DM_CONVERSATION)),candidate);
    assert_eq!(data(call(&json!({"op":"version"})))["dmCandidateProofVersion"],1);
}
#[test]
fn dm_candidate_proof_rejects_host_selected_digests_foreign_scope_and_extra_input(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let candidate=h.run(&oid("proof-schema-prepare"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));let command=dm_proof_command(&candidate);
    for (field,value)in[("candidateHash",json!(URL_SAFE_NO_PAD.encode([8u8;32]))),("groupId",json!(DM_CONVERSATION)),("conversationId",json!(RECIPIENT_USER))]{
        let mut input=command.clone();input["dm_candidate_proof"][field]=value;assert_eq!(h.fails(input),"command_failed");
    }
    for input in [Value::Null,json!([]),json!({}),json!({"conversationId":DM_CONVERSATION,"groupId":DM_CONVERSATION,"candidateHash":"bad"}),{
        let mut v=command["dm_candidate_proof"].clone();v["message"]=json!("arbitrary");v
    }]{assert_eq!(h.fails(json!({"dm_candidate_proof":input})),"invalid_input");}
}
#[test]
fn dm_candidate_proof_abort_and_persist_without_confirm_do_not_lose_artifact(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let candidate=h.run(&oid("proof-crash-prepare"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));let command=dm_proof_command(&candidate);
    let old=h.stored.clone();let before=h.pending();let staged=data(h.prepare(&oid("proof-abort"),command.clone()));assert!(staged.get("result").is_none());
    data(call(&h.req("abort",json!({"transactionId":staged["transactionId"]}))));assert_eq!(h.stored,old);assert_eq!(h.pending(),before);
    let id=oid("proof-persist-no-confirm");let staged=data(h.prepare(&id,command.clone()));h.persist(&staged);h.reopen();
    let proof=h.pending()["results"].as_array().unwrap().iter().find(|r|r["operationId"]==id).unwrap()["result"].clone();check_candidate_proof(&proof,&candidate,&own);
    assert_eq!(h.run(&oid("proof-recover"),command),proof);
}
#[test]
fn dm_candidate_proof_requires_fresh_complete_heads_for_first_signature_but_retains_old_proof(){
    let _g=serial();
    for sign_first in [false,true]{
        let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
        let candidate=h.run(&oid("proof-head-prepare"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));let command=dm_proof_command(&candidate);
        let prior=sign_first.then(||h.run(&oid("proof-before-head"),command.clone()));
        let proposal=h.run(&oid("proof-head-proposal"),proposal_cmd(&list_head(&own),TS+210,json!([])));
        h.run(&oid("proof-head-activate"),ordered(ACCOUNT,&proposal["batch"]));h.reopen();
        if let Some(prior)=prior{assert_eq!(h.run(&oid("proof-archived-head"),command),prior);}else{assert_eq!(h.fails(command),"command_failed");}
    }
}
#[test]
fn dm_candidate_proof_first_signature_refuses_peer_head_changes_and_unproved_closed_candidates(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let candidate=h.run(&oid("proof-peer-prepare"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));
    peer.run(&oid("proof-peer-pin"),json!({"own_identity":{}}));peer.run(&oid("proof-peer-history"),json!({"authority_history":{"userId":RECIPIENT_USER}}));
    let proposal=peer.run(&oid("proof-peer-proposal"),proposal_cmd(&list_head(&remote),TS+210,json!([])));
    peer.run(&oid("proof-peer-activate"),ordered(RECIPIENT_USER,&proposal["batch"]));h.run(&oid("proof-peer-observe"),ordered(RECIPIENT_USER,&proposal["batch"]));
    assert_eq!(h.fails(dm_proof_command(&candidate)),"command_failed");
    h.run(&oid("proof-close"),dm_closure_command(&candidate));assert_eq!(h.fails(dm_proof_command(&candidate)),"command_failed");
}
#[test]
fn dm_candidate_proof_is_retained_across_admission_and_closure_without_new_authority(){
    let _g=serial();
    for closed in [false,true]{let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
        let candidate=h.run(&oid("proof-retain-prepare"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));let command=dm_proof_command(&candidate);
        let proof=h.run(&oid("proof-retain-sign"),command.clone());
        h.run(&oid("proof-retain-transition"),if closed{dm_closure_command(&candidate)}else{dm_acceptance_command(&candidate)});h.reopen();
        assert_eq!(h.run(&oid("proof-retain-read"),command),proof);
    }
}

#[test]
fn dm_candidate_proof_never_creates_a_fresh_signature_after_local_retirement(){
    let _g=serial();for cached in [false,true]{
        let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
        let candidate=h.run(&oid("proof-retire-prepare"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));let cmd=dm_proof_command(&candidate);
        let proof=cached.then(||h.run(&oid("proof-retire-before"),cmd.clone()));
        let intent=h.run(&oid("proof-retire-intent"),create_intent(DEVICE,&list_head(&own)));
        let proposal=h.run(&oid("proof-retire-proposal"),proposal_cmd(&list_head(&own),TS+210,json!([{"referenceSequence":1,"intent":intent["intent"]}])));
        h.run(&oid("proof-retire-observe"),ordered(ACCOUNT,&proposal["batch"]));h.reopen();
        if let Some(proof)=proof{assert_eq!(h.run(&oid("proof-retire-read"),cmd),proof);}else{assert_eq!(h.fails(cmd),"command_failed");}
    }
}

#[test]
fn dm_candidate_proof_is_an_ordinary_artifact_without_control_overflow_privilege(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();let kp=package(&mut peer);
    let candidate=h.run(&oid("proof-full-prepare"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));
    while h.pending()["results"].as_array().unwrap().len()<32{h.run(&oid("proof-fill"),json!({"key_packages":{"count":1}}));}
    assert_eq!(h.fails(dm_proof_command(&candidate)),"journal_full");
    h.run(&oid("proof-full-control"),json!({"own_identity":{}}));
    assert_eq!(h.pending()["results"].as_array().unwrap().len(),33);assert_eq!(h.fails(dm_proof_command(&candidate)),"journal_full");
}

fn inbound_acceptance(candidate:&Value)->Value{
 let b=&candidate["candidate"]["body"];let mut a=json!({"conversationId":b["conversationId"],"groupId":b["groupId"],"reservationId":"4c7c28ee-702f-41f3-a54e-a147fe18cd68","candidateHash":candidate["candidate"]["hash"],"epoch":1,"sequence":1,"acceptanceHash":""});
 let mut h=Sha256::new();h.update(b"kachd/ds/dm-acceptance/v1\0");h.update(1u64.to_be_bytes());h.update(1u64.to_be_bytes());
 for v in [&a["conversationId"],&a["groupId"],&a["reservationId"],&a["candidateHash"],&b["creatorUserId"],&b["creatorDeviceId"]]{let v=v.as_str().unwrap();h.update((v.len() as u32).to_be_bytes());h.update(v.as_bytes());}a["acceptanceHash"]=json!(URL_SAFE_NO_PAD.encode(h.finalize()));a
}
fn inbound_fixture()->(Host,Host,Value,Value,Value){
 let(mut creator,mut peer,own,remote,_,_)=recipient_fixture();
 peer.run(&oid("inbound-own-pin"),json!({"own_identity":{}}));peer.run(&oid("inbound-own-history"),json!({"authority_history":{"userId":RECIPIENT_USER}}));
 peer.run(&oid("inbound-peer-pin"),json!({"verify_device_chain":{"userId":ACCOUNT,"lists":[public_list(&own)],"allowFirstUse":true}}));
 peer.run(&oid("inbound-peer-history"),json!({"authority_history":{"userId":ACCOUNT}}));
 let kp=package(&mut peer);let candidate=creator.run(&oid("inbound-prepare"),prepare_dm(DM_CONVERSATION,&own,&remote,json!([kp])));
 let mut proof=creator.run(&oid("inbound-proof"),dm_proof_command(&candidate));proof.as_object_mut().unwrap().remove("kind");
 let decoder=kachd_secure_core_spike::Engine::new(kachd_secure_core_spike::WirePolicy::PureCiphertext);
 let wire=kp.as_str().unwrap();let bytes=(0..wire.len()).step_by(2).map(|i|u8::from_str_radix(&wire[i..i+2],16).unwrap()).collect::<Vec<_>>();let binding=decoder.key_package_binding(&bytes).unwrap();
 let input=json!({"candidate":candidate["candidate"],"creatorProof":proof,"acceptance":inbound_acceptance(&candidate),"keyPackage":{"wire":kp,"keyPackageRef":URL_SAFE_NO_PAD.encode(binding.reference),"expiresAt":binding.expires_at}});
 (creator,peer,own,remote,input)
}
fn inbound_read()->Value{json!({"dm_inbound_group":{"conversationId":DM_CONVERSATION}})}
#[test]
fn inbound_join_verifies_pinned_genesis_and_survives_ack_reopen_without_send_authority(){
 let _g=serial();let(_creator,mut peer,_own,_remote,input)=inbound_fixture();
 assert_eq!(peer.run(&oid("inbound-none"),inbound_read())["status"],"none");
 let id=oid("inbound-join");let joined=peer.run(&id,json!({"join_dm_group":input}));assert_eq!(joined["kind"],"dm_inbound_group");assert_eq!(joined["status"],"joined");
 assert_eq!(joined["joined"]["acceptance"],input["acceptance"]);assert_eq!(joined["joined"]["recipientUserId"],RECIPIENT_USER);assert_eq!(joined["joined"]["recipientDeviceId"],RECIPIENT_DEVICE);
 peer.run(&oid("inbound-ack"),json!({"acknowledge_result":{"targetOperationId":id}}));peer.reopen();assert_eq!(peer.run(&oid("inbound-read"),inbound_read()),joined);
 assert_eq!(peer.run(&oid("inbound-repeat"),json!({"join_dm_group":input})),joined);
 let gid=input["candidate"]["body"]["groupId"].as_str().unwrap().replace('-',"");
 for command in [json!({"encrypt":{"groupId":gid,"plaintext":"00","aad":""}}),json!({"merge_pending":{"groupId":gid}}),json!({"clear_pending":{"groupId":gid}}),json!({"join_welcome":{"wire":input["candidate"]["body"]["welcome"]}})]{assert_eq!(peer.fails(command),"command_failed");}
 assert_eq!(data(call(&json!({"op":"version"})))["dmInboundJoinVersion"],1);
}
#[test]
fn inbound_abort_restores_private_package_and_persist_without_confirm_recovers_exact_group(){
 let _g=serial();let(_creator,mut peer,_own,_remote,input)=inbound_fixture();let before=peer.stored.clone();let pending=peer.pending();
 let command=json!({"join_dm_group":input});let staged=data(peer.prepare(&oid("inbound-abort"),command.clone()));assert!(staged.get("result").is_none());
 data(call(&peer.req("abort",json!({"transactionId":staged["transactionId"]}))));assert_eq!(peer.stored,before);assert_eq!(peer.pending(),pending);
 let id=oid("inbound-lost-confirm");let staged=data(peer.prepare(&id,command.clone()));peer.persist(&staged);peer.reopen();
 let joined=peer.pending()["results"].as_array().unwrap().iter().find(|r|r["operationId"]==id).unwrap()["result"].clone();
 assert_eq!(peer.run(&oid("inbound-recovered"),inbound_read()),joined);assert_eq!(peer.run(&oid("inbound-idempotent"),command),joined);
}
#[test]
fn inbound_rejects_bad_creator_proof_package_binding_and_receipt_without_mutation(){
 let _g=serial();let(_creator,peer,_own,_remote,input)=inbound_fixture();
 for field in ["signature","wire","keyPackageRef","expiresAt","acceptanceHash"]{
  let mut p=input.clone();let code=match field{
   "signature"=>{p["creatorProof"]["signature"]=json!(URL_SAFE_NO_PAD.encode([0u8;64]));"command_failed"},
   "wire"=>{p["keyPackage"]["wire"]=json!("aabb");"command_failed"},
   "keyPackageRef"=>{p["keyPackage"]["keyPackageRef"]=json!(URL_SAFE_NO_PAD.encode([8u8;32]));"command_failed"},
   "expiresAt"=>{p["keyPackage"]["expiresAt"]=json!(1);"command_failed"},
   "acceptanceHash"=>{p["acceptance"]["acceptanceHash"]=json!(URL_SAFE_NO_PAD.encode([9u8;32]));"invalid_input"},_=>unreachable!()};
  assert_eq!(peer.fails(json!({"join_dm_group":p})),code);
 }
}
#[test]
fn inbound_requires_current_pinned_heads_and_never_falls_back_to_first_use(){
 let _g=serial();let(_creator,mut peer,_own,remote,input)=inbound_fixture();
 let proposal=peer.run(&oid("inbound-drift-proposal"),proposal_cmd(&list_head(&remote),TS+250,json!([])));
 peer.run(&oid("inbound-drift-activate"),ordered(RECIPIENT_USER,&proposal["batch"]));
 // Stage 5b: a head that moved with no device change no longer blocks the
 // creation join; the creation members are checked against the current
 // pinned views (each still eligible with the same key), never first use.
 assert_eq!(peer.run(&oid("inbound-drift-join"),json!({"join_dm_group":input}))["status"],"joined");peer.reopen();assert_eq!(peer.run(&oid("inbound-drift-read"),inbound_read())["status"],"joined");
}
#[test]
fn inbound_historical_read_survives_retirement_without_reauthorizing_join_or_sending(){
 let _g=serial();let(_creator,mut peer,_own,remote,input)=inbound_fixture();let joined=peer.run(&oid("inbound-before-retire"),json!({"join_dm_group":input}));
 let intent=peer.run(&oid("inbound-retire-intent"),create_intent(RECIPIENT_DEVICE,&list_head(&remote)));
 let proposal=peer.run(&oid("inbound-retire-proposal"),proposal_cmd(&list_head(&remote),TS+250,json!([{"referenceSequence":1,"intent":intent["intent"]}])));
 peer.run(&oid("inbound-retire-observe"),ordered(RECIPIENT_USER,&proposal["batch"]));peer.reopen();assert_eq!(peer.run(&oid("inbound-retired-read"),inbound_read()),joined);
 assert_eq!(peer.run(&oid("inbound-retired-replay"),json!({"join_dm_group":input})),joined);
 let gid=input["candidate"]["body"]["groupId"].as_str().unwrap().replace('-',"");assert_eq!(peer.fails(json!({"encrypt":{"groupId":gid,"plaintext":"00","aad":""}})),"command_failed");
}
#[test]
fn inbound_schema_and_immutable_rebinding_refuse_without_replacing_a_group(){
 let _g=serial();let(_creator,mut peer,_own,_remote,input)=inbound_fixture();
 for p in [Value::Null,json!([]),json!({}),{let mut p=input.clone();p["allowFirstUse"]=json!(true);p},{let mut p=input.clone();p["candidate"]["body"]["epoch"]=json!(1);p},{let mut p=input.clone();p["creatorProof"]["groupId"]=json!(DM_CONVERSATION);p}]{assert_eq!(peer.fails(json!({"join_dm_group":p})),"invalid_input");}
 let joined=peer.run(&oid("inbound-scope-join"),json!({"join_dm_group":input}));let mut changed=input.clone();changed["keyPackage"]["expiresAt"]=json!(1);
 assert_eq!(peer.fails(json!({"join_dm_group":changed})),"command_failed");assert_eq!(peer.run(&oid("inbound-scope-read"),inbound_read()),joined);
}
#[test]
fn inbound_uses_reserved_control_capacity_without_consuming_ordinary_artifacts(){
 let _g=serial();let(_creator,mut peer,_own,_remote,input)=inbound_fixture();
 for e in peer.pending()["results"].as_array().unwrap().clone(){peer.run(&oid("inbound-cap-ack"),json!({"acknowledge_result":{"targetOperationId":e["operationId"]}}));}
 let mut ids=vec![];for _ in 0..32{let id=oid("inbound-cap-artifact");peer.run(&id,json!({"key_packages":{"count":1}}));ids.push(id);}
 let id=oid("inbound-cap-join");let joined=peer.run(&id,json!({"join_dm_group":input}));peer.reopen();let entries=peer.pending()["results"].as_array().unwrap().clone();assert_eq!(entries.len(),33);for id in ids{assert!(entries.iter().any(|e|e["operationId"]==id));}
 assert_eq!(peer.fails(inbound_read()),"journal_full");peer.run(&oid("inbound-cap-release"),json!({"acknowledge_result":{"targetOperationId":id}}));assert_eq!(peer.run(&oid("inbound-cap-read"),inbound_read()),joined);
}

#[cfg(target_os="windows")]
#[test]
#[ignore = "requires captured hash-bound pre-inbound native library on owning Windows host"]
fn inbound_actual_prior_decoder_accepts_legacy_and_refuses_all_incoming_tags() {
    use std::{ffi::c_void,os::windows::ffi::OsStrExt};
    #[link(name="kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(path:*const u16)->*mut c_void;
        fn GetProcAddress(handle:*mut c_void,name:*const u8)->*mut c_void;
        fn FreeLibrary(handle:*mut c_void)->i32;
    }
    struct Library(*mut c_void);
    impl Drop for Library {fn drop(&mut self){unsafe{FreeLibrary(self.0);}}}
    type Call=unsafe extern "C" fn(*const u8,usize,*mut usize)->*mut u8;
    type Free=unsafe extern "C" fn(*mut u8,usize);
    let _g=serial();
    let path=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../artifacts/native-live-20261024/pre-dm-inbound-kachd-secure-1576b895.dll").canonicalize().expect("captured prior binary required");
    let bytes=std::fs::read(&path).expect("captured prior binary unreadable");
    let hash=Sha256::digest(&bytes).iter().map(|b|format!("{b:02x}")).collect::<String>();
    assert_eq!(hash,"4347ae88bfc56226b1b9de3ce732f1077cf68937b95e9012ddbc70cf34ff5eeb","prior binary digest differs");
    let wide=path.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
    // Test-only load of an explicitly captured/hash-bound owning-project binary.
    // Production NativeMlsBridge retains its code-assets-only loader.
    let library=Library(unsafe{LoadLibraryW(wide.as_ptr())});assert!(!library.0.is_null(),"prior binary load failed");
    let call_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_call\0".as_ptr())};
    let free_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_free\0".as_ptr())};
    assert!(!call_ptr.is_null()&&!free_ptr.is_null(),"prior binary ABI absent");
    let prior_call:Call=unsafe{std::mem::transmute(call_ptr)};
    let prior_free:Free=unsafe{std::mem::transmute(free_ptr)};
    let old=|request:&Value|->Value {
        let input=serde_json::to_vec(request).unwrap();let mut length=0usize;
        let output=unsafe{prior_call(input.as_ptr(),input.len(),&mut length)};
        assert!(!output.is_null()&&length>0&&length<=16*1024*1024,"prior binary output invalid");
        let value=serde_json::from_slice(unsafe{std::slice::from_raw_parts(output,length)}).expect("prior binary response malformed");
        unsafe{prior_free(output,length)};value
    };
    let version=data(old(&json!({"op":"version"})));assert_eq!(version["dmCandidateProofVersion"],1);assert_eq!(version["dmGroupClosureVersion"],1);assert!(version.get("dmInboundJoinVersion").is_none());
    for admitted in [false,true]{for closed in [false,true]{
        let(mut creator,mut peer,own,remote,input)=inbound_fixture();let storage_key=URL_SAFE_NO_PAD.encode(peer.key);
        let open=|snapshot:&str|json!({"op":"open","accountId":RECIPIENT_USER,"deviceId":RECIPIENT_DEVICE,"storageKey":storage_key,"snapshot":snapshot});
        let prior=data(old(&open(&peer.v1())));data(old(&json!({"op":"close","accountId":RECIPIENT_USER,"deviceId":RECIPIENT_DEVICE,"handle":prior["handle"]})));
        peer.run(&oid("inbound-prior-join"),json!({"join_dm_group":input}));
        if admitted{
            let kp=package(&mut creator);let candidate=peer.run(&oid("inbound-prior-outgoing-admit"),json!({"prepare_dm_group":{"conversationId":"21a9edb0-23cd-4436-8648-b10bb5641092","peerUserId":ACCOUNT,"expectedOwnHead":list_head(&remote),"expectedPeerHead":list_head(&own),"keyPackages":[kp]}}));
            peer.run(&oid("inbound-prior-outgoing-accepted"),json!({"admit_dm_group":inbound_acceptance(&candidate)}));
        }
        if closed{
            let kp=package(&mut creator);let candidate=peer.run(&oid("inbound-prior-outgoing-close"),json!({"prepare_dm_group":{"conversationId":"21a9edb0-23cd-4436-8648-b10bb5641093","peerUserId":ACCOUNT,"expectedOwnHead":list_head(&remote),"expectedPeerHead":list_head(&own),"keyPackages":[kp]}}));
            let b=&candidate["candidate"]["body"];let mut r=json!({"conversationId":b["conversationId"],"groupId":b["groupId"],"reservationId":"4c7c28ee-702f-41f3-a54e-a147fe18cd68","candidateHash":candidate["candidate"]["hash"],"reason":"expired","resolutionHash":""});
            let mut h=Sha256::new();h.update(b"kachd/ds/dm-resolution/v1\0");for v in [&r["conversationId"],&r["groupId"],&r["reservationId"],&r["candidateHash"],&b["creatorUserId"],&b["creatorDeviceId"],&r["reason"]]{let v=v.as_str().unwrap();h.update((v.len() as u32).to_be_bytes());h.update(v.as_bytes());}r["resolutionHash"]=json!(URL_SAFE_NO_PAD.encode(h.finalize()));
            peer.run(&oid("inbound-prior-outgoing-closed"),json!({"close_dm_group":r}));
        }
        let offset=4+RECIPIENT_USER.len()+4+RECIPIENT_DEVICE.len()+8;
        let expected=37|if admitted{8}else{0}|if closed{16}else{0};assert_eq!(peer.snapshot_plaintext()[offset],expected);assert_eq!(err_code(&old(&open(&peer.v1()))),"snapshot_rejected");
        peer.run(&oid("inbound-prior-proposal"),proposal_cmd(&list_head(&remote),TS+280,json!([])));
        assert_eq!(peer.snapshot_plaintext()[offset],expected|2);assert_eq!(err_code(&old(&open(&peer.v1()))),"snapshot_rejected");
        peer.reopen();assert_eq!(peer.run(&oid("inbound-prior-current-read"),inbound_read())["status"],"joined");
    }}
}

#[test]
fn inbound_and_creation_never_shadow_a_retained_legacy_conversation(){
 let _g=serial();let(mut creator,mut peer,own,remote,input)=inbound_fixture();
 let mut members=vec![ACCOUNT.replace('-',""),RECIPIENT_USER.replace('-',"")];members.sort();
 peer.run(&oid("inbound-legacy-group"),json!({"create_group":{"groupId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","roster":{
  "kind":1,"conversation_id":DM_CONVERSATION.replace('-',""),"owner":"00000000000000000000000000000000",
  "members":members,"meta_commitment":"0000000000000000000000000000000000000000000000000000000000000000","version":1}}}));
 assert_eq!(peer.fails(json!({"join_dm_group":input})),"command_failed");
 let kp=package(&mut creator);assert_eq!(peer.fails(json!({"prepare_dm_group":{"conversationId":DM_CONVERSATION,"peerUserId":ACCOUNT,"expectedOwnHead":list_head(&remote),"expectedPeerHead":list_head(&own),"keyPackages":[kp]}})),"command_failed");
 peer.reopen();assert_eq!(peer.run(&oid("inbound-legacy-preserved"),inbound_read())["status"],"none");
}

#[test]
fn inbound_winner_can_follow_closed_local_candidate_without_discarding_old_private_state(){
 let _g=serial();let(mut creator,mut peer,own,remote,input)=inbound_fixture();let kp=package(&mut creator);
 let local=peer.run(&oid("inbound-loser-prepare"),json!({"prepare_dm_group":{"conversationId":DM_CONVERSATION,"peerUserId":ACCOUNT,"expectedOwnHead":list_head(&remote),"expectedPeerHead":list_head(&own),"keyPackages":[kp]}}));
 assert_eq!(peer.fails(json!({"join_dm_group":input})),"command_failed");
 let b=&local["candidate"]["body"];let mut r=json!({"conversationId":b["conversationId"],"groupId":b["groupId"],"reservationId":"4c7c28ee-702f-41f3-a54e-a147fe18cd68","candidateHash":local["candidate"]["hash"],"reason":"superseded","resolutionHash":""});
 let mut h=Sha256::new();h.update(b"kachd/ds/dm-resolution/v1\0");for v in [&r["conversationId"],&r["groupId"],&r["reservationId"],&r["candidateHash"],&b["creatorUserId"],&b["creatorDeviceId"],&r["reason"]]{let v=v.as_str().unwrap();h.update((v.len() as u32).to_be_bytes());h.update(v.as_bytes());}r["resolutionHash"]=json!(URL_SAFE_NO_PAD.encode(h.finalize()));
 peer.run(&oid("inbound-loser-closed"),json!({"close_dm_group":r}));let winner=peer.run(&oid("inbound-winner-join"),json!({"join_dm_group":input}));
 peer.reopen();assert_eq!(peer.run(&oid("inbound-winner-read"),inbound_read()),winner);
 let retained=peer.run(&oid("inbound-loser-retained"),read_dm(DM_CONVERSATION));assert_eq!(retained["status"],"closed");assert_eq!(retained["candidate"],local["candidate"]);
}

const TEXT_ID:&str="019a2b3c-4d5e-7000-8000-000000000001";
fn text_command(input:&Value,id:&str)->Value{json!({"prepare_dm_text":{"conversationId":input["candidate"]["body"]["conversationId"],"groupId":input["candidate"]["body"]["groupId"],"text":{"t":"text","id":id,"ts":TS,"body":"native private text 🌊","mentions":[]}}})}
fn text_read(id:&str)->Value{json!({"read_dm_text":{"messageId":id}})}
fn admit_text_creator(h:&mut Host,input:&Value){h.run(&oid("text-admit"),json!({"admit_dm_group":input["acceptance"]}));}
fn ack_all(h:&mut Host){let ids=h.pending()["results"].as_array().unwrap().iter().map(|r|r["operationId"].as_str().unwrap().to_owned()).collect::<Vec<_>>();for id in ids{h.run(&oid("text-ack-all"),json!({"acknowledge_result":{"targetOperationId":id}}));}}
/// Root plaintext and every row of the stored v2 state (independent decoder).
fn snapshot_rows(h:&Host)->(Vec<u8>,usize,Vec<(Vec<u8>,Vec<u8>)>){
 let p=support::decode(h.stored.as_ref().unwrap(),&h.scope());let rows=p.rows();(p.root.clone(),0,rows)
}
fn copied_snapshot_engine(h:&Host)->kachd_secure_core_spike::Engine{
 use zeroize::Zeroize;
 let(mut plain,_,rows)=snapshot_rows(h);plain.zeroize();
 let mut diff=kachd_secure_core_spike::Diff{puts:rows,deletes:vec![]};
 let engine=kachd_secure_core_spike::Engine::from_rows(&diff,kachd_secure_core_spike::WirePolicy::PureCiphertext).unwrap();
 for(k,v)in &mut diff.puts{k.zeroize();v.zeroize();}engine
}
fn verify_text_on_peer(peer:&Host,prepared:&Value,sender:&str){
 let m=&prepared["message"];let e=copied_snapshot_engine(peer);let gid=uuid_raw(m["groupId"].as_str().unwrap());let wire=m["wire"].as_str().unwrap();let wire=(0..wire.len()).step_by(2).map(|i|u8::from_str_radix(&wire[i..i+2],16).unwrap()).collect::<Vec<_>>();
 let header=b64(&m["header"]);let mut aad=b"kachd/dh/v1".to_vec();aad.extend_from_slice(&Sha256::digest(&header));
 let(processed,_)=e.process_checked(&gid,&wire,&aad);
 let kachd_secure_core_spike::Processed::App{plaintext,epoch,..}=processed.unwrap()else{panic!("not application")};
 let plaintext=zeroize::Zeroizing::new(plaintext);let decoded=zeroize::Zeroizing::new((0..plaintext.len()).step_by(2).map(|i|u8::from_str_radix(&plaintext[i..i+2],16).unwrap()).collect::<Vec<_>>());
 let validated=kachd_secure::dm_message_envelope::validate(&gid,sender,epoch,&header,&aad,decoded).unwrap();assert!(validated.text.as_text().unwrap().body=="native private text 🌊");
}
#[test]
fn native_text_both_admitted_creator_and_joined_peer_encrypt_framed_text_without_prototype_access(){
 let _g=serial();let(mut creator,mut peer,_own,_remote,input)=inbound_fixture();admit_text_creator(&mut creator,&input);peer.run(&oid("text-peer-join"),json!({"join_dm_group":input}));
 assert_eq!(creator.run(&oid("text-none"),text_read(TEXT_ID))["status"],"none");
 let a=creator.run(&oid("text-first"),text_command(&input,TEXT_ID));assert_eq!(a["kind"],"dm_text_preparation");assert_eq!(a["status"],"prepared");
 assert_eq!(keys(&a["message"]),vec!["conversationId","epoch","groupId","header","messageId","senderDeviceId","senderUserId","wire","wireHash"]);
 assert!(!contains(a.to_string().as_bytes(),b"native private text"));verify_text_on_peer(&peer,&a,ACCOUNT);
 let b=peer.run(&oid("text-peer-first"),text_command(&input,"019a2b3c-4d5e-7000-8000-000000000002"));verify_text_on_peer(&creator,&b,RECIPIENT_USER);
 let gid=input["candidate"]["body"]["groupId"].as_str().unwrap().replace('-',"");assert_eq!(creator.fails(json!({"encrypt":{"groupId":gid,"plaintext":"00","aad":""}})),"command_failed");
 assert_eq!(data(call(&json!({"op":"version"})))["dmTextPreparationVersion"],1);
}
#[test]
fn native_text_ack_reopen_idempotency_and_rebinding_preserve_one_ciphertext(){
 let _g=serial();let(mut creator,_peer,_own,_remote,input)=inbound_fixture();admit_text_creator(&mut creator,&input);let command=text_command(&input,TEXT_ID);
 let id=oid("text-retain");let prepared=creator.run(&id,command.clone());creator.run(&oid("text-retain-ack"),json!({"acknowledge_result":{"targetOperationId":id}}));creator.reopen();
 assert_eq!(creator.run(&oid("text-retained-read"),text_read(TEXT_ID)),prepared);assert_eq!(creator.run(&oid("text-retained-replay"),command.clone()),prepared);
 for field in ["body","ts","reply","mentions"]{let mut bad=command.clone();let text=&mut bad["prepare_dm_text"]["text"];text[field]=match field{"body"=>json!("different"),"ts"=>json!(TS+1),"reply"=>json!(TEXT_ID),_=>json!([ACCOUNT])};assert_eq!(creator.fails(bad),"command_failed");}
 let mut bad=command.clone();bad["prepare_dm_text"]["conversationId"]=json!(RECIPIENT_USER);assert_eq!(creator.fails(bad),"command_failed");
 assert_eq!(creator.run(&oid("text-unchanged-final"),text_read(TEXT_ID)),prepared);
}
#[test]
fn native_text_abort_and_lost_confirm_do_not_lose_or_reencrypt_a_prepared_message(){
 let _g=serial();let(mut creator,_peer,_own,_remote,input)=inbound_fixture();admit_text_creator(&mut creator,&input);let command=text_command(&input,TEXT_ID);let before=creator.stored.clone();
 let staged=data(creator.prepare(&oid("text-abort"),command.clone()));assert!(staged.get("result").is_none());data(call(&creator.req("abort",json!({"transactionId":staged["transactionId"]}))));assert_eq!(creator.stored,before);
 let id=oid("text-lost-confirm");let staged=data(creator.prepare(&id,command.clone()));assert!(staged.get("result").is_none());creator.persist(&staged);creator.reopen();
 let retained=creator.pending()["results"].as_array().unwrap().iter().find(|r|r["operationId"]==id).unwrap()["result"].clone();assert_eq!(creator.run(&oid("text-after-lost-confirm"),command),retained);
}
#[test]
fn native_text_pending_closed_legacy_foreign_and_host_selected_policy_inputs_refuse(){
 let _g=serial();let(mut creator,peer,_own,_remote,input)=inbound_fixture();let command=text_command(&input,TEXT_ID);
 assert_eq!(creator.fails(command.clone()),"command_failed");assert_eq!(peer.fails(command.clone()),"command_failed");admit_text_creator(&mut creator,&input);
 for field in ["header","wire","senderUserId","allowFirstUse","expectedOwnHead"]{let mut bad=command.clone();bad["prepare_dm_text"][field]=json!(true);assert_eq!(creator.fails(bad),"invalid_input");}
 let mut array_text=command.clone();array_text["prepare_dm_text"]["text"]=json!(["text",TEXT_ID,TS,"native private text 🌊",null,[]]);assert_eq!(creator.fails(array_text),"invalid_input");
 let mut enum_text=command.clone();enum_text["prepare_dm_text"]["text"]["t"]=json!({"text":null});assert_eq!(creator.fails(enum_text),"invalid_input");
 for value in [Value::Null,json!([]),json!([input["candidate"]["body"]["conversationId"],input["candidate"]["body"]["groupId"],command["prepare_dm_text"]["text"]])]{assert_eq!(creator.fails(json!({"prepare_dm_text":value})),"invalid_input");}
 let mut bad=command.clone();bad["prepare_dm_text"]["text"]["id"]=json!(ACCOUNT);assert_eq!(creator.fails(bad),"invalid_input");
 let mut bad=command.clone();bad["prepare_dm_text"]["text"]["mentions"]=json!(["10000000-0000-4000-8000-000000000099"]);assert_eq!(creator.fails(bad),"command_failed");
 let mut bad=command.clone();bad["prepare_dm_text"]["text"]["reply"]=json!("019a2b3c-4d5e-7000-8000-000000000099");assert_eq!(creator.fails(bad),"command_failed");
 let first=creator.run(&oid("text-reply-parent"),command.clone());let mut reply=text_command(&input,"019a2b3c-4d5e-7000-8000-000000000002");reply["prepare_dm_text"]["text"]["reply"]=json!(TEXT_ID);assert_eq!(creator.run(&oid("text-reply"),reply)["status"],"prepared");assert_eq!(creator.run(&oid("text-parent-stays"),text_read(TEXT_ID)),first);
}
#[test]
fn native_text_retirement_keeps_exact_recovery_but_never_authorizes_a_fresh_message(){
 let _g=serial();let(_creator,mut peer,_own,remote,input)=inbound_fixture();peer.run(&oid("text-before-retire-join"),json!({"join_dm_group":input}));let command=text_command(&input,TEXT_ID);let original=peer.run(&oid("text-before-retire"),command.clone());
 let intent=peer.run(&oid("text-retire-intent"),create_intent(RECIPIENT_DEVICE,&list_head(&remote)));let proposal=peer.run(&oid("text-retire-proposal"),proposal_cmd(&list_head(&remote),TS+250,json!([{"referenceSequence":1,"intent":intent["intent"]}])));peer.run(&oid("text-retire-admit"),ordered(RECIPIENT_USER,&proposal["batch"]));peer.reopen();
 assert_eq!(peer.run(&oid("text-retired-read"),text_read(TEXT_ID)),original);assert_eq!(peer.run(&oid("text-retired-replay"),command),original);assert_eq!(peer.fails(text_command(&input,"019a2b3c-4d5e-7000-8000-000000000002")),"command_failed");
}
#[test]
fn native_text_peer_policy_changes_cannot_reauthorize_old_tree_but_preserve_archive(){
 let _g=serial();let(mut creator,mut peer,_own,remote,input)=inbound_fixture();admit_text_creator(&mut creator,&input);let original=creator.run(&oid("text-before-drift"),text_command(&input,TEXT_ID));
 let proposal=peer.run(&oid("text-peer-empty-proposal"),proposal_cmd(&list_head(&remote),TS+300,json!([])));peer.run(&oid("text-peer-activate"),ordered(RECIPIENT_USER,&proposal["batch"]));creator.run(&oid("text-peer-observe"),ordered(RECIPIENT_USER,&proposal["batch"]));
 // Stage 5: a head change that leaves both device sets unchanged keeps the
 // DM usable (the members still equal both accounts' current devices).
 let next=creator.run(&oid("text-after-drift"),text_command(&input,"019a2b3c-4d5e-7000-8000-000000000002"));assert_eq!(next["status"],"prepared");assert_eq!(next["message"]["epoch"],1);
 creator.reopen();assert_eq!(creator.run(&oid("text-drift-read"),text_read(TEXT_ID)),original);
}
#[test]
fn native_text_ordinary_journal_limit_does_not_consume_control_reserve_or_erase_archive(){
 let _g=serial();let(mut creator,_peer,_own,_remote,input)=inbound_fixture();admit_text_creator(&mut creator,&input);ack_all(&mut creator);
 let id=oid("text-quota-artifact");let original=creator.run(&id,text_command(&input,TEXT_ID));while creator.pending()["results"].as_array().unwrap().len()<32{creator.run(&oid("text-quota-fill"),json!({"key_packages":{"count":1}}));}
 assert_eq!(creator.fails(text_read(TEXT_ID)),"journal_full");let control=oid("text-quota-control");creator.run(&control,json!({"own_identity":{}}));assert_eq!(creator.pending()["results"].as_array().unwrap().len(),33);assert_eq!(creator.fails(text_command(&input,"019a2b3c-4d5e-7000-8000-000000000002")),"journal_full");
 creator.run(&oid("text-quota-ack"),json!({"acknowledge_result":{"targetOperationId":id}}));
 assert_eq!(creator.fails(text_read(TEXT_ID)),"journal_full");
 creator.run(&oid("text-quota-control-ack"),json!({"acknowledge_result":{"targetOperationId":control}}));assert_eq!(creator.run(&oid("text-quota-recovered"),text_read(TEXT_ID)),original);
}

#[cfg(target_os="windows")]
#[test]
#[ignore = "requires captured hash-bound pre-text native library on owning Windows host"]
fn native_text_actual_prior_decoder_accepts_unprepared_state_and_refuses_all_text_tags() {
    use std::{ffi::c_void,os::windows::ffi::OsStrExt};
    #[link(name="kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(path:*const u16)->*mut c_void;
        fn GetProcAddress(handle:*mut c_void,name:*const u8)->*mut c_void;
        fn FreeLibrary(handle:*mut c_void)->i32;
    }
    struct Library(*mut c_void);
    impl Drop for Library {fn drop(&mut self){unsafe{FreeLibrary(self.0);}}}
    type Call=unsafe extern "C" fn(*const u8,usize,*mut usize)->*mut u8;
    type Free=unsafe extern "C" fn(*mut u8,usize);
    let _g=serial();
    let path=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../artifacts/native-live-20261024/pre-dm-text-kachd-secure-f573539.dll").canonicalize().expect("captured prior binary required");
    let bytes=std::fs::read(&path).expect("captured prior binary unreadable");
    let hash=Sha256::digest(&bytes).iter().map(|b|format!("{b:02x}")).collect::<String>();
    assert_eq!(hash,"8d249c8f658f1ab8e1242149e7ab2d84af3c7e3f7a60e770e1e840f0b0ac58b5","prior binary digest differs");
    let wide=path.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
    // Test-only load of an explicitly captured/hash-bound owning-project binary.
    // Production NativeMlsBridge retains its code-assets-only loader.
    let library=Library(unsafe{LoadLibraryW(wide.as_ptr())});assert!(!library.0.is_null(),"prior binary load failed");
    let call_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_call\0".as_ptr())};
    let free_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_free\0".as_ptr())};
    assert!(!call_ptr.is_null()&&!free_ptr.is_null(),"prior binary ABI absent");
    let prior_call:Call=unsafe{std::mem::transmute(call_ptr)};
    let prior_free:Free=unsafe{std::mem::transmute(free_ptr)};
    let old=|request:&Value|->Value {
        let input=serde_json::to_vec(request).unwrap();let mut length=0usize;
        let output=unsafe{prior_call(input.as_ptr(),input.len(),&mut length)};
        assert!(!output.is_null()&&length>0&&length<=16*1024*1024,"prior binary output invalid");
        let value=serde_json::from_slice(unsafe{std::slice::from_raw_parts(output,length)}).expect("prior binary response malformed");
        unsafe{prior_free(output,length)};value
    };
    let version=data(old(&json!({"op":"version"})));assert_eq!(version["dmCandidateProofVersion"],1);assert_eq!(version["dmGroupClosureVersion"],1);assert_eq!(version["dmInboundJoinVersion"],1);assert!(version.get("dmTextPreparationVersion").is_none());
    for admitted in [false,true]{for closed in [false,true]{
        let(mut creator,mut peer,own,remote,input)=inbound_fixture();let storage_key=URL_SAFE_NO_PAD.encode(peer.key);
        let open=|snapshot:&str|json!({"op":"open","accountId":RECIPIENT_USER,"deviceId":RECIPIENT_DEVICE,"storageKey":storage_key,"snapshot":snapshot});
        let prior=data(old(&open(&peer.v1())));data(old(&json!({"op":"close","accountId":RECIPIENT_USER,"deviceId":RECIPIENT_DEVICE,"handle":prior["handle"]})));
        peer.run(&oid("inbound-prior-join"),json!({"join_dm_group":input}));
        let prior=data(old(&open(&peer.v1())));data(old(&json!({"op":"close","accountId":RECIPIENT_USER,"deviceId":RECIPIENT_DEVICE,"handle":prior["handle"]})));
        let original=peer.run(&oid("text-prior-incoming-encrypt"),text_command(&input,TEXT_ID));
        if admitted{
            let kp=package(&mut creator);let candidate=peer.run(&oid("inbound-prior-outgoing-admit"),json!({"prepare_dm_group":{"conversationId":"21a9edb0-23cd-4436-8648-b10bb5641092","peerUserId":ACCOUNT,"expectedOwnHead":list_head(&remote),"expectedPeerHead":list_head(&own),"keyPackages":[kp]}}));
            peer.run(&oid("inbound-prior-outgoing-accepted"),json!({"admit_dm_group":inbound_acceptance(&candidate)}));
        }
        if closed{
            let kp=package(&mut creator);let candidate=peer.run(&oid("inbound-prior-outgoing-close"),json!({"prepare_dm_group":{"conversationId":"21a9edb0-23cd-4436-8648-b10bb5641093","peerUserId":ACCOUNT,"expectedOwnHead":list_head(&remote),"expectedPeerHead":list_head(&own),"keyPackages":[kp]}}));
            let b=&candidate["candidate"]["body"];let mut r=json!({"conversationId":b["conversationId"],"groupId":b["groupId"],"reservationId":"4c7c28ee-702f-41f3-a54e-a147fe18cd68","candidateHash":candidate["candidate"]["hash"],"reason":"expired","resolutionHash":""});
            let mut h=Sha256::new();h.update(b"kachd/ds/dm-resolution/v1\0");for v in [&r["conversationId"],&r["groupId"],&r["reservationId"],&r["candidateHash"],&b["creatorUserId"],&b["creatorDeviceId"],&r["reason"]]{let v=v.as_str().unwrap();h.update((v.len() as u32).to_be_bytes());h.update(v.as_bytes());}r["resolutionHash"]=json!(URL_SAFE_NO_PAD.encode(h.finalize()));
            peer.run(&oid("inbound-prior-outgoing-closed"),json!({"close_dm_group":r}));
        }
        let offset=4+RECIPIENT_USER.len()+4+RECIPIENT_DEVICE.len()+8;
        let expected=101|if admitted{8}else{0}|if closed{16}else{0};assert_eq!(peer.snapshot_plaintext()[offset],expected);assert_eq!(err_code(&old(&open(&peer.v1()))),"snapshot_rejected");
        peer.run(&oid("inbound-prior-proposal"),proposal_cmd(&list_head(&remote),TS+280,json!([])));
        assert_eq!(peer.snapshot_plaintext()[offset],expected|2);assert_eq!(err_code(&old(&open(&peer.v1()))),"snapshot_rejected");
        peer.reopen();assert_eq!(peer.run(&oid("text-prior-current-read"),text_read(TEXT_ID)),original);
    }}
    for closed in [false,true]{
        let(mut creator,mut peer,own,remote,input)=inbound_fixture();admit_text_creator(&mut creator,&input);
        let storage_key=URL_SAFE_NO_PAD.encode(creator.key);
        let open=|snapshot:&str|json!({"op":"open","accountId":ACCOUNT,"deviceId":DEVICE,"storageKey":storage_key,"snapshot":snapshot});
        let before=data(old(&open(&creator.v1())));data(old(&json!({"op":"close","accountId":ACCOUNT,"deviceId":DEVICE,"handle":before["handle"]})));
        if closed{let kp=package(&mut peer);let other=creator.run(&oid("text-prior-related"),prepare_dm("21a9edb0-23cd-4436-8648-b10bb5641094",&own,&remote,json!([kp])));creator.run(&oid("text-prior-related-close"),dm_closure_command(&other));}
        let original=creator.run(&oid("text-prior-creator"),text_command(&input,TEXT_ID));
        let offset=4+ACCOUNT.len()+4+DEVICE.len()+8;let expected=77|if closed{16}else{0};assert_eq!(creator.snapshot_plaintext()[offset],expected);assert_eq!(err_code(&old(&open(&creator.v1()))),"snapshot_rejected");
        creator.run(&oid("text-prior-creator-proposal"),proposal_cmd(&list_head(&own),TS+400,json!([])));
        assert_eq!(creator.snapshot_plaintext()[offset],expected|2);assert_eq!(err_code(&old(&open(&creator.v1()))),"snapshot_rejected");
        creator.reopen();assert_eq!(creator.run(&oid("text-prior-creator-read"),text_read(TEXT_ID)),original);
    }

}

// Preserve canonical archive field order so corruption reaches the witness,
// HMAC and scope checks rather than failing only JSON formatting first.
fn canonical_text_record(row:&Value)->Vec<u8>{
 fn object(fields:Vec<(&str,String)>)->String{let mut out=String::from("{");for(i,(key,value))in fields.into_iter().enumerate(){if i>0{out.push(',');}out.push_str(&serde_json::to_string(key).unwrap());out.push(':');out.push_str(&value);}out.push('}');out}
 let text:kachd_secure::dm_message_envelope::Text=serde_json::from_value(row["input"]["text"].clone()).unwrap();
 let inner=String::from_utf8(text.canonical_json().unwrap().to_vec()).unwrap();
 let input=object(vec![("conversationId",row["input"]["conversationId"].to_string()),("groupId",row["input"]["groupId"].to_string()),("text",inner)]);
 let message=object(["conversationId","groupId","messageId","senderUserId","senderDeviceId","epoch","header","wire","wireHash"].into_iter().map(|k|(k,row["message"][k].to_string())).collect());
 let mut fields=vec![("v",row["v"].to_string()),("accountId",row["accountId"].to_string()),("deviceId",row["deviceId"].to_string()),("input",input),("message",message),("frankingKey",row["frankingKey"].to_string()),("signature",row["signature"].to_string())];
 if let Some(extra)=row.get("extra"){fields.push(("extra",extra.to_string()));}
 object(fields).into_bytes()
}
fn tampered_text_snapshot(h:&Host,change:usize)->Store{
 use zeroize::Zeroize;
 let p=support::decode(h.stored.as_ref().unwrap(),&h.scope());let mut tag=p.tag;let mut rows=p.rows();
 if change==0{tag&=!64;}
 for(k,v)in &mut rows{
  if !k.starts_with(b"kachd-native/v1/dm-text/"){continue}
  if change==6{let last=k.len()-1;k[last]^=1;continue}
  let mut row:Value=serde_json::from_slice(v).unwrap();
  match change{
   1=>row["signature"]=json!(URL_SAFE_NO_PAD.encode([0u8;64])),
   2=>row["frankingKey"]=json!(URL_SAFE_NO_PAD.encode([0u8;32])),
   3=>row["input"]["text"]["body"]=json!("substituted body"),
   4=>row["message"]["wireHash"]=json!(URL_SAFE_NO_PAD.encode([0u8;32])),
   5=>row["extra"]=json!(true),
   _=>{},
  }
  v.zeroize();*v=canonical_text_record(&row);
 }
 // A well-formed v2 store of the tampered state: refusal must be semantic.
 let out=support::reseal(h.stored.as_ref().unwrap(),&h.scope(),&rows,tag);for(k,v)in &mut rows{k.zeroize();v.zeroize();}out
}
#[test]
fn native_text_archive_witness_and_conditional_marker_reject_tampering_on_open(){
 let _g=serial();for change in 0..7{
  let(mut creator,_peer,_own,_remote,input)=inbound_fixture();admit_text_creator(&mut creator,&input);creator.run(&oid("text-tamper-original"),text_command(&input,TEXT_ID));
  let corrupted=tampered_text_snapshot(&creator,change);creator.close();let mut request=json!({"op":"open","accountId":ACCOUNT,"deviceId":DEVICE,"storageKey":URL_SAFE_NO_PAD.encode(creator.key)});corrupted.open_fields(&mut request);
  assert_eq!(err_code(&call(&request)),"snapshot_rejected");
  creator.reopen();assert_eq!(creator.run(&oid("text-tamper-unchanged"),text_read(TEXT_ID))["status"],"prepared");
 }
}

fn receive_command(_input:&Value,n:u64,message:&Value)->Value{json!({"receive_dm_text":{"sequence":n,"message":message}})}
fn receive_read(input:&Value,n:u64)->Value{json!({"read_dm_received_text":{"conversationId":input["candidate"]["body"]["conversationId"],"groupId":input["candidate"]["body"]["groupId"],"sequence":n}})}
fn receive_cursor(input:&Value)->Value{json!({"read_dm_text_cursor":{"conversationId":input["candidate"]["body"]["conversationId"],"groupId":input["candidate"]["body"]["groupId"]}})}
fn receive_fixture()->(Host,Host,Value){let(mut a,mut b,_,_,input)=inbound_fixture();admit_text_creator(&mut a,&input);b.run(&oid("receive-join"),json!({"join_dm_group":input}));(a,b,input)}
fn receive_hash(m:&Value)->String{
 let mut h=Sha256::new();h.update(b"kachd/native/dm-text-wire/v1\0");h.update(1u64.to_be_bytes());
 for k in ["conversationId","groupId","messageId","senderUserId","senderDeviceId","header","wire"]{let s=m[k].as_str().unwrap();h.update((s.len()as u32).to_be_bytes());h.update(s.as_bytes());}URL_SAFE_NO_PAD.encode(h.finalize())
}
fn receive_crafted(engine:&kachd_secure_core_spike::Engine,input:&Value,id:&str,bad:bool)->Value{
 use kachd_secure::dm_message_envelope::{self as env,Text,TextKind};
 let gid=uuid_raw(input["candidate"]["body"]["groupId"].as_str().unwrap());
 let text=Text{t:TextKind::Text,id:id.into(),ts:TS,body:"validated native incoming text".into(),reply:None,mentions:vec![],att:vec![]};
 let mut prepared=env::prepare(&gid,ACCOUNT,1,&text).unwrap();if bad{prepared.plaintext[0]=99;}
 let(wire,_)=engine.encrypt(&gid,&prepared.plaintext,&prepared.aad).unwrap();
 let mut m=json!({"conversationId":DM_CONVERSATION,"groupId":input["candidate"]["body"]["groupId"],"messageId":id,"senderUserId":ACCOUNT,"senderDeviceId":DEVICE,"epoch":1,"header":URL_SAFE_NO_PAD.encode(&prepared.header),"wire":wire,"wireHash":""});m["wireHash"]=json!(receive_hash(&m));m
}
#[test]
fn native_receive_both_sides_authenticate_text_and_exact_own_echo_then_reopen_history(){
 let _g=serial();let(mut a,mut b,input)=receive_fixture();
 assert_eq!(b.run(&oid("receive-cursor-initial"),receive_cursor(&input))["through"],1);
 let am=a.run(&oid("receive-a-send"),text_command(&input,TEXT_ID))["message"].clone();let bm=b.run(&oid("receive-b-send"),text_command(&input,"019a2b3c-4d5e-7000-8000-000000000002"))["message"].clone();
 let received=b.run(&oid("receive-b-a"),receive_command(&input,2,&am));let own=a.run(&oid("receive-a-own"),receive_command(&input,2,&am));
 assert_eq!(received["peerUserId"],ACCOUNT);assert_eq!(own["peerUserId"],RECIPIENT_USER);
 assert_eq!(received["entry"]["status"],"received");assert_eq!(received["entry"]["text"]["id"],TEXT_ID);assert_eq!(received["entry"]["senderUserId"],ACCOUNT);assert_eq!(received["entry"]["ratchetChanged"],true);
 assert_eq!(own["entry"]["status"],"own");assert_eq!(own["entry"]["ratchetChanged"],false);assert!(received["entry"].get("plaintext").is_none());assert!(received["entry"].get("frankingKey").is_none());
 assert_eq!(a.run(&oid("receive-a-b"),receive_command(&input,3,&bm))["entry"]["status"],"received");assert_eq!(b.run(&oid("receive-b-own"),receive_command(&input,3,&bm))["entry"]["status"],"own");
 ack_all(&mut a);ack_all(&mut b);a.reopen();b.reopen();
 assert_eq!(b.run(&oid("receive-history"),receive_read(&input,2))["entry"],received["entry"]);
 let replay=b.run(&oid("receive-replay-old"),receive_command(&input,2,&am));assert_eq!(replay["through"],3);assert_eq!(replay["replayed"],true);assert_eq!(replay["entry"],received["entry"]);
 let mut conflict=am.clone();conflict["wireHash"]=json!(URL_SAFE_NO_PAD.encode([77u8;32]));assert_eq!(b.fails(receive_command(&input,2,&conflict)),"command_failed");
 assert_eq!(b.run(&oid("receive-cursor-stays"),receive_cursor(&input))["through"],3);
}
#[test]
fn native_receive_sequence_gap_unknown_scope_and_nonobject_input_never_advance(){
 let _g=serial();let(mut a,mut b,input)=receive_fixture();let m=a.run(&oid("receive-gap-send"),text_command(&input,TEXT_ID))["message"].clone();
 assert_eq!(b.fails(receive_command(&input,3,&m)),"command_failed");
 for value in [Value::Null,json!([]),json!([2,m])]{assert_eq!(b.fails(json!({"receive_dm_text":value})),"invalid_input");}
 let mut bad=receive_command(&input,2,&m);bad["receive_dm_text"]["message"]=json!([]);assert_eq!(b.fails(bad),"invalid_input");
 let mut bad=m.clone();bad["groupId"]=json!(DEVICE);assert_eq!(b.fails(receive_command(&input,2,&bad)),"command_failed");
 let mut bad=receive_command(&input,2,&m);bad["receive_dm_text"]["plaintext"]=json!("host verdict forbidden");assert_eq!(b.fails(bad),"invalid_input");
 assert_eq!(b.run(&oid("receive-gap-cursor"),receive_cursor(&input))["through"],1);
}
#[test]
fn native_receive_hash_rejection_is_durable_and_next_message_progresses(){
 let _g=serial();let(mut a,mut b,input)=receive_fixture();let mut bad=a.run(&oid("receive-hash-send"),text_command(&input,TEXT_ID))["message"].clone();bad["wireHash"]=json!(URL_SAFE_NO_PAD.encode([99u8;32]));
 let rejected=b.run(&oid("receive-hash-rejected"),receive_command(&input,2,&bad));assert_eq!(rejected["entry"]["reason"],"wire_hash_mismatch");assert!(rejected["entry"]["text"].is_null()&&rejected["entry"]["senderUserId"].is_null());assert_eq!(rejected["entry"]["ratchetChanged"],false);
 ack_all(&mut b);b.reopen();assert_eq!(b.run(&oid("receive-hash-history"),receive_read(&input,2))["entry"],rejected["entry"]);
 let good=a.run(&oid("receive-after-hash-send"),text_command(&input,"019a2b3c-4d5e-7000-8000-000000000002"))["message"].clone();assert_eq!(b.run(&oid("receive-after-hash"),receive_command(&input,3,&good))["entry"]["status"],"received");
}
#[test]
fn native_receive_invalid_authenticated_envelope_keeps_ratchet_error_and_cursor_together(){
 let _g=serial();let(a,mut b,input)=receive_fixture();let sender=copied_snapshot_engine(&a);let bad=receive_crafted(&sender,&input,TEXT_ID,true);
 let rejected=b.run(&oid("receive-invalid-envelope"),receive_command(&input,2,&bad));assert_eq!(rejected["entry"]["reason"],"invalid_envelope");assert_eq!(rejected["entry"]["ratchetChanged"],true);assert!(rejected["entry"]["text"].is_null());
 ack_all(&mut b);b.reopen();assert_eq!(b.run(&oid("receive-invalid-read"),receive_read(&input,2))["entry"],rejected["entry"]);
 let good=receive_crafted(&sender,&input,"019a2b3c-4d5e-7000-8000-000000000002",false);assert_eq!(b.run(&oid("receive-after-invalid-envelope"),receive_command(&input,3,&good))["entry"]["status"],"received");
 let raw=copied_snapshot_engine(&b);let gid=uuid_raw(input["candidate"]["body"]["groupId"].as_str().unwrap());let header=b64(&bad["header"]);let mut aad=b"kachd/dh/v1".to_vec();aad.extend_from_slice(&Sha256::digest(header));let wire=bad["wire"].as_str().unwrap();let wire=(0..wire.len()).step_by(2).map(|i|u8::from_str_radix(&wire[i..i+2],16).unwrap()).collect::<Vec<_>>();
 assert!(raw.process_checked(&gid,&wire,&aad).0.is_err(),"consumed rejected generation resurrected");
}
#[test]
fn native_receive_sender_binding_and_inner_message_id_cannot_be_substituted(){
 let _g=serial();for change in [0,1]{let(a,mut b,input)=receive_fixture();let sender=copied_snapshot_engine(&a);let mut bad=receive_crafted(&sender,&input,TEXT_ID,false);
 if change==0{bad["senderDeviceId"]=json!(RECIPIENT_DEVICE);}else{bad["messageId"]=json!("019a2b3c-4d5e-7000-8000-000000000002");}bad["wireHash"]=json!(receive_hash(&bad));
 let rejected=b.run(&oid("receive-substitute"),receive_command(&input,2,&bad));assert_eq!(rejected["entry"]["status"],"rejected");assert_eq!(rejected["entry"]["reason"],if change==0{"sender_mismatch"}else{"invalid_envelope"});assert_eq!(rejected["entry"]["ratchetChanged"],true);assert!(rejected["entry"]["text"].is_null());
 let good=receive_crafted(&sender,&input,"019a2b3c-4d5e-7000-8000-000000000003",false);assert_eq!(b.run(&oid("receive-after-substitute"),receive_command(&input,3,&good))["entry"]["status"],"received");}}
#[test]
fn native_receive_own_echo_requires_exact_witnessed_archive_and_duplicates_never_decrypt_twice(){
 let _g=serial();let(mut a,mut b,input)=receive_fixture();let m=a.run(&oid("receive-own-send"),text_command(&input,TEXT_ID))["message"].clone();let mut forged=m.clone();let wire=forged["wire"].as_str().unwrap();let mut bytes=wire.as_bytes().to_vec();let last=bytes.len()-1;bytes[last]=if bytes[last]==b'0'{b'1'}else{b'0'};forged["wire"]=json!(String::from_utf8(bytes).unwrap());forged["wireHash"]=json!(receive_hash(&forged));
 assert_eq!(a.run(&oid("receive-own-forged"),receive_command(&input,2,&forged))["entry"]["reason"],"own_message_unavailable");assert_eq!(a.run(&oid("receive-own-kept"),text_read(TEXT_ID))["message"],m);
 b.run(&oid("receive-dup-first"),receive_command(&input,2,&m));let duplicate=b.run(&oid("receive-dup-second"),receive_command(&input,3,&m));assert_eq!(duplicate["entry"]["reason"],"duplicate_message_id");assert_eq!(duplicate["entry"]["ratchetChanged"],false);
}
#[test]
fn native_receive_abort_lost_confirm_and_ack_preserve_exact_received_history(){
 let _g=serial();let(mut a,mut b,input)=receive_fixture();let m=a.run(&oid("receive-transaction-send"),text_command(&input,TEXT_ID))["message"].clone();let command=receive_command(&input,2,&m);let before=b.stored.clone();
 let staged=data(b.prepare(&oid("receive-abort"),command.clone()));assert!(staged.get("result").is_none());data(call(&b.req("abort",json!({"transactionId":staged["transactionId"]}))));assert_eq!(b.stored,before);
 assert_eq!(b.run(&oid("receive-aborted-cursor"),receive_cursor(&input))["through"],1);
 let id=oid("receive-lost-confirm");let staged=data(b.prepare(&id,command.clone()));assert!(staged.get("result").is_none());b.persist(&staged);b.reopen();
 let recovered=b.pending()["results"].as_array().unwrap().iter().find(|r|r["operationId"]==id).unwrap()["result"].clone();assert_eq!(recovered["entry"]["status"],"received");ack_all(&mut b);b.reopen();
 assert_eq!(b.run(&oid("receive-after-lost-confirm"),receive_read(&input,2))["entry"],recovered["entry"]);assert_eq!(b.run(&oid("receive-exact-replay"),command)["replayed"],true);
}
#[test]
fn native_receive_retirement_preserves_history_but_blocks_fresh_decryption(){
 let _g=serial();let(mut a,mut b,_,remote,input)=inbound_fixture();admit_text_creator(&mut a,&input);b.run(&oid("receive-retire-join"),json!({"join_dm_group":input}));
 let m=a.run(&oid("receive-before-retirement-send"),text_command(&input,TEXT_ID))["message"].clone();let original=b.run(&oid("receive-before-retirement"),receive_command(&input,2,&m));
 let intent=b.run(&oid("receive-retire-intent"),create_intent(RECIPIENT_DEVICE,&list_head(&remote)));let proposal=b.run(&oid("receive-retire-proposal"),proposal_cmd(&list_head(&remote),TS+250,json!([{"referenceSequence":1,"intent":intent["intent"]}])));b.run(&oid("receive-retire-admit"),ordered(RECIPIENT_USER,&proposal["batch"]));ack_all(&mut b);b.reopen();
 assert_eq!(b.run(&oid("receive-retired-history"),receive_read(&input,2))["entry"],original["entry"]);assert_eq!(b.run(&oid("receive-retired-exact"),receive_command(&input,2,&m))["replayed"],true);
 let next=a.run(&oid("receive-retired-next"),text_command(&input,"019a2b3c-4d5e-7000-8000-000000000002"))["message"].clone();assert_eq!(b.fails(receive_command(&input,3,&next)),"command_failed");
}

#[test]
fn native_receive_verified_history_allows_reply_but_rejected_claims_do_not(){
 let _g=serial();for valid in [true,false]{let(mut a,mut b,input)=receive_fixture();let mut m=a.run(&oid("receive-reply-send"),text_command(&input,TEXT_ID))["message"].clone();if !valid{m["wireHash"]=json!(URL_SAFE_NO_PAD.encode([71u8;32]));}
 b.run(&oid("receive-reply-incoming"),receive_command(&input,2,&m));let mut reply=text_command(&input,"019a2b3c-4d5e-7000-8000-000000000002");reply["prepare_dm_text"]["text"]["reply"]=json!(TEXT_ID);
 if valid{let message=b.run(&oid("receive-reply-outgoing"),reply)["message"].clone();a.run(&oid("receive-reply-own"),receive_command(&input,2,&m));assert_eq!(a.run(&oid("receive-reply-peer"),receive_command(&input,3,&message))["entry"]["text"]["reply"],TEXT_ID);}else{assert_eq!(b.fails(reply),"command_failed");}
 }}

fn receive_reseal_rows(h:&Host,mut rows:Vec<(Vec<u8>,Vec<u8>)>,remove_marker:bool)->Store{
 use zeroize::Zeroize;
 let p=support::decode(h.stored.as_ref().unwrap(),&h.scope());let mut tag=p.tag;if remove_marker{tag&=!128;}
 // A well-formed v2 store of the tampered state: refusal must be semantic.
 let out=support::reseal(h.stored.as_ref().unwrap(),&h.scope(),&rows,tag);for(k,v)in &mut rows{k.zeroize();v.zeroize();}out
}
fn canonical_receive_row(row:&Value,cursor:bool)->Vec<u8>{
 let object=|value:&Value,names:&[&str]|->String{format!("{{{}}}",names.iter().map(|k|format!("{}:{}",serde_json::to_string(k).unwrap(),serde_json::to_string(&value[*k]).unwrap())).collect::<Vec<_>>().join(","))};
 let data=if cursor{object(&row["data"],&["v","kind","account","device","conversation","group","through","last"])}else{
  let m=object(&row["data"]["message"],&["conversationId","groupId","messageId","senderUserId","senderDeviceId","epoch","header","wire","wireHash"]);
  let before=["v","kind","account","device","sequence","previous"].iter().map(|k|format!("{}:{}",serde_json::to_string(k).unwrap(),serde_json::to_string(&row["data"][*k]).unwrap())).collect::<Vec<_>>().join(",");
  let after=["status","reason","plaintext","ratchetChanged"].iter().map(|k|format!("{}:{}",serde_json::to_string(k).unwrap(),serde_json::to_string(&row["data"][*k]).unwrap())).collect::<Vec<_>>().join(",");format!("{{{before},\"message\":{m},{after}}}")
 };
 format!("{{\"data\":{data},\"signature\":{}}}",serde_json::to_string(&row["signature"]).unwrap()).into_bytes()
}
fn receive_reject_snapshot(h:&Host,snapshot:Store){let mut request=json!({"op":"open","accountId":h.account,"deviceId":h.device,"storageKey":URL_SAFE_NO_PAD.encode(h.key)});snapshot.open_fields(&mut request);assert_eq!(err_code(&call(&request)),"snapshot_rejected");}
#[test]
fn native_receive_canonical_archive_witnesses_and_fence_refuse_tampering(){
 let _g=serial();let(mut a,mut b,input)=receive_fixture();let message=a.run(&oid("receive-tamper-send"),text_command(&input,TEXT_ID))["message"].clone();let original=b.run(&oid("receive-tamper-original"),receive_command(&input,2,&message));
 for change in 0..10{let(mut plain,_,mut rows)=snapshot_rows(&b);use zeroize::Zeroize;plain.zeroize();
  if change>0{for(k,v)in &mut rows{let cursor=k.starts_with(b"kachd-native/v1/dm-receive-cursor/");let entry=k.starts_with(b"kachd-native/v1/dm-received/");if !(cursor||entry){continue;}
   let mut row:Value=serde_json::from_slice(v).unwrap();if cursor{match change{5=>row["data"]["through"]=json!(3),7=>row["signature"]=json!(URL_SAFE_NO_PAD.encode([0u8;64])),8=>row["data"]["conversation"]=json!("bad"),_=>{}}}else{match change{1=>row["signature"]=json!(URL_SAFE_NO_PAD.encode([0u8;64])),2=>row["data"]["plaintext"]=json!(URL_SAFE_NO_PAD.encode([0u8;256])),3=>row["data"]["message"]["wireHash"]=json!(URL_SAFE_NO_PAD.encode([0u8;32])),4=>row["data"]["sequence"]=json!(3),6=>row["data"]["previous"]=json!(URL_SAFE_NO_PAD.encode([0u8;32])),9=>row["data"]["message"]["senderDeviceId"]=json!("bad"),_=>{}}}
   let canonical=canonical_receive_row(&row,cursor);if change==1&&cursor{assert!(canonical==*v,"test canonical encoding changed untouched cursor");}v.zeroize();*v=canonical;
  }}
  let corrupt=receive_reseal_rows(&b,rows,change==0);b.close();receive_reject_snapshot(&b,corrupt);b.reopen();assert_eq!(b.run(&oid("receive-tamper-retained"),receive_read(&input,2))["entry"],original["entry"]);
 }
}
#[test]
fn native_receive_signed_cursor_rollback_or_missing_prefix_never_resets_history(){
 let _g=serial();let(mut a,mut b,input)=receive_fixture();let first=a.run(&oid("receive-prefix-first"),text_command(&input,TEXT_ID))["message"].clone();b.run(&oid("receive-prefix-one"),receive_command(&input,2,&first));
 let(mut old_plain,_,old_rows)=snapshot_rows(&b);use zeroize::Zeroize;old_plain.zeroize();let old_cursor=old_rows.iter().find(|(k,_)|k.starts_with(b"kachd-native/v1/dm-receive-cursor/")).unwrap().1.clone();
 let second=a.run(&oid("receive-prefix-second"),text_command(&input,"019a2b3c-4d5e-7000-8000-000000000002"))["message"].clone();b.run(&oid("receive-prefix-two"),receive_command(&input,3,&second));
 for rollback in [true,false]{let(mut plain,_,mut rows)=snapshot_rows(&b);plain.zeroize();if rollback{let row=rows.iter_mut().find(|(k,_)|k.starts_with(b"kachd-native/v1/dm-receive-cursor/")).unwrap();row.1.zeroize();row.1=old_cursor.clone();}else{rows.retain(|(k,_)|!(k.starts_with(b"kachd-native/v1/dm-received/")&&k.ends_with(&2u64.to_be_bytes())));}
  let corrupt=receive_reseal_rows(&b,rows,false);b.close();receive_reject_snapshot(&b,corrupt);b.reopen();assert_eq!(b.run(&oid("receive-prefix-intact"),receive_cursor(&input))["through"],3);
 }
}
#[test]
fn native_receive_ordinary_content_capacity_preserves_reserved_cursor_and_history(){
 let _g=serial();let(mut a,mut b,input)=receive_fixture();let first=a.run(&oid("receive-quota-send"),text_command(&input,TEXT_ID))["message"].clone();ack_all(&mut b);let receipt=oid("receive-quota-first");b.run(&receipt,receive_command(&input,2,&first));
 while b.pending()["results"].as_array().unwrap().len()<32{b.run(&oid("receive-quota-fill"),json!({"key_packages":{"count":1}}));}
 let second=a.run(&oid("receive-quota-next-send"),text_command(&input,"019a2b3c-4d5e-7000-8000-000000000002"))["message"].clone();assert_eq!(b.fails(receive_command(&input,3,&second)),"journal_full");let control=oid("receive-quota-control");assert_eq!(b.run(&control,receive_cursor(&input))["through"],2);assert_eq!(b.pending()["results"].as_array().unwrap().len(),33);assert_eq!(b.fails(receive_read(&input,2)),"journal_full");
 b.run(&oid("receive-quota-ack-body"),json!({"acknowledge_result":{"targetOperationId":receipt}}));assert_eq!(b.fails(receive_command(&input,3,&second)),"journal_full");b.run(&oid("receive-quota-ack-control"),json!({"acknowledge_result":{"targetOperationId":control}}));assert_eq!(b.run(&oid("receive-quota-next"),receive_command(&input,3,&second))["entry"]["status"],"received");ack_all(&mut b);b.reopen();assert_eq!(b.run(&oid("receive-quota-archive"),receive_read(&input,2))["entry"]["status"],"received");
}

#[cfg(target_os="windows")]
#[test]
#[ignore="requires captured hash-bound pre-receive native DLL on owning Windows host"]
fn native_receive_actual_prior_binary_accepts_baselines_and_refuses_four_real_receive_states(){
    use std::{ffi::c_void,os::windows::ffi::OsStrExt};
    #[link(name="kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(path:*const u16)->*mut c_void;
        fn GetProcAddress(handle:*mut c_void,name:*const u8)->*mut c_void;
        fn FreeLibrary(handle:*mut c_void)->i32;
    }
    struct Library(*mut c_void);
    impl Drop for Library {fn drop(&mut self){unsafe{FreeLibrary(self.0);}}}
    type Call=unsafe extern "C" fn(*const u8,usize,*mut usize)->*mut u8;
    type Free=unsafe extern "C" fn(*mut u8,usize);
    let _g=serial();
    let path=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../artifacts/native-live-20261024/pre-dm-receive-kachd-secure-b2db13e.dll").canonicalize().expect("captured prior binary required");
    let bytes=std::fs::read(&path).expect("captured prior binary unreadable");
    let hash=Sha256::digest(&bytes).iter().map(|b|format!("{b:02x}")).collect::<String>();
    assert_eq!(hash,"5f6a008cdb04931e28d8f847c453b1c396054d35c8cf869e0232c05abc266550","prior binary digest differs");
    let wide=path.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
    // Test-only load of an explicitly captured/hash-bound owning-project binary.
    // Production NativeMlsBridge retains its code-assets-only loader.
    let library=Library(unsafe{LoadLibraryW(wide.as_ptr())});assert!(!library.0.is_null(),"prior binary load failed");
    let call_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_call\0".as_ptr())};
    let free_ptr=unsafe{GetProcAddress(library.0,b"kachd_secure_free\0".as_ptr())};
    assert!(!call_ptr.is_null()&&!free_ptr.is_null(),"prior binary ABI absent");
    let prior_call:Call=unsafe{std::mem::transmute(call_ptr)};
    let prior_free:Free=unsafe{std::mem::transmute(free_ptr)};
    let old=|request:&Value|->Value {
        let input=serde_json::to_vec(request).unwrap();let mut length=0usize;
        let output=unsafe{prior_call(input.as_ptr(),input.len(),&mut length)};
        assert!(!output.is_null()&&length>0&&length<=16*1024*1024,"prior binary output invalid");
        let value=serde_json::from_slice(unsafe{std::slice::from_raw_parts(output,length)}).expect("prior binary response malformed");
        unsafe{prior_free(output,length)};value
    };

 let version=data(old(&json!({"op":"version"})));assert_eq!(version["dmTextPreparationVersion"],1);assert!(version.get("dmTextReceptionVersion").is_none());
 let mut seen=std::collections::BTreeSet::new();
 for target_peer in [false,true]{for own_text in [false,true]{let(mut a,mut b,input)=receive_fixture();let message=if target_peer{a.run(&oid("receive-prior-a-send"),text_command(&input,TEXT_ID))["message"].clone()}else{b.run(&oid("receive-prior-b-send"),text_command(&input,TEXT_ID))["message"].clone()};let h=if target_peer{&mut b}else{&mut a};
 if own_text{h.run(&oid("receive-prior-own-send"),text_command(&input,"019a2b3c-4d5e-7000-8000-000000000002"));}ack_all(h);
 let storage_key=URL_SAFE_NO_PAD.encode(h.key);let account=h.account.clone();let device=h.device.clone();let open=|snapshot:&str|json!({"op":"open","accountId":account,"deviceId":device,"storageKey":storage_key,"snapshot":snapshot});
 let baseline=data(old(&open(&h.v1())));data(old(&json!({"op":"close","accountId":account,"deviceId":device,"handle":baseline["handle"]})));
 h.run(&oid("receive-prior-process"),receive_command(&input,2,&message));let mut plain=h.snapshot_plaintext();let tag=plain[4+h.account.len()+4+h.device.len()+8];use zeroize::Zeroize;plain.zeroize();seen.insert(tag);
 assert_eq!(err_code(&old(&open(&h.v1()))),"snapshot_rejected");h.reopen();assert_eq!(h.run(&oid("receive-prior-new-reader"),receive_cursor(&input))["through"],2);
 }}assert_eq!(seen,std::collections::BTreeSet::from([141u8,165,205,229]));
}
#[test]
fn native_receive_empty_or_oversized_authenticated_plaintext_is_a_durable_rejection(){
 let _g=serial();for size in [0usize,65537]{let(a,mut b,input)=receive_fixture();let sender=copied_snapshot_engine(&a);let mut message=receive_crafted(&sender,&input,TEXT_ID,false);let header=b64(&message["header"]);let mut aad=b"kachd/dh/v1".to_vec();aad.extend_from_slice(&Sha256::digest(header));let gid=uuid_raw(input["candidate"]["body"]["groupId"].as_str().unwrap());
 message["wire"]=json!(sender.encrypt(&gid,&vec![0u8;size],&aad).unwrap().0);message["wireHash"]=json!(receive_hash(&message));let rejected=b.run(&oid("receive-plaintext-bound"),receive_command(&input,2,&message));assert_eq!(rejected["entry"]["reason"],"invalid_envelope");assert_eq!(rejected["entry"]["ratchetChanged"],true);b.reopen();assert_eq!(b.run(&oid("receive-plaintext-bound-cursor"),receive_cursor(&input))["through"],2);
 let good=receive_crafted(&sender,&input,"019a2b3c-4d5e-7000-8000-000000000002",false);assert_eq!(b.run(&oid("receive-after-plaintext-bound"),receive_command(&input,3,&good))["entry"]["status"],"received");
 }}
#[test]
fn native_receive_corrupt_ciphertext_persists_core_error_and_accepts_next_generation(){
 let _g=serial();let(mut a,mut b,input)=receive_fixture();let mut bad=a.run(&oid("receive-core-error-send"),text_command(&input,TEXT_ID))["message"].clone();let mut wire=bad["wire"].as_str().unwrap().as_bytes().to_vec();let last=wire.len()-1;wire[last]=if wire[last]==b'0'{b'1'}else{b'0'};bad["wire"]=json!(String::from_utf8(wire).unwrap());bad["wireHash"]=json!(receive_hash(&bad));
 let raw=copied_snapshot_engine(&b);let gid=uuid_raw(input["candidate"]["body"]["groupId"].as_str().unwrap());let header=b64(&bad["header"]);let mut aad=b"kachd/dh/v1".to_vec();aad.extend_from_slice(&Sha256::digest(header));let wire=bad["wire"].as_str().unwrap();let wire=(0..wire.len()).step_by(2).map(|i|u8::from_str_radix(&wire[i..i+2],16).unwrap()).collect::<Vec<_>>();let(result,changes)=raw.process_checked(&gid,&wire,&aad);assert!(result.is_err());
 let rejected=b.run(&oid("receive-core-error"),receive_command(&input,2,&bad));assert_eq!(rejected["entry"]["reason"],"invalid_ciphertext");assert_eq!(rejected["entry"]["ratchetChanged"],!changes.is_empty());assert!(rejected["entry"]["text"].is_null());ack_all(&mut b);b.reopen();assert_eq!(b.run(&oid("receive-core-error-read"),receive_read(&input,2))["entry"],rejected["entry"]);
 let good=a.run(&oid("receive-core-error-next-send"),text_command(&input,"019a2b3c-4d5e-7000-8000-000000000002"))["message"].clone();assert_eq!(b.run(&oid("receive-core-error-next"),receive_command(&input,3,&good))["entry"]["status"],"received");
}

fn load_stats()->Value {data(call(&json!({"op":"load_stats"})))}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn roster_json()->Value{json!({"kind":2,"conversation_id":hex(&[0xC0;16]),"owner":hex(&[1;16]),"members":[hex(&[1;16]),hex(&[2;16])],"meta_commitment":hex(&[0;32]),"version":1})}

/// Per-group loading (`docs/secure/SNAPSHOT-SPLIT.md`): a read of one DM
/// conversation loads only that conversation's group, while creating a DM
/// still counts every pending candidate across all groups.
#[test]
fn per_group_loading_counts_every_dm_group_for_limits_and_loads_one_conversation(){
    let _g=serial();let(mut h,mut peer,own,remote,_,_)=recipient_fixture();
    for e in h.pending()["results"].as_array().unwrap().clone(){h.run(&oid("load-quota-fixture-ack"),json!({"acknowledge_result":{"targetOperationId":e["operationId"]}}));}
    let conversation=|n:u32|format!("21a9edb0-23cd-4436-8648-{n:012x}");
    let mut candidates=Vec::new();
    for n in 1..=32{
        let kp=package(&mut peer);for e in peer.pending()["results"].as_array().unwrap().clone(){peer.run(&oid("load-quota-peer-ack"),json!({"acknowledge_result":{"targetOperationId":e["operationId"]}}));}
        let operation=oid("load-quota-candidate");candidates.push(h.run(&operation,prepare_dm(&conversation(n),&own,&remote,json!([kp]))));
        h.run(&oid("load-quota-candidate-ack"),json!({"acknowledge_result":{"targetOperationId":operation}}));
    }
    // One conversation's read loads one group, not the 32.
    let before=load_stats();
    let read=h.run(&oid("load-quota-read"),read_dm(&conversation(7)));let s=load_stats();
    assert_eq!((s["lastFull"].clone(),s["lastGroups"].clone()),(json!(false),json!(1)),"{s}");
    assert_eq!(s["fallback"],before["fallback"],"{s}");
    assert_eq!(read["candidate"],candidates[6]["candidate"]);
    ack_all(&mut h);
    // The 33rd pending DM is refused: its preparation loads every group.
    let kp=package(&mut peer);let next=conversation(0x33);
    assert_eq!(h.fails(prepare_dm(&next,&own,&remote,json!([kp.clone()]))),"state_too_large");
    let s=load_stats();assert_eq!(s["lastFull"],true,"{s}");assert_eq!(s["fallback"],before["fallback"],"{s}");
    // After a reopen (a full validation) the limit is unchanged.
    h.reopen();assert_eq!(h.fails(prepare_dm(&next,&own,&remote,json!([kp]))),"state_too_large");
}

/// DM text commands on both sides (outgoing text, inbound receive, own
/// echo, cursor and history reads) run on one conversation, without
/// repeating on every row.
#[test]
fn per_group_loading_runs_dm_text_commands_on_one_conversation(){
    let _g=serial();let(mut a,mut b,input)=receive_fixture();
    // Unrelated generic groups on both devices: never loaded by DM commands.
    for (h,n) in [(&mut a,0x61u8),(&mut b,0x62u8)]{for i in 0..3u8{h.run(&oid("load-text-other"),json!({"create_group":{"groupId":hex(&[n+i*4;16]),"roster":roster_json()}}));}}
    let before=load_stats();
    let check=|what:&str|{let s=load_stats();assert_eq!((s["lastFull"].clone(),s["lastGroups"].clone()),(json!(false),json!(1)),"{what}: {s}");};
    let am=a.run(&oid("load-text-a"),text_command(&input,TEXT_ID))["message"].clone();check("prepare_dm_text");
    let received=b.run(&oid("load-text-b-receive"),receive_command(&input,2,&am));check("receive_dm_text (peer)");
    assert_eq!(received["entry"]["status"],"received");
    let own=a.run(&oid("load-text-a-own"),receive_command(&input,2,&am));check("receive_dm_text (own echo)");
    assert_eq!(own["entry"]["status"],"own");
    assert_eq!(b.run(&oid("load-text-cursor"),receive_cursor(&input))["through"],2);check("read_dm_text_cursor");
    assert_eq!(b.run(&oid("load-text-history"),receive_read(&input,2))["entry"],received["entry"]);check("read_dm_received_text");
    assert_eq!(a.run(&oid("load-text-read"),text_read(TEXT_ID))["status"],"prepared");check("read_dm_text");
    assert_eq!(load_stats()["fallback"],before["fallback"]);
    ack_all(&mut a);ack_all(&mut b);a.reopen();b.reopen();
    assert_eq!(b.run(&oid("load-text-history-reopened"),receive_read(&input,2))["entry"],received["entry"]);
}
