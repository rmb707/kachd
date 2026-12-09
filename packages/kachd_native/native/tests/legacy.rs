//! End-to-end tests through the C ABI against the golden fixture produced by
//! the real `apps/web/src/lib/e2e-crypto.ts` (synthetic, test-only keys).
//!
//! The registry is process-global, so every test holds `SERIAL`.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use kachd_legacy::{kachd_legacy_call, kachd_legacy_free, MAX_REQUEST_BYTES};
use serde_json::{json, Value};
use std::sync::{Mutex, MutexGuard};
use x25519_dalek::{PublicKey, StaticSecret};

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // Start every test from an empty registry.
    for acct in ["acct-a", "acct-b", "acct-c"] {
        assert_eq!(call(&json!({"op": "lock_account", "accountId": acct}))["ok"], true);
    }
    g
}

fn call_bytes(input: &[u8]) -> Vec<u8> {
    let mut n = usize::MAX;
    // SAFETY: `input` is a live slice and `n` a live usize.
    let p = unsafe { kachd_legacy_call(input.as_ptr(), input.len(), &mut n) };
    assert!(!p.is_null());
    assert!(n > 0);
    // SAFETY: `p`/`n` came from `kachd_legacy_call` and are freed once below.
    let out = unsafe { std::slice::from_raw_parts(p, n) }.to_vec();
    // SAFETY: as above.
    unsafe { kachd_legacy_free(p, n) };
    out
}

fn call(req: &Value) -> Value {
    serde_json::from_slice(&call_bytes(req.to_string().as_bytes())).unwrap()
}

/// Asserts the exact error shape (no extra detail) and returns the code.
fn err_code(resp: &Value) -> String {
    let code = resp["error"]["code"].as_str().unwrap_or_else(|| panic!("not an error: {resp}"));
    assert_eq!(resp, &json!({"ok": false, "error": {"code": code}}));
    code.to_owned()
}

fn fx() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../test/fixtures/legacy-webcrypto-v1.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn restore_req(f: &Value, account: &str) -> Value {
    json!({"op": "restore", "accountId": account, "phrase": f["phrase"], "backup": f["backup"]})
}

fn restore(f: &Value, account: &str) -> String {
    let r = call(&restore_req(f, account));
    assert_eq!(r["ok"], true, "{r}");
    r["data"]["handle"].as_str().unwrap().to_owned()
}

fn dm_req(f: &Value, account: &str, handle: &str) -> Value {
    json!({
        "op": "decrypt_dm", "accountId": account, "handle": handle,
        "peerPublicKey": f["peerPublicKey"],
        "ciphertext": f["dm"]["ciphertext"], "nonce": f["dm"]["nonce"],
    })
}

fn group_req(f: &Value, account: &str, handle: &str) -> Value {
    json!({
        "op": "decrypt_group", "accountId": account, "handle": handle,
        "peerPublicKey": f["peerPublicKey"],
        "ciphertext": f["group"]["ciphertext"], "nonce": f["group"]["nonce"],
        "wrappedKey": f["group"]["wrappedKey"],
    })
}

fn plaintext(r: &Value) -> &str {
    assert_eq!(r["ok"], true, "{r}");
    r["data"]["plaintext"].as_str().unwrap()
}

// --- Independent test-side re-implementation, used only to build vectors. ---

fn kek(f: &Value) -> Aes256Gcm {
    let salt = STANDARD.decode(f["backup"]["salt"].as_str().unwrap()).unwrap();
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(f["phrase"].as_str().unwrap().as_bytes(), &salt, 100_000, &mut key);
    Aes256Gcm::new_from_slice(&key).unwrap()
}

fn private_jwk(f: &Value) -> Value {
    let b = &f["backup"];
    let nonce = STANDARD.decode(b["nonce"].as_str().unwrap()).unwrap();
    let ct = STANDARD.decode(b["encryptedPrivateKey"].as_str().unwrap()).unwrap();
    let pt = kek(f).decrypt(Nonce::from_slice(&nonce), &ct[..]).unwrap();
    serde_json::from_slice(&pt).unwrap()
}

fn backup_with_plaintext(f: &Value, plaintext: &[u8]) -> Value {
    let nonce = [7u8; 12];
    let ct = kek(f).encrypt(Nonce::from_slice(&nonce), plaintext).unwrap();
    let mut b = f["backup"].clone();
    b["encryptedPrivateKey"] = json!(STANDARD.encode(ct));
    b["nonce"] = json!(STANDARD.encode(nonce));
    b
}

fn dm_key(f: &Value) -> Aes256Gcm {
    let d: [u8; 32] = URL_SAFE_NO_PAD.decode(private_jwk(f)["d"].as_str().unwrap()).unwrap().try_into().unwrap();
    let peer: [u8; 32] = URL_SAFE_NO_PAD.decode(f["peerPublicKey"]["x"].as_str().unwrap()).unwrap().try_into().unwrap();
    let shared = StaticSecret::from(d).diffie_hellman(&PublicKey::from(peer));
    Aes256Gcm::new_from_slice(shared.as_bytes()).unwrap()
}

fn flip_b64(s: &str, idx: usize) -> String {
    let mut v = STANDARD.decode(s).unwrap();
    v[idx] ^= 0x01;
    STANDARD.encode(v)
}

// --- Golden vectors ---

#[test]
fn version() {
    let _g = serial();
    let r = call(&json!({"op": "version"}));
    assert_eq!(r, json!({"ok": true, "data": {"abiVersion": 1, "format": "webcrypto-x25519-aesgcm-v1"}}));
}

#[test]
fn golden_restore_dm_and_group() {
    let _g = serial();
    let f = fx();
    let r = call(&restore_req(&f, "acct-a"));
    assert_eq!(r["ok"], true);
    let data = r["data"].as_object().unwrap();
    let mut keys: Vec<_> = data.keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["handle", "publicKeyX"]);
    assert_eq!(data["publicKeyX"], f["publicKey"]["x"]);
    let h = data["handle"].as_str().unwrap();
    assert_eq!(h.len(), 32);
    assert!(h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));

    assert_eq!(plaintext(&call(&dm_req(&f, "acct-a", h))), f["dm"]["plaintext"].as_str().unwrap());
    assert_eq!(plaintext(&call(&group_req(&f, "acct-a", h))), f["group"]["plaintext"].as_str().unwrap());
}

#[test]
fn phrase_is_normalized() {
    let _g = serial();
    let f = fx();
    let mut req = restore_req(&f, "acct-a");
    let messy = format!("  {}\n", f["phrase"].as_str().unwrap().to_uppercase());
    req["phrase"] = json!(messy);
    assert_eq!(call(&req)["ok"], true);
    req["phrase"] = json!(f["phrase"].as_str().unwrap().replace(' ', "  "));
    assert_eq!(err_code(&call(&req)), "unlock_failed");
}

#[test]
fn internal_phrase_spacing_is_preserved_for_existing_backups() {
    let _g = serial();
    let mut f = fx();
    let private = serde_json::to_vec(&private_jwk(&f)).unwrap();
    f["phrase"] = json!(f["phrase"].as_str().unwrap().replace(' ', "  "));
    f["backup"] = backup_with_plaintext(&f, &private);
    assert_eq!(call(&restore_req(&f, "acct-a"))["ok"], true);
}

#[test]
fn private_key_never_returned() {
    let _g = serial();
    let f = fx();
    let d = private_jwk(&f)["d"].as_str().unwrap().to_owned();
    let d_std = STANDARD.encode(URL_SAFE_NO_PAD.decode(&d).unwrap());
    let raw = call_bytes(restore_req(&f, "acct-a").to_string().as_bytes());
    let h = serde_json::from_slice::<Value>(&raw).unwrap()["data"]["handle"].as_str().unwrap().to_owned();
    let mut outputs = vec![raw];
    for req in [dm_req(&f, "acct-a", &h), group_req(&f, "acct-a", &h)] {
        outputs.push(call_bytes(req.to_string().as_bytes()));
    }
    for out in &outputs {
        let s = String::from_utf8(out.clone()).unwrap();
        assert!(!s.contains(&d) && !s.contains(&d_std) && !s.contains("\"d\""));
    }
}

// --- Restore failures ---

#[test]
fn wrong_phrase() {
    let _g = serial();
    let f = fx();
    let mut req = restore_req(&f, "acct-a");
    req["phrase"] = json!("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon");
    assert_eq!(err_code(&call(&req)), "unlock_failed");
}

#[test]
fn tampered_backup() {
    let _g = serial();
    let f = fx();
    let mut req = restore_req(&f, "acct-a");
    req["backup"]["encryptedPrivateKey"] = json!(flip_b64(f["backup"]["encryptedPrivateKey"].as_str().unwrap(), 3));
    assert_eq!(err_code(&call(&req)), "unlock_failed");

    // Tag stripped.
    let mut ct = STANDARD.decode(f["backup"]["encryptedPrivateKey"].as_str().unwrap()).unwrap();
    ct.truncate(ct.len() - 16);
    req["backup"]["encryptedPrivateKey"] = json!(STANDARD.encode(&ct));
    assert_eq!(err_code(&call(&req)), "unlock_failed");

    // Shorter than a tag.
    req["backup"]["encryptedPrivateKey"] = json!(STANDARD.encode([0u8; 15]));
    assert_eq!(err_code(&call(&req)), "invalid_input");

    // Wrong (valid-length) nonce and salt.
    let mut req = restore_req(&f, "acct-a");
    req["backup"]["nonce"] = json!(STANDARD.encode([1u8; 12]));
    assert_eq!(err_code(&call(&req)), "unlock_failed");
    let mut req = restore_req(&f, "acct-a");
    req["backup"]["salt"] = json!(STANDARD.encode([1u8; 16]));
    assert_eq!(err_code(&call(&req)), "unlock_failed");
}

#[test]
fn malformed_backup_fields() {
    let _g = serial();
    let f = fx();
    let cases: Vec<(&str, Value)> = vec![
        ("salt", json!(STANDARD.encode([0u8; 15]))),
        ("salt", json!(STANDARD.encode([0u8; 17]))),
        ("salt", json!("not base64!!!!!!!!!!!!!!")),
        ("nonce", json!(STANDARD.encode([0u8; 16]))),
        ("nonce", json!("IAMFBSyUrhBDbLM")),
        ("nonce", json!("IAMFBSyUrhBDbLM8=")),
        ("encryptedPrivateKey", json!(STANDARD.encode(vec![0u8; 4097]))),
        ("encryptedPrivateKey", json!(format!("{} ", f["backup"]["encryptedPrivateKey"].as_str().unwrap()))),
        ("encryptedPrivateKey", json!(42)),
    ];
    for (field, value) in cases {
        let mut req = restore_req(&f, "acct-a");
        req["backup"][field] = value;
        assert_eq!(err_code(&call(&req)), "invalid_input", "{field}");
    }
    let mut req = restore_req(&f, "acct-a");
    let _ = req["backup"].as_object_mut().unwrap().remove("salt");
    assert_eq!(err_code(&call(&req)), "invalid_input");
}

#[test]
fn server_public_key_checks() {
    let _g = serial();
    let f = fx();
    // Server key mismatch (a valid but different key).
    let mut req = restore_req(&f, "acct-a");
    req["backup"]["publicKey"]["x"] = f["peerPublicKey"]["x"].clone();
    assert_eq!(err_code(&call(&req)), "unlock_failed");
    // Wrong JWK type / curve / x encoding.
    for (k, v) in [("kty", "EC"), ("crv", "Ed25519"), ("x", "SVRiosL6HCQWaEPhXUH_jDWCOpygn8VtK7-gHrFUKDA=")] {
        let mut req = restore_req(&f, "acct-a");
        req["backup"]["publicKey"][k] = json!(v);
        assert_eq!(err_code(&call(&req)), "invalid_input", "{k}");
    }
}

#[test]
fn decrypted_jwk_checks() {
    let _g = serial();
    let f = fx();
    let good = private_jwk(&f);
    let mut wrong_type = good.clone();
    wrong_type["kty"] = json!("EC");
    let mut wrong_crv = good.clone();
    wrong_crv["crv"] = json!("P-256");
    let mut x_mismatch = good.clone();
    x_mismatch["x"] = f["peerPublicKey"]["x"].clone();
    let mut short_d = good.clone();
    short_d["d"] = json!(URL_SAFE_NO_PAD.encode([1u8; 31]));
    let mut other_d = good.clone();
    other_d["d"] = json!(URL_SAFE_NO_PAD.encode([9u8; 32]));
    let mut no_d = good.clone();
    let _ = no_d.as_object_mut().unwrap().remove("d");
    let cases: Vec<Vec<u8>> = vec![
        wrong_type.to_string().into_bytes(),
        wrong_crv.to_string().into_bytes(),
        x_mismatch.to_string().into_bytes(),
        short_d.to_string().into_bytes(),
        other_d.to_string().into_bytes(),
        no_d.to_string().into_bytes(),
        b"not json".to_vec(),
        vec![0xff, 0xfe, b'{'],
    ];
    for pt in cases {
        let mut req = restore_req(&f, "acct-a");
        req["backup"] = backup_with_plaintext(&f, &pt);
        assert_eq!(err_code(&call(&req)), "unlock_failed");
    }
    // Sanity: the same re-encryption path accepts the genuine JWK.
    let mut req = restore_req(&f, "acct-a");
    req["backup"] = backup_with_plaintext(&f, good.to_string().as_bytes());
    assert_eq!(call(&req)["ok"], true);
}

#[test]
fn phrase_and_account_bounds() {
    let _g = serial();
    let f = fx();
    for phrase in [json!(""), json!("   "), json!("a".repeat(513)), json!(null)] {
        let mut req = restore_req(&f, "acct-a");
        req["phrase"] = phrase;
        assert_eq!(err_code(&call(&req)), "invalid_input");
    }
    for acct in [json!(""), json!("a".repeat(129)), json!("bad id"), json!("ünï"), json!(7)] {
        let mut req = restore_req(&f, "acct-a");
        req["accountId"] = acct;
        assert_eq!(err_code(&call(&req)), "invalid_input");
    }
}

#[test]
fn failed_restore_keeps_prior_handle() {
    let _g = serial();
    let f = fx();
    let h = restore(&f, "acct-a");
    let mut bad = restore_req(&f, "acct-a");
    bad["phrase"] = json!("wrong words entirely");
    assert_eq!(err_code(&call(&bad)), "unlock_failed");
    let mut bad = restore_req(&f, "acct-a");
    bad["backup"]["salt"] = json!("x");
    assert_eq!(err_code(&call(&bad)), "invalid_input");
    assert_eq!(plaintext(&call(&dm_req(&f, "acct-a", &h))), f["dm"]["plaintext"].as_str().unwrap());
}

// --- Decrypt failures ---

#[test]
fn dm_tamper_tag_and_nonce() {
    let _g = serial();
    let f = fx();
    let h = restore(&f, "acct-a");
    let ct = f["dm"]["ciphertext"].as_str().unwrap();

    let mut req = dm_req(&f, "acct-a", &h);
    req["ciphertext"] = json!(flip_b64(ct, 0));
    assert_eq!(err_code(&call(&req)), "decrypt_failed");

    let mut raw = STANDARD.decode(ct).unwrap();
    raw.truncate(raw.len() - 16);
    req["ciphertext"] = json!(STANDARD.encode(&raw));
    assert_eq!(err_code(&call(&req)), "decrypt_failed");

    req["ciphertext"] = json!(STANDARD.encode([0u8; 15]));
    assert_eq!(err_code(&call(&req)), "invalid_input");

    let mut req = dm_req(&f, "acct-a", &h);
    req["nonce"] = json!(f["group"]["nonce"]);
    assert_eq!(err_code(&call(&req)), "decrypt_failed");

    // Ciphertext swapped between DM and group (right key, wrong nonce pairing).
    let mut req = dm_req(&f, "acct-a", &h);
    req["ciphertext"] = f["group"]["ciphertext"].clone();
    assert_eq!(err_code(&call(&req)), "decrypt_failed");
}

#[test]
fn dm_malformed_inputs() {
    let _g = serial();
    let f = fx();
    let h = restore(&f, "acct-a");
    let cases: Vec<(&str, Value)> = vec![
        ("ciphertext", json!("@@@@")),
        ("ciphertext", json!(STANDARD.encode(vec![0u8; 64 * 1024 + 1]))),
        ("nonce", json!(STANDARD.encode([0u8; 16]))),
        ("nonce", json!("")),
        ("handle", json!("ABCDEF0123456789ABCDEF0123456789")),
        ("handle", json!("abc")),
        ("accountId", json!("")),
        ("peerPublicKey", json!("x")),
    ];
    for (field, value) in cases {
        let mut req = dm_req(&f, "acct-a", &h);
        req[field] = value;
        assert_eq!(err_code(&call(&req)), "invalid_input", "{field}");
    }
    for (k, v) in [("kty", json!("EC")), ("crv", json!("X448")), ("x", json!("AAAA")), ("d", json!("AAAA"))] {
        let mut req = dm_req(&f, "acct-a", &h);
        req["peerPublicKey"][k] = v;
        assert_eq!(err_code(&call(&req)), "invalid_input", "{k}");
    }
    // Exactly 64 KiB decoded is in range (fails auth, not the size check).
    let mut req = dm_req(&f, "acct-a", &h);
    req["ciphertext"] = json!(STANDARD.encode(vec![0u8; 64 * 1024]));
    assert_eq!(err_code(&call(&req)), "decrypt_failed");
}

#[test]
fn non_contributory_peer_keys() {
    let _g = serial();
    let f = fx();
    let h = restore(&f, "acct-a");
    let mut one = [0u8; 32];
    one[0] = 1;
    for point in [[0u8; 32], one] {
        let mut req = dm_req(&f, "acct-a", &h);
        req["peerPublicKey"]["x"] = json!(URL_SAFE_NO_PAD.encode(point));
        assert_eq!(err_code(&call(&req)), "decrypt_failed");
        let mut req = group_req(&f, "acct-a", &h);
        req["peerPublicKey"]["x"] = json!(URL_SAFE_NO_PAD.encode(point));
        assert_eq!(err_code(&call(&req)), "decrypt_failed");
    }
}

#[test]
fn malformed_utf8_plaintext() {
    let _g = serial();
    let f = fx();
    let h = restore(&f, "acct-a");
    let key = dm_key(&f);
    let nonce = [3u8; 12];
    // Sanity: the test-side key encrypts something the reader accepts.
    let ok = key.encrypt(Nonce::from_slice(&nonce), "ok".as_bytes()).unwrap();
    let mut req = dm_req(&f, "acct-a", &h);
    req["nonce"] = json!(STANDARD.encode(nonce));
    req["ciphertext"] = json!(STANDARD.encode(ok));
    assert_eq!(plaintext(&call(&req)), "ok");
    for bad in [&[0xffu8, 0xfe][..], &[b'a', 0xc3][..], &[0xed, 0xa0, 0x80][..]] {
        req["ciphertext"] = json!(STANDARD.encode(key.encrypt(Nonce::from_slice(&nonce), bad).unwrap()));
        assert_eq!(err_code(&call(&req)), "decrypt_failed");
    }
}

#[test]
fn group_wrap_tamper() {
    let _g = serial();
    let f = fx();
    let h = restore(&f, "acct-a");
    let wk = f["group"]["wrappedKey"].as_str().unwrap();
    for idx in [0, 12, 59] {
        let mut req = group_req(&f, "acct-a", &h);
        req["wrappedKey"] = json!(flip_b64(wk, idx));
        assert_eq!(err_code(&call(&req)), "decrypt_failed", "{idx}");
    }
    let mut raw = STANDARD.decode(wk).unwrap();
    raw.truncate(44);
    let mut req = group_req(&f, "acct-a", &h);
    req["wrappedKey"] = json!(STANDARD.encode(&raw));
    assert_eq!(err_code(&call(&req)), "invalid_input");
    let _ = req.as_object_mut().unwrap().remove("wrappedKey");
    assert_eq!(err_code(&call(&req)), "invalid_input");
    // Group ciphertext tampered under a valid wrapped key.
    let mut req = group_req(&f, "acct-a", &h);
    req["ciphertext"] = json!(flip_b64(f["group"]["ciphertext"].as_str().unwrap(), 5));
    assert_eq!(err_code(&call(&req)), "decrypt_failed");
    // A group message is not readable as a DM.
    let mut req = group_req(&f, "acct-a", &h);
    req["op"] = json!("decrypt_dm");
    assert_eq!(err_code(&call(&req)), "decrypt_failed");
}

// --- Handles, accounts, locking ---

#[test]
fn wrong_account_and_unknown_handle_are_locked() {
    let _g = serial();
    let f = fx();
    let h = restore(&f, "acct-a");
    assert_eq!(err_code(&call(&dm_req(&f, "acct-b", &h))), "locked");
    assert_eq!(err_code(&call(&group_req(&f, "acct-b", &h))), "locked");
    assert_eq!(err_code(&call(&dm_req(&f, "acct-a", &"0".repeat(32)))), "locked");
    // Another account cannot lock this handle.
    assert_eq!(call(&json!({"op": "lock", "accountId": "acct-b", "handle": h})), json!({"ok": true, "data": {"locked": true}}));
    assert_eq!(call(&json!({"op": "lock_account", "accountId": "acct-b"}))["ok"], true);
    assert_eq!(plaintext(&call(&dm_req(&f, "acct-a", &h))), f["dm"]["plaintext"].as_str().unwrap());
}

#[test]
fn lock_is_scoped_and_idempotent() {
    let _g = serial();
    let f = fx();
    let h1 = restore(&f, "acct-a");
    let h2 = restore(&f, "acct-a");
    assert_ne!(h1, h2);
    let lock = json!({"op": "lock", "accountId": "acct-a", "handle": h1});
    assert_eq!(call(&lock), json!({"ok": true, "data": {"locked": true}}));
    assert_eq!(call(&lock), json!({"ok": true, "data": {"locked": true}}));
    assert_eq!(err_code(&call(&dm_req(&f, "acct-a", &h1))), "locked");
    assert_eq!(plaintext(&call(&dm_req(&f, "acct-a", &h2))), f["dm"]["plaintext"].as_str().unwrap());
    assert_eq!(err_code(&call(&json!({"op": "lock", "accountId": "acct-a", "handle": "XYZ"}))), "invalid_input");
}

#[test]
fn lock_account_clears_only_that_account() {
    let _g = serial();
    let f = fx();
    let a1 = restore(&f, "acct-a");
    let a2 = restore(&f, "acct-a");
    let b = restore(&f, "acct-b");
    let r = call(&json!({"op": "lock_account", "accountId": "acct-a"}));
    assert_eq!(r, json!({"ok": true, "data": {"locked": true}}));
    assert_eq!(err_code(&call(&dm_req(&f, "acct-a", &a1))), "locked");
    assert_eq!(err_code(&call(&dm_req(&f, "acct-a", &a2))), "locked");
    assert_eq!(plaintext(&call(&dm_req(&f, "acct-b", &b))), f["dm"]["plaintext"].as_str().unwrap());
    assert_eq!(call(&json!({"op": "lock_account", "accountId": "acct-a"}))["ok"], true);
    assert_eq!(err_code(&call(&json!({"op": "lock_account"}))), "invalid_input");
}

#[test]
fn registry_limit() {
    let _g = serial();
    let f = fx();
    let handles: Vec<String> = (0..8).map(|i| restore(&f, if i % 2 == 0 { "acct-a" } else { "acct-b" })).collect();
    assert_eq!(err_code(&call(&restore_req(&f, "acct-c"))), "internal_error");
    // Hitting the limit did not evict anything.
    for (i, h) in handles.iter().enumerate() {
        let acct = if i % 2 == 0 { "acct-a" } else { "acct-b" };
        assert_eq!(call(&dm_req(&f, acct, h))["ok"], true);
    }
    assert_eq!(call(&json!({"op": "lock", "accountId": "acct-a", "handle": handles[0]}))["ok"], true);
    assert_eq!(call(&restore_req(&f, "acct-c"))["ok"], true);
}

// --- Envelope and FFI boundary ---

#[test]
fn malformed_requests() {
    let _g = serial();
    for body in [
        &b"not json"[..],
        b"{}",
        b"[]",
        b"{\"op\":\"encrypt\",\"accountId\":\"acct-a\"}",
        b"{\"op\":\"export_private_key\",\"accountId\":\"acct-a\"}",
        b"{\"op\":\"version\"} trailing",
        b"{\"op\":\"version\",\"op\":\"restore\"}",
        b"{\"op\":\"lock_account\",\"accountId\":\"a\",\"accountId\":\"b\"}",
        b"\xff\xfe",
    ] {
        let r: Value = serde_json::from_slice(&call_bytes(body)).unwrap();
        assert_eq!(err_code(&r), "invalid_input", "{}", String::from_utf8_lossy(body));
    }
}

#[test]
fn ffi_null_and_size_limits() {
    let _g = serial();
    let mut n = 0usize;
    // SAFETY: null pointers are explicitly handled by the ABI.
    unsafe {
        let p = kachd_legacy_call(std::ptr::null(), 10, &mut n);
        let r: Value = serde_json::from_slice(std::slice::from_raw_parts(p, n)).unwrap();
        assert_eq!(err_code(&r), "invalid_input");
        kachd_legacy_free(p, n);

        let body = b"{\"op\":\"version\"}";
        assert!(kachd_legacy_call(body.as_ptr(), body.len(), std::ptr::null_mut()).is_null());

        let p = kachd_legacy_call(body.as_ptr(), 0, &mut n);
        let r: Value = serde_json::from_slice(std::slice::from_raw_parts(p, n)).unwrap();
        assert_eq!(err_code(&r), "invalid_input");
        kachd_legacy_free(p, n);

        kachd_legacy_free(std::ptr::null_mut(), 0);
        kachd_legacy_free(std::ptr::null_mut(), 99);
    }
    // Oversize but valid buffer: rejected before parsing.
    let mut big = b"{\"op\":\"version\",\"pad\":\"".to_vec();
    big.resize(MAX_REQUEST_BYTES + 1 - 2, b'a');
    big.extend_from_slice(b"\"}");
    assert_eq!(big.len(), MAX_REQUEST_BYTES + 1);
    let r: Value = serde_json::from_slice(&call_bytes(&big)).unwrap();
    assert_eq!(err_code(&r), "invalid_input");
    // Exactly at the limit is parsed.
    big.truncate(MAX_REQUEST_BYTES - 2);
    big.extend_from_slice(b"\"}");
    let r: Value = serde_json::from_slice(&call_bytes(&big)).unwrap();
    assert_eq!(r["ok"], true);
}

#[test]
fn free_roundtrip_many() {
    let _g = serial();
    let body = br#"{"op":"version"}"#;
    for _ in 0..1000 {
        let mut n = 0usize;
        // SAFETY: live buffers; output freed exactly once with its own length.
        unsafe {
            let p = kachd_legacy_call(body.as_ptr(), body.len(), &mut n);
            assert!(!p.is_null() && n > 0);
            kachd_legacy_free(p, n);
        }
    }
}
