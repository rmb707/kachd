//! `version` capability contract through the C ABI. Dart clients refuse a
//! binary whose version object is not exactly ABI 1 / snapshot 1 /
//! enrollment 1 before provisioning (additional capabilities are allowed), so the advertised enrollment capability
//! must match commands this same binary actually dispatches.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use kachd_secure::{kachd_secure_call, kachd_secure_free};
use serde_json::{json, Value};
use std::sync::{Mutex, MutexGuard};

static SERIAL: Mutex<()> = Mutex::new(());

const ACCOUNT: &str = "0c4e7a1b-2d3f-4a5b-8c6d-7e8f9a0b1c2d";
const DEVICE: &str = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a";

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

/// Never prints the payload (a draft holds the phrase); only the error code.
fn data(resp: Value) -> Value {
    assert!(resp["ok"] == true, "error {}", resp["error"]);
    resp["data"].clone()
}

#[test]
fn version_reports_exact_abi_snapshot_and_enrollment_capability() {
    let _g = serial();
    let mut version=call(&json!({"op":"version"}));
    assert_eq!(version["data"].as_object_mut().unwrap().remove("independentRealmVersion"),Some(json!(1)));
    assert_eq!(version["data"].as_object_mut().unwrap().remove("recoveryContinuityVersion"),Some(json!(1)));
    assert_eq!(version["data"].as_object_mut().unwrap().remove("recoveryAdmissionVersion"),Some(json!(1)));
    assert_eq!(
        version,
        json!({"ok": true, "data": {"abiVersion": 1, "snapshotVersion": 1, "enrollmentVersion": 1, "deviceListsVersion": 1, "ownDeviceListsVersion": 1, "ownMembershipVersion": 1, "authorityHistoryVersion": 1, "ownHistoryMembershipVersion": 1, "historyArchiveVersion": 1,"revocationIntentInspectionVersion":1,"ownAuthPolicyVersion":1,"orderedAdmissionVersion":1,"revocationIntentCreationVersion":1,"orderedProposalVersion":3,"journalControlCapacityVersion":1,"deviceManagementVersion":2,"dmMembersVersion":1,"dmMessageActionsVersion":1,"dmAttachmentsVersion":1,"groupDmVersion":1,"recipientKeyPackagesVersion":1,"dmGroupPreparationVersion":1,"dmGroupAdmissionVersion":1,"dmGroupClosureVersion":1,"dmCandidateProofVersion":1,"dmInboundJoinVersion":1,"dmTextPreparationVersion":1,"dmTextReceptionVersion":2,"outboundKeyPackagesVersion":1,"recordStorageVersion":2,"webDeviceVersion":1,"groupLoadingVersion":1,"maxStateBytes":33554432,"maxRequestBytes":50331648}})
    );
    assert_eq!(kachd_secure::ABI_VERSION, 1);
}

#[test]
fn version_rejects_unknown_fields_without_detail() {
    let _g = serial();
    assert_eq!(
        call(&json!({"op": "version", "enrollmentVersion": 1})),
        json!({"ok": false, "error": {"code": "invalid_input"}})
    );
}

#[test]
fn advertised_enrollment_capability_is_dispatched_by_this_binary() {
    let _g = serial();
    assert_eq!(data(call(&json!({"op": "version"})))["enrollmentVersion"], 1);
    let scope = json!({"accountId": ACCOUNT, "deviceId": DEVICE});
    let mut open = scope.clone();
    open["op"] = json!("open");
    open["storageKey"] = json!(URL_SAFE_NO_PAD.encode([0x3C; 32]));
    open["records"] = json!([]);
    let handle = data(call(&open))["handle"].as_str().unwrap().to_owned();
    let mut req = scope.clone();
    req["handle"] = json!(handle);
    let mut prepare = req.clone();
    prepare["op"] = json!("prepare");
    prepare["operationId"] = json!("capability-enrollment-01");
    prepare["command"] = json!({"create_enrollment_draft": {"platform": "macos", "timestamp": 1_760_000_000_000u64}});
    let prepared = call(&prepare);
    assert!(prepared["ok"] == true, "enrollment command refused: {}", prepared["error"]);
    let tx = prepared["data"]["transactionId"].as_str().unwrap().to_owned();
    let mut abort = req.clone();
    abort["op"] = json!("abort");
    abort["transactionId"] = json!(tx);
    assert_eq!(data(call(&abort)), json!({"aborted": true}));
    let mut close = req;
    close["op"] = json!("close");
    assert_eq!(data(call(&close)), json!({"closed": true}));
}
