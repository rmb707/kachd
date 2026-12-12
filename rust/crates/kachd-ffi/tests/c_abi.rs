use std::ptr;

use kachd_ffi::{kachd_ffi_call, kachd_ffi_free, ABI_VERSION};
use serde_json::Value;

fn call(input: &[u8]) -> Value {
    // SAFETY: Rust keeps the input readable and immovable for the call.
    unsafe { raw_call(input.as_ptr(), input.len()) }
}

unsafe fn raw_call(input: *const u8, len: usize) -> Value {
    let mut out = usize::MAX;
    // SAFETY: forwarded from this helper's callers, with a writable out length.
    let response = unsafe { kachd_ffi_call(input, len, &mut out) };
    assert!(!response.is_null());
    assert!(out > 0 && out < 16 * 1024 * 1024);
    // SAFETY: the ABI returns an owned, readable buffer of exactly this size.
    let decoded = serde_json::from_slice(unsafe { std::slice::from_raw_parts(response, out) });
    // SAFETY: free the exact pair once even when JSON parsing failed.
    unsafe { kachd_ffi_free(response, out) };
    decoded.unwrap()
}

#[test]
fn malformed_and_unknown_commands_are_structured_errors() {
    for invalid in [
        b"{bad json".as_slice(),
        b"\xff",
        br#"{"op":"missing_command"}"#,
        br#"{"op":"configure_instance"}"#,
    ] {
        let result = call(invalid);
        assert_eq!(result["ok"], false);
        assert_eq!(result["error"]["code"], "invalid_input");
    }
}

#[test]
fn null_and_oversized_calls_are_rejected_before_reading() {
    // SAFETY: the ABI explicitly rejects each input without reading the pointer.
    unsafe {
        assert_eq!(raw_call(ptr::null(), 37)["error"]["code"], "invalid_input");
        assert_eq!(
            raw_call(ptr::dangling(), 0)["error"]["code"],
            "invalid_input"
        );
        assert_eq!(
            raw_call(ptr::dangling(), (16 * 1024 * 1024) + 1)["error"]["code"],
            "invalid_input"
        );
        assert!(kachd_ffi_call(ptr::dangling(), 15, ptr::null_mut()).is_null());
        kachd_ffi_free(ptr::null_mut(), usize::MAX);
    }
}

#[test]
fn dispatches_engine_and_both_linked_native_libraries() {
    let response = call(br#"{"op":"version"}"#);
    assert_eq!(response["ok"], true);
    assert_eq!(response["data"]["abiVersion"], ABI_VERSION);
    assert_eq!(
        call(br#"{"op":"secure_core_raw","request":{"op":"version"}}"#)["data"]
            ["recordStorageVersion"],
        2
    );
    assert_eq!(
        call(br#"{"op":"legacy_reader_raw","request":{"op":"version"}}"#)["data"]["format"],
        "webcrypto-x25519-aesgcm-v1"
    );
    assert_eq!(
        call(br#"{"op":"drain_realtime_events"}"#)["data"],
        serde_json::json!({"events": []})
    );
}

#[test]
fn multiple_threads_get_independent_owned_responses() {
    let workers: Vec<_> = (0..8)
        .map(|_| {
            std::thread::spawn(|| {
                for _ in 0..8 {
                    assert_eq!(
                        call(br#"{"op":"version"}"#)["data"]["abiVersion"],
                        ABI_VERSION
                    );
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
}

#[test]
fn mobile_history_rejects_unusable_inputs_without_returning_the_phrase() {
    for command in [
        serde_json::json!({"op":"mls_export_history", "conversation_id":"invalid"}),
        serde_json::json!({"op":"mls_import_history", "conversation_id":"invalid", "file_b64":"!", "words":"private fixture"}),
        serde_json::json!({"op":"mls_import_history", "conversation_id":"invalid", "file_b64":"A".repeat(12*1024*1024), "words":"private fixture"}),
    ] {
        let result = call(&serde_json::to_vec(&command).unwrap());
        assert_eq!(result["ok"], false);
        assert!(!result.to_string().contains("private fixture"));
        assert!(result["error"]["message"].as_str().unwrap().contains(
            if command["op"] == "mls_export_history" {
                "UUID"
            } else if command["file_b64"] == "!" {
                "Invalid history"
            } else {
                "8 MiB"
            }
        ));
    }
}
