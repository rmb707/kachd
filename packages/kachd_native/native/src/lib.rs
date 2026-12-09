//! Read-only reader for legacy Kachd DM history (`webcrypto-x25519-aesgcm-v1`).
//!
//! This crate is a compatibility shim OUTSIDE the audited MLS core. It can only
//! restore a legacy identity from its recovery-phrase backup and decrypt legacy
//! DM / group-DM ciphertext. There is deliberately no encrypt, send, key
//! enrollment, rotation, export or deletion operation.
//!
//! The ABI is one JSON-in / JSON-out call plus a matching free:
//!
//! * [`kachd_legacy_call`] takes a UTF-8 JSON request and returns an owned
//!   JSON response buffer.
//! * [`kachd_legacy_free`] zeroizes and frees that buffer. It must be called
//!   with the exact pointer and length returned; never free it with the
//!   caller's allocator.
//!
//! Requests are `{"op": ..., "accountId": ..., ...}`. Responses are
//! `{"ok":true,"data":{...}}` or `{"ok":false,"error":{"code":...}}`, where
//! code is one of `invalid_input`, `unlock_failed`, `locked`,
//! `decrypt_failed`, `internal_error`. Errors never carry detail.
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

mod legacy;
mod ops;
mod registry;
mod request;
mod response;

use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::Zeroize;

pub use ops::{ABI_VERSION, FORMAT};

/// Largest accepted request, in bytes. Checked before the input is read.
pub const MAX_REQUEST_BYTES: usize = 128 * 1024;

/// Handles one JSON request and returns an owned JSON response.
///
/// On return `*out_len` holds the response length. The response is never
/// empty. The only null return is when `out_len` itself is null.
///
/// # Safety
///
/// The caller must uphold the following (these cannot be checked):
///
/// * If `input` is non-null and `0 < len <= MAX_REQUEST_BYTES`, then `input`
///   points to `len` initialized bytes that stay readable and unmodified for
///   the duration of the call.
/// * `out_len` is null or points to a writable, aligned `usize`.
///
/// A null `input`, `len == 0` or `len > MAX_REQUEST_BYTES` is rejected with
/// `invalid_input` before anything is dereferenced. Malformed bytes in a valid
/// buffer always produce a structured error, never undefined behaviour.
///
/// The input may contain the recovery phrase. This function does not keep a
/// copy of it, but the caller owns the buffer and must zeroize it before
/// freeing it.
#[no_mangle]
pub unsafe extern "C" fn kachd_legacy_call(
    input: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if out_len.is_null() {
        return std::ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        if input.is_null() || len == 0 || len > MAX_REQUEST_BYTES {
            return response::error(ops::Code::InvalidInput);
        }
        // SAFETY: `input` is non-null and, per the documented contract, points
        // to `len` readable bytes; `len` is bounded well below `isize::MAX`.
        let bytes = unsafe { std::slice::from_raw_parts(input, len) };
        ops::handle(bytes)
    }));
    let out = result.unwrap_or_else(|_| response::internal_error());
    let n = out.len();
    let ptr = Box::into_raw(out) as *mut u8;
    // SAFETY: `out_len` is non-null and, per the contract, writable.
    unsafe { out_len.write(n) };
    ptr
}

/// Zeroizes and frees a buffer returned by [`kachd_legacy_call`].
///
/// A null `output` is a no-op.
///
/// # Safety
///
/// `output` and `len` must be exactly the pointer and `*out_len` returned by
/// one earlier [`kachd_legacy_call`], and the buffer must not have been freed
/// already or be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn kachd_legacy_free(output: *mut u8, len: usize) {
    if output.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: per the contract this is the `Box<[u8]>` of length `len`
        // leaked by `kachd_legacy_call`, reclaimed exactly once.
        let mut owned = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(output, len)) };
        owned.zeroize();
    }));
}
