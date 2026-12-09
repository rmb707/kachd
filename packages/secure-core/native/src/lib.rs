//! Native MLS transaction engine over `packages/secure-core/spike`.
//!
//! Integration candidate, NOT a production MLS policy or enrollment layer,
//! and not audited. It drives the spike's OpenMLS [`Engine`] through a
//! prepare / persist / confirm protocol so that no ciphertext, plaintext or
//! key package leaves the library before the state that produced it has been
//! sealed and handed to the host for durable storage (design §5.3).
//!
//! The ABI is one JSON-in / JSON-out call plus a matching free:
//!
//! * [`kachd_secure_call`] takes a UTF-8 JSON request and returns an owned
//!   JSON response buffer.
//! * [`kachd_secure_free`] zeroizes and frees that buffer. It must be called
//!   with the exact pointer and length returned; never free it with the
//!   caller's allocator.
//!
//! Responses are `{"ok":true,"data":{...}}` or
//! `{"ok":false,"error":{"code":...}}`. Errors never carry detail. See
//! `README.md` for operations, limits and the host contract.
//!
//! [`Engine`]: kachd_secure_core_spike::Engine
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

pub mod admission_commitment;
pub mod dm_message_envelope;
pub mod ordered_admission;
mod codec;
mod command;
mod enrollment;
mod realm;
mod recovery;
mod recovery_admission;
mod device_lists;
mod authority_history;
mod ordered_history;
mod recipient_keys;
mod outbound_key_packages;
mod dm_group;
mod dm_inbound;
mod dm_text;
mod dm_receive;
mod dm_members;
// Stage 7: the app's file encryption; the browser uses WebCrypto instead.
#[cfg(not(target_arch = "wasm32"))]
pub mod dm_attachment;
mod ordered_proposal;
mod revocation_intent;
mod history_archive;
mod ops;
mod registry;
mod request;
mod response;
mod snapshot;
mod records;
mod partition;

use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::Zeroize;

pub use ops::ABI_VERSION;
pub use records::{RECORD_FORMAT, RECORD_STORAGE_VERSION};
pub use snapshot::{MAX_JOURNAL_BYTES, MAX_JOURNAL_ENTRIES, MAX_SNAPSHOT_BYTES, SNAPSHOT_VERSION};

/// Largest accepted request, in bytes: an `open` carrying a maximal state
/// (`maxStateBytes`, base64url) fits. Checked before the input is read.
pub const MAX_REQUEST_BYTES: usize = 48 * 1024 * 1024;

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
/// The input may contain the storage key and plaintext. This function keeps
/// no copy of the input, but the caller owns the buffer and must zeroize it
/// before freeing it.
// Exported by symbol on host targets only. The wasm32 build calls it as a
// Rust function from `kachd-secure-wasm`, whose `call` is the only export.
#[cfg_attr(not(target_arch = "wasm32"), no_mangle)]
pub unsafe extern "C" fn kachd_secure_call(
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

/// Zeroizes and frees a buffer returned by [`kachd_secure_call`].
///
/// A null `output` is a no-op.
///
/// # Safety
///
/// `output` and `len` must be exactly the pointer and `*out_len` returned by
/// one earlier [`kachd_secure_call`], and the buffer must not have been freed
/// already or be used afterwards.
// Exported by symbol on host targets only. The wasm32 build calls it as a
// Rust function from `kachd-secure-wasm`, whose `call` is the only export.
#[cfg_attr(not(target_arch = "wasm32"), no_mangle)]
pub unsafe extern "C" fn kachd_secure_free(output: *mut u8, len: usize) {
    if output.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: per the contract this is the `Box<[u8]>` of length `len`
        // leaked by `kachd_secure_call`, reclaimed exactly once.
        let mut owned = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(output, len)) };
        owned.zeroize();
    }));
}
