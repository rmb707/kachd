//! Raw JSON ABI pass-through to the linked native engines (`SecureCoreRaw`,
//! `LegacyReaderRaw`) and JSON zeroization helpers.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::{ClientError, Result};

pub fn secure_raw(request: &Value) -> Result<Value> {
    secure(request)
}

pub fn legacy_raw(request: &Value) -> Result<Value> {
    call(
        request,
        kachd_legacy::MAX_REQUEST_BYTES,
        kachd_legacy::kachd_legacy_call,
        kachd_legacy::kachd_legacy_free,
    )
}

fn secure<T: DeserializeOwned>(request: &impl Serialize) -> Result<T> {
    call(
        request,
        kachd_secure::MAX_REQUEST_BYTES,
        kachd_secure::kachd_secure_call,
        kachd_secure::kachd_secure_free,
    )
}

/// Wipes JSON strings owned by the client when their last use ends.
pub fn zeroize_json(value: &mut Value) {
    match value {
        Value::String(string) => string.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(zeroize_json),
        Value::Object(map) => {
            for (mut key, mut value) in std::mem::take(map) {
                key.zeroize();
                zeroize_json(&mut value);
            }
        }
        _ => {}
    }
}

type Call = unsafe extern "C" fn(*const u8, usize, *mut usize) -> *mut u8;
type Free = unsafe extern "C" fn(*mut u8, usize);

struct NativeBuffer {
    ptr: *mut u8,
    len: usize,
    free: Free,
}

impl Drop for NativeBuffer {
    fn drop(&mut self) {
        // SAFETY: this uniquely owned buffer carries exactly the pointer, length,
        // and matching allocator returned by the native call.
        unsafe { (self.free)(self.ptr, self.len) };
    }
}

#[derive(Deserialize)]
struct NativeError {
    code: String,
}

#[derive(Deserialize)]
struct NativeEnvelope<T> {
    ok: bool,
    data: Option<T>,
    error: Option<NativeError>,
}

fn call<T: DeserializeOwned>(
    request: &impl Serialize,
    limit: usize,
    call: Call,
    free: Free,
) -> Result<T> {
    let mut bytes = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *bytes, request)?;
    if bytes.len() > limit {
        return Err(ClientError::Input("Native request exceeded the size limit"));
    }
    let mut len = 0;
    // SAFETY: bytes is stable and readable for the call. len is writable.
    let ptr = unsafe { call(bytes.as_ptr(), bytes.len(), &mut len) };
    let buffer = NativeBuffer { ptr, len, free };
    bytes.zeroize();
    if buffer.ptr.is_null() || buffer.len == 0 {
        return Err(ClientError::Protocol("Empty native response"));
    }
    // SAFETY: the native ABI returns len initialized bytes, kept alive by buffer.
    let response: NativeEnvelope<T> =
        serde_json::from_slice(unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len) })?;
    match (response.ok, response.data, response.error) {
        (true, Some(data), None) => Ok(data),
        (false, None, Some(error)) => Err(ClientError::Native(error.code)),
        _ => Err(ClientError::Protocol("Invalid native response")),
    }
}
