//! JSON C ABI and Android JNI over the shared Kachd engine.
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(target_os = "android")]
mod android_jni;
mod c_abi;

pub use c_abi::{kachd_ffi_call, kachd_ffi_free};
pub const ABI_VERSION: u32 = kachd_protocol::ffi::FFI_ABI_VERSION;
