use std::panic::{catch_unwind, AssertUnwindSafe};

use jni::{
    objects::{JByteArray, JClass},
    sys::{jbyteArray, jint},
    JNIEnv,
};
use zeroize::Zeroizing;

use crate::{
    c_abi::{call_json, internal_error, invalid_input, MAX_INPUT},
    ABI_VERSION,
};

/// Kotlin signature `nativeCall(request: ByteArray): ByteArray`.
#[no_mangle]
pub extern "system" fn Java_com_kachd_app_rust_KachdNative_nativeCall(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
    input: JByteArray<'_>,
) -> jbyteArray {
    catch_unwind(AssertUnwindSafe(|| {
        let response = catch_unwind(AssertUnwindSafe(|| {
            if input.is_null() {
                return invalid_input();
            }
            let Ok(len) = env.get_array_length(&input) else {
                return invalid_input();
            };
            if len <= 0 || len as usize > MAX_INPUT {
                return invalid_input();
            }
            match env.convert_byte_array(&input) {
                Ok(input) => call_json(&Zeroizing::new(input)),
                Err(_) => invalid_input(),
            }
        }))
        .unwrap_or_else(|_| internal_error());
        env.byte_array_from_slice(&response)
            .map_or(std::ptr::null_mut(), JByteArray::into_raw)
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Kotlin signature `nativeVersion(): Int`.
#[no_mangle]
pub extern "system" fn Java_com_kachd_app_rust_KachdNative_nativeVersion(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jint {
    catch_unwind(|| ABI_VERSION as jint).unwrap_or(0)
}
