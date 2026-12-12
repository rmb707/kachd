use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    ptr,
    sync::{Arc, OnceLock},
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use kachd_client::{mls::zeroize_json, ClientError, KachdEngine};
use kachd_protocol::{envelope::ApiEnvelope, ffi::FfiCommand, realtime::WsClientFrame};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::Value;
use tokio::runtime::Runtime;
use zeroize::{Zeroize, Zeroizing};

pub(crate) const MAX_INPUT: usize = 16 * 1024 * 1024;
// Base64 and the envelope must fit under MAX_INPUT, even on a round trip.
const MOBILE_HISTORY_LIMIT: usize = 8 * 1024 * 1024;
const HISTORY_TOO_LARGE: ClientError =
    ClientError::Input("Use Kachd desktop for history files over 8 MiB.");
static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static ENGINE: Mutex<Option<Arc<KachdEngine>>> = Mutex::new(None);

#[derive(Deserialize)]
struct Operation<'a> {
    op: &'a str,
}

// Platform commands for steps the shared `FfiCommand` protocol does not cover.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum PlatformCommand {
    /// Re-checks the server KeyPackage inventory (and tops it up).
    MlsRefreshStatus,
    /// Upgrades a `pending-setup` conversation to OpenMLS (or joins its group).
    MlsCreateGroup {
        conversation_id: String,
    },
    // These local-only commands do not accept filesystem paths or URLs, and
    // are deliberately not part of the Debug/Clone shared command enum.
    MlsExportHistory {
        conversation_id: String,
    },
    MlsImportHistory {
        conversation_id: String,
        file_b64: String,
        words: String,
    },
    SendRealtime {
        frame: WsClientFrame,
    },
    SaveDraft {
        target_id: String,
        text: String,
    },
    GetDraft {
        target_id: String,
    },
    ListOutbox,
    FlushOutbox,
}

pub(crate) fn invalid_input() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(br#"{"ok":false,"error":{"code":"invalid_input","message":"Expected a UTF-8 JSON command of at most 16 MiB"}}"#.to_vec())
}

pub(crate) fn internal_error() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        br#"{"ok":false,"error":{"code":"internal_error","message":"Native client failed"}}"#
            .to_vec(),
    )
}

pub(crate) fn call_json(input: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_unwind(AssertUnwindSafe(|| dispatch(input))).unwrap_or_else(|_| internal_error())
}

fn dispatch(input: &[u8]) -> Zeroizing<Vec<u8>> {
    if input.is_empty() || input.len() > MAX_INPUT {
        return invalid_input();
    }
    let Ok(operation) = serde_json::from_slice::<Operation<'_>>(input) else {
        return invalid_input();
    };
    let mut response = if matches!(
        operation.op,
        "mls_refresh_status"
            | "mls_create_group"
            | "mls_export_history"
            | "mls_import_history"
            | "send_realtime"
            | "save_draft"
            | "get_draft"
            | "list_outbox"
            | "flush_outbox"
    ) {
        let Ok(command) = serde_json::from_slice::<PlatformCommand>(input) else {
            return invalid_input();
        };
        let engine = engine();
        match runtime().block_on(execute_platform(&engine, command)) {
            Ok(data) => ApiEnvelope::ok(data),
            Err(error) => ApiEnvelope::err(error.code(), error.to_string()),
        }
    } else {
        let Ok(command) = serde_json::from_slice::<FfiCommand>(input) else {
            return invalid_input();
        };
        let engine = engine();
        runtime().block_on(engine.execute_command(command))
    };
    let mut buffer = Zeroizing::new(Vec::new());
    let encoded = serde_json::to_writer(&mut *buffer, &response);
    if let Some(data) = &mut response.data {
        zeroize_json(data);
    }
    if let Some(error) = &mut response.error {
        error.message.zeroize();
    }
    if encoded.is_err() {
        return internal_error();
    }
    buffer
}

fn engine() -> Arc<KachdEngine> {
    ENGINE
        .lock()
        .get_or_insert_with(|| Arc::new(KachdEngine::new()))
        .clone()
}

fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .thread_name("kachd-core")
            .build()
            .expect("Kachd async runtime")
    })
}

async fn execute_platform(
    engine: &KachdEngine,
    command: PlatformCommand,
) -> kachd_client::Result<Value> {
    let result = match command {
        PlatformCommand::MlsRefreshStatus => {
            serde_json::to_value(engine.refresh_mls_status().await?)
        }
        PlatformCommand::MlsCreateGroup { conversation_id } => {
            return engine.create_mls_group(parse_uuid(&conversation_id)?).await;
        }
        PlatformCommand::MlsExportHistory { conversation_id } => {
            let export = engine.export_history(parse_uuid(&conversation_id)?).await?;
            if export.file.len() > MOBILE_HISTORY_LIMIT {
                return Err(HISTORY_TOO_LARGE);
            }
            return Ok(serde_json::json!({
                "fileB64": STANDARD.encode(export.file), "words": export.words.as_str(), "count": export.count
            }));
        }
        PlatformCommand::MlsImportHistory {
            conversation_id,
            file_b64,
            words,
        } => {
            let words = Zeroizing::new(words);
            if file_b64.len() > MOBILE_HISTORY_LIMIT.div_ceil(3) * 4 {
                return Err(HISTORY_TOO_LARGE);
            }
            let file = STANDARD
                .decode(file_b64)
                .map_err(|_| ClientError::Input("Invalid history file."))?;
            if file.len() > MOBILE_HISTORY_LIMIT {
                return Err(HISTORY_TOO_LARGE);
            }
            let restored = engine
                .import_history(parse_uuid(&conversation_id)?, &file, &words)
                .await?;
            return Ok(
                serde_json::json!({"inserted": restored.inserted, "skipped": restored.skipped}),
            );
        }
        PlatformCommand::SendRealtime { frame } => {
            engine.send_realtime(frame).await?;
            return Ok(Value::Null);
        }
        PlatformCommand::SaveDraft { target_id, text } => {
            let text = Zeroizing::new(text);
            engine.save_draft(parse_uuid(&target_id)?, &text).await?;
            return Ok(Value::Null);
        }
        PlatformCommand::GetDraft { target_id } => {
            serde_json::to_value(engine.draft(parse_uuid(&target_id)?).await?)
        }
        PlatformCommand::ListOutbox => serde_json::to_value(engine.outbox().await?),
        PlatformCommand::FlushOutbox => serde_json::to_value(engine.flush_outbox().await?),
    };
    Ok(result?)
}

fn parse_uuid<T: std::str::FromStr>(id: &str) -> kachd_client::Result<T> {
    id.parse()
        .map_err(|_| ClientError::Input("Expected a UUID"))
}

/// Executes one JSON command. See `include/kachd_ffi.h` for the C contract.
///
/// # Safety
/// For accepted lengths, a non-null `input` points to `len` readable bytes that
/// remain unchanged during the call. A non-null `out_len` points to a writable,
/// aligned `usize` disjoint from the input.
#[no_mangle]
pub unsafe extern "C" fn kachd_ffi_call(
    input: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if out_len.is_null() {
        return ptr::null_mut();
    }
    let bytes = catch_unwind(AssertUnwindSafe(|| {
        if input.is_null() || len == 0 || len > MAX_INPUT {
            return invalid_input();
        }
        // SAFETY: the non-null pointer has the bounded length and validity specified above.
        let input = unsafe { std::slice::from_raw_parts(input, len) };
        call_json(input)
    }))
    .unwrap_or_else(|_| internal_error());
    let output: Box<[u8]> = bytes.as_slice().into();
    // SAFETY: the caller provides an aligned, writable out_len.
    unsafe {
        out_len.write(output.len());
    }
    Box::into_raw(output).cast::<u8>()
}

/// Zeroizes and frees one response buffer from `kachd_ffi_call`.
///
/// # Safety
/// A non-null `output` and `len` must be one live, unmodified pointer/length
/// pair returned by `kachd_ffi_call`. The buffer must only be freed once.
#[no_mangle]
pub unsafe extern "C" fn kachd_ffi_free(output: *mut u8, len: usize) {
    if output.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: the matching call leaked this exact boxed byte slice.
        let mut output = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(output, len)) };
        output.zeroize();
    }));
}
