# Kachd native bridge

`kachd_ffi_call` accepts UTF-8 JSON and returns a length-delimited `ApiEnvelope`. Import `KachdCoreFFI` from `include/module.modulemap` on Apple platforms. Release each response with `kachd_ffi_free` and wipe sensitive request buffers after use. Run calls off the UI thread.

On Android, load `kachd_ffi` in `com.kachd.app.rust.KachdNative`. Use the JNI signatures `nativeCall(request: ByteArray): ByteArray` and `nativeVersion(): Int`. The caller owns the JVM arrays.

Use `configure_instance` with the canonical origin, a private storage directory, and the caller's base64-encoded 32-byte storage key. Keep the key and bearer token in platform credential storage. After configuration, use `login` or `register`, or pass the saved token to `restore_session`. Restore verifies the account with the configured instance before opening its cache.

The bridge accepts the shared `FfiCommand` operations and the following platform operations.

| `op` | Fields and result |
| --- | --- |
| `mls_refresh_status` | Re-checks (and tops up) this device's KeyPackages on the server. `mls_status` reads the last stored status. |
| `mls_create_group` | `conversation_id`. Upgrades a `pending-setup` conversation to OpenMLS once every participant has an enrolled device, or joins its existing group from this device's Welcome. Returns `{ready, conversation}`. |
| `send_realtime` | `frame`, a `WsClientFrame`. Start the worker with `connect_realtime` and poll `drain_realtime_events`. |
| `save_draft` | `target_id`, `text`. Stores an account-scoped draft. |
| `get_draft` | `target_id`. Returns the saved draft or `null`. |
| `list_outbox` | Returns the queued portable message requests for the current account. |
| `flush_outbox` | Retries queued portable (non-MLS) sends using their original client nonces. |

`secure_core_raw` and `legacy_reader_raw` expose their respective native library calls. `version` is available before configuration. Other requests use the signed-in account. Raw OpenMLS handles last for the active session and use caller-managed state.

## Encrypted DMs (OpenMLS)

`mls_enroll_device` enrolls this device with the server's Delivery Service: it signs the enrollment challenge with the device's Ed25519 key, binds the session (`devices/challenge` + `devices/prove`), publishes a signed device list and single-use OpenMLS KeyPackages. Later `login` / `restore_session` calls re-bind the new session automatically.

`create_dm` / `create_group_dm` create the OpenMLS group when every participant is enrolled (`encryptionMode: "openmls-v1"`); otherwise the conversation stays `pending-setup` and `send_dm_message` upgrades it as soon as the peers enroll. For `openmls-v1` conversations only ciphertext leaves the device. `mls_sync_inbox` joins pending Welcomes and decrypts new envelopes; `list_dm_messages` returns decrypted `content`, or `content: ""` with `ciphertextB64` for envelopes this device cannot read.

`drain_realtime_events` returns `{"events": [...]}`. The server subscribes the socket to every community, channel and conversation the account can see, so no explicit subscribe is required.
