# kachd-legacy-reader (`kachd_legacy`)

A read-only reader for legacy DM history in the format
`webcrypto-x25519-aesgcm-v1`, produced by `apps/web/src/lib/e2e-crypto.ts`.
It sits **outside** the audited MLS core (`docs/realign/ENCRYPTION-DESIGN.md`
§D13). It has no encrypt, send, key enrollment, rotation, key export or
deletion operation. Keys live only in process memory and are gone at process
exit.

Licensed under **ANC-1.0** (Apache 2.0 + NO CLAUDE License) (see root `LICENSE` and `NOTICE`), the same license as
`packages/secure-core/spike`. It is a standalone crate (its own
`[workspace]`) and is not linked into the spike.

## Build and test

```sh
cargo test                       # host tests, including the golden WebCrypto fixture
cargo build --release            # target/release/libkachd_legacy.{dylib,so,a}
```

Crate types: `cdylib`, `staticlib`, and `rlib` (the rlib is for the
integration tests). Release builds keep `panic = "unwind"` so the FFI
boundary can catch panics.

## ABI

See `include/kachd_legacy.h`.

```c
uint8_t *kachd_legacy_call(const uint8_t *input, size_t len, size_t *out_len);
void     kachd_legacy_free(uint8_t *output, size_t len);
```

- The caller must pass a valid readable `input`/`len` and a valid writable
  `out_len`. Arbitrary pointers cannot be made safe. NULL and out-of-range
  lengths are rejected before anything is read.
- Free the output only with `kachd_legacy_free(ptr, out_len)`, never with
  Dart's `calloc.free`/`malloc.free`. Freeing zeroizes the buffer.
- The caller zeroizes its own input buffer, which may hold the phrase, before
  freeing it.
- Panics are caught at the boundary and returned as `internal_error`.

## Requests

Every request is JSON with an `op`. Responses are `{"ok":true,"data":{...}}`
or `{"ok":false,"error":{"code":C}}`, where `C` is one of `invalid_input`,
`unlock_failed`, `locked`, `decrypt_failed` or `internal_error`. Errors
carry no other detail.

| op | fields | data |
|---|---|---|
| `version` | none | `{abiVersion:1, format:"webcrypto-x25519-aesgcm-v1"}` |
| `restore` | `accountId, phrase, backup:{encryptedPrivateKey, salt, nonce, publicKey:{kty,crv,x}}` | `{handle, publicKeyX}` |
| `decrypt_dm` | `accountId, handle, peerPublicKey:{kty,crv,x}, ciphertext, nonce` | `{plaintext}` |
| `decrypt_group` | the `decrypt_dm` fields plus `wrappedKey` | `{plaintext}` |
| `lock` | `accountId, handle` | `{locked:true}` (idempotent) |
| `lock_account` | `accountId` | `{locked:true}` (idempotent) |

Semantics:

- **restore** normalizes the phrase (ECMAScript trim + lowercase, preserving internal whitespace;
  at most 512 UTF-8 bytes; no wordlist check). It derives the key with
  PBKDF2-HMAC-SHA256 (100 000 rounds), decrypts the private JWK with
  AES-256-GCM, and requires `kty=OKP`, `crv=X25519` and a 32-byte `d`. It
  also requires derived x == JWK x == `backup.publicKey.x`. On success it
  returns a random 128-bit handle (32 lowercase hex characters) scoped to
  `accountId`. The private key is never returned. A failed restore leaves
  existing handles untouched.
- **decrypt_dm**: the AES-256-GCM key is the raw X25519 output, with no KDF,
  exactly as the legacy format does it. A non-contributory (all-zero) shared
  secret is `decrypt_failed`. Plaintext must be strict UTF-8.
- **decrypt_group**: `wrappedKey` is Base64(iv[12] ‖ ciphertext+tag[48]).
  It unwraps a 32-byte message key with the DM key, then decrypts the
  message with that key.
- An unknown handle and another account's handle both return `locked`.
  `lock` with another account's handle is a no-op that still reports
  `locked:true`.
- Registry: at most 8 handles across the whole process. When it is full,
  `restore` returns `internal_error` and nothing is evicted. Call `lock` or
  `lock_account` to free slots.

Limits: request ≤ 128 KiB; decoded ciphertext 16 B to 64 KiB; decoded backup
16 B to 4 KiB; nonce 12 B; salt 16 B; keys 32 B; `accountId` 1 to 128
printable ASCII characters with no spaces. Base64 must be canonical: standard
and padded for ciphertext, nonce, salt and wrappedKey; base64url without
padding (43 characters) for JWK `x`/`d`. Unknown JSON fields are ignored and
duplicate fields are rejected. A public JWK that carries `d` is rejected.
