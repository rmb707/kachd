# kachd-client

Shared Rust client engine powering Kachd across iOS, macOS, Android, Windows, and Linux.

## Capabilities

- Typed HTTP client covering discovery, local/OIDC/native auth, communities, channels, threads, polls, attachments, search, moderation, DMs, Group DMs, Vault, voice/LiveKit, calls, notifications, and the OpenMLS Delivery Service (`/api/secure/v1/*`).
- WebSocket realtime client (`/api/v1/ws`) with bounded reconnect and thread-safe event draining.
- Origin-isolated SQLite cache & offline outbox sealed with caller-supplied 32-byte AES-256-GCM storage keys (custodied in Apple Keychain / Android Keystore / OS keyring).
- End-to-end encrypted 1:1 and group DMs against kachd-server's Delivery Service, built on the OpenMLS 0.9 engine of `packages/secure-core` (`src/mls.rs`): Ed25519 device enrollment and session binding, signed device lists, single-use KeyPackages verified against the peer's enrolled device, Welcome-based joins, gap-free ordered log processing with sender authentication, and plaintext kept only in the sealed local store.
- Raw pass-through to `packages/secure-core/native` and `packages/kachd_native/native` (legacy DM reader).

## Test

```sh
cargo test --manifest-path ../../Cargo.toml -p kachd-client
# Full client <-> server suite against PostgreSQL (see kachd-server/tests/client_e2e.rs):
DATABASE_URL=postgres://USER:PASSWORD@127.0.0.1:5432/kachd_test cargo test --manifest-path ../../Cargo.toml -p kachd-server --test client_e2e
```
