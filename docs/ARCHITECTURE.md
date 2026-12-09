# Kachd Native Rust Platform & Open-Source Server Architecture

Canonical architecture for branch `feat/kachd-rust-platform` (branched from `codex/kachd-open-source-foundation-20261101` at `1431c05c`).

## Goals

1. **Open-source self-hostable Rust server (`rust/crates/kachd-server`)**: Single-binary Axum + Tokio + SQLx (PostgreSQL) backend with full Kachd feature parity, turnkey local auth + optional OIDC, built-in WebSocket realtime, local-disk or S3/R2 storage, optional LiveKit voice/video, optional Stripe Connect commerce, full OpenMLS Delivery Service (`/api/secure/v1/*`), and turnkey Docker Compose + bare-metal systemd self-hosting (`self-host/`).
2. **Shared Rust client engine (`rust/crates/kachd-client` + `rust/crates/kachd-ffi`)**: One core engine reused across every native platform, directly embedding `packages/secure-core/native` (OpenMLS) and `packages/kachd_native/native` (legacy WebCrypto DM reader), plus SQLite encrypted local cache/outbox, HTTP + WebSocket sync, and strict per-origin/per-account isolation.
3. **Native apps for all 5 device platforms + Web**:
   - **iOS & macOS**: Native SwiftUI app (`apps/apple/`) consuming `KachdCore.xcframework` (`libkachd_ffi.a`) + Apple Keychain + ASWebAuthenticationSession + APNs.
   - **Android**: Native Jetpack Compose app (`apps/android/`) consuming JNI `libkachd_ffi.so` (`arm64-v8a`, `x86_64`) + Android Keystore + Custom Tabs + FCM.
   - **Windows & Linux**: Native Rust desktop app (`rust/crates/kachd-desktop`, `eframe`/egui — zero WebView) compiling natively for Windows x64, Linux x64, and macOS.
   - **Web**: Existing `apps/web` + `apps/secure` (WASM OpenMLS) compatible with `kachd-server`.

## Workspace Layout

```text
rust/
├── Cargo.toml                  # Unified Rust workspace
└── crates/
    ├── kachd-protocol/         # Shared DTOs, permissions, REST/WS/FFI contracts
    ├── kachd-server/           # Open-source Rust server (Axum + SQLx/PostgreSQL)
    ├── kachd-client/           # Shared Rust client engine (HTTP + WS + SQLite + OpenMLS)
    ├── kachd-ffi/              # C-ABI + JNI FFI bridge (include/kachd_ffi.h + modulemap)
    └── kachd-desktop/          # Native Rust desktop UI (Windows / Linux / macOS)
apps/
├── apple/                      # Native SwiftUI iOS + macOS app + build-rust-apple.sh
├── android/                    # Native Jetpack Compose Android app + build-rust-android.ps1
├── web/                        # Web frontend + Rust server proxy compatibility
└── secure/                     # Web MLS WASM runtime
self-host/
├── Dockerfile                  # Non-root multi-stage Rust server image
├── docker-compose.yml          # One-command stack (kachd-server + Postgres 16 + optional MinIO/LiveKit/Caddy)
├── .env.example                # Clean documented config (zero secrets)
├── kachd.service               # Bare-metal Linux systemd unit
└── SELF-HOST-GUIDE.md          # Complete operator guide (install, auth, TLS, backup/restore, upgrades)
```

## Canonical REST + WebSocket API Contract

All JSON responses use:
- Success: `{"ok": true, "data": ...}` (and `{"data": ...}` compat where noted)
- Error: `{"ok": false, "error": {"code": "...", "message": "..."}}`

### Core Route Surface
- `GET /.well-known/kachd-instance` — Instance discovery descriptor
- `GET /api/health`, `GET /api/health/db`, `GET /api/version` — Liveness & DB readiness
- `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/logout` — Turnkey local auth (Argon2id + hashed opaque device tokens)
- `GET /api/v1/auth/oidc/start`, `GET /api/v1/auth/oidc/callback` — Independent OIDC + PKCE + RFC9207
- `POST /api/v1/auth/native/start`, `POST /api/v1/auth/native/approve`, `POST /api/v1/auth/native/claim`, `POST /api/v1/auth/native/cancel` — Native OS auth-sheet handoff
- `GET /api/v1/bootstrap` — Current user, active server info, and capability map
- `GET /api/v1/ws` — Built-in authenticated WebSocket realtime stream (channels, DMs, typing, presence, calls, notifications, MLS wakes)
- `GET/PATCH /api/v1/account/profile`, `GET/PATCH /api/v1/account/settings`, `POST /api/v1/account/password`, `GET /api/v1/account/devices`, `DELETE /api/v1/account/devices/:id`
- `GET/POST /api/v1/communities`, `GET/PATCH/DELETE /api/v1/communities/:id`, `POST /api/v1/communities/:id/join`, `POST /api/v1/communities/:id/leave`
- `GET /api/v1/discover` — Public community directory with topic/search filter
- `GET /api/v1/home/activity` — Cross-community activity feed
- `GET/POST /api/v1/communities/:id/channels`, `PATCH/DELETE /api/v1/channels/:id`, `PUT /api/v1/channels/:id/overrides/:roleId`
- `GET/POST /api/v1/communities/:id/invites`, `GET /api/v1/invites/:code`, `POST /api/v1/invites/:code/redeem`, `DELETE /api/v1/invites/:code`
- `GET/POST /api/v1/communities/:id/roles`, `PATCH/DELETE /api/v1/communities/:id/roles/:roleId`
- `GET /api/v1/communities/:id/members`, `PATCH /api/v1/communities/:id/members/:memberId/role`, `POST .../kick`, `POST .../ban`, `POST .../unban`, `POST .../timeout`, `GET /api/v1/communities/:id/bans`, `GET /api/v1/communities/:id/audit-log`
- `GET/POST /api/v1/communities/:id/emojis`, `GET/POST /api/v1/communities/:id/webhooks`, `GET/POST /api/v1/communities/:id/automod`
- `GET/POST /api/v1/channels/:id/messages`, `PATCH/DELETE /api/v1/channels/:id/messages/:msgId`, `POST/DELETE .../pin`, `POST/DELETE .../reactions`, `POST /api/v1/channels/:id/read`
- `GET/POST /api/v1/channels/:id/threads`, `GET/POST /api/v1/threads/:threadId/messages`
- `GET/POST /api/v1/channels/:id/polls`, `POST/DELETE /api/v1/channels/:id/polls/:pollId/vote`
- `POST /api/v1/attachments/presign`, `PUT /api/v1/attachments/upload/:token`, `POST /api/v1/attachments/confirm`, `GET /api/v1/attachments/:id`
- `GET /api/v1/search` — Permission-checked channel & message search (excludes NSFW/blocked)
- `GET /api/v1/friends`, `POST /api/v1/friends/requests`, `POST /api/v1/friends/requests/:id/accept`, `DELETE /api/v1/friends/:userId`
- `GET /api/v1/blocks`, `POST/DELETE /api/v1/blocks/:userId`
- `GET/POST /api/v1/conversations`, `GET/POST /api/v1/conversations/:id/messages`, `PATCH/DELETE /api/v1/conversations/:id/messages/:msgId`, `POST/DELETE .../reactions`, `POST /api/v1/conversations/:id/read`
- `GET/POST /api/v1/groups`, `GET/PATCH /api/v1/groups/:id`, `POST /api/v1/groups/:id/members`, `DELETE /api/v1/groups/:id/members/:userId`, `POST /api/v1/groups/:id/leave`, `POST /api/v1/groups/:id/transfer`, `GET/POST /api/v1/groups/:id/messages`
- `GET/POST /api/v1/vault/files`, `GET/PATCH/DELETE /api/v1/vault/files/:id`, `GET /api/v1/vault/files/:id/download`, `POST /api/v1/vault/files/:id/share`, `POST /api/v1/vault/files/:id/report`, `GET /api/v1/vault/purchases`, `GET /api/v1/vault/sales`, `POST /api/v1/vault/offers/:fileId/purchase`
- `POST /api/v1/livekit/token`, `GET /api/v1/voice/:channelId/participants`, `POST /api/v1/voice/:channelId/join`, `POST /api/v1/voice/:channelId/leave`
- `GET/POST /api/v1/dm-calls`, `POST /api/v1/dm-calls/:callId/accept`, `POST .../reject`, `POST .../end`
- `GET /api/v1/notifications`, `POST /api/v1/notifications/:id/read`, `POST /api/v1/notifications/read-all`
- `POST/DELETE /api/v1/push/devices`, `POST /api/v1/reports`, `GET/PATCH /api/v1/communities/:id/reports`
- **OpenMLS Delivery Service (`/api/secure/v1/*`)**:
  - `GET /api/secure/v1/realm`
  - `POST /api/secure/v1/enroll/start`, `POST /api/secure/v1/enroll/verify`
  - `POST /api/secure/v1/devices/challenge`, `POST /api/secure/v1/devices/prove`, `GET /api/secure/v1/devices/session`
  - `GET/POST /api/secure/v1/device-lists`, `GET /api/secure/v1/users/:userId/device-lists`
  - `GET/POST /api/secure/v1/identity`, `GET /api/secure/v1/identity/me`, `POST /api/secure/v1/identity/recovery`, `POST /api/secure/v1/identity/recovery-admission`
  - `GET /api/secure/v1/ordered-admissions`, `GET /api/secure/v1/ordered-admissions/base`, `POST /api/secure/v1/ordered-proposals/prepare`, `POST .../publish`, `GET .../recover`
  - `GET /api/secure/v1/key-packages/inventory`, `POST /api/secure/v1/key-packages/publish`, `GET /api/secure/v1/key-packages/recover`
  - `POST /api/secure/v1/dm-key-reservations/reserve`, `GET /api/secure/v1/dm-key-reservations/recover`
  - `POST /api/secure/v1/dm-groups/accept`, `POST .../resolve`, `GET .../receive`, `GET .../recover`, `POST .../proof/publish`, `GET .../proof/recover`
  - `GET /api/secure/v1/dm-groups/members/state`, `POST .../members/packages`, `POST .../members/publish`, `GET .../members/welcome`
  - `POST /api/secure/v1/dm-groups/text/publish`, `GET .../text/read`, `GET .../text/recover`
  - `POST /api/secure/v1/dm-groups/blobs/presign`, `POST .../blobs/confirm`, `GET .../blobs/fetch`

## Design System Contract (Appllama Brief — All Native Apps)
- **Dark theme**: canvas `#131313`, surface `#1A1B1E`, card `#22242A`, input `#2B2E36`, hover `#353535`, single border `#434653`.
- **Single primary accent**: `#B1C5FF` (periwinkle). Teal `#5DD9D8` is status/online-dot ONLY.
- **3-step corner scale**: `12px` inputs/chips, `16px` cards/sheets, `24px` dialogs/drawers, full pill for avatars/unread badges.
- **Honest encryption disclosures**: Show "Private conversation" ONLY on OpenMLS-encrypted DMs/Group DMs. Community channels are server-hosted and never labeled end-to-end encrypted.
- **Licensing**: Remains the final step after engineering completion; do not invent or change license grants prematurely.
