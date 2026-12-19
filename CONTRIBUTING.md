# Contributing to Kachd

Thank you for helping build Kachd!

## Repository Layout

- `rust/crates/kachd-protocol` — Shared wire DTOs, WebSocket frames, RBAC permissions, and FFI schema
- `rust/crates/kachd-client` — Shared Rust engine (REST, WebSocket realtime, AES-256-GCM SQLite store, OpenMLS)
- `rust/crates/kachd-ffi` — C-ABI (`XCFramework`) and Android JNI (`libkachd_ffi.so`) bridge
- `rust/crates/kachd-desktop` — Native zero-WebView desktop app (`eframe`/egui) for Windows, Linux, and macOS
- `apps/apple` — Native SwiftUI app for iOS, iPadOS, and macOS
- `apps/android` — Native Jetpack Compose app for Android
- `DESIGN.md` — Canonical **Obsidian Craft v2.0** design language shared by all 5 platforms

Looking for the self-hostable Rust server and Docker Compose kit? See **[rmb707/kachd-server](https://github.com/rmb707/kachd-server)** (AGPL-3.0-only).

## Verification Before Opening a PR

```sh
# 1. Run all Rust protocol, client, FFI, and desktop tests
cargo test --manifest-path rust/Cargo.toml --workspace

# 2. Validate FFI contracts, Apple/Android assets, palette tokens, and copy lock
python3 apps/apple/validate_contracts.py
```

## Licensing

Contributions to this repository are licensed under the **Apache 2.0 + NO CLAUDE License (ANC-1.0)** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).
