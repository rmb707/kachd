# Kachd

**Native Rust-backed apps for iOS, iPadOS, macOS, Android, Windows, and Linux — with OpenMLS end-to-end encrypted private DMs and a self-hostable Rust server.**

[![License: ANC-1.0](https://img.shields.io/badge/license-ANC--1.0-5E6AD2.svg)](LICENSE)
[![Server Repo: AGPL-3.0](https://img.shields.io/badge/server-kachd--server%20(AGPL--3.0)-16181D.svg)](https://github.com/rmb707/kachd-server)

<p align="center">
  <img src="assets/screenshots/macos-home.png" alt="Kachd macOS Obsidian Craft workspace" width="100%" />
</p>

<p align="center">
  <img src="assets/screenshots/ios-home.png" alt="Kachd iOS" width="24%" />
  <img src="assets/screenshots/android-channel.png" alt="Kachd Android" width="24%" />
  <img src="assets/screenshots/ipad-split.png" alt="Kachd iPadOS" width="48%" />
</p>

## Why Kachd

- **True native apps, zero WebView bloat:** SwiftUI on iOS/iPadOS/macOS, Jetpack Compose on Android, and native `eframe`/egui Rust on Windows & Linux — all powered by one shared Rust engine (`kachd-client`).
- **Point any app at any server:** Connect to managed Kachd or your own self-hosted **[`kachd-server`](https://github.com/rmb707/kachd-server)** with strict per-origin session, Keychain/Keystore, and MLS state isolation.
- **Honest encryption boundaries:** Private 1:1 and group DMs run on OpenMLS (`openmls-v1`); community channels stay server-hosted for moderation, search, pins, polls, threads, and Vault file sharing.
- **Calls and screen sharing:** The [Apple](apps/apple/README.md#calls-and-sharing), [Android](apps/android/README.md#calls-and-sharing) and [Rust desktop](rust/crates/kachd-desktop/README.md#calls-and-screen-sharing) clients support LiveKit voice channels and DM calls with independent camera and screen controls. These features require a media-enabled server and are separate from OpenMLS messages. Store builds may lag behind this source.
- **[Move private conversations](rust/crates/kachd-desktop/README.md#approve-a-new-device-for-a-private-conversation):** Approve a new device for future messages and transfer earlier readable text separately. This requires an existing device.
- **Obsidian Craft v2.0 ([`DESIGN.md`](DESIGN.md)):** One unified dark architectural design system across every screen and platform.

## Platforms & Architecture

| Platform | Stack | Source |
|---|---|---|
| **iOS & iPadOS** | Native SwiftUI + `KachdCore.xcframework` | [`apps/apple`](apps/apple) |
| **macOS** | Native SwiftUI 3-pane workspace + `KachdCore.xcframework` | [`apps/apple`](apps/apple) |
| **Android** | Native Jetpack Compose + `libkachd_ffi.so` (`arm64-v8a`, `x86_64`) | [`apps/android`](apps/android) |
| **Windows & Linux** | Native Rust `eframe`/egui desktop binary | [`rust/crates/kachd-desktop`](rust/crates/kachd-desktop) |
| **Shared Core & FFI** | Rust (`kachd-protocol`, `kachd-client`, `kachd-ffi`, OpenMLS) | [`rust/`](rust) & [`packages/`](packages) |
| **Self-Hosted Server** | Rust + Axum + PostgreSQL 16 + Docker/Caddy/LiveKit | **[`rmb707/kachd-server`](https://github.com/rmb707/kachd-server)** |

## Building From Source

Requires Rust 1.91+ (plus Xcode 16+ for Apple targets, JDK 17 + Android SDK 36 / NDK for Android). For Linux desktop builds, see the [Clang 21+ and native library requirements](rust/crates/kachd-desktop/README.md#linux-build-requirements).

```sh
# Run the full Rust test suite (protocol, client, FFI, and desktop tests)
cargo test --manifest-path rust/Cargo.toml --workspace

# Validate FFI wire bindings, design tokens, and Apple/Android project contracts
python3 apps/apple/validate_contracts.py

# Build the native desktop binary (Windows / Linux / macOS)
cargo build --manifest-path rust/Cargo.toml -p kachd-desktop --release

# Build Apple XCFramework (iOS + Simulator + macOS)
./apps/apple/build-rust-apple.sh

# Build Android JNI libraries (arm64-v8a + x86_64)
./apps/android/build-rust-android.sh
```

Run the [native client and server end-to-end checks](docs/qa/KACHD-E2E.md#real-native-client-and-server-checks) with disposable accounts on loopback.

## Self-Hosting

Run your own server in one command with **[`rmb707/kachd-server`](https://github.com/rmb707/kachd-server)**:

```sh
git clone https://github.com/rmb707/kachd-server.git
cd kachd-server/self-host
cp .env.example .env
docker compose up -d
./smoke-test.sh
```

Then open any Kachd app, tap **Switch**, enter your server URL, and sign in.

## Security & Licensing

- **Security:** See [SECURITY.md](SECURITY.md) and [docs/ENCRYPTION.md](docs/ENCRYPTION.md).
- **License:** This repository (clients, protocol, shared core, FFI, and native apps) is licensed under the **[Apache 2.0 + NO CLAUDE License (ANC-1.0)](LICENSE)** (see [NOTICE](NOTICE)). The server repository ([`rmb707/kachd-server`](https://github.com/rmb707/kachd-server)) is licensed under **AGPL-3.0-only**, with commercial licenses available from NorfBay LLC (`sales@norfbay.com`). See [docs/LICENSING.md](docs/LICENSING.md).
