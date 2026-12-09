# Kachd for iOS, iPadOS & macOS (SwiftUI + Rust Core)

Native SwiftUI client targeting iOS 17+ and macOS 14+, backed by `KachdCore.xcframework` (`rust/crates/kachd-ffi`). Connects to hosted Kachd or any self-hosted `kachd-server` instance with per-origin Apple Keychain isolation.

Design tokens and rules follow `/DESIGN.md`.

## Build

```sh
# 1. Build Rust static libraries & package Frameworks/KachdCore.xcframework
./build-rust-apple.sh

# 2. Build iOS Simulator target
xcodebuild -project Kachd.xcodeproj -scheme KachdiOS -configuration Debug -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build

# 3. Build macOS target
xcodebuild -project Kachd.xcodeproj -scheme KachdmacOS -configuration Debug -destination 'platform=macOS,arch=arm64' CODE_SIGNING_ALLOWED=NO build
```

## Default server

Set the Xcode build setting `KACHD_DEFAULT_SERVER_URL` to preselect a server. For example, append
`KACHD_DEFAULT_SERVER_URL=https://chat.example.org` to an `xcodebuild` invocation.
Without a build setting, Debug preselects `http://127.0.0.1:8080` and Release opens the server picker.
A saved server takes precedence. Bare domains use HTTPS, and HTTP is accepted on Debug loopback.

## Contract Verification

```sh
python3 validate_contracts.py
```
