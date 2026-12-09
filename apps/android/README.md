# Kachd for Android (Jetpack Compose + Rust JNI)

Native Kotlin + Jetpack Compose client targeting Android 8.0+ (API 26–35), backed by JNI `libkachd_ffi.so` (`arm64-v8a`, `x86_64`) from `rust/crates/kachd-ffi`. Connects to hosted Kachd or any self-hosted `kachd-server` instance with Android Keystore AES-GCM isolation.

Design tokens and rules follow `/DESIGN.md`.

## Build

```sh
# 1. Cross-compile Rust JNI shared libraries (Linux/macOS or Windows PowerShell)
./build-rust-android.sh        # or ./build-rust-android.ps1 on Windows

# 2. Assemble APK
./gradlew :app:assembleDebug
```

## Default server

Set the Gradle property `KACHD_DEFAULT_SERVER_URL` to preselect a server. For example, run
`./gradlew :app:assembleRelease -PKACHD_DEFAULT_SERVER_URL=https://chat.example.org`.
Without a build setting, Debug preselects `http://127.0.0.1:8080` and Release opens the server picker.
A saved server takes precedence. Bare domains use HTTPS, and HTTP is accepted on Debug loopback.
Use `adb reverse tcp:8080 tcp:8080` to reach a workstation's local server from a connected device.
