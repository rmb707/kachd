# Kachd for Android (Jetpack Compose + Rust JNI)

Native Kotlin + Jetpack Compose client targeting Android 8.0+ (min SDK 26, target SDK 36), backed by JNI `libkachd_ffi.so` (`arm64-v8a`, `x86_64`) from `rust/crates/kachd-ffi`. Connects to hosted Kachd or any self-hosted `kachd-server` instance with Android Keystore AES-GCM isolation.

Design tokens and rules follow `/DESIGN.md`.

## Build

```sh
# 1. Cross-compile Rust JNI shared libraries (Linux/macOS or Windows PowerShell)
./build-rust-android.sh        # or ./build-rust-android.ps1 on Windows

# 2. Assemble APK
./gradlew :app:assembleDebug
```

## Optional Android push

For FCM, pass `-PKACHD_GOOGLE_SERVICES_FILE=/absolute/path/to/google-services.json`
to Gradle. Keep the file outside the checkout; it must contain an Android client for
`com.kachd.app`. Only Firebase client configuration belongs here, never a service-account key.
Without this property the app builds normally and Settings reports push as unconfigured.
For a release that promises notifications, also pass `-PKACHD_REQUIRE_PUSH=true`
to fail the build if the client configuration is missing. Verify the configured
project matches the server before uploading.

On a server advertising Android push, use Settings → Notifications → Push notifications.
Firebase initialization requires opt-in. Consent is bound to the origin, account and session;
signing out clears it. Android notification permission and the Private alerts channel must
also be enabled. Alerts show generic text; opening one retrieves its destination from Kachd.

## Default server

Set the Gradle property `KACHD_DEFAULT_SERVER_URL` to preselect a server. For example, run
`./gradlew :app:assembleRelease -PKACHD_DEFAULT_SERVER_URL=https://chat.example.org`.
Without a build setting, Debug preselects `http://127.0.0.1:8080` and Release opens the server picker.
A saved server takes precedence. Bare domains use HTTPS, and HTTP is accepted on Debug loopback.
Use `adb reverse tcp:8080 tcp:8080` to reach a workstation's local server from a connected device.

## Switching devices

After enrollment, open a private chat and choose **Conversation devices**. A device already in the chat can approve the new device's code for future messages. **Transfer earlier messages** moves readable text separately using an encrypted file (up to 8 MiB) and 24 words. Neither step replaces the other. See [device approval and history](../../rust/crates/kachd-desktop/README.md#approve-a-new-device-for-a-private-conversation) and the [provider-free alert checks](../../docs/qa/KACHD-E2E.md#local-alerts-on-simulators-and-emulators).
