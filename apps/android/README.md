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

Check the **signed bundle**, not just the source manifest. From `apps/android`
with a local `bundletool` executable and `AAB` set to the bundle path:

```sh
mkdir -p app/build
bundletool validate --bundle="$AAB"
bundletool dump manifest --module=base --bundle="$AAB" > app/build/release-manifest.xml
python3 ../apple/validate_contracts.py --android-release-manifest app/build/release-manifest.xml
```

The XML check catches changes from manifest merging, including an exported
projection service or a Firebase provider that starts before consent. It does
not verify the signing certificate, notification delivery or Play approval.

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

## Calls and sharing

On a LiveKit-enabled server, choose **Voice call** or **Video call** in a DM,
or open a joined voice channel. Joining starts with your microphone and camera
off. **Deafen** also mutes your microphone. Undeafening does not turn it back on.
When another member answers a group call, select **Join ongoing call** in that
chat to join it yourself. A new invitation does not replace your current call.

- **Start camera** asks for access if needed. Use **Switch camera** to flip it.
  The camera stops when Kachd goes into the background and stays off on return.
- **Share screen** opens a confirmation and then the system picker. Choose one app
  when available. Sharing the whole display can reveal other apps, notifications
  and private messages. Screen sharing can continue outside Kachd. Device audio is
  not shared. Use **Stop sharing** in the call or the Android system control.
- Tap a tile to enlarge it. Hiding the controls does not hang up. Use the call
  indicator to return. You can stop either video source without stopping the other.
  Some rooms are listen-only. Call media is separate from OpenMLS messages.

### Android media regression check

```sh
./gradlew :app:testDebugUnitTest :app:assembleDebug :app:lintDebug
```

With two test accounts on a disposable server, check camera denial, simultaneous
camera and single-app sharing, switching camera, stopping each source, background
and resume, deafen and hangup. Verify the decoded tracks at the other end. With a
third account in a group, confirm that only an explicit join adds it to the call.
Before distributing a build, verify the merged manifest and the store declaration
for the media projection foreground service. Build and unit tests alone do not
exercise the system picker or a remote participant.
