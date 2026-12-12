# Kachd for iOS, iPadOS & macOS (SwiftUI + Rust Core)

Native SwiftUI client targeting iOS 17+ and macOS 14+, backed by `KachdCore.xcframework` (`rust/crates/kachd-ffi`). Connects to hosted Kachd or any self-hosted `kachd-server` instance with per-origin Apple Keychain isolation.

Design tokens and rules follow `/DESIGN.md`.

## Build

```sh
# 1. Build Rust static libraries & package Frameworks/KachdCore.xcframework
./build-rust-apple.sh

# 2. Build iOS Simulator target with local signing for Keychain access
xcodebuild -project Kachd.xcodeproj -scheme KachdiOS -configuration Debug -destination 'generic/platform=iOS Simulator' CODE_SIGN_IDENTITY=- build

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
python3 -m unittest test_verify_push test_android_manifest
```

## Optional Apple push notifications

Push is off in ordinary unsigned builds. For a push-capable build, enable the
Push Notifications capability on the target's App ID and use a matching profile.
Set `KACHD_APNS_ENVIRONMENT=development` for a development profile, or
`KACHD_APNS_ENVIRONMENT=production` for distribution. This selects the matching
app target’s push entitlements and Info.plist value together. Do **not** pass
`CODE_SIGN_ENTITLEMENTS` on the xcodebuild command line: it also applies to
Swift package resource bundles. The Mac push file includes sandbox permissions.
Check the final exported signature and Info.plist match before upload; do not
re-sign with a non-push entitlement file. To gate distribution, unpack the IPA
or PKG locally and run `python3 verify_push.py /path/to/exported.app --topic YOUR_BUNDLE_ID`.
It checks the actual signature, app identifier, APNs entitlement and Info.plist,
not just the provisioning profile. This does not contact APNs.

For the Mac App Store, keep the staging directory private (`0700`), but set
`umask 022` inside the shell that archives, exports and expands the package.
Use `pkgutil --expand-full Kachd.pkg expanded` and check the `.app` inside
the expanded payload, not just the archive. The verifier rejects files and
directories inaccessible to other users (Apple validation error 90255).
Rebuild a rejected package rather than changing the signed payload in place.

The server must configure the matching APNs topic (the final bundle ID) and
signing key. Set the server’s `KACHD_APNS_ENVIRONMENT` to `sandbox` for
a development build or `production` for distribution. The app checks this
before prompting. No provider secrets belong in an app. Use **Settings → Notifications**
to opt in for the current login. The app requests authorization only after opt-in,
refreshes the APNs registration on activation, and resolves generic alert taps
through the signed-in inbox. Switching servers or signing out clears local consent.
An APNs acceptance is not delivery proof: test DM and mention taps from a locked
physical device, after a cold start, after a permission change and after logout.

## Switching devices

After enrollment, open a private chat and choose **Conversation devices**. A device already in the chat can approve the new device's code for future messages. **Transfer earlier messages** moves readable text separately using an encrypted file (up to 8 MiB) and 24 words. Neither step replaces the other. See [device approval and history](../../rust/crates/kachd-desktop/README.md#approve-a-new-device-for-a-private-conversation) and the [provider-free alert checks](../../docs/qa/KACHD-E2E.md#local-alerts-on-simulators-and-emulators).

### Local encrypted group check (Apple silicon)

Build the Rust framework as above. Start a **disposable** Kachd server with a
fresh database and open registration on `http://127.0.0.1:18665`. Leave push
providers disabled. From `apps/apple`, run:

```sh
python3 Tests/check-group.py --disposable
```

The check creates three test accounts across five separate native processes.
It checks admission and encrypted history transfer independently, including
wrong accounts, tampered inputs, repeated approvals, and restarts. It also
checks a 104-message group across timeline and export pages, with an incoming
message during pagination, a reply, and stale read receipts. The test removes
its temporary device state. Stop the server and discard its database afterward.
This exercises the app’s C ABI, not the iOS file picker or push delivery.

## Calls and sharing

On a LiveKit-enabled server, choose **Voice call** or **Video call** from a DM,
or open the controls for a joined voice channel. Starting or accepting a video
invitation does not start your microphone, camera or screen capture. Use each
control separately. Tap a participant’s camera or shared content to enlarge it.
**Deafen** mutes the microphone; undeafening does not turn it back on. When
someone else answers a group call, choose **Join ongoing call** in that chat
to join it yourself. A new invitation does not replace your current call.

- **Mac:** use the macOS picker to choose one window or one display. Canceling
  the picker does not select a default display.
- **iPhone/iPad:** **Share app** shows Kachd, including any private messages you
  open. It stops on backgrounding. This requires a physical device. The simulator
  can receive video. App sharing uses ScreenCaptureKit on iOS 27 and later and
  ReplayKit on earlier supported systems.
- Screen sharing sends video, not device audio. The microphone is independent.
  Dismissing the controls does **not** hang up: use the call indicator to return
  and stop capture. A room may restrict publishing.

### Local media check (Apple silicon, macOS 14.4+)

With the Rust framework and Xcode dependencies built as above, run the following
from `apps/apple`. Supply a **disposable** server with open registration and a
fresh database on `http://127.0.0.1:18665` backed by local LiveKit advertising
`ws://127.0.0.1:18780`. Do not use production data, provider keys or a tunnel.

```sh
Tests/build-call-check.sh
python3 Tests/check-call.py --disposable
```

The check creates three users, checks group invitations and explicit late joins
against real call history, exercises DM authorization, and links the Debug
app’s actual media code. A second LiveKit participant decodes a generated camera
pattern and a real capture of the test’s own window. It exercises independent
stop/restart, mute, stale-room rejection and hangup. Frames are written under
`rust/target/apple-call-check/`; discard the database and test output afterward.
For a relay-only check, provision a loopback-only TURN server on UDP 18783 with
user `kachdqa` and pipe its one-time password on stdin to the same command with
`--relay`. With TURN stopped the relay-only run must fail before decoding frames.
These checks do not test a hardware camera, microphone, picker UI or public TURN.
