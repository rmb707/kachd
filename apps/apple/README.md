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
