# Native Kachd QA

Run a disposable Kachd server with open registration on loopback. Use a fresh database and no production provider keys.

### Local alerts on simulators and emulators

Use only disposable users. For this check use port **18665** for both `KACHD_BIND` and `KACHD_PUBLIC_URL`. Leave native push providers disabled. Build the native Rust libraries first per [Apple](../../apps/apple/README.md) or [Android](../../apps/android/README.md). From the appropriate app directory:

```sh
# apps/apple — simulator only, no APNs environment
xcodebuild -project Kachd.xcodeproj -scheme KachdiOS -configuration Debug \
  -destination 'generic/platform=iOS Simulator' PRODUCT_BUNDLE_IDENTIFIER=com.kachd.pushqa \
  'SWIFT_ACTIVE_COMPILATION_CONDITIONS=$(inherited) KACHD_LOCAL_ALERT_QA' \
  KACHD_DEFAULT_SERVER_URL=http://127.0.0.1:18665 build

# apps/android — no Firebase file; use a reverse port forward for TCP 18665
./gradlew :app:assembleDebug -PKACHD_LOCAL_ALERT_QA=true \
  -PKACHD_DEFAULT_SERVER_URL=http://127.0.0.1:18665
```

1. Install the isolated app (`com.kachd.pushqa` / `com.kachd.app.localqa`). Verify that the ordinary build has no **Schedule local test alert** button. Sign in to the loopback server and use the other test account to create an unread DM while the recipient is outside that chat.
2. In **Alerts**, choose **Schedule local test alert** and grant notification permission. Immediately background the app. The probe binds synthetic registration data to the real login and uses the newest unread inbox item. Allow 12 seconds on iOS or 6 on Android. Android needs its process alive for scheduling; force-stop is not a cold-tap test.
3. Check the OS alert for generic copy only. Tap it, verify the signed-in destination and recheck the unread counts. Repeat for a second destination. Test a locked screen separately: confirm the lock state and check presentation and tap as independent results. A local alert does **not** exercise APNs or FCM transport.
4. Disable connectivity to the local API, relaunch and confirm **Try Again** preserves the login. Restore connectivity, retry, revoke only this test session from another login and verify the registration disappears. A new launch should return to sign-in. Remove the test port forward, stop the test clients and discard the temporary stack.

### Private-device and pagination regression checks

- On two independent installations of one account, follow [approval](../../rust/crates/kachd-desktop/README.md#approve-a-new-device-for-a-private-conversation) in one private conversation. Before approval, verify the composer stays unavailable even after a text restore. Refuse wrong codes; retry a correct approval and verify one admission. Another device and another chat must not be admitted. Check fresh messages in both directions after relaunch.
- Send more than 50 numbered encrypted messages. Load the earlier page and check that the boundary has no gap or duplicate when a new message displaces the oldest row of the first page. While scrolled away or backgrounded, the incoming DM and its alert should stay unread. At the active bottom, verify both clear. A partial read must retain newer alerts, calls and other conversations. Verify the old entry remains in **All** and that late fan-out cannot recreate an unread alert.

### Real native client and server checks

Clone [kachd-server](https://github.com/rmb707/kachd-server) beside `kachd`. On macOS or Linux use a non-root account with Rust 1.91+, Python 3.10+, PostgreSQL 16 (`initdb` and `postgres`), Bash, `curl` and `jq` on PATH. From **kachd-server**:

```sh
cargo build --locked -p kachd-server
python3 -B scripts/qa/kachd-live.py --native-client ../kachd
```

The runner starts an empty database, checks first-owner registration and private channel messaging, restarts the API, and verifies a new user is not the owner. The four additional tests link the two public source trees temporarily and run real Rust clients against the server. They cover realtime messaging, private DM delivery, unread suppression, device admission and separate history transfer. Push uses an in-process capture, not APNs or FCM. No desktop, phone or web build is needed.

### Optional browser regression tests

The [Playwright specs](../../qa/browser) require an **additional, compatible local Next.js production build** with the Kachd sign-in, workspace and chat UI. The UI is not distributed here. No hosted site or live credentials are needed. Use an isolated build with no operator secrets or external integrations, Node 22+, pnpm and installed Google Chrome. From **kachd-server**:

```sh
(cd ../kachd/qa/browser && pnpm install --frozen-lockfile --ignore-scripts)
python3 -B scripts/qa/kachd-live.py --browser-qa ../kachd/qa/browser --web-root /path/to/local-ui
```

The suite runs 10 recovery and switching checks, 16 repeats and 1 media-outage check. It delays real HTTP receipts while WebSocket echoes arrive, checks drafts, replies, uploads and DM destinations, and verifies reconnect and unavailable voice behavior. Only DM cases create peers: three switching passes need 36 registrations instead of 72, without relaxing server limits. The runner refuses skipped or flaky results. See the [server test guide](https://github.com/rmb707/kachd-server/blob/main/scripts/qa/README.md) for ports and receipts.
