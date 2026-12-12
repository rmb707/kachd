# kachd-desktop

Native Kachd desktop app for **Linux, Windows and macOS**, written in Rust with
[`egui`/`eframe`](https://github.com/emilk/egui). Windows uses wgpu with Direct3D 12
support, including the Windows software renderer. Linux and macOS use OpenGL.
The app talks to any `kachd-server` over REST and a WebSocket using the shared
`kachd-protocol` types.

## Run

```sh
cargo run -p kachd-desktop --release
```

The sign-in screen opens straight on your saved server (or the default,
`http://127.0.0.1:8080`) and shows Sign in / Create account right away. Tap
**Server: ... · Switch server** to type another address or pick a recent one. The app reads
`/.well-known/kachd-instance`, shows the sign-in methods the server offers (email and
password, single sign-on), and remembers the server and device token.

| Variable | Purpose |
| --- | --- |
| `KACHD_DEFAULT_SERVER_URL` | Server a fresh install points at. Read at run time, and also at build time (`KACHD_DEFAULT_SERVER_URL=https://chat.example cargo build --release` bakes it in for packagers). Falls back to `http://127.0.0.1:8080`. |
| `KACHD_SERVER_URL` | Older name for the run-time default; still honoured. |
| `KACHD_CONFIG_DIR` | Override where `desktop.json` is stored (default: the OS config directory). |
| `KACHD_DATA_DIR` | Override the app-data directory that holds the encrypted private-messaging store (default: the OS data directory). |
| `RUST_LOG` | Log filter, for example `kachd_desktop=debug`. |

See [`.env.example`](.env.example). The saved token lives in `desktop.json` with
owner-only permissions on Unix. It is not yet in the OS keychain (see Limitations).

## Private messaging (OpenMLS)

Conversations labelled **Private conversation** are end-to-end encrypted with OpenMLS through
`kachd-client`'s `KachdEngine`. Everything else (community channels, unlabelled DMs) is stored
on your server and is not end-to-end encrypted, and the app says so.

* **Set up private messaging on this device** (Messages, or Settings > Privacy & security)
  asks the shared engine to enroll this device with the server. This flow does not issue a
  recovery phrase or restore earlier messages from another device. A newly enrolled device
  may still need to be added to an existing private conversation.
* Keys and history live in a per-server encrypted SQLite store in the app-data directory
  (`<data dir>/mls/`). Its random 32-byte key is generated on first run and kept in
  `storage.key` with owner-only (`0600`) permissions on Unix.
* New peers are trusted on first use; safety numbers are not shown yet.
* Private conversations are text-only for now (no attachments, edits, deletes or reactions).
* The server must implement the OpenMLS delivery-service protocol that `kachd-client`
  speaks. If it doesn't, setup fails with a clear message and the device stays "not set up".

### Approve a new device for a private conversation

Enroll the new device on the same server and account. In that chat, open **Transfer history → Conversation devices** (on Apple and Android: **Conversation devices** in the header). Copy the new device's code directly to a device that already participates in the chat. Open the same panel there, paste the code, compare the full value with the new device, then confirm **Approve device**. Do not approve a code sent by someone else.

Reopen the chat on the new device or use **Check Again**. Verify a fresh message in each direction. Approval applies to this conversation and future messages only. Repeat for other conversations as needed. Earlier encrypted text requires a separate transfer; a history file cannot grant membership.

### Move private text between desktops

Apple and Android use the same file format via **Conversation devices → Transfer earlier messages**. The SwiftUI and Android apps accept up to 8 MiB; the Rust desktop app accepts 16 MiB. Use the smaller limit when transferring between them.

1. Enroll each device in **the same account on the same server**. Leave the old device active and signed in until you verify the transfer. This is not lost-device recovery.
2. Open the private conversation on the old device. On Rust desktop, choose **Transfer history → Save encrypted file**, pick a new filename, and record the 24 words shown once. In narrow windows use the download icon in the conversation header. Never send the file and words together. Anyone with both can read the exported text outside Kachd.
3. Move the `.kachd-history` file to the new device. Open the matching conversation, choose **Transfer history → Restore from file** and enter the 24 words there. Verify the result, including **Load earlier messages** for longer conversations, and remove the file and words when finished. A repeat import skips existing entries.

The file covers one conversation, at most 10,000 visible rows and 16 MiB. Larger exports fail instead of silently truncating. Only locally readable private text with a matching server ciphertext is eligible. Both devices need the network to check membership and active device keys; neither the file nor the words are sent to the server. The file is encrypted with a fresh random AES-256-GCM key encoded as 24 English words, scoped to the origin, account and conversation, and signed by the exporting device. Restore checks the signature against the server's active device list, matches message ID, sender and ciphertext digest, and seals the text under the destination's local storage key in a separate history cache. It does not replace locally decrypted text, transfer attachments, account credentials or MLS keys, or admit a device to an existing group. **History only** means you can read transferred text but still need [approval](#approve-a-new-device-for-a-private-conversation) from a joined device for new messages.

## Calls and screen sharing

Your server must have [LiveKit configured](https://github.com/rmb707/kachd-server/blob/main/self-host/SELF-HOST-GUIDE.md#voice-and-video-with-livekit).
Use a client-reachable `wss://` address; plain WebSocket is for local development and LAN hosts only.
Call media goes through the server operator’s LiveKit room, **not** through OpenMLS private text encryption.

* In Messages, start a voice or video call. A video caller’s camera starts **when answered**, not while ringing. **Answer** and **Join Voice** start with your microphone muted and camera off. Allow system access when you choose to use a device.
* **Unmute** uses the system microphone. **Deafen** also mutes your microphone; undeafening does not turn it back on. Listen-only participants cannot publish.
* **Camera on** uses the first camera. **Share screen** opens a separate window/display choice. Use the system picker on macOS or Wayland, or select a named window or display on Windows or X11. Everyone in the room can see the selection, including notifications. System audio is not shared.
* Click a tile to focus it; click again to see the gallery. **Hide call** keeps the connection and tracks active. **Stop sharing**, **Camera off**, **Mute** and **Leave** / **End call** stay in the top bar.

### Local transport check

Run only against a disposable loopback Kachd server with registration open, an empty database and a local LiveKit instance. The ignored test creates accounts, a DM and a voice channel. It injects tones and moving patterns in the test build only, then checks real decoding, mute/deafen, simultaneous camera and screen tracks, teardown and rejoin. It does not exercise hardware permissions or a system picker.

```sh
# From rust/; replace the port with the disposable API port.
KACHD_MEDIA_TEST_URL=http://127.0.0.1:18671 \
  cargo test --locked -p kachd-desktop --lib media::tests::live_desktop_media -- --ignored --nocapture
```

Optional: set `KACHD_MEDIA_TEST_CAPTURE` to an existing output directory for remote frames. Set `KACHD_MEDIA_TEST_BAD_URL` to a second loopback Kachd API on the same disposable database with an unreachable LiveKit endpoint to check that media failure leaves no ring or channel presence. Discard both test instances and their data afterward.

## Linux build requirements

Use Clang **21+** for the locked WebRTC SDK (`CC=clang-21 CXX=clang++-21` on versioned installations). Install libclang for V4L2 bindgen, pkg-config, GLib/GIO, X11 and graphics development headers. The initial build fetches a native WebRTC SDK in addition to Cargo dependencies. See [Linux packaging](packaging/linux/README.md).

An OpenGL-capable display plus the usual X11/Wayland client libraries
(`libxkbcommon`, `libwayland-client`, `libx11`). File dialogs use the XDG desktop portal,
so there is no GTK dependency. The Linux binary starts even if no portal is running; file picking and Wayland screen sharing need a suitable portal backend.

## Layout

```
src/
  backend.rs     HTTP client for kachd-server (kachd-protocol DTOs, envelope handling)
  realtime.rs    authenticated WebSocket with reconnect + subscription replay
  oidc.rs        browser sign-in handoff (PKCE + loopback callback)
  actions.rs     user intents -> async work -> state messages
  state.rs       app state and pure reducers (unit tested)
  media/         LiveKit sessions, native capture, playback, video gallery and controls
  crypto.rs      DM encryption policy (`DmCrypto`) and the NoEngine fallback
  mls.rs         ClientMlsCrypto: real OpenMLS over kachd-client (enrol, sync, send)
  theme.rs       Appllama design tokens, fonts, style
  widgets.rs     shared widgets   icons.rs  vector icons
  views/         auth, home, communities, messages, vault, notifications, settings
  app.rs         shell: rail, call pill, toasts, session lifecycle
tests/           headless render tests + HTTP tests against an in-process server
```

## Design rules (enforced by tests)

* Dark, cool-grey surfaces with **one** accent (`#B1C5FF`, `#0A1733` text on it). Teal is used
  only for the online/active status dot.
* Three corner radii (12, 16, 24) plus a full pill for avatars and unread badges.
* No emoji in the interface itself. Emoji appear only in message content and reactions.
* "Private conversation" labels only MLS conversations. Community channels are never described
  as end-to-end encrypted.

## Limitations

* Desktop media requires a working audio device and an instance configured for LiveKit. No in-app device selector, system-audio sharing or recording is provided.
* The device token is stored in the config file, not the OS keychain.
* The Windows release launch workflow checks that the ZIP contains the standalone executable
  and that Kachd opens a responsive window. The public Apple silicon package uses the SwiftUI client.
