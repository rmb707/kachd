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
  enrolls the device in three steps: an 8-digit code emailed by the server, a recovery phrase to
  write down, and retyping three of its words. Until then the composer for private conversations
  is closed. Plaintext is never sent into one.
* Keys and history live in a per-server encrypted SQLite store in the app-data directory
  (`<data dir>/mls/`). Its random 32-byte key is generated on first run and kept in
  `storage.key` with owner-only (`0600`) permissions on Unix.
* New peers are trusted on first use; safety numbers are not shown yet.
* Private conversations are text-only for now (no attachments, edits, deletes or reactions).
* The server must implement the OpenMLS delivery-service protocol that `kachd-client`
  speaks. If it doesn't, setup fails with a clear message and the device stays "not set up".

## Linux build requirements

An OpenGL-capable display plus the usual X11/Wayland client libraries
(`libxkbcommon`, `libwayland-client`, `libx11`). File dialogs use the XDG desktop portal,
so there is no GTK dependency. The Linux binary starts even if no portal is running; only the
file pickers would be unavailable (dropping a file onto the window still works).

## Layout

```
src/
  backend.rs     HTTP client for kachd-server (kachd-protocol DTOs, envelope handling)
  realtime.rs    authenticated WebSocket with reconnect + subscription replay
  oidc.rs        browser sign-in handoff (PKCE + loopback callback)
  actions.rs     user intents -> async work -> state messages
  state.rs       app state and pure reducers (unit tested)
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

* Voice/video: joining a channel or call is signalled to the server, but audio and video media
  (LiveKit) are not implemented in this build.
* The device token is stored in the config file, not the OS keychain.
* The Windows release launch workflow checks that the ZIP contains the standalone executable
  and that Kachd opens a responsive window. The public Apple silicon package uses the SwiftUI client.
