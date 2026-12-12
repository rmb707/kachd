//! Kachd native desktop app (egui/eframe, zero WebView) for Windows, Linux and macOS.
//!
//! Layering:
//! * `backend` / `realtime` / `oidc`: network, speaking `kachd-protocol` types.
//! * `state`: pure reducers over [`state::Msg`].
//! * `actions`: user intents executed asynchronously.
//! * `mls`: the real OpenMLS engine adapter (private conversations) over `kachd-client`.
//! * `views` + `widgets` + `theme` + `icons`: the Obsidian Craft UI.
//! * `app`: the shell tying it together.

pub mod actions;
pub mod app;
pub mod backend;
pub mod config;
pub mod crypto;
pub mod emoji;
pub mod format;
pub mod icons;
pub mod media;
pub mod mls;
pub mod oidc;
pub mod realtime;
pub mod state;
pub mod theme;
pub mod views;
pub mod widgets;
