//! Screens. Views read `AppState`, own their local form state, and emit [`Action`]s.

use std::time::Instant;

use chrono::{DateTime, Utc};

use crate::{actions::Action, crypto::DmCrypto, state::AppState};

pub mod auth;
pub mod communities;
pub mod feed;
pub mod home;
pub(crate) mod history;
pub mod messages;
pub mod mls_setup;
pub mod notifications;
pub mod settings;
pub mod vault;

/// Everything a view may read, plus the sink for its intents.
pub struct Cx<'a> {
    pub state: &'a AppState,
    pub actions: &'a mut Vec<Action>,
    pub now: DateTime<Utc>,
    pub instant: Instant,
    /// Narrow window: panes collapse to one at a time.
    pub compact: bool,
    pub crypto: &'a dyn DmCrypto,
    /// Canonical origin of the connected server.
    pub server_url: &'a str,
}

impl Cx<'_> {
    pub fn act(&mut self, action: Action) {
        self.actions.push(action);
    }
}
