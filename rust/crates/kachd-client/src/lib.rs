//! Shared HTTP, realtime, storage and messaging engine for native Kachd clients.

pub mod api;
pub mod engine;
pub mod mls;
pub mod realtime;
pub mod store;

pub use engine::KachdEngine;

pub type Result<T> = std::result::Result<T, ClientError>;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("{0}")]
    Input(&'static str),
    #[error("Configure an instance first")]
    NotConfigured,
    #[error("Sign in to the instance first")]
    NotAuthenticated,
    #[error("{message}")]
    Remote {
        code: String,
        message: String,
        status: u16,
    },
    #[error("The server could not be reached or the response was interrupted")]
    Transport(#[from] reqwest::Error),
    #[error("The response or stored record did not match its contract")]
    Format(#[from] serde_json::Error),
    #[error("{0}")]
    Protocol(&'static str),
    #[error("Local storage is unavailable")]
    Storage(#[from] rusqlite::Error),
    #[error("The local storage directory is unavailable")]
    Directory(#[from] std::io::Error),
    #[error("Local storage could not be authenticated with this key")]
    Seal,
    #[error("Local state changed in another engine; reopen the session")]
    StateConflict,
    #[error("The native encryption engine returned {0}")]
    Native(String),
    #[error("The realtime connection is unavailable")]
    Realtime,
}

impl ClientError {
    pub fn code(&self) -> &str {
        match self {
            Self::Input(_) => "invalid_input",
            Self::NotConfigured => "not_configured",
            Self::NotAuthenticated => "not_authenticated",
            Self::Remote { code, .. } | Self::Native(code) => code,
            Self::Transport(_) => "transport_error",
            Self::Format(_) | Self::Protocol(_) => "invalid_response",
            Self::Storage(_) | Self::Directory(_) => "storage_error",
            Self::Seal => "storage_authentication_failed",
            Self::StateConflict => "state_conflict",
            Self::Realtime => "realtime_unavailable",
        }
    }

    pub(crate) fn is_offline(&self) -> bool {
        matches!(self, Self::Transport(e) if e.is_connect() || e.is_timeout() || e.is_body() || e.is_request())
    }
}

pub fn protocol_version() -> u32 {
    kachd_protocol::ffi::FFI_ABI_VERSION
}
