//! In-memory, process-local session registry (at most 8 open handles).
//!
//! A session is scoped to one (account, device) and holds the derived record keys,
//! the committed state and at most one staged transaction. Entries are boxed
//! so removal moves a pointer; keys and state zeroize when the box drops.

use crate::codec::TOKEN_BYTES;
use crate::ops::Code;
use crate::snapshot::State;
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(crate) const MAX_SESSIONS: usize = 8;

pub(crate) struct Staged {
    pub transaction: [u8; TOKEN_BYTES],
    pub sha256: [u8; 32],
    pub operation_id: String,
    /// The next revision, fences and journal (no rows).
    pub meta: State,
    /// The rows this transaction puts and deletes.
    pub change: crate::partition::Change,
    pub result: Zeroizing<Vec<u8>>,
    /// The manifest the staged root references.
    pub manifest: crate::records::Manifest,
}

/// Record storage (format v2) for one session.
pub(crate) struct RecordSession {
    pub keys: crate::records::Keys,
    pub manifest: crate::records::Manifest,
    /// Opened from a v1 snapshot or empty: the next transaction writes
    /// every record (the one-time migration).
    pub migrate: bool,
}

/// No `Debug`: holds the storage key and every MLS private key.
pub(crate) struct Session {
    pub account_id: String,
    pub device_id: String,
    pub realm_id: Option<[u8; 32]>,
    handle: [u8; TOKEN_BYTES],
    pub committed: State,
    pub staged: Option<Staged>,
    pub records: RecordSession,
    /// Where each committed row lives (per-group engine loading).
    pub index: crate::partition::Index,
}

static REGISTRY: Mutex<Vec<Box<Session>>> = Mutex::new(Vec::new());

fn with<R>(f: impl FnOnce(&mut Vec<Box<Session>>) -> Result<R, Code>) -> Result<R, Code> {
    match REGISTRY.lock() {
        Ok(mut guard) => f(&mut guard),
        Err(poisoned) => {
            // A panic happened while the lock was held; drop (and zeroize)
            // every session rather than trust possibly inconsistent state.
            poisoned.into_inner().clear();
            REGISTRY.clear_poison();
            Err(Code::Internal)
        }
    }
}

fn matches(s: &Session, account: &str, device: &str, handle: &[u8; TOKEN_BYTES]) -> bool {
    bool::from(s.handle.ct_eq(handle)) && s.account_id == account && s.device_id == device
}

/// Registers a session under a fresh random handle. One session per
/// (account, device): a second open would fork the committed state.
pub(crate) fn insert(
    account: &str,
    device: &str,
    committed: State,
    realm_id: Option<[u8; 32]>,
    records: RecordSession,
    index: crate::partition::Index,
) -> Result<([u8; TOKEN_BYTES], u64), Code> {
    let mut session = Box::new(Session {
        account_id: account.to_owned(),
        device_id: device.to_owned(),
        realm_id,
        handle: [0; TOKEN_BYTES],
        committed,
        staged: None,
        records,
        index,
    });
    with(|r| {
        if r.iter().any(|s| s.account_id == account && s.device_id == device && s.realm_id == realm_id) {
            return Err(Code::Busy);
        }
        if r.len() >= MAX_SESSIONS {
            return Err(Code::Capacity);
        }
        loop {
            session.handle = crate::codec::random()?;
            let h = session.handle;
            if !r.iter().any(|s| bool::from(s.handle.ct_eq(&h))) {
                break;
            }
        }
        let out = (session.handle, session.committed.revision);
        r.push(session);
        Ok(out)
    })
}

/// Runs `f` on the session; unknown handle, or another account's or
/// device's handle, are all `not_open`.
pub(crate) fn with_session<R>(
    account: &str,
    device: &str,
    handle: &[u8; TOKEN_BYTES],
    f: impl FnOnce(&mut Session) -> Result<R, Code>,
) -> Result<R, Code> {
    with(|r| match r.iter_mut().find(|s| matches(s, account, device, handle)) {
        Some(s) => f(s),
        None => Err(Code::NotOpen),
    })
}

/// Drops the session (keys, committed and staged state). Idempotent; a
/// non-matching triple is a no-op.
pub(crate) fn remove(account: &str, device: &str, handle: &[u8; TOKEN_BYTES]) -> Result<(), Code> {
    with(|r| {
        r.retain(|s| !matches(s, account, device, handle));
        Ok(())
    })
}
