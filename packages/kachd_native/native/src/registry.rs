//! In-memory, process-local handle registry. Nothing is persisted.
//!
//! Entries are boxed so removing one from the `Vec` moves only a pointer; the
//! secret is zeroized in place when its box drops.

use crate::ops::Code;
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use x25519_dalek::StaticSecret;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub(crate) const MAX_ENTRIES: usize = 8;
pub(crate) const HANDLE_BYTES: usize = 16;

/// No `Debug`: holds a private key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Entry {
    account_id: String,
    handle: [u8; HANDLE_BYTES],
    pub secret: StaticSecret,
}

static REGISTRY: Mutex<Vec<Box<Entry>>> = Mutex::new(Vec::new());

fn with<R>(f: impl FnOnce(&mut Vec<Box<Entry>>) -> Result<R, Code>) -> Result<R, Code> {
    match REGISTRY.lock() {
        Ok(mut guard) => f(&mut guard),
        Err(poisoned) => {
            // A panic happened while the lock was held; drop (and zeroize)
            // every key rather than trust possibly inconsistent state.
            let mut guard = poisoned.into_inner();
            guard.clear();
            REGISTRY.clear_poison();
            Err(Code::Internal)
        }
    }
}

fn matches(e: &Entry, account_id: &str, handle: &[u8; HANDLE_BYTES]) -> bool {
    bool::from(e.handle.ct_eq(handle)) && e.account_id == account_id
}

pub(crate) fn has_capacity() -> Result<(), Code> {
    with(|r| if r.len() < MAX_ENTRIES { Ok(()) } else { Err(Code::Internal) })
}

/// Stores `secret` under a fresh random handle and returns the handle.
pub(crate) fn insert(account_id: &str, secret: StaticSecret) -> Result<[u8; HANDLE_BYTES], Code> {
    let mut entry = Box::new(Entry {
        account_id: account_id.to_owned(),
        handle: [0u8; HANDLE_BYTES],
        secret,
    });
    with(|r| {
        if r.len() >= MAX_ENTRIES {
            return Err(Code::Internal);
        }
        loop {
            getrandom::getrandom(&mut entry.handle).map_err(|_| Code::Internal)?;
            let h = entry.handle;
            if !r.iter().any(|e| bool::from(e.handle.ct_eq(&h))) {
                break;
            }
        }
        let handle = entry.handle;
        r.push(entry);
        Ok(handle)
    })
}

/// Runs `f` with the entry's secret if `handle` exists for this account.
/// An unknown handle and another account's handle are both `Locked`.
pub(crate) fn with_secret<R>(
    account_id: &str,
    handle: &[u8; HANDLE_BYTES],
    f: impl FnOnce(&StaticSecret) -> Result<R, Code>,
) -> Result<R, Code> {
    with(|r| match r.iter().find(|e| matches(e, account_id, handle)) {
        Some(e) => f(&e.secret),
        None => Err(Code::Locked),
    })
}

/// Removes one handle if it belongs to this account. Idempotent.
pub(crate) fn remove(account_id: &str, handle: &[u8; HANDLE_BYTES]) -> Result<(), Code> {
    with(|r| {
        r.retain(|e| !matches(e, account_id, handle));
        Ok(())
    })
}

/// Removes every handle of this account. Idempotent.
pub(crate) fn remove_account(account_id: &str) -> Result<(), Code> {
    with(|r| {
        r.retain(|e| e.account_id != account_id);
        Ok(())
    })
}
