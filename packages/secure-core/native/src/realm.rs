//! Realm IDs are SHA-256 of an operator/user-confirmed canonical descriptor.
//! The host validates URLs with its platform URL parser; native has no network
//! or OIDC verifier and never treats a directory response as confirmation.
use crate::{codec, ops::Code};
use kachd_secure_core_spike::Engine;
pub(crate) const ROW: &[u8] = b"kachd-native/v1/realm";
pub(crate) fn parse(id: &str) -> Result<[u8; 32], Code> { codec::fixed_hex(id) }
pub(crate) fn current(engine: &Engine) -> Result<Option<[u8; 32]>, Code> {
    let rows = engine.storage().values.read().map_err(|_| Code::Internal)?;
    rows.get(ROW).map(|v| v.as_slice().try_into().map_err(|_| Code::SnapshotRejected)).transpose()
}
