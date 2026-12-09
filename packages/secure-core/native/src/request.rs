//! Request shapes. Every string borrows from the caller's buffer (`&str`),
//! so the storage key and plaintext hex are not copied by the parser; a
//! value containing a JSON escape is rejected. Unknown fields are rejected.

use crate::command::CommandIn;
use serde::de::IgnoredAny;
use serde::Deserialize;
use std::borrow::Cow;

#[derive(Deserialize)]
pub(crate) struct Envelope<'a> {
    #[serde(borrow)]
    pub op: Cow<'a, str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VersionReq {
    #[allow(dead_code)]
    op: IgnoredAny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct OpenReq<'a> {
    #[allow(dead_code)]
    op: IgnoredAny,
    pub account_id: &'a str,
    pub device_id: &'a str,
    pub storage_key: &'a str,
    #[serde(default)]
    pub realm_id: Option<&'a str>,
    #[serde(default)]
    pub snapshot: Option<&'a str>,
    /// Required (possibly empty): every sealed record (snapshot format v2)
    /// the host holds for this device, base64url. A host without it is a
    /// legacy whole-snapshot host and is refused (`invalid_input`).
    #[serde(borrow)]
    pub records: Vec<&'a str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct SessionReq<'a> {
    #[allow(dead_code)]
    op: IgnoredAny,
    pub account_id: &'a str,
    pub device_id: &'a str,
    pub handle: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct PrepareReq<'a> {
    #[allow(dead_code)]
    op: IgnoredAny,
    pub account_id: &'a str,
    pub device_id: &'a str,
    pub handle: &'a str,
    pub operation_id: &'a str,
    #[serde(borrow)]
    pub command: CommandIn<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ConfirmReq<'a> {
    #[allow(dead_code)]
    op: IgnoredAny,
    pub account_id: &'a str,
    pub device_id: &'a str,
    pub handle: &'a str,
    pub transaction_id: &'a str,
    pub snapshot_sha256: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct AbortReq<'a> {
    #[allow(dead_code)]
    op: IgnoredAny,
    pub account_id: &'a str,
    pub device_id: &'a str,
    pub handle: &'a str,
    pub transaction_id: &'a str,
}
