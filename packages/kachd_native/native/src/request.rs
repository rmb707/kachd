//! Request shapes. Strings borrow from the caller's input buffer where JSON
//! allows it, so secrets are not copied; the caller zeroizes that buffer.
//! Unknown fields are ignored (JWKs carry `ext`/`key_ops`); duplicate fields
//! are rejected by serde.

use serde::de::{self, Deserializer, IgnoredAny, Visitor};
use serde::Deserialize;
use std::borrow::Cow;
use std::fmt;
use zeroize::Zeroize;

#[derive(Deserialize)]
pub(crate) struct Envelope<'a> {
    #[serde(borrow)]
    pub op: Cow<'a, str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RestoreReq<'a> {
    #[serde(borrow)]
    pub account_id: Cow<'a, str>,
    #[serde(borrow)]
    pub phrase: SecretStr<'a>,
    #[serde(borrow)]
    pub backup: Backup<'a>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Backup<'a> {
    #[serde(borrow)]
    pub encrypted_private_key: Cow<'a, str>,
    #[serde(borrow)]
    pub salt: Cow<'a, str>,
    #[serde(borrow)]
    pub nonce: Cow<'a, str>,
    #[serde(borrow)]
    pub public_key: PublicJwk<'a>,
}

#[derive(Deserialize)]
pub(crate) struct PublicJwk<'a> {
    #[serde(borrow)]
    pub kty: Cow<'a, str>,
    #[serde(borrow)]
    pub crv: Cow<'a, str>,
    #[serde(borrow)]
    pub x: Cow<'a, str>,
    /// Present only if someone passed a private JWK where a public one belongs.
    #[serde(default)]
    pub d: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DecryptReq<'a> {
    #[serde(borrow)]
    pub account_id: Cow<'a, str>,
    #[serde(borrow)]
    pub handle: Cow<'a, str>,
    #[serde(borrow)]
    pub peer_public_key: PublicJwk<'a>,
    #[serde(borrow)]
    pub ciphertext: Cow<'a, str>,
    #[serde(borrow)]
    pub nonce: Cow<'a, str>,
    /// Required for `decrypt_group`, ignored for `decrypt_dm`.
    #[serde(borrow, default)]
    pub wrapped_key: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LockReq<'a> {
    #[serde(borrow)]
    pub account_id: Cow<'a, str>,
    #[serde(borrow)]
    pub handle: Cow<'a, str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LockAccountReq<'a> {
    #[serde(borrow)]
    pub account_id: Cow<'a, str>,
}

/// The private JWK inside a decrypted backup. Fields borrow from the
/// zeroizing plaintext buffer; base64url never needs JSON escapes, so an
/// escaped (owned) value is rejected rather than copied.
#[derive(Deserialize)]
pub(crate) struct PrivateJwk<'a> {
    pub kty: &'a str,
    pub crv: &'a str,
    pub x: &'a str,
    pub d: &'a str,
}

/// A secret string borrowed from the input. If JSON escapes forced an owned
/// copy, that copy is zeroized on drop. No `Debug`.
pub(crate) struct SecretStr<'a>(Cow<'a, str>);

impl SecretStr<'_> {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretStr<'_> {
    fn drop(&mut self) {
        if let Cow::Owned(s) = &mut self.0 {
            s.zeroize();
        }
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for SecretStr<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = SecretStr<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("string")
            }
            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(SecretStr(Cow::Borrowed(v)))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(SecretStr(Cow::Owned(v.to_owned())))
            }
        }
        deserializer.deserialize_str(V)
    }
}
