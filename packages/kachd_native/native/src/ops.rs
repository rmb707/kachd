//! Request dispatch. Every failure maps to one generic [`Code`].

use crate::legacy;
use crate::registry::{self, HANDLE_BYTES};
use crate::request::{DecryptReq, Envelope, LockAccountReq, LockReq, RestoreReq};
use crate::response;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const ABI_VERSION: u32 = 1;
pub const FORMAT: &str = "webcrypto-x25519-aesgcm-v1";
const MAX_ACCOUNT_ID_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Code {
    InvalidInput,
    UnlockFailed,
    Locked,
    DecryptFailed,
    Internal,
}

impl Code {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Code::InvalidInput => "invalid_input",
            Code::UnlockFailed => "unlock_failed",
            Code::Locked => "locked",
            Code::DecryptFailed => "decrypt_failed",
            Code::Internal => "internal_error",
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VersionData {
    abi_version: u32,
    format: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RestoreData<'a> {
    handle: &'a str,
    public_key_x: &'a str,
}

#[derive(Serialize)]
struct PlaintextData<'a> {
    plaintext: &'a str,
}

#[derive(Serialize)]
struct LockedData {
    locked: bool,
}

pub(crate) fn handle(input: &[u8]) -> Box<[u8]> {
    match dispatch(input) {
        Ok(out) => out,
        Err(code) => response::error(code),
    }
}

fn parse<'a, T: Deserialize<'a>>(input: &'a [u8]) -> Result<T, Code> {
    serde_json::from_slice(input).map_err(|_| Code::InvalidInput)
}

fn dispatch(input: &[u8]) -> Result<Box<[u8]>, Code> {
    let envelope: Envelope<'_> = parse(input)?;
    match &*envelope.op {
        "version" => Ok(response::ok(VersionData {
            abi_version: ABI_VERSION,
            format: FORMAT,
        })),
        "restore" => restore(parse(input)?),
        "decrypt_dm" => decrypt(parse(input)?, false),
        "decrypt_group" => decrypt(parse(input)?, true),
        "lock" => lock(parse(input)?),
        "lock_account" => lock_account(parse(input)?),
        _ => Err(Code::InvalidInput),
    }
}

fn account_id(s: &str) -> Result<&str, Code> {
    let ok = !s.is_empty() && s.len() <= MAX_ACCOUNT_ID_BYTES && s.bytes().all(|b| b.is_ascii_graphic());
    if ok {
        Ok(s)
    } else {
        Err(Code::InvalidInput)
    }
}

/// Exactly 32 lowercase hex characters.
fn parse_handle(s: &str) -> Result<[u8; HANDLE_BYTES], Code> {
    let b = s.as_bytes();
    if b.len() != HANDLE_BYTES * 2 {
        return Err(Code::InvalidInput);
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Code::InvalidInput),
    };
    let mut out = [0u8; HANDLE_BYTES];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (nibble(b[2 * i])? << 4) | nibble(b[2 * i + 1])?;
    }
    Ok(out)
}

fn format_handle(h: &[u8; HANDLE_BYTES]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(HANDLE_BYTES * 2);
    for b in h {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn restore(req: RestoreReq<'_>) -> Result<Box<[u8]>, Code> {
    let account = account_id(&req.account_id)?;
    let phrase = legacy::normalize_phrase(req.phrase.as_str())?;
    let backup = legacy::parse_backup(&req.backup)?;
    // Fail fast before 100k PBKDF2 rounds; `insert` re-checks under the lock.
    registry::has_capacity()?;
    let (secret, public_x) = legacy::restore(&phrase, backup)?;
    let handle = registry::insert(account, secret)?;
    let handle = format_handle(&handle);
    let x = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, public_x);
    Ok(response::ok(RestoreData {
        handle: &handle,
        public_key_x: &x,
    }))
}

fn decrypt(req: DecryptReq<'_>, group: bool) -> Result<Box<[u8]>, Code> {
    let account = account_id(&req.account_id)?;
    let handle = parse_handle(&req.handle)?;
    let peer = legacy::public_jwk(&req.peer_public_key)?;
    let sealed = legacy::parse_sealed(&req.ciphertext, &req.nonce)?;
    let wrapped = match (group, &req.wrapped_key) {
        (false, _) => None,
        (true, Some(w)) => Some(legacy::parse_wrapped_key(w)?),
        (true, None) => return Err(Code::InvalidInput),
    };
    // Only the X25519 step runs under the registry lock.
    let dm = registry::with_secret(account, &handle, |secret| legacy::dm_cipher(secret, peer))?;
    let cipher = match wrapped {
        Some(w) => legacy::group_cipher(&dm, w)?,
        None => dm,
    };
    let plaintext: Zeroizing<String> = legacy::open_message(&cipher, sealed)?;
    Ok(response::ok(PlaintextData {
        plaintext: &plaintext,
    }))
}

fn lock(req: LockReq<'_>) -> Result<Box<[u8]>, Code> {
    let account = account_id(&req.account_id)?;
    let handle = parse_handle(&req.handle)?;
    registry::remove(account, &handle)?;
    Ok(response::ok(LockedData { locked: true }))
}

fn lock_account(req: LockAccountReq<'_>) -> Result<Box<[u8]>, Code> {
    registry::remove_account(account_id(&req.account_id)?)?;
    Ok(response::ok(LockedData { locked: true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_hex_roundtrip_and_strict() {
        let h = [0xabu8; HANDLE_BYTES];
        let s = format_handle(&h);
        assert_eq!(s, "ab".repeat(16));
        assert_eq!(parse_handle(&s), Ok(h));
        assert!(parse_handle(&"AB".repeat(16)).is_err());
        assert!(parse_handle(&"ab".repeat(15)).is_err());
        assert!(parse_handle(&format!("{}g", "a".repeat(31))).is_err());
    }

    #[test]
    fn account_id_bounds() {
        assert!(account_id("user_123-ABC").is_ok());
        assert!(account_id(&"a".repeat(128)).is_ok());
        assert!(account_id(&"a".repeat(129)).is_err());
        assert!(account_id("").is_err());
        assert!(account_id("a b").is_err());
        assert!(account_id("é").is_err());
    }
}
