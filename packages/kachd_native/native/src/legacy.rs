//! The legacy `webcrypto-x25519-aesgcm-v1` format, as produced by
//! `apps/web/src/lib/e2e-crypto.ts`. Decryption only.
//!
//! * Backup: PBKDF2-HMAC-SHA256 (100 000 rounds, 16-byte salt) -> AES-256-GCM
//!   key; decrypts `JSON.stringify(privateJwk)`.
//! * DM key: the raw 32-byte X25519 output used directly as the AES-256-GCM
//!   key (no KDF). Kept exactly as-is for compatibility.
//! * Group key: Base64(iv[12] || AES-GCM(dmKey, messageKey[32]) || tag[16]).
//! * Ciphertext: AES-256-GCM, 12-byte nonce, 16-byte tag appended, no AAD.
//!
//! Base64 is standard padded for ciphertext/nonce/salt and base64url without
//! padding for JWK members, both strictly canonical.

use crate::ops::Code;
use crate::request::{Backup, PrivateJwk, PublicJwk};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::engine::GeneralPurpose;
use base64::Engine;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub(crate) const PBKDF2_ROUNDS: u32 = 100_000;
pub(crate) const SALT_BYTES: usize = 16;
pub(crate) const NONCE_BYTES: usize = 12;
pub(crate) const KEY_BYTES: usize = 32;
pub(crate) const TAG_BYTES: usize = 16;
pub(crate) const MAX_BACKUP_BYTES: usize = 4 * 1024;
pub(crate) const MAX_CIPHERTEXT_BYTES: usize = 64 * 1024;
pub(crate) const MAX_PHRASE_BYTES: usize = 512;
const WRAPPED_KEY_BYTES: usize = NONCE_BYTES + KEY_BYTES + TAG_BYTES;

/// Decodes canonical base64 of exactly `N` bytes.
fn decode_exact<const N: usize>(
    engine: &GeneralPurpose,
    padded: bool,
    s: &str,
) -> Result<Zeroizing<[u8; N]>, Code> {
    if base64::encoded_len(N, padded) != Some(s.len()) {
        return Err(Code::InvalidInput);
    }
    let mut buf = Zeroizing::new(vec![0u8; s.len() / 4 * 3 + 3]);
    let n = engine.decode_slice(s, &mut buf[..]).map_err(|_| Code::InvalidInput)?;
    if n != N {
        return Err(Code::InvalidInput);
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(&buf[..N]);
    Ok(out)
}

/// Decodes canonical padded base64 of `min..=max` bytes. The result becomes a
/// plaintext buffer after in-place decryption, so it is zeroizing.
fn decode_bounded(s: &str, min: usize, max: usize) -> Result<Zeroizing<Vec<u8>>, Code> {
    match base64::encoded_len(max, true) {
        Some(limit) if s.len() <= limit => {}
        _ => return Err(Code::InvalidInput),
    }
    let v = Zeroizing::new(STANDARD.decode(s).map_err(|_| Code::InvalidInput)?);
    if v.len() < min || v.len() > max {
        return Err(Code::InvalidInput);
    }
    Ok(v)
}

fn jwk_x(s: &str) -> Result<[u8; KEY_BYTES], Code> {
    decode_exact::<KEY_BYTES>(&URL_SAFE_NO_PAD, false, s).map(|x| *x)
}

/// Validates a public X25519 JWK and returns its point.
pub(crate) fn public_jwk(jwk: &PublicJwk<'_>) -> Result<[u8; KEY_BYTES], Code> {
    if jwk.kty != "OKP" || jwk.crv != "X25519" || jwk.d.is_some() {
        return Err(Code::InvalidInput);
    }
    jwk_x(&jwk.x)
}

pub(crate) struct ParsedBackup {
    ciphertext: Zeroizing<Vec<u8>>,
    salt: Zeroizing<[u8; SALT_BYTES]>,
    nonce: Zeroizing<[u8; NONCE_BYTES]>,
    server_x: [u8; KEY_BYTES],
}

/// Shape-checks a backup before any expensive work.
pub(crate) fn parse_backup(b: &Backup<'_>) -> Result<ParsedBackup, Code> {
    Ok(ParsedBackup {
        ciphertext: decode_bounded(&b.encrypted_private_key, TAG_BYTES, MAX_BACKUP_BYTES)?,
        salt: decode_exact::<SALT_BYTES>(&STANDARD, true, &b.salt)?,
        nonce: decode_exact::<NONCE_BYTES>(&STANDARD, true, &b.nonce)?,
        server_x: public_jwk(&b.public_key)?,
    })
}

/// Match the legacy client's trim().toLowerCase() for its ASCII recovery words.
/// Internal whitespace is key material and must never be collapsed. No wordlist
/// check: the GCM tag decides correctness.
pub(crate) fn normalize_phrase(phrase: &str) -> Result<Zeroizing<String>, Code> {
    if phrase.len() > MAX_PHRASE_BYTES {
        return Err(Code::InvalidInput);
    }
    // Lowercasing grows a char by at most 3/2; reserve so the buffer never
    // reallocates and leaves an unzeroized copy behind.
    let mut out = Zeroizing::new(String::with_capacity(phrase.len() * 2));
    // ECMAScript WhiteSpace + LineTerminator (including BOM, excluding NEL).
    let trimmed = phrase.trim_matches(|c| matches!(c,
        '\u{0009}'..='\u{000D}' | '\u{0020}' | '\u{00A0}' | '\u{1680}' |
        '\u{2000}'..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' |
        '\u{205F}' | '\u{3000}' | '\u{FEFF}'));
    for c in trimmed.chars().flat_map(char::to_lowercase) {
        out.push(c);
    }
    if out.is_empty() {
        return Err(Code::InvalidInput);
    }
    Ok(out)
}

fn open_in_place(
    cipher: &Aes256Gcm,
    nonce: &[u8; NONCE_BYTES],
    buf: &mut Zeroizing<Vec<u8>>,
    failure: Code,
) -> Result<(), Code> {
    cipher
        .decrypt_in_place(Nonce::from_slice(nonce), b"", &mut **buf)
        .map_err(|_| failure)
}

/// Decrypts the backup and returns the private key and its public point,
/// after checking that derived x == private JWK x == server x.
pub(crate) fn restore(
    phrase: &str,
    backup: ParsedBackup,
) -> Result<(StaticSecret, [u8; KEY_BYTES]), Code> {
    let ParsedBackup { mut ciphertext, salt, nonce, server_x } = backup;
    let mut kek = Zeroizing::new([0u8; KEY_BYTES]);
    pbkdf2::pbkdf2_hmac::<Sha256>(phrase.as_bytes(), &salt[..], PBKDF2_ROUNDS, &mut kek[..]);
    let cipher = Aes256Gcm::new_from_slice(&kek[..]).map_err(|_| Code::Internal)?;
    open_in_place(&cipher, &nonce, &mut ciphertext, Code::UnlockFailed)?;
    let plaintext = ciphertext;

    let jwk: PrivateJwk<'_> = serde_json::from_slice(&plaintext).map_err(|_| Code::UnlockFailed)?;
    if jwk.kty != "OKP" || jwk.crv != "X25519" {
        return Err(Code::UnlockFailed);
    }
    let jwk_x = jwk_x(jwk.x).map_err(|_| Code::UnlockFailed)?;
    let d = decode_exact::<KEY_BYTES>(&URL_SAFE_NO_PAD, false, jwk.d).map_err(|_| Code::UnlockFailed)?;
    let secret = StaticSecret::from(*d);
    let derived = PublicKey::from(&secret).to_bytes();
    if derived != jwk_x || derived != server_x {
        return Err(Code::UnlockFailed);
    }
    Ok((secret, derived))
}

/// The legacy DM key: raw X25519 output as an AES-256-GCM key.
/// Rejects non-contributory (all-zero) results from low-order peer points.
pub(crate) fn dm_cipher(secret: &StaticSecret, peer: [u8; KEY_BYTES]) -> Result<Aes256Gcm, Code> {
    let shared = secret.diffie_hellman(&PublicKey::from(peer));
    if !shared.was_contributory() {
        return Err(Code::DecryptFailed);
    }
    Aes256Gcm::new_from_slice(shared.as_bytes()).map_err(|_| Code::Internal)
}

pub(crate) struct Sealed {
    ciphertext: Zeroizing<Vec<u8>>,
    nonce: Zeroizing<[u8; NONCE_BYTES]>,
}

pub(crate) fn parse_sealed(ciphertext: &str, nonce: &str) -> Result<Sealed, Code> {
    Ok(Sealed {
        ciphertext: decode_bounded(ciphertext, TAG_BYTES, MAX_CIPHERTEXT_BYTES)?,
        nonce: decode_exact::<NONCE_BYTES>(&STANDARD, true, nonce)?,
    })
}

pub(crate) struct WrappedKey(Zeroizing<[u8; WRAPPED_KEY_BYTES]>);

pub(crate) fn parse_wrapped_key(s: &str) -> Result<WrappedKey, Code> {
    decode_exact::<WRAPPED_KEY_BYTES>(&STANDARD, true, s).map(WrappedKey)
}

/// Unwraps a group message key with the DM key and returns its cipher.
pub(crate) fn group_cipher(dm: &Aes256Gcm, wrapped: WrappedKey) -> Result<Aes256Gcm, Code> {
    let mut nonce = [0u8; NONCE_BYTES];
    nonce.copy_from_slice(&wrapped.0[..NONCE_BYTES]);
    let mut buf = Zeroizing::new(Vec::with_capacity(KEY_BYTES + TAG_BYTES));
    buf.extend_from_slice(&wrapped.0[NONCE_BYTES..]);
    open_in_place(dm, &nonce, &mut buf, Code::DecryptFailed)?;
    if buf.len() != KEY_BYTES {
        return Err(Code::DecryptFailed);
    }
    Aes256Gcm::new_from_slice(&buf[..]).map_err(|_| Code::Internal)
}

/// Decrypts a message and returns strict UTF-8 plaintext.
pub(crate) fn open_message(cipher: &Aes256Gcm, sealed: Sealed) -> Result<Zeroizing<String>, Code> {
    let Sealed { mut ciphertext, nonce } = sealed;
    open_in_place(cipher, &nonce, &mut ciphertext, Code::DecryptFailed)?;
    if std::str::from_utf8(&ciphertext).is_err() {
        return Err(Code::DecryptFailed);
    }
    let bytes = std::mem::take(&mut *ciphertext);
    match String::from_utf8(bytes) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            zeroize::Zeroize::zeroize(&mut e.into_bytes());
            Err(Code::DecryptFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_phrase() {
        let p = normalize_phrase("  Abandon\tABOUT \n zoo ").unwrap();
        assert_eq!(p.as_str(), "abandon\tabout \n zoo");
        assert_eq!(normalize_phrase("\u{FEFF} Abandon ABOUT \u{FEFF}").unwrap().as_str(), "abandon about");
        assert_eq!(normalize_phrase(" \t\n").err(), Some(Code::InvalidInput));
        assert_eq!(normalize_phrase(&"a".repeat(513)).err(), Some(Code::InvalidInput));
        assert!(normalize_phrase(&"a".repeat(512)).is_ok());
    }

    #[test]
    fn base64_is_strict() {
        // Canonical 12 bytes.
        assert!(decode_exact::<12>(&STANDARD, true, "AAAAAAAAAAAAAAAA").is_ok());
        // Wrong length, url alphabet in standard, whitespace, missing padding.
        assert!(decode_exact::<12>(&STANDARD, true, "AAAAAAAAAAAAAAA").is_err());
        assert!(decode_exact::<12>(&STANDARD, true, "AAAAAAAAAAAAAA_-").is_err());
        assert!(decode_exact::<12>(&STANDARD, true, "AAAAAAAA AAAAAAA").is_err());
        assert!(decode_exact::<16>(&STANDARD, true, "AAAAAAAAAAAAAAAAAAAAAA").is_err());
        // Non-canonical trailing bits.
        assert!(decode_exact::<16>(&STANDARD, true, "AAAAAAAAAAAAAAAAAAAAAB==").is_err());
        assert!(decode_exact::<32>(&URL_SAFE_NO_PAD, false, &"A".repeat(43)).is_ok());
        assert!(decode_exact::<32>(&URL_SAFE_NO_PAD, false, &format!("{}=", "A".repeat(43))).is_err());
        assert!(decode_exact::<32>(&URL_SAFE_NO_PAD, false, &format!("{}B", "A".repeat(42))).is_err());
        assert!(decode_bounded("", 1, 10).is_err());
        assert!(decode_bounded("AAAA", 4, 10).is_err());
    }
}
