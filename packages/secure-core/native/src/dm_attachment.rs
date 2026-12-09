//! Stage 7: the app's file encryption for DM attachments. Stateless; no MLS
//! state is read or written. The browser does the same with WebCrypto
//! (`apps/secure/src/engine/dm.js`), so this module is not built for wasm32
//! and the WASM does not grow. Both follow one specification:
//!
//! * a fresh random 32-byte key and 12-byte nonce per file;
//! * the file is padded with zero bytes to its Padme length
//!   ([`envelope::padme`]);
//! * AES-256-GCM over the padded file, AAD [`AAD`];
//! * `ch` = SHA-256 of the ciphertext, `ph` = SHA-256 of the file.
//!
//! The key, both digests, the size, the type and the name travel only inside
//! the MLS message (`Text.att`). The server stores the ciphertext only.
use crate::{codec, dm_message_envelope as envelope, ops::Code};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use serde::{de::IgnoredAny, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub const AAD: &[u8] = b"kachd/dm-attachment/v1";
const TAG: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SealReq {
    #[allow(dead_code)]
    op: IgnoredAny,
    plaintext: String,
}
impl Drop for SealReq {
    fn drop(&mut self) {
        self.plaintext.zeroize();
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OpenReq {
    #[allow(dead_code)]
    op: IgnoredAny,
    k: String,
    n: String,
    ch: String,
    ph: String,
    size: u64,
    ciphertext: String,
}
impl Drop for OpenReq {
    fn drop(&mut self) {
        self.k.zeroize();
    }
}
#[derive(Serialize)]
pub(crate) struct Sealed {
    k: String,
    n: String,
    ch: String,
    ph: String,
    size: u64,
    ciphertext: String,
}
impl Drop for Sealed {
    fn drop(&mut self) {
        self.k.zeroize();
    }
}
#[derive(Serialize)]
pub(crate) struct Opened {
    plaintext: String,
}
impl Drop for Opened {
    fn drop(&mut self) {
        self.plaintext.zeroize();
    }
}

/// Ciphertext length for a file of `size` bytes.
pub fn ciphertext_len(size: u64) -> u64 {
    envelope::padme(size) + TAG as u64
}
fn fixed<const N: usize>(s: &str) -> Result<Zeroizing<[u8; N]>, Code> {
    let v = Zeroizing::new(codec::b64(s, N)?);
    if v.len() != N || codec::to_b64(&v) != s {
        return Err(Code::InvalidInput);
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(&v);
    Ok(out)
}
/// Encrypts with the given key and nonce (fixed vectors in tests only).
pub fn seal_with(key: &[u8; 32], nonce: &[u8; 12], file: &[u8]) -> Option<(Vec<u8>, [u8; 32], [u8; 32])> {
    let size = file.len() as u64;
    if size == 0 || size > envelope::MAX_ATTACHMENT_BYTES {
        return None;
    }
    let mut buf = vec![0u8; envelope::padme(size) as usize + TAG];
    buf[..file.len()].copy_from_slice(file);
    let body = buf.len() - TAG;
    let tag = Aes256Gcm::new(key.into())
        .encrypt_in_place_detached(Nonce::from_slice(nonce), AAD, &mut buf[..body])
        .ok()?;
    buf[body..].copy_from_slice(&tag);
    let ch: [u8; 32] = Sha256::digest(&buf).into();
    let ph: [u8; 32] = Sha256::digest(file).into();
    Some((buf, ch, ph))
}
/// Checks the ciphertext digest first, then decrypts, then checks the zero
/// padding and the file digest. Every failure is the same (`None`; the op
/// returns `command_failed`); hosts check `ch` themselves first to tell a
/// substituted blob apart.
pub fn open_with(key: &[u8; 32], nonce: &[u8; 12], ch: &[u8; 32], ph: &[u8; 32], size: u64, ciphertext: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if size == 0 || size > envelope::MAX_ATTACHMENT_BYTES || ciphertext.len() as u64 != ciphertext_len(size) {
        return None;
    }
    let actual: [u8; 32] = Sha256::digest(ciphertext).into();
    if !bool::from(subtle::ConstantTimeEq::ct_eq(&actual[..], &ch[..])) {
        return None;
    }
    let body = ciphertext.len() - TAG;
    let mut buf = Zeroizing::new(ciphertext[..body].to_vec());
    Aes256Gcm::new(key.into())
        .decrypt_in_place_detached(Nonce::from_slice(nonce), AAD, &mut buf, Tag::from_slice(&ciphertext[body..]))
        .ok()?;
    if buf[size as usize..].iter().any(|b| *b != 0) {
        return None;
    }
    buf.truncate(size as usize);
    let digest: [u8; 32] = Sha256::digest(&buf[..]).into();
    if !bool::from(subtle::ConstantTimeEq::ct_eq(&digest[..], &ph[..])) {
        return None;
    }
    Some(buf)
}
pub(crate) fn seal(req: SealReq) -> Result<Sealed, Code> {
    let file = Zeroizing::new(codec::b64(&req.plaintext, envelope::MAX_ATTACHMENT_BYTES as usize)?);
    if codec::to_b64(&file) != req.plaintext {
        return Err(Code::InvalidInput);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 12];
    getrandom::getrandom(key.as_mut()).map_err(|_| Code::Internal)?;
    getrandom::getrandom(&mut nonce).map_err(|_| Code::Internal)?;
    let (ciphertext, ch, ph) = seal_with(&key, &nonce, &file).ok_or(Code::InvalidInput)?;
    Ok(Sealed {
        k: codec::to_b64(key.as_ref()),
        n: codec::to_b64(&nonce),
        ch: codec::to_b64(&ch),
        ph: codec::to_b64(&ph),
        size: file.len() as u64,
        ciphertext: codec::to_b64(&ciphertext),
    })
}
pub(crate) fn open(req: OpenReq) -> Result<Opened, Code> {
    let key = fixed::<32>(&req.k)?;
    let nonce = fixed::<12>(&req.n)?;
    let ch = fixed::<32>(&req.ch)?;
    let ph = fixed::<32>(&req.ph)?;
    let ciphertext = codec::b64(&req.ciphertext, ciphertext_len(envelope::MAX_ATTACHMENT_BYTES) as usize)?;
    let file = open_with(&key, &nonce, &ch, &ph, req.size, &ciphertext).ok_or(Code::CommandFailed)?;
    Ok(Opened { plaintext: codec::to_b64(&file) })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn padme_matches_the_published_definition_and_is_idempotent() {
        for (l, p) in [(0, 0), (1, 1), (2, 2), (3, 3), (9, 10), (100, 104), (1000, 1024), (65537, 67584), (10485760, 10485760)] {
            assert_eq!(envelope::padme(l), p, "padme({l})");
        }
        for l in [1u64, 7, 255, 4097, 123457, 9_999_999] {
            let p = envelope::padme(l);
            assert!(p >= l && (p - l) * 100 <= l * 12 + 100);
            assert_eq!(envelope::padme(p), p);
        }
    }
    #[test]
    fn seal_open_roundtrip_and_every_tamper_fails() {
        let file = b"kachd attachment".repeat(9);
        let (ct, ch, ph) = seal_with(&[1; 32], &[2; 12], &file).unwrap();
        assert_eq!(ct.len() as u64, ciphertext_len(file.len() as u64));
        assert_eq!(&open_with(&[1; 32], &[2; 12], &ch, &ph, file.len() as u64, &ct).unwrap()[..], &file[..]);
        let mut bad = ct.clone();
        bad[3] ^= 1;
        assert!(open_with(&[1; 32], &[2; 12], &ch, &ph, file.len() as u64, &bad).is_none());
        assert!(open_with(&[3; 32], &[2; 12], &ch, &ph, file.len() as u64, &ct).is_none());
        assert!(open_with(&[1; 32], &[2; 12], &ch, &[0; 32], file.len() as u64, &ct).is_none());
        assert!(open_with(&[1; 32], &[2; 12], &ch, &ph, file.len() as u64 - 1, &ct).is_none());
        // A digest that matches substituted bytes still needs the key.
        let ch2: [u8; 32] = Sha256::digest(&bad).into();
        assert!(open_with(&[1; 32], &[2; 12], &ch2, &ph, file.len() as u64, &bad).is_none());
        assert!(seal_with(&[1; 32], &[2; 12], &[]).is_none());
    }
}
