//! Strict text codecs and identifier rules. Every check runs before any
//! decoding allocates more than the stated bound.

use crate::ops::Code;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

pub(crate) const MAX_ID_BYTES: usize = 128;
pub(crate) const MIN_OPERATION_ID: usize = 8;
pub(crate) const MAX_OPERATION_ID: usize = 64;
pub(crate) const TOKEN_BYTES: usize = 16;

/// Lowercase hex only, decoded length at most `max` bytes.
pub(crate) fn hex(s: &str, max: usize) -> Result<Vec<u8>, Code> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 || b.len() / 2 > max {
        return Err(Code::InvalidInput);
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Code::InvalidInput),
    };
    b.chunks_exact(2)
        .map(|p| Ok((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}

/// Non-empty lowercase hex, decoded length in `1..=max`.
pub(crate) fn hex_nonempty(s: &str, max: usize) -> Result<Vec<u8>, Code> {
    let v = hex(s, max)?;
    if v.is_empty() {
        return Err(Code::InvalidInput);
    }
    Ok(v)
}

pub(crate) fn to_hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// Exactly `N` bytes of lowercase hex.
pub(crate) fn fixed_hex<const N: usize>(s: &str) -> Result<[u8; N], Code> {
    if s.len() != N * 2 {
        return Err(Code::InvalidInput);
    }
    hex(s, N)?.try_into().map_err(|_| Code::InvalidInput)
}

/// Account and device IDs: 1..=128 bytes of `[A-Za-z0-9._:-]`. No `/`, so
/// the derived MLS identity `kachd/v1/<account>/<device>` is unambiguous.
pub(crate) fn scope_id(s: &str) -> Result<&str, Code> {
    let ok = !s.is_empty()
        && s.len() <= MAX_ID_BYTES
        && s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    if ok {
        Ok(s)
    } else {
        Err(Code::InvalidInput)
    }
}

/// Operation IDs: 8..=64 bytes of `[a-z0-9-]` (a lowercase UUID fits).
pub(crate) fn operation_id(s: &str) -> Result<&str, Code> {
    let ok = (MIN_OPERATION_ID..=MAX_OPERATION_ID).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(s)
    } else {
        Err(Code::InvalidInput)
    }
}

/// Unpadded base64url, decoded length at most `max`.
pub(crate) fn b64(s: &str, max: usize) -> Result<Vec<u8>, Code> {
    if s.len() > max.div_ceil(3) * 4 {
        return Err(Code::InvalidInput);
    }
    let v = URL_SAFE_NO_PAD.decode(s).map_err(|_| Code::InvalidInput)?;
    if v.len() > max {
        return Err(Code::InvalidInput);
    }
    Ok(v)
}

pub(crate) fn to_b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

/// Decodes a 32-byte base64url key straight into `out` (no other copy).
pub(crate) fn b64_key(s: &str, out: &mut [u8; 32]) -> Result<(), Code> {
    if s.len() != 43 {
        return Err(Code::InvalidInput);
    }
    let mut buf = zeroize::Zeroizing::new([0u8; 48]);
    let n = URL_SAFE_NO_PAD
        .decode_slice(s, &mut buf[..])
        .map_err(|_| Code::InvalidInput)?;
    if n != 32 {
        return Err(Code::InvalidInput);
    }
    out.copy_from_slice(&buf[..32]);
    Ok(())
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], Code> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|_| Code::Internal)?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_is_strict() {
        assert_eq!(hex("00ff", 2), Ok(vec![0, 255]));
        assert!(hex("00FF", 2).is_err());
        assert!(hex("0", 2).is_err());
        assert!(hex("000000", 2).is_err());
        assert!(hex_nonempty("", 2).is_err());
        assert!(fixed_hex::<2>("00ff00").is_err());
    }

    #[test]
    fn ids() {
        assert!(scope_id("user_1:dev-A.b").is_ok());
        assert!(scope_id("a/b").is_err());
        assert!(scope_id("").is_err());
        assert!(scope_id(&"a".repeat(129)).is_err());
        assert!(operation_id("0f8fad5b-d9cb-469f-a165-70867728950e").is_ok());
        assert!(operation_id("short").is_err());
        assert!(operation_id("UPPERCASE-ID").is_err());
        assert!(operation_id(&"a".repeat(65)).is_err());
    }

    #[test]
    fn base64_strict() {
        let mut k = [0u8; 32];
        assert!(b64_key(&to_b64(&[7u8; 32]), &mut k).is_ok());
        assert_eq!(k, [7u8; 32]);
        assert!(b64_key(&to_b64(&[7u8; 31]), &mut k).is_err());
        assert!(b64("AAAA====", 8).is_err());
        assert!(b64(&to_b64(&[1u8; 9]), 8).is_err());
    }
}
