//! G0 confirmation-gate spike for Kachd Secure (design §16.3).
//!
//! OpenMLS 0.9 + openmls_rust_crypto, ciphersuite 0x0001, wrapped in a
//! byte-oriented engine whose every mutating call runs inside
//! [`store::run`] (snapshot / diff / restore of `MemoryStorage.values`).
//! This is the seed of `packages/secure-core` (M1).

pub mod engine;
pub mod roster;
pub mod store;
#[cfg(all(target_arch = "wasm32", feature = "wasm-api"))]
pub mod wasm;

pub use engine::{CommitFacts, CommitOut, Engine, Processed, WirePolicy};
pub use store::Diff;

/// Byte-oriented error: a stable reason code, plus a debug detail only when
/// built with `verbose-errors` (keeps Debug impls out of the release WASM).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreError {
    pub code: &'static str,
    pub detail: String,
}

impl CoreError {
    pub fn code(code: &'static str) -> Self {
        CoreError {
            code,
            detail: String::new(),
        }
    }

    #[cfg(feature = "verbose-errors")]
    pub fn with<E: core::fmt::Debug>(code: &'static str, e: E) -> Self {
        CoreError {
            code,
            detail: format!("{e:?}"),
        }
    }

    #[cfg(not(feature = "verbose-errors"))]
    pub fn with<E>(code: &'static str, _e: E) -> Self {
        CoreError::code(code)
    }
}

impl core::fmt::Display for CoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.detail.is_empty() {
            f.write_str(self.code)
        } else {
            write!(f, "{}: {}", self.code, self.detail)
        }
    }
}

/// `map_err(err("E_CODE"))`
pub(crate) fn err<E: core::fmt::Debug>(code: &'static str) -> impl Fn(E) -> CoreError {
    move |e| CoreError::with(code, e)
}

pub mod hex {
    use crate::CoreError;

    pub fn encode(b: &[u8]) -> String {
        const H: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(b.len() * 2);
        for x in b {
            s.push(H[(x >> 4) as usize] as char);
            s.push(H[(x & 15) as usize] as char);
        }
        s
    }

    pub fn decode(s: &str) -> Result<Vec<u8>, CoreError> {
        fn nib(c: u8) -> Result<u8, CoreError> {
            match c {
                b'0'..=b'9' => Ok(c - b'0'),
                b'a'..=b'f' => Ok(c - b'a' + 10),
                b'A'..=b'F' => Ok(c - b'A' + 10),
                _ => Err(CoreError::code("E_HEX")),
            }
        }
        let b = s.as_bytes();
        if !b.len().is_multiple_of(2) {
            return Err(CoreError::code("E_HEX"));
        }
        b.chunks(2)
            .map(|p| Ok(nib(p[0])? << 4 | nib(p[1])?))
            .collect()
    }
}
