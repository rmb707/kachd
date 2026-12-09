//! Response encoding into an exactly-sized owned buffer.
//!
//! The JSON is measured first and then written once into a buffer of exactly
//! that size, so plaintext is never left behind in a reallocated or
//! over-allocated scratch buffer.

use crate::ops::Code;
use serde::Serialize;
use std::io::{self, Write};

const INTERNAL_ERROR: &[u8] = br#"{"ok":false,"error":{"code":"internal_error"}}"#;

#[derive(Serialize)]
struct Ok<T> {
    ok: bool,
    data: T,
}

#[derive(Serialize)]
struct Err {
    ok: bool,
    error: ErrBody,
}

#[derive(Serialize)]
struct ErrBody {
    code: &'static str,
}

struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn measure<T: Serialize>(value: &T) -> Result<usize, Code> {
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, value).map_err(|_| Code::Internal)?;
    Ok(counter.0)
}

fn encode<T: Serialize>(value: &T) -> Box<[u8]> {
    let Ok(n) = measure(value) else {
        return internal_error();
    };
    let mut out = vec![0u8; n].into_boxed_slice();
    let mut cursor: &mut [u8] = &mut out;
    if serde_json::to_writer(&mut cursor, value).is_err() || !cursor.is_empty() {
        zeroize::Zeroize::zeroize(&mut out);
        return internal_error();
    }
    out
}

pub(crate) fn ok<T: Serialize>(data: T) -> Box<[u8]> {
    encode(&Ok { ok: true, data })
}

pub(crate) fn error(code: Code) -> Box<[u8]> {
    encode(&Err {
        ok: false,
        error: ErrBody {
            code: code.as_str(),
        },
    })
}

pub(crate) fn internal_error() -> Box<[u8]> {
    INTERNAL_ERROR.into()
}
