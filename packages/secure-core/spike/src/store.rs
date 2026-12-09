//! Atomic storage (design §5.3): snapshot `MemoryStorage.values` before an
//! operation, diff after it, restore on error.
//!
//! The diff is what the host writes in ONE IndexedDB transaction. Nothing may
//! be sent, acked or merged until that transaction completes.

use std::collections::HashMap;

use openmls_memory_storage::MemoryStorage;

use crate::CoreError;

pub type Rows = HashMap<Vec<u8>, Vec<u8>>;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Diff {
    pub puts: Vec<(Vec<u8>, Vec<u8>)>,
    pub deletes: Vec<Vec<u8>>,
}

impl Diff {
    pub fn between(before: &Rows, after: &Rows) -> Diff {
        let mut d = Diff::default();
        for (k, v) in after {
            if before.get(k) != Some(v) {
                d.puts.push((k.clone(), v.clone()));
            }
        }
        for k in before.keys() {
            if !after.contains_key(k) {
                d.deletes.push(k.clone());
            }
        }
        d.puts.sort();
        d.deletes.sort();
        d
    }

    pub fn is_empty(&self) -> bool {
        self.puts.is_empty() && self.deletes.is_empty()
    }

    pub fn merge(&mut self, later: Diff) {
        for (k, v) in later.puts {
            self.deletes.retain(|d| d != &k);
            self.puts.retain(|(pk, _)| pk != &k);
            self.puts.push((k, v));
        }
        for k in later.deletes {
            self.puts.retain(|(pk, _)| pk != &k);
            if !self.deletes.contains(&k) {
                self.deletes.push(k);
            }
        }
    }

    pub fn apply(&self, rows: &mut Rows) {
        for (k, v) in &self.puts {
            rows.insert(k.clone(), v.clone());
        }
        for k in &self.deletes {
            rows.remove(k);
        }
    }

    /// `u32 n ‖ n × (u32 klen ‖ k ‖ u32 vlen ‖ v)`; `vlen = 0xFFFF_FFFF` marks a delete.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((self.puts.len() + self.deletes.len()) as u32).to_be_bytes());
        for (k, v) in &self.puts {
            out.extend_from_slice(&(k.len() as u32).to_be_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(&(v.len() as u32).to_be_bytes());
            out.extend_from_slice(v);
        }
        for k in &self.deletes {
            out.extend_from_slice(&(k.len() as u32).to_be_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(&u32::MAX.to_be_bytes());
        }
        out
    }

    pub fn decode(mut b: &[u8]) -> Result<Diff, CoreError> {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8], CoreError> {
            if b.len() < n {
                return Err(CoreError::code("E_ROWS_TRUNCATED"));
            }
            let (h, t) = b.split_at(n);
            *b = t;
            Ok(h)
        }
        fn u32_(b: &mut &[u8]) -> Result<u32, CoreError> {
            Ok(u32::from_be_bytes(take(b, 4)?.try_into().expect("4")))
        }
        let mut d = Diff::default();
        let n = u32_(&mut b)?;
        for _ in 0..n {
            let kl = u32_(&mut b)? as usize;
            let k = take(&mut b, kl)?.to_vec();
            let vl = u32_(&mut b)?;
            if vl == u32::MAX {
                d.deletes.push(k);
            } else {
                d.puts.push((k, take(&mut b, vl as usize)?.to_vec()));
            }
        }
        if !b.is_empty() {
            return Err(CoreError::code("E_ROWS_TRAILING"));
        }
        Ok(d)
    }
}

/// Run `op` against `storage` atomically: on `Ok` return the diff; on `Err`
/// restore the snapshot so memory matches what was last persisted.
pub fn run<T>(
    storage: &MemoryStorage,
    op: impl FnOnce() -> Result<T, CoreError>,
) -> Result<(T, Diff), CoreError> {
    let before = storage.values.read().expect("lock").clone();
    match op() {
        Ok(v) => {
            let after = storage.values.read().expect("lock");
            Ok((v, Diff::between(&before, &after)))
        }
        Err(e) => {
            *storage.values.write().expect("lock") = before;
            Err(e)
        }
    }
}

/// Like [`run`], but keeps (and reports) the writes even when `op` fails.
/// Used for inbound processing: OpenMLS deliberately persists the advanced
/// secret tree for a message that decrypts but then fails validation (forward
/// secrecy); rolling that back would resurrect a deleted key.
pub fn run_keep<T>(
    storage: &MemoryStorage,
    op: impl FnOnce() -> Result<T, CoreError>,
) -> (Result<T, CoreError>, Diff) {
    let before = storage.values.read().expect("lock").clone();
    let r = op();
    let after = storage.values.read().expect("lock");
    (r, Diff::between(&before, &after))
}

pub fn dump(storage: &MemoryStorage) -> Diff {
    let values = storage.values.read().expect("lock");
    let mut puts: Vec<_> = values.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    puts.sort();
    Diff { puts, deletes: vec![] }
}

pub fn load(storage: &MemoryStorage, rows: &Diff) {
    let mut values = storage.values.write().expect("lock");
    rows.apply(&mut values);
}
