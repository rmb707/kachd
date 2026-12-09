//! Committed state and the v1 (`KSN1`/`KSR1`) whole-device snapshot reader.
//!
//! Format v1 is read only, once, to migrate old state into record storage
//! (format v2, `records.rs`). Nothing writes v1; the writer below exists for
//! unit tests of the reader.
//!
//! Sealed layout: `header ‖ AES-256-GCM(ciphertext ‖ tag)`, where
//! `header = "KSN1" ‖ u16 version ‖ u64 revision ‖ nonce[12]` (big-endian).
//! AAD = `"kachd-secure-native/snapshot\0" ‖ header ‖ u32 len ‖ account ‖
//! u32 len ‖ device`, so a snapshot only opens under the same key, account,
//! device, version and revision. The plaintext repeats account, device and
//! revision and is checked again after decryption.
//!
//! Plaintext: `str account ‖ str device ‖ u64 revision ‖ u8 identity ‖
//! u32 n ‖ n×(bytes key ‖ bytes value) ‖ u32 m ‖ m×(str opId ‖ digest[32] ‖
//! bytes resultJson)`; `str`/`bytes` are `u32 len ‖ data`. Rows are sorted
//! by key; trailing bytes are rejected.

use crate::ops::Code;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

/// Read-only row lookups used by the fence checks: the committed rows, or
/// the committed rows plus a staged change (`partition::Overlay`).
pub(crate) trait RowView {
    /// Some row key starts with `prefix`.
    fn any_prefix(&self, prefix: &[u8]) -> bool;
    fn contains(&self, key: &[u8]) -> bool;
}

impl RowView for BTreeMap<Vec<u8>, Vec<u8>> {
    fn any_prefix(&self, prefix: &[u8]) -> bool {
        self.range::<[u8], _>((std::ops::Bound::Included(prefix), std::ops::Bound::Unbounded))
            .next()
            .is_some_and(|(k, _)| k.starts_with(prefix))
    }
    fn contains(&self, key: &[u8]) -> bool {
        self.contains_key(key)
    }
}

pub const SNAPSHOT_VERSION: u16 = 1;
/// Largest sealed snapshot accepted by `open` or produced by `prepare`.
pub const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ROWS: usize = 65_536;
/// Baseline result capacity, including all pending artifact types.
pub const MAX_JOURNAL_ENTRIES: usize = 32;
/// One extra persisted control result; older decoders reject count33.
pub const MAX_JOURNAL_TOTAL_ENTRIES: usize = MAX_JOURNAL_ENTRIES + 1;
/// Sum over entries of `opId + 32 + resultJson` bytes.
pub const MAX_JOURNAL_BYTES: usize = 2 * 1024 * 1024;

const MAGIC: &[u8; 4] = b"KSN1";
const HEADER_LEN: usize = 4 + 2 + 8 + 12;
const TAG_LEN: usize = 16;
const AAD_DOMAIN: &[u8] = b"kachd-secure-native/snapshot\0";

pub(crate) struct JournalEntry {
    pub operation_id: String,
    pub digest: [u8; 32],
    /// The JSON result released by `confirm` / `pending`.
    pub result: Zeroizing<Vec<u8>>,
}

impl JournalEntry {
    pub fn cost(&self) -> usize {
        self.operation_id.len() + 32 + self.result.len()
    }
}

/// No `Debug`: holds every MLS private key of the device.
#[derive(Default)]
pub(crate) struct State {
    pub revision: u64,
    pub identity: bool,
    // Encoded as identity tag3. Earlier readers accept only0/1 and refuse
    // before ignoring an escaped signed proposal. Old snapshots stay tag0/1.
    pub ordered_proposal_fence: bool,
    // Tags5/7 fence policy-owned pending groups from older prototype writers.
    // No DM state means legacy tags0/1/3 remain unchanged.
    pub dm_group_fence:bool,
    // Tags13/15 reject older pending-only decoders after a group is admitted.
    pub dm_admission_fence:bool,
    pub dm_closure_fence:bool,
    pub dm_inbound_fence:bool,
    pub dm_text_fence:bool,
    pub dm_receive_fence:bool,
    pub rows: BTreeMap<Vec<u8>, Vec<u8>>,
    pub journal: Vec<JournalEntry>,
}

impl Drop for State {
    fn drop(&mut self) {
        for (mut k, mut v) in std::mem::take(&mut self.rows) {
            k.zeroize();
            v.zeroize();
        }
    }
}

impl State {
    pub fn journal_bytes(&self) -> usize {
        self.journal.iter().map(JournalEntry::cost).sum()
    }

    pub fn journal_fits(&self) -> bool {
        self.journal.len() <= MAX_JOURNAL_TOTAL_ENTRIES
            && (self.journal.len() <= MAX_JOURNAL_ENTRIES
                || self.journal.iter().any(|e| crate::command::is_control_result(&e.result)))
            && self.journal_bytes() <= MAX_JOURNAL_BYTES
    }

    pub fn find(&self, operation_id: &str) -> Option<&JournalEntry> {
        self.journal.iter().find(|e| e.operation_id == operation_id)
    }

    /// Everything but the rows: the next state's revision, fences and
    /// journal. Its rows stay empty; a staged change carries them.
    pub fn duplicate_meta(&self) -> State {
        State {
            revision: self.revision,
            identity: self.identity,
            ordered_proposal_fence: self.ordered_proposal_fence,
            dm_group_fence: self.dm_group_fence,
            dm_admission_fence: self.dm_admission_fence,
            dm_closure_fence: self.dm_closure_fence,
            dm_inbound_fence: self.dm_inbound_fence,
            dm_text_fence: self.dm_text_fence,
            dm_receive_fence: self.dm_receive_fence,
            rows: BTreeMap::new(),
            journal: self
                .journal
                .iter()
                .map(|e| JournalEntry { operation_id: e.operation_id.clone(), digest: e.digest, result: e.result.clone() })
                .collect(),
        }
    }

    /// Sets every fence whose rows exist in `rows` (fences only turn on).
    pub(crate) fn raise_fences(&mut self, rows: &dyn RowView) {
        if crate::dm_receive::has_state(rows){self.dm_receive_fence=true;}
        if crate::dm_text::has_state(rows){self.dm_text_fence=true;}
        if crate::dm_inbound::has_state(rows){self.dm_inbound_fence=true;}
        if crate::dm_group::has_closure(rows){self.dm_closure_fence=true;}
        if crate::dm_group::has_admission(rows){self.dm_admission_fence=true;}
        if crate::dm_group::has_state(rows) {self.dm_group_fence=true;}
        if rows.contains(crate::ordered_proposal::KEY) {self.ordered_proposal_fence=true;}
    }

    /// Deep copy (the next state is built from this, never in place).
    #[cfg(test)]
    pub fn duplicate(&self) -> State {
        State {
            revision: self.revision,
            identity: self.identity,
            ordered_proposal_fence: self.ordered_proposal_fence,
            dm_group_fence:self.dm_group_fence,
            dm_admission_fence:self.dm_admission_fence,
            dm_closure_fence:self.dm_closure_fence,
            dm_inbound_fence:self.dm_inbound_fence,
            dm_text_fence:self.dm_text_fence,
            dm_receive_fence:self.dm_receive_fence,
            rows: self.rows.clone(),
            journal: self
                .journal
                .iter()
                .map(|e| JournalEntry {
                    operation_id: e.operation_id.clone(),
                    digest: e.digest,
                    result: e.result.clone(),
                })
                .collect(),
        }
    }


    /// The identity/fence byte, after checking that every fence matches its
    /// rows (shared by the v1 snapshot and the v2 root record).
    #[cfg(test)]
    pub(crate) fn encode_tag(&self) -> Result<u8, Code> {
        self.encode_tag_in(&self.rows)
    }

    /// [`State::encode_tag`] against `rows` instead of `self.rows`.
    pub(crate) fn encode_tag_in(&self, rows: &dyn RowView) -> Result<u8, Code> {
        let has_proposal=rows.contains(crate::ordered_proposal::KEY);
        if self.ordered_proposal_fence != has_proposal || (has_proposal && !self.identity) {
            return Err(Code::SnapshotRejected);
        }
        if self.dm_group_fence!=crate::dm_group::has_state(rows) || (self.dm_group_fence && !self.identity) {
            return Err(Code::SnapshotRejected);
        }
        if self.dm_admission_fence!=crate::dm_group::has_admission(rows) || (self.dm_admission_fence && !self.dm_group_fence){return Err(Code::SnapshotRejected);}
        if self.dm_closure_fence!=crate::dm_group::has_closure(rows)||(self.dm_closure_fence&&!self.dm_group_fence){return Err(Code::SnapshotRejected);}
        if self.dm_receive_fence!=crate::dm_receive::has_state(rows)||(self.dm_receive_fence&&(!self.dm_group_fence||(!self.dm_admission_fence&&!self.dm_inbound_fence))){return Err(Code::SnapshotRejected);}
        if self.dm_text_fence!=crate::dm_text::has_state(rows)||(self.dm_text_fence&&!self.dm_group_fence){return Err(Code::SnapshotRejected);}
        if self.dm_inbound_fence!=crate::dm_inbound::has_state(rows)||(self.dm_inbound_fence&&!self.dm_group_fence){return Err(Code::SnapshotRejected);}
        Ok(self.identity as u8 | (if self.ordered_proposal_fence {2}else{0}) | (if self.dm_group_fence {4}else{0}) | (if self.dm_admission_fence {8}else{0}) | (if self.dm_closure_fence {16}else{0}) | (if self.dm_inbound_fence {32}else{0}) | (if self.dm_text_fence {64}else{0}) | (if self.dm_receive_fence {128}else{0}))
    }

    pub(crate) fn journal_encoded_len(&self) -> usize {
        4 + self.journal.iter().map(|e| 8 + e.operation_id.len() + 32 + e.result.len()).sum::<usize>()
    }

    pub(crate) fn put_journal(&self, out: &mut Vec<u8>) -> Result<(), Code> {
        put_len(out, self.journal.len())?;
        for e in &self.journal {
            put_bytes(out, e.operation_id.as_bytes())?;
            out.extend_from_slice(&e.digest);
            put_bytes(out, &e.result)?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn encode(&self, account: &str, device: &str) -> Result<Zeroizing<Vec<u8>>, Code> {
        if !self.journal_fits() { return Err(Code::SnapshotRejected); }
        let mut size = 4 + account.len() + 4 + device.len() + 8 + 1 + 4 + 4;
        for (k, v) in &self.rows {
            size += 8 + k.len() + v.len();
        }
        for e in &self.journal {
            size += 8 + e.operation_id.len() + 32 + e.result.len();
        }
        if size > MAX_SNAPSHOT_BYTES {
            return Err(Code::StateTooLarge);
        }
        // Exact capacity: no reallocation leaves plaintext copies behind.
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        put_bytes(&mut out, account.as_bytes())?;
        put_bytes(&mut out, device.as_bytes())?;
        out.extend_from_slice(&self.revision.to_be_bytes());
        let tag = self.encode_tag()?;
        out.push(tag);
        put_len(&mut out, self.rows.len())?;
        for (k, v) in &self.rows {
            put_bytes(&mut out, k)?;
            put_bytes(&mut out, v)?;
        }
        self.put_journal(&mut out)?;
        debug_assert_eq!(out.len(), size);
        Ok(out)
    }

    pub(crate) fn apply_tag(&mut self, tag: u8) -> Result<(), Code> {
        let st = self;
        match tag {
            0 => st.identity=false,
            1 => st.identity=true,
            3 => {st.identity=true;st.ordered_proposal_fence=true;},
            5 => {st.identity=true;st.dm_group_fence=true;},
            7 => {st.identity=true;st.ordered_proposal_fence=true;st.dm_group_fence=true;},
            13 => {st.identity=true;st.dm_group_fence=true;st.dm_admission_fence=true;},
            15 => {st.identity=true;st.ordered_proposal_fence=true;st.dm_group_fence=true;st.dm_admission_fence=true;},
            tag @ (21|23|29|31) => {st.identity=true;st.dm_group_fence=true;st.dm_closure_fence=true;st.ordered_proposal_fence=tag&2!=0;st.dm_admission_fence=tag&8!=0;},
            tag @ (37|39|45|47|53|55|61|63) => {st.identity=true;st.dm_group_fence=true;st.dm_inbound_fence=true;st.ordered_proposal_fence=tag&2!=0;st.dm_admission_fence=tag&8!=0;st.dm_closure_fence=tag&16!=0;},
            tag @ (69|71|77|79|85|87|93|95|101|103|109|111|117|119|125|127) => {st.identity=true;st.dm_group_fence=true;st.dm_text_fence=true;st.ordered_proposal_fence=tag&2!=0;st.dm_admission_fence=tag&8!=0;st.dm_closure_fence=tag&16!=0;st.dm_inbound_fence=tag&32!=0;},
            tag @ (141|143|157|159|165|167|173|175|181|183|189|191|205|207|221|223|229|231|237|239|245|247|253|255) => {st.identity=true;st.dm_group_fence=true;st.dm_receive_fence=true;st.ordered_proposal_fence=tag&2!=0;st.dm_admission_fence=tag&8!=0;st.dm_closure_fence=tag&16!=0;st.dm_inbound_fence=tag&32!=0;st.dm_text_fence=tag&64!=0;},
            _ => return Err(Code::SnapshotRejected),
        }
        Ok(())
    }

    /// Decode-side fence checks against the loaded rows.
    pub(crate) fn check_fences(&self) -> Result<(), Code> {
        let st = self;
        if st.dm_receive_fence!=crate::dm_receive::has_state(&st.rows)||(st.dm_receive_fence&&(!st.dm_group_fence||(!st.dm_admission_fence&&!st.dm_inbound_fence))){return Err(Code::SnapshotRejected);}
        if st.dm_text_fence!=crate::dm_text::has_state(&st.rows)||(st.dm_text_fence&&!st.dm_group_fence){return Err(Code::SnapshotRejected);}
        if st.dm_inbound_fence!=crate::dm_inbound::has_state(&st.rows)||(st.dm_inbound_fence&&!st.dm_group_fence){return Err(Code::SnapshotRejected);}
        if st.dm_closure_fence!=crate::dm_group::has_closure(&st.rows)||(st.dm_closure_fence&&!st.dm_group_fence){return Err(Code::SnapshotRejected);}
        if st.dm_admission_fence!=crate::dm_group::has_admission(&st.rows) || (st.dm_admission_fence && !st.dm_group_fence){return Err(Code::SnapshotRejected);}
        if st.dm_group_fence!=crate::dm_group::has_state(&st.rows) {return Err(Code::SnapshotRejected);}
        if st.ordered_proposal_fence != st.rows.contains_key(crate::ordered_proposal::KEY) {
            return Err(Code::SnapshotRejected);
        }
        Ok(())
    }

    pub(crate) fn read_journal(&mut self, r: &mut Reader<'_>) -> Result<(), Code> {
        let st = self;
        let entries = r.u32()? as usize;
        if entries > MAX_JOURNAL_TOTAL_ENTRIES {
            return Err(Code::SnapshotRejected);
        }
        for _ in 0..entries {
            let id = std::str::from_utf8(r.bytes()?).map_err(|_| Code::SnapshotRejected)?;
            crate::codec::operation_id(id).map_err(|_| Code::SnapshotRejected)?;
            if st.find(id).is_some() {
                return Err(Code::SnapshotRejected);
            }
            let operation_id = id.to_owned();
            let digest: [u8; 32] = r.take(32)?.try_into().map_err(|_| Code::SnapshotRejected)?;
            let result = Zeroizing::new(r.bytes()?.to_vec());
            st.journal.push(JournalEntry {
                operation_id,
                digest,
                result,
            });
        }
        Ok(())
    }

    fn decode(b: &[u8], account: &str, device: &str, revision: u64) -> Result<State, Code> {
        let mut r = Reader(b);
        if r.bytes()? != account.as_bytes() || r.bytes()? != device.as_bytes() {
            return Err(Code::SnapshotRejected);
        }
        let mut st = State::default();
        st.revision = r.u64()?;
        if st.revision != revision {
            return Err(Code::SnapshotRejected);
        }
        st.apply_tag(r.u8()?)?;
        let rows = r.u32()? as usize;
        if rows > MAX_ROWS {
            return Err(Code::SnapshotRejected);
        }
        for _ in 0..rows {
            let k = r.bytes()?.to_vec();
            let v = r.bytes()?.to_vec();
            if st.rows.last_key_value().is_some_and(|(last, _)| *last >= k) {
                return Err(Code::SnapshotRejected);
            }
            st.rows.insert(k, v);
        }
        st.check_fences()?;
        st.read_journal(&mut r)?;
        if !r.0.is_empty() || !st.journal_fits() {
            return Err(Code::SnapshotRejected);
        }
        Ok(st)
    }
}

pub(crate) fn put_len(out: &mut Vec<u8>, n: usize) -> Result<(), Code> {
    let n = u32::try_from(n).map_err(|_| Code::StateTooLarge)?;
    out.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

pub(crate) fn put_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<(), Code> {
    put_len(out, b.len())?;
    out.extend_from_slice(b);
    Ok(())
}

pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Code> {
        if self.0.len() < n {
            return Err(Code::SnapshotRejected);
        }
        let (h, t) = self.0.split_at(n);
        self.0 = t;
        Ok(h)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, Code> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u32(&mut self) -> Result<u32, Code> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Code::SnapshotRejected)?))
    }
    pub(crate) fn u64(&mut self) -> Result<u64, Code> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| Code::SnapshotRejected)?))
    }
    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], Code> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

fn aad(header: &[u8], account: &str, device: &str) -> Vec<u8> {
    let mut a = Vec::with_capacity(AAD_DOMAIN.len() + header.len() + 8 + account.len() + device.len());
    a.extend_from_slice(AAD_DOMAIN);
    a.extend_from_slice(header);
    a.extend_from_slice(&(account.len() as u32).to_be_bytes());
    a.extend_from_slice(account.as_bytes());
    a.extend_from_slice(&(device.len() as u32).to_be_bytes());
    a.extend_from_slice(device.as_bytes());
    a
}

/// Test-only v1 writer: produces inputs for the migration reader. Production
/// code writes only format v2 (`records`).
#[cfg(test)]
pub(crate) fn seal(state: &State, key: &[u8; 32], account: &str, device: &str) -> Result<Vec<u8>, Code> {
    seal_in_realm(state, key, account, device, None)
}

fn realm_aad(header: &[u8], account: &str, device: &str, realm: Option<&[u8;32]>) -> Vec<u8> {
    let mut bytes = aad(header, account, device);
    if let Some(id) = realm { bytes.extend_from_slice(b"kachd/realm/v1\0"); bytes.extend_from_slice(id); }
    bytes
}

#[cfg(test)]
pub(crate) fn seal_in_realm(state: &State, key: &[u8; 32], account: &str, device: &str, realm: Option<&[u8;32]>) -> Result<Vec<u8>, Code> {
    let plain = state.encode(account, device)?;
    let total = HEADER_LEN + plain.len() + TAG_LEN;
    if total > MAX_SNAPSHOT_BYTES {
        return Err(Code::StateTooLarge);
    }
    let nonce: [u8; 12] = crate::codec::random()?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(if realm.is_some() { b"KSR1" } else { MAGIC });
    out.extend_from_slice(&SNAPSHOT_VERSION.to_be_bytes());
    out.extend_from_slice(&state.revision.to_be_bytes());
    out.extend_from_slice(&nonce);
    let aad = realm_aad(&out, account, device, realm);
    out.extend_from_slice(&plain);
    drop(plain);
    let cipher = Aes256Gcm::new(key.into());
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut out[HEADER_LEN..])
        .map_err(|_| Code::Internal)?;
    out.extend_from_slice(&tag);
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

/// Opens a sealed snapshot. Any mismatch (key, account, device, version,
/// tampering, truncation) is the single code `snapshot_rejected`.
#[cfg(test)]
pub(crate) fn open(sealed: &[u8], key: &[u8; 32], account: &str, device: &str) -> Result<State, Code> {
    open_v1(sealed, key, account, device, None)
}

/// The one-time v1 migration reader: `open` of a v1 snapshot in a record
/// host. Nothing writes v1 any more.
pub(crate) fn open_v1(sealed: &[u8], key: &[u8;32], account: &str, device: &str, realm: Option<&[u8;32]>) -> Result<State, Code> {
    if sealed.len() < HEADER_LEN + TAG_LEN || sealed.len() > MAX_SNAPSHOT_BYTES {
        return Err(Code::SnapshotRejected);
    }
    let (header, rest) = sealed.split_at(HEADER_LEN);
    let magic: &[u8;4] = if realm.is_some() { b"KSR1" } else { MAGIC };
    if &header[..4] != magic || header[4..6] != SNAPSHOT_VERSION.to_be_bytes() {
        return Err(Code::SnapshotRejected);
    }
    let revision = u64::from_be_bytes(header[6..14].try_into().map_err(|_| Code::SnapshotRejected)?);
    let nonce = Nonce::from_slice(&header[14..26]);
    let (ct, tag) = rest.split_at(rest.len() - TAG_LEN);
    let mut plain = Zeroizing::new(ct.to_vec());
    Aes256Gcm::new(key.into())
        .decrypt_in_place_detached(nonce, &realm_aad(header, account, device, realm), &mut plain, Tag::from_slice(tag))
        .map_err(|_| Code::SnapshotRejected)?;
    State::decode(&plain, account, device, revision)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> State {
        let mut s = State::default();
        s.revision = 7;
        s.identity = true;
        s.rows.insert(b"a".to_vec(), b"1".to_vec());
        s.rows.insert(b"b".to_vec(), vec![]);
        s.journal.push(JournalEntry {
            operation_id: "op-00000001".into(),
            digest: [9; 32],
            result: Zeroizing::new(br#"{"kind":"x"}"#.to_vec()),
        });
        s
    }

    #[test]
    fn roundtrip_and_binding() {
        let k = [1u8; 32];
        let sealed = seal(&sample(), &k, "acct", "dev").unwrap();
        let st = open(&sealed, &k, "acct", "dev").unwrap();
        assert_eq!(st.revision, 7);
        assert!(st.identity);
        assert_eq!(st.rows.len(), 2);
        assert_eq!(st.journal[0].operation_id, "op-00000001");
        assert_eq!(open(&sealed, &[2u8; 32], "acct", "dev").err(), Some(Code::SnapshotRejected));
        assert_eq!(open(&sealed, &k, "acct2", "dev").err(), Some(Code::SnapshotRejected));
        assert_eq!(open(&sealed, &k, "acct", "dev2").err(), Some(Code::SnapshotRejected));
        // Account/device framing is length-prefixed: "ac"+"ctdev" != "acct"+"dev".
        assert_eq!(open(&sealed, &k, "ac", "ctdev").err(), Some(Code::SnapshotRejected));
        let mut bad = sealed.clone();
        bad[8] ^= 1; // revision in the header
        assert_eq!(open(&bad, &k, "acct", "dev").err(), Some(Code::SnapshotRejected));
        let n = bad.len();
        let mut bad = sealed.clone();
        bad[n - 1] ^= 1;
        assert_eq!(open(&bad, &k, "acct", "dev").err(), Some(Code::SnapshotRejected));
        assert_eq!(open(&sealed[..n - 1], &k, "acct", "dev").err(), Some(Code::SnapshotRejected));
    }

    #[test]
    fn nonces_are_fresh() {
        let k = [1u8; 32];
        let a = seal(&sample(), &k, "acct", "dev").unwrap();
        let b = seal(&sample(), &k, "acct", "dev").unwrap();
        assert_ne!(a[14..26], b[14..26]);
        assert_ne!(a, b);
    }
    #[test]
    fn ordered_proposal_fence_preserves_old_snapshots_and_refuses_unmarked_rows() {
        let key=[1u8;32];let mut state=sample();
        let legacy=seal(&state,&key,"acct","dev").unwrap();
        assert!(!open(&legacy,&key,"acct","dev").unwrap().ordered_proposal_fence);
        state.rows.insert(crate::ordered_proposal::KEY.to_vec(),b"public-proposal-test".to_vec());
        assert_eq!(seal(&state,&key,"acct","dev").err(),Some(Code::SnapshotRejected));
        state.ordered_proposal_fence=true;
        let encoded=state.encode("acct","dev").unwrap();
        let offset=4+"acct".len()+4+"dev".len()+8;
        assert_eq!(encoded[offset],3); // previous decoder accepts only0/1
        let sealed=seal(&state,&key,"acct","dev").unwrap();
        assert!(open(&sealed,&key,"acct","dev").unwrap().ordered_proposal_fence);
        let mut downgraded=encoded.to_vec();downgraded[offset]=1;
        assert_eq!(State::decode(&downgraded,"acct","dev",state.revision).err().map(|e|e.as_str()),Some("snapshot_rejected"));
        state.rows.remove(crate::ordered_proposal::KEY);
        assert_eq!(seal(&state,&key,"acct","dev").err(),Some(Code::SnapshotRejected));
    }

    #[test]
    fn control_capacity_requires_control_and_retains_byte_limits() {
        let mut state=State::default();let key=[1u8;32];
        for i in 0..32 {state.journal.push(JournalEntry {
            operation_id:format!("artifact-{i:08}"),digest:[1;32],
            result:Zeroizing::new(br#"{"kind":"revocation_intent_created"}"#.to_vec()),
        });}
        let sealed=seal(&state,&key,"acct","dev").unwrap();
        assert_eq!(open(&sealed,&key,"acct","dev").unwrap().journal.len(),32);
        state.journal.push(JournalEntry {operation_id:"control-00000001".into(),digest:[2;32],
            result:Zeroizing::new(br#"{"kind":"own_identity","status":"test"}"#.to_vec())});
        let sealed=seal(&state,&key,"acct","dev").unwrap();
        assert_eq!(open(&sealed,&key,"acct","dev").unwrap().journal.len(),33);
        let mut invalid=state.encode("acct","dev").unwrap();
        let offset=invalid.windows(12).position(|w|w==b"own_identity").unwrap();
        invalid[offset..offset+12].copy_from_slice(b"bad_identity");
        assert_eq!(State::decode(&invalid,"acct","dev",0).err(),Some(Code::SnapshotRejected));
        state.journal.last_mut().unwrap().result=Zeroizing::new(br#"{"kind":"revocation_intent_created"}"#.to_vec());
        assert_eq!(seal(&state,&key,"acct","dev").err(),Some(Code::SnapshotRejected));
        state.journal.last_mut().unwrap().result=Zeroizing::new(br#"{"kind":"own_identity","status":"test"}"#.to_vec());
        state.journal.push(JournalEntry {operation_id:"control-00000002".into(),digest:[3;32],
            result:Zeroizing::new(br#"{"kind":"own_identity","status":"test"}"#.to_vec())});
        assert_eq!(seal(&state,&key,"acct","dev").err(),Some(Code::SnapshotRejected));
        state.journal.pop();state.journal[0].result=Zeroizing::new(vec![0;MAX_JOURNAL_BYTES]);
        assert_eq!(seal(&state,&key,"acct","dev").err(),Some(Code::SnapshotRejected));
    }

    #[test]
    fn dm_group_fence_is_conditional_and_composes_with_retained_proposals() {
        let key=[7u8;32];let mut state=sample();
        let offset=4+"acct".len()+4+"dev".len()+8;
        assert_eq!(state.encode("acct","dev").unwrap()[offset],1);
        let mut row=b"kachd-native/v1/dm-candidate/".to_vec();row.extend_from_slice(&[0u8;16]);
        state.rows.insert(row,b"fence-format-test".to_vec());
        assert_eq!(seal(&state,&key,"acct","dev").err(),Some(Code::SnapshotRejected));
        state.dm_group_fence=true;
        assert_eq!(state.encode("acct","dev").unwrap()[offset],5);
        let saved=seal(&state,&key,"acct","dev").unwrap();
        assert!(open(&saved,&key,"acct","dev").unwrap().dm_group_fence);
        state.rows.insert(crate::ordered_proposal::KEY.to_vec(),b"public-proposal-test".to_vec());
        state.ordered_proposal_fence=true;
        assert_eq!(state.encode("acct","dev").unwrap()[offset],7);
        let saved=seal(&state,&key,"acct","dev").unwrap();let reopened=open(&saved,&key,"acct","dev").unwrap();
        assert!(reopened.dm_group_fence && reopened.ordered_proposal_fence);
        let mut bytes=state.encode("acct","dev").unwrap();bytes[offset]=3;
        assert_eq!(State::decode(&bytes,"acct","dev",state.revision).err(),Some(Code::SnapshotRejected));
    }


    #[test]
    fn dm_admission_fence_refuses_missing_marker_or_downgrade_and_keeps_old_tags(){
        let mut state=sample();let k=[b"kachd-native/v1/dm-candidate/".as_slice(),&[1u8;16]].concat();
        state.rows.insert(k,b"candidate-test".to_vec());state.dm_group_fence=true;
        let old=state.encode("acct","dev").unwrap();let offset=4+4+4+3+8;assert_eq!(old[offset],5);
        let ak=[b"kachd-native/v1/dm-admission/".as_slice(),&[1u8;16]].concat();state.rows.insert(ak.clone(),b"receipt-test".to_vec());
        assert_eq!(state.encode("acct","dev").err(),Some(Code::SnapshotRejected));state.dm_admission_fence=true;
        let encoded=state.encode("acct","dev").unwrap();assert_eq!(encoded[offset],13);
        let mut downgraded=encoded.to_vec();downgraded[offset]=5;assert_eq!(State::decode(&downgraded,"acct","dev",state.revision).err().map(|x|x),Some(Code::SnapshotRejected));
        state.rows.remove(&ak);assert_eq!(state.encode("acct","dev").err(),Some(Code::SnapshotRejected));
    }

    #[test]
    fn dm_closure_fence_composes_with_admission_and_proposal_and_rejects_downgrade(){
        let mut s=sample();s.dm_group_fence=true;s.rows.insert([b"kachd-native/v1/dm-candidate/".as_slice(),&[1u8;16]].concat(),b"candidate".to_vec());
        let closed=[b"kachd-native/v1/dm-closure/".as_slice(),&[1u8;16]].concat();s.rows.insert(closed.clone(),b"closed".to_vec());
        assert_eq!(s.encode("acct","dev").err(),Some(Code::SnapshotRejected));s.dm_closure_fence=true;
        let offset=4+4+4+3+8;
        for(proposal,admitted,tag)in[(false,false,21),(true,false,23),(false,true,29),(true,true,31)]{
            s.ordered_proposal_fence=proposal;s.dm_admission_fence=admitted;
            if proposal{s.rows.insert(crate::ordered_proposal::KEY.to_vec(),b"proposal".to_vec());}else{s.rows.remove(crate::ordered_proposal::KEY);}
            let ak=[b"kachd-native/v1/dm-admission/".as_slice(),&[2u8;16]].concat();
            if admitted{s.rows.insert(ak.clone(),b"admission".to_vec());}else{s.rows.remove(&ak);}
            let bytes=s.encode("acct","dev").unwrap();assert_eq!(bytes[offset],tag);assert!(State::decode(&bytes,"acct","dev",s.revision).unwrap().dm_closure_fence);
            let mut downgraded=bytes.to_vec();downgraded[offset]=tag&!16;assert_eq!(State::decode(&downgraded,"acct","dev",s.revision).err(),Some(Code::SnapshotRejected));
        }
        s.rows.remove(&closed);assert_eq!(s.encode("acct","dev").err(),Some(Code::SnapshotRejected));
    }
    #[test]
    fn inbound_tags_compose_with_all_existing_flags_and_reject_downgrade(){
        for proposal in [false,true]{for admitted in [false,true]{for closed in [false,true]{
            let mut s=sample();s.dm_group_fence=true;s.dm_inbound_fence=true;s.ordered_proposal_fence=proposal;s.dm_admission_fence=admitted;s.dm_closure_fence=closed;
            s.rows.insert([b"kachd-native/v1/dm-inbound/".as_slice(),&[9u8;16]].concat(),b"fixture".to_vec());
            if proposal{s.rows.insert(crate::ordered_proposal::KEY.to_vec(),b"fixture".to_vec());}
            if admitted{s.rows.insert([b"kachd-native/v1/dm-admission/".as_slice(),&[1u8;16]].concat(),b"fixture".to_vec());}
            if closed{s.rows.insert([b"kachd-native/v1/dm-closure/".as_slice(),&[2u8;16]].concat(),b"fixture".to_vec());}
            let mut bytes=s.encode("acct","dev").unwrap();let offset=4+4+4+3+8;let tag=37|if proposal{2}else{0}|if admitted{8}else{0}|if closed{16}else{0};assert_eq!(bytes[offset],tag);
            assert!(State::decode(&bytes,"acct","dev",s.revision).unwrap().dm_inbound_fence);bytes[offset]&=!32;assert_eq!(State::decode(&bytes,"acct","dev",s.revision).err(),Some(Code::SnapshotRejected));
            s.dm_inbound_fence=false;assert_eq!(s.encode("acct","dev").err(),Some(Code::SnapshotRejected));
        }}}
    }

    #[test]
    fn receive_fence_all_24_combinations_keep_old_tags_and_refuse_marker_removal(){
      let mut seen=std::collections::BTreeSet::new();
      for bits in 0u8..32 {let admitted=bits&1!=0;let inbound=bits&2!=0;if !admitted&&!inbound{continue;}
       let mut st=sample();st.dm_group_fence=true;st.dm_receive_fence=true;st.dm_admission_fence=admitted;st.dm_inbound_fence=inbound;st.dm_closure_fence=bits&4!=0;st.ordered_proposal_fence=bits&8!=0;st.dm_text_fence=bits&16!=0;
       st.rows.insert(b"kachd-native/v1/dm-candidate/fake".to_vec(),vec![]);
       st.rows.insert(b"kachd-native/v1/dm-receive-cursor/fake".to_vec(),vec![]);
       for (active,prefix) in [(st.dm_admission_fence,b"kachd-native/v1/dm-admission/".as_slice()),(st.dm_inbound_fence,b"kachd-native/v1/dm-inbound/".as_slice()),(st.dm_closure_fence,b"kachd-native/v1/dm-closure/".as_slice()),(st.dm_text_fence,b"kachd-native/v1/dm-text/".as_slice()),(st.ordered_proposal_fence,crate::ordered_proposal::KEY)]{if active{st.rows.insert(prefix.to_vec(),vec![]);}}
       let mut bytes=st.encode("acct","dev").unwrap();let offset=4+4+4+3+8;seen.insert(bytes[offset]);assert!(State::decode(&bytes,"acct","dev",st.revision).unwrap().dm_receive_fence);
       bytes[offset]&=!128;assert_eq!(State::decode(&bytes,"acct","dev",st.revision).err(),Some(Code::SnapshotRejected));st.dm_receive_fence=false;assert_eq!(st.encode("acct","dev").err(),Some(Code::SnapshotRejected));
      }assert_eq!(seen.len(),24);
    }

}
