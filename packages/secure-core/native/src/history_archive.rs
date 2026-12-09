//! Lossless bounded blocks. Head facts are native-verified on insertion and
//! authenticated by the existing sealed/checkpointed state, never host input.
use crate::{
    codec,
    device_lists::{self, SignedList},
    ops::Code,
};
use flate2::{write::ZlibEncoder, Compression, Decompress, FlushDecompress, Status};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
};
pub(crate) const MAX_LISTS: usize = 4096;
pub(crate) const MAX_BYTES: usize = 4 * 1024 * 1024;
const LEGACY_BYTES: usize = 2 * 1024 * 1024;
const BLOCK: u64 = 32;
const MAX_PLAIN: usize = 768 * 1024;
const MAX_COMPRESSED: usize = 800 * 1024;
const MAX_INTEGER: u64 = (1 << 53) - 1;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy {
    v: u8,
    user: String,
    aik: String,
    generation: u32,
    lists: BTreeMap<u64, SignedList>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Head {
    pub head: String,
    pub prev: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Archive {
    v: u8,
    pub user: String,
    pub aik: String,
    pub generation: u32,
    index: BTreeMap<u64, Head>,
    blocks: BTreeMap<u64, String>,
    #[serde(skip)]
    pub retirement_checks: Vec<SignedList>,
}
fn group(seq: u64) -> u64 {
    (seq - 1) / BLOCK
}
fn bytes32(text: &str) -> Result<(), Code> {
    let raw = codec::b64(text, 32).map_err(|_| Code::SnapshotRejected)?;
    if raw.len() != 32 || codec::to_b64(&raw) != text {
        return Err(Code::SnapshotRejected);
    }
    Ok(())
}
impl Archive {
    pub fn new(user: &str, aik: &str, generation: u32) -> Self {
        Self {
            v: 2,
            user: user.into(),
            aik: aik.into(),
            generation,
            index: BTreeMap::new(),
            blocks: BTreeMap::new(),
            retirement_checks: vec![],
        }
    }
    pub fn legacy_checks(
        bytes: &[u8],
        user: &str,
        aik: &str,
        generation: u32,
    ) -> Result<Vec<SignedList>, Code> {
        if bytes.len() > MAX_BYTES {
            return Err(Code::SnapshotRejected);
        }
        #[derive(Deserialize)]
        struct Header {
            v: u8,
        }
        let header: Header = serde_json::from_slice(bytes).map_err(|_| Code::SnapshotRejected)?;
        match header.v {
            1 => Ok(Self::decode(bytes, user, aik, generation)?.retirement_checks),
            2 => Ok(vec![]),
            _ => Err(Code::SnapshotRejected),
        }
    }
    pub fn len(&self) -> usize {
        self.index.len()
    }
    pub fn head(&self, seq: u64) -> Option<&Head> {
        self.index.get(&seq)
    }
    pub fn decode(bytes: &[u8], user: &str, aik: &str, generation: u32) -> Result<Self, Code> {
        if bytes.len() > MAX_BYTES {
            return Err(Code::SnapshotRejected);
        }
        #[derive(Deserialize)]
        struct Header {
            v: u8,
        }
        let header: Header = serde_json::from_slice(bytes).map_err(|_| Code::SnapshotRejected)?;
        if header.v == 1 {
            if bytes.len() > LEGACY_BYTES {
                return Err(Code::SnapshotRejected);
            }
            let old: Legacy = serde_json::from_slice(bytes).map_err(|_| Code::SnapshotRejected)?;
            if old.v != 1
                || old.user != user
                || old.aik != aik
                || old.generation != generation
                || old.lists.len() > MAX_LISTS
            {
                return Err(Code::SnapshotRejected);
            }
            let mut archive = Self::new(user, aik, generation);
            for (seq, s) in &old.lists {
                let v = device_lists::verify(s, user).map_err(|_| Code::SnapshotRejected)?;
                if v.list.seq != *seq || v.list.aik != aik || v.list.gen != generation {
                    return Err(Code::SnapshotRejected);
                }
            }
            let lists: Vec<_> = old.lists.into_values().collect();
            archive.add(&lists).map_err(|_| Code::SnapshotRejected)?;
            archive.retirement_checks = lists;
            return Ok(archive);
        }
        if header.v != 2 {
            return Err(Code::SnapshotRejected);
        }
        Self::decode_current(bytes,user,aik,generation,2)
    }
    /// Storage v3 is explicit opt-in; legacy decode never accepts it.
    pub fn decode_ordered(bytes: &[u8],user: &str,aik: &str,generation: u32) -> Result<Self,Code> {
        if bytes.len()>MAX_BYTES { return Err(Code::SnapshotRejected); }
        Self::decode_current(bytes,user,aik,generation,3)
    }
    pub fn into_ordered(mut self) -> Self {
        self.v=3;
        self.retirement_checks.clear();
        self
    }
    fn checked(&self,s: &SignedList) -> Result<device_lists::Verified,Code> {
        match self.v {
            2 => device_lists::verify(s,&self.user),
            3 => device_lists::verify(s,&self.user).or_else(|_|device_lists::verify_ordered(s,&self.user).map(|(v,_)|v)),
            _ => Err(Code::SnapshotRejected),
        }
    }
    fn decode_current(bytes: &[u8],user: &str,aik: &str,generation: u32,version: u8) -> Result<Self,Code> {
        let row: Self = serde_json::from_slice(bytes).map_err(|_| Code::SnapshotRejected)?;
        if row.v != version || row.user != user
            || row.aik != aik
            || row.generation != generation
            || row.index.len() > MAX_LISTS
        {
            return Err(Code::SnapshotRejected);
        }
        let mut groups = BTreeSet::new();
        for (seq, h) in &row.index {
            if *seq == 0 || *seq > MAX_INTEGER {
                return Err(Code::SnapshotRejected);
            }
            bytes32(&h.head)?;
            bytes32(&h.prev)?;
            groups.insert(group(*seq));
        }
        if groups.len() != row.blocks.len() || groups.iter().any(|g| !row.blocks.contains_key(g)) {
            return Err(Code::SnapshotRejected);
        }
        for s in row.blocks.values() {
            let raw = codec::b64(s, MAX_COMPRESSED).map_err(|_| Code::SnapshotRejected)?;
            if raw.is_empty() || codec::to_b64(&raw) != *s {
                return Err(Code::SnapshotRejected);
            }
        }
        Ok(row)
    }
    fn block(&self,id:u64)->Result<BTreeMap<u64,SignedList>,Code> {
        self.verified_block(id).map(|block|block.into_iter().map(|(seq,(signed,_))|(seq,signed)).collect())
    }
    fn verified_block(&self, id:u64) -> Result<BTreeMap<u64,(SignedList,device_lists::Verified)>,Code> {
        let Some(encoded) = self.blocks.get(&id) else {
            return Ok(BTreeMap::new());
        };
        let raw = codec::b64(encoded, MAX_COMPRESSED).map_err(|_| Code::SnapshotRejected)?;
        let mut decoder = Decompress::new(true);
        let mut plain = Vec::with_capacity(MAX_PLAIN + 1);
        let status = decoder
            .decompress_vec(&raw, &mut plain, FlushDecompress::Finish)
            .map_err(|_| Code::SnapshotRejected)?;
        if status != Status::StreamEnd
            || plain.len() > MAX_PLAIN
            || decoder.total_in() != raw.len() as u64
        {
            return Err(Code::SnapshotRejected);
        }
        let lists: BTreeMap<u64, SignedList> =
            serde_json::from_slice(&plain).map_err(|_| Code::SnapshotRejected)?;
        if lists.is_empty()
            || lists.len() > BLOCK as usize
            || serde_json::to_vec(&lists).map_err(|_| Code::Internal)? != plain
        {
            return Err(Code::SnapshotRejected);
        }
        let expected = self.index.keys().filter(|seq| group(**seq) == id).count();
        if expected != lists.len() {
            return Err(Code::SnapshotRejected);
        }
        let mut verified=BTreeMap::new();
        for (seq, s) in lists {
            if seq == 0 || group(seq) != id {
                return Err(Code::SnapshotRejected);
            }
            let v = self.checked(&s).map_err(|_| Code::SnapshotRejected)?;
            let h = self.index.get(&seq).ok_or(Code::SnapshotRejected)?;
            if v.list.seq != seq
                || v.list.aik != self.aik
                || v.list.gen != self.generation
                || v.head != h.head
                || v.list.prev != h.prev
            {
                return Err(Code::SnapshotRejected);
            }
            verified.insert(seq,(s,v));
        }
        Ok(verified)
    }
    /// Visit each bounded block once; callers never need a full raw history Vec.
    pub fn visit(&self,mut visitor: impl FnMut(u64,SignedList,device_lists::Verified)->Result<(),Code>) -> Result<(),Code> {
        for id in self.blocks.keys() {
            for (seq,(signed,verified)) in self.verified_block(*id)? { visitor(seq,signed,verified)?; }
        }
        Ok(())
    }
    pub fn get(&self, seq: u64) -> Result<Option<SignedList>, Code> {
        if !self.index.contains_key(&seq) {
            return Ok(None);
        }
        self.block(group(seq)).map(|mut b| b.remove(&seq))
    }
    pub fn add(&mut self, lists: &[SignedList]) -> Result<(), Code> {
        let mut dirty: BTreeMap<u64, BTreeMap<u64, SignedList>> = BTreeMap::new();
        for s in lists {
            let v = self.checked(s)?;
            if v.list.aik != self.aik || v.list.gen != self.generation {
                return Err(Code::CommandFailed);
            }
            if let Some(old) = self.index.get(&v.list.seq) {
                if old.head != v.head || old.prev != v.list.prev {
                    return Err(Code::SnapshotRejected);
                }
                continue;
            }
            if self.index.len() == MAX_LISTS {
                return Err(Code::StateTooLarge);
            }
            let id = group(v.list.seq);
            if !dirty.contains_key(&id) {
                dirty.insert(id, self.block(id)?);
            }
            dirty
                .get_mut(&id)
                .ok_or(Code::Internal)?
                .insert(v.list.seq, s.clone());
            self.index.insert(
                v.list.seq,
                Head {
                    head: v.head,
                    prev: v.list.prev,
                },
            );
        }
        for (id, block) in dirty {
            let plain = serde_json::to_vec(&block).map_err(|_| Code::Internal)?;
            if plain.len() > MAX_PLAIN {
                return Err(Code::StateTooLarge);
            }
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(6));
            encoder.write_all(&plain).map_err(|_| Code::Internal)?;
            let raw = encoder.finish().map_err(|_| Code::Internal)?;
            if raw.len() > MAX_COMPRESSED {
                return Err(Code::StateTooLarge);
            }
            self.blocks.insert(id, codec::to_b64(&raw));
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, Code> {
        let bytes = serde_json::to_vec(self).map_err(|_| Code::Internal)?;
        if bytes.len() > MAX_BYTES {
            #[cfg(test)]
            eprintln!(
                "archive capacity: entries={} bytes={}",
                self.index.len(),
                bytes.len()
            );
            return Err(Code::StateTooLarge);
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const USER: &str = "f829e31a-147e-4a49-8dd5-46b50902350a";
    fn archive() -> Archive {
        let f: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/device-lists-v1.json")).unwrap();
        let s:SignedList=serde_json::from_value(serde_json::json!({"listBody":f["cases"][0]["listBody"],"listSignature":f["cases"][0]["listSignature"]})).unwrap();
        let v = device_lists::verify(&s, USER).unwrap();
        let mut a = Archive::new(USER, &v.list.aik, v.list.gen);
        a.add(&[s]).unwrap();
        a
    }
    #[test]
    fn exact_bytes_survive_encoding_and_old_signed_proofs_are_verified_on_access() {
        let a = archive();
        let seq = *a.index.keys().next().unwrap();
        let before = a.get(seq).unwrap().unwrap();
        let bytes = a.encode().unwrap();
        let restored = Archive::decode(&bytes, USER, &a.aik, a.generation).unwrap();
        let after = restored.get(seq).unwrap().unwrap();
        assert_eq!(before.list_body, after.list_body);
        assert_eq!(before.list_signature, after.list_signature);
        assert!(Archive::decode(&bytes, USER, &codec::to_b64(&[7; 32]), 1).is_err());
    }
    #[test]
    fn truncated_trailing_and_corrupt_streams_are_rejected() {
        let mut a = archive();
        let seq = *a.index.keys().next().unwrap();
        let id = group(seq);
        let raw = codec::b64(&a.blocks[&id], MAX_COMPRESSED).unwrap();
        for bad in [
            raw[..raw.len() - 1].to_vec(),
            [raw.clone(), vec![0]].concat(),
            vec![0, 0, 1, 2],
        ] {
            a.blocks.insert(id, codec::to_b64(&bad));
            assert!(matches!(a.get(seq), Err(Code::SnapshotRejected)));
        }
    }
    #[test]
    fn expansion_is_bounded_and_changed_head_cannot_produce_a_trusted_artifact() {
        let mut a = archive();
        let seq = *a.index.keys().next().unwrap();
        let id = group(seq);
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(6));
        encoder.write_all(&vec![b' '; MAX_PLAIN + 1]).unwrap();
        a.blocks
            .insert(id, codec::to_b64(&encoder.finish().unwrap()));
        assert!(matches!(a.get(seq), Err(Code::SnapshotRejected)));
        let mut a = archive();
        a.index.get_mut(&seq).unwrap().head = codec::to_b64(&[7; 32]);
        assert!(matches!(a.get(seq), Err(Code::SnapshotRejected)));
    }
}
