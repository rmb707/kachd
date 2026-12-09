//! Ordered-batch commitments for the v2 admission work. Not an authority proof.
//! Callers must authenticate parent state, verify each exact signed intent,
//! reject cross-batch replays and enforce historical cutoffs independently.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"kachd/revocation-admissions/v1\0";
pub const MAX_COUNT: u64 = (1 << 53) - 1;
pub const MAX_BATCH: usize = 32;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Commitment {
    pub root: String,
    pub count: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidCommitment;
fn digest(text: &str) -> Result<[u8; 32], InvalidCommitment> {
    if text.len() != 43 { return Err(InvalidCommitment); }
    let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| InvalidCommitment)?;
    if URL_SAFE_NO_PAD.encode(&bytes) != text { return Err(InvalidCommitment); }
    bytes.try_into().map_err(|_| InvalidCommitment)
}
pub fn initial() -> Commitment {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update([0]);
    Commitment { root: URL_SAFE_NO_PAD.encode(hash.finalize()), count: 0 }
}
/// Entries are strict ascending decoded intent digests, not arrival order.
/// Empty batches preserve the root/count; batch partition is committed.
pub fn advance(root: &str, count: u64, entries: &[String]) -> Result<Commitment, InvalidCommitment> {
    let parent = digest(root)?;
    if count > MAX_COUNT || entries.len() > MAX_BATCH || (count == 0 && root != initial().root) {
        return Err(InvalidCommitment);
    }
    let next_count = count.checked_add(entries.len() as u64).filter(|n| *n <= MAX_COUNT).ok_or(InvalidCommitment)?;
    let hashes = entries.iter().map(|s| digest(s)).collect::<Result<Vec<_>, _>>()?;
    if hashes.windows(2).any(|pair| pair[0] >= pair[1]) { return Err(InvalidCommitment); }
    if entries.is_empty() { return Ok(Commitment { root: root.into(), count }); }
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update([1]);
    hash.update(parent);
    hash.update(count.to_be_bytes());
    hash.update((entries.len() as u32).to_be_bytes());
    for value in hashes { hash.update(value); }
    Ok(Commitment { root: URL_SAFE_NO_PAD.encode(hash.finalize()), count: next_count })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_wire_vectors() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/admission-roots-v1.json")).unwrap();
        assert_eq!(serde_json::to_value(initial()).unwrap(), fixture["initial"]);
        for row in fixture["cases"].as_array().unwrap() {
            let input = &row["input"];
            let result = input["count"].as_u64().ok_or(InvalidCommitment).and_then(|count| {
                let entries = input["entries"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect::<Vec<_>>();
                advance(input["root"].as_str().unwrap(), count, &entries)
            });
            if row["valid"] == true {
                assert_eq!(serde_json::to_value(result.unwrap()).unwrap(), row["expected"], "{}", row["name"]);
            } else { assert!(result.is_err(), "{}", row["name"]); }
        }
    }
    #[test]
    fn batch_partition_is_not_an_authority_or_replay_check() {
        let seed = initial();
        let a = URL_SAFE_NO_PAD.encode([1; 32]);
        let b = URL_SAFE_NO_PAD.encode([2; 32]);
        let together = advance(&seed.root, 0, &[a.clone(), b.clone()]).unwrap();
        let first = advance(&seed.root, 0, &[a.clone()]).unwrap();
        let split = advance(&first.root, 1, &[b]).unwrap();
        assert_eq!(together.count, split.count);
        assert_ne!(together.root, split.root);
        // Parent history must reject this replay: the commitment alone cannot.
        assert!(advance(&first.root, 1, &[a]).is_ok());
    }
}
