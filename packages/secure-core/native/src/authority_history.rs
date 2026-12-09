//! Authenticated historical device-list proofs. No revocation or send policy.
use crate::{
    codec,
    device_lists::{self, SignedList},
    ops::Code,
};
use kachd_secure_core_spike::{Diff, Engine};
use serde::Serialize;

pub(crate) const VERSION: u32 = 1;
const PREFIX: &[u8] = b"kachd-native/v1/authority-history/";
const MAX_ROWS: usize = 1025;
use crate::history_archive::Archive;
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct State {
    user_id: String,
    status: &'static str,
    generation: Option<u32>,
    sequence: Option<u64>,
    head: Option<String>,
    missing_before: Option<u64>,
    cached_lists: usize,
}
pub(crate) fn key(user: &str) -> Result<Vec<u8>, Code> {
    let mut out = PREFIX.to_vec();
    out.extend_from_slice(&device_lists::user_id(user)?);
    Ok(out)
}
fn put(engine: &Engine, row: &Archive) -> Result<Diff, Code> {
    let k = key(&row.user)?;
    let values = engine.storage().values.read().map_err(|_| Code::Internal)?;
    if !values.contains_key(&k)
        && values.keys().filter(|x| x.starts_with(PREFIX)).count() >= MAX_ROWS
    {
        return Err(Code::StateTooLarge);
    }
    let bytes = row.encode()?;
    if values.get(&k) == Some(&bytes) {
        return Ok(Diff::default());
    }
    Ok(Diff {
        puts: vec![(k, bytes)],
        deletes: vec![],
    })
}
fn load(engine: &Engine, user: &str, aik: &str, generation: u32) -> Result<Archive, Code> {
    let values = engine.storage().values.read().map_err(|_| Code::Internal)?;
    match values.get(&key(user)?) {
        Some(bytes) => Archive::decode(bytes, user, aik, generation),
        None => Ok(Archive::new(user, aik, generation)),
    }
}
pub(crate) fn legacy_checks(
    engine: &Engine,
    user: &str,
    aik: &str,
    generation: u32,
) -> Result<Vec<SignedList>, Code> {
    let values = engine.storage().values.read().map_err(|_| Code::Internal)?;
    match values.get(&key(user)?) {
        Some(bytes) => Archive::legacy_checks(bytes, user, aik, generation),
        None => Ok(vec![]),
    }
}
fn missing(row: &Archive, sequence: u64) -> Result<Option<u64>, Code> {
    let mut seq = sequence;
    loop {
        let Some(s) = row.head(seq) else {
            return Ok(Some(seq + 1));
        };
        let current = s;
        if seq == 1 {
            if row.generation != 1 || current.prev != codec::to_b64(&[0; 32]) {
                return Err(Code::CommandFailed);
            }
            return Ok(None);
        }
        let Some(previous) = row.head(seq - 1) else {
            return Ok(Some(seq));
        };
        if previous.head != current.prev {
            return Err(Code::SnapshotRejected);
        }
        seq -= 1;
    }
}
fn state(
    row: &Archive,
    pin: &device_lists::Verified,
    status: Option<&'static str>,
) -> Result<State, Code> {
    let gap = missing(row, pin.list.seq)?;
    Ok(State {
        user_id: row.user.clone(),
        status: status.unwrap_or(if gap.is_none() {
            "ready"
        } else {
            "history_required"
        }),
        generation: Some(pin.list.gen),
        sequence: Some(pin.list.seq),
        head: Some(pin.head.clone()),
        missing_before: gap,
        cached_lists: row.len(),
    })
}
fn empty(user: &str, status: &'static str) -> State {
    State {
        user_id: user.into(),
        status,
        generation: None,
        sequence: None,
        head: None,
        missing_before: None,
        cached_lists: 0,
    }
}
fn persist(engine: &Engine, row: &Archive, account: &str, device: &str) -> Result<Diff, Code> {
    let mut diff = put(engine, row)?;
    if row.user == account {
        let own =
            device_lists::retire_from_history(engine, account, device, &row.retirement_checks)?;
        diff.puts.extend(own.puts);
        diff.deletes.extend(own.deletes);
    }
    Ok(diff)
}
/// Existing sealed/native pins only. A history proof cannot establish TOFU.
pub(crate) fn synchronize(
    engine: &Engine,
    user: &str,
    account: &str,
    device: &str,
    lists: &[SignedList],
) -> Result<(Diff, State), Code> {
    let Some((signed, blocked)) = device_lists::authority_pin(engine, user, account, device)?
    else {
        return Ok((Diff::default(), empty(user, "unknown")));
    };
    if blocked {
        return Ok((Diff::default(), empty(user, "blocked")));
    }
    let pin = device_lists::verify(&signed, user)?;
    if pin.list.gen != 1 {
        return Err(Code::CommandFailed);
    } // recovery authorization is not implemented
    let mut row = load(engine, user, &pin.list.aik, pin.list.gen)?;
    let same = |s: &SignedList| -> Result<(), Code> {
        let v = device_lists::verify(s, user)?;
        if v.list.aik != pin.list.aik || v.list.gen != pin.list.gen || v.list.seq > pin.list.seq {
            return Err(Code::CommandFailed);
        }
        Ok(())
    };
    // Verify the whole batch before adding any authenticated history.
    let mut verified = vec![];
    for list in lists {
        same(list)?;
        verified.push(device_lists::verify(list, user)?);
    }
    if let Some(existing) = row.head(pin.list.seq) {
        if existing.head != pin.head {
            return Err(Code::SnapshotRejected);
        }
    }
    row.add(&[signed.clone()])?;
    row.retirement_checks.push(signed.clone());
    if !lists.is_empty() {
        // Any validly signed same-sequence contradiction is sticky; retain both
        // exact signed bodies even when they are older than the current pin.
        for (s, v) in lists.iter().zip(&verified) {
            if let Some(known) = row.head(v.list.seq) {
                if known.head != v.head {
                    let trusted = row.get(v.list.seq)?.ok_or(Code::SnapshotRejected)?;
                    let diff = device_lists::history_conflict(
                        engine,
                        user,
                        account,
                        device,
                        &trusted,
                        s,
                        &row.retirement_checks,
                    )?;
                    return Ok((diff, empty(user, "blocked")));
                }
            }
        }
        for i in 1..verified.len() {
            if verified[i].list.seq != verified[i - 1].list.seq + 1 {
                return Err(Code::CommandFailed);
            }
            if verified[i].list.prev != verified[i - 1].head {
                return Err(Code::CommandFailed);
            }
        }
        let last = verified.last().ok_or(Code::InvalidInput)?;
        let connected = row.head(last.list.seq).is_some_and(|h| h.head == last.head)
            || row
                .head(last.list.seq + 1)
                .is_some_and(|h| h.prev == last.head);
        if !connected {
            return Ok((
                persist(engine, &row, account, device)?,
                state(&row, &pin, Some("history_required"))?,
            ));
        }
        row.add(lists)?;
        row.retirement_checks.extend_from_slice(lists);
        // A newly connected prefix may also touch an older cached segment.
        for v in &verified {
            if v.list.seq > 1 {
                if let Some(previous) = row.head(v.list.seq - 1) {
                    if previous.head != v.list.prev {
                        return Err(Code::CommandFailed);
                    }
                }
            }
        }
    }
    let result = state(&row, &pin, None)?;
    Ok((persist(engine, &row, account, device)?, result))
}

/// Inspect only against an exact list already authenticated in complete sealed
/// history. Host-supplied reference lists cannot establish a pin or authority.
/// This checks signatures/membership only; ordered admission/cutoffs follow.
pub(crate) fn inspect_intent(
    engine: &Engine, user: &str, account: &str, device: &str,
    sequence: u64, intent: &crate::revocation_intent::SignedIntent,
) -> Result<crate::revocation_intent::VerifiedIntent, Code> {
    let Some((signed, blocked)) = device_lists::authority_pin(engine, user, account, device)? else {
        return Err(Code::CommandFailed);
    };
    if blocked { return Err(Code::CommandFailed); }
    let pin = device_lists::verify(&signed, user)?;
    if pin.list.gen != 1 || sequence == 0 || sequence > pin.list.seq { return Err(Code::CommandFailed); }
    let row = load(engine, user, &pin.list.aik, pin.list.gen)?;
    if row.head(pin.list.seq).is_none_or(|head| head.head != pin.head)
        || missing(&row, pin.list.seq)?.is_some() { return Err(Code::CommandFailed); }
    let reference = row.get(sequence)?.ok_or(Code::CommandFailed)?;
    crate::revocation_intent::verify(intent, &reference, user, &pin.list.aik, pin.list.gen)
}

pub(crate) fn known(
    engine: &Engine,
    user: &str,
    aik: &str,
    generation: u32,
) -> Result<Archive, Code> {
    load(engine, user, aik, generation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kachd_secure_core_spike::WirePolicy;
    const USER: &str = "f829e31a-147e-4a49-8dd5-46b50902350a";
    fn sample() -> SignedList {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/device-lists-v1.json")).unwrap();
        SignedList {
            list_body: fixture["cases"][0]["listBody"].as_str().unwrap().into(),
            list_signature: fixture["cases"][0]["listSignature"]
                .as_str()
                .unwrap()
                .into(),
        }
    }
    #[test]
    fn exhausted_history_capacity_cannot_evict_an_existing_account() {
        let engine = Engine::new(WirePolicy::PureCiphertext);
        {
            let mut values = engine.storage().values.write().unwrap();
            for i in 0..MAX_ROWS {
                let mut k = PREFIX.to_vec();
                k.extend_from_slice(&(i as u128).to_be_bytes());
                values.insert(k, vec![1]);
            }
        }
        let before = engine.storage().values.read().unwrap().clone();
        let signed = sample();
        let v = device_lists::verify(&signed, USER).unwrap();
        let mut row = Archive::new(USER, &v.list.aik, v.list.gen);
        row.add(&[signed]).unwrap();
        assert!(matches!(put(&engine, &row), Err(Code::StateTooLarge)));
        assert!(*engine.storage().values.read().unwrap() == before);
    }
    #[test]
    fn corrupt_sequence_metadata_is_rejected_on_load() {
        let engine = Engine::new(WirePolicy::PureCiphertext);
        let signed = sample();
        let v = device_lists::verify(&signed, USER).unwrap();
        let row = serde_json::json!({"v":1,"user":USER,"aik":v.list.aik,"generation":v.list.gen,"lists":{(v.list.seq+1).to_string():signed}});
        engine
            .storage()
            .values
            .write()
            .unwrap()
            .insert(key(USER).unwrap(), serde_json::to_vec(&row).unwrap());
        assert!(matches!(
            load(&engine, USER, &v.list.aik, v.list.gen),
            Err(Code::SnapshotRejected)
        ));
    }
}

/// Explicit synthetic old-row serialization, NOT a preceding-binary artifact.
/// It represents an earlier binary retaining only a re-listed current head.
#[cfg(test)]
#[test]
#[ignore]
fn print_old_history_fixture() {
    let f: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/own-sync-v1.json")).unwrap();
    assert_eq!(f["syntheticOnly"], true);
    let a = f["accountId"].as_str().unwrap();
    let d = f["deviceId"].as_str().unwrap();
    let key: [u8; 32] = codec::b64(f["syntheticStorageKey"].as_str().unwrap(), 32)
        .unwrap()
        .try_into()
        .unwrap();
    let sealed = codec::b64(
        f["snapshot"].as_str().unwrap(),
        crate::snapshot::MAX_SNAPSHOT_BYTES,
    )
    .unwrap();
    let mut state = crate::snapshot::open(&sealed, &key, a, d).unwrap();
    let current: SignedList = serde_json::from_value(f["readded37"].clone()).unwrap();
    let v = device_lists::verify(&current, a).unwrap();
    let legacy = serde_json::json!({"v":1,"user":a,"aik":v.list.aik,"generation":1,"sequence":37,"head":v.head,"current":current,"conflict":null});
    state.rows.insert(
        b"kachd-native/v1/own-list".to_vec(),
        serde_json::to_vec(&legacy).unwrap(),
    );
    let mut history = f["lists"].as_array().unwrap()[..35].to_vec();
    history.push(f["removed36"].clone());
    history.push(f["readded37"].clone());
    let snapshot = codec::to_b64(&crate::snapshot::seal(&state, &key, a, d).unwrap());
    let lists: std::collections::BTreeMap<usize, _> = history
        .iter()
        .enumerate()
        .map(|(i, s)| (i + 1, s.clone()))
        .collect();
    state.rows.insert(
        crate::authority_history::key(a).unwrap(),
        serde_json::to_vec(
            &serde_json::json!({"v":1,"user":a,"aik":v.list.aik,"generation":1,"lists":lists}),
        )
        .unwrap(),
    );
    let legacy_archive = codec::to_b64(&crate::snapshot::seal(&state, &key, a, d).unwrap());
    let output = serde_json::json!({"syntheticOnly":true,"producerKind":"synthetic-old-row-serialization-not-old-binary",
        "accountId":a,"deviceId":d,"syntheticStorageKey":f["syntheticStorageKey"],
        "snapshot":snapshot,"legacyArchiveSnapshot":legacy_archive,"revision":state.revision,"history":history,"head":v.head});
    println!("{}", serde_json::to_string(&output).unwrap());
}
