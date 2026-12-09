//! First-enrollment ceremony (design §4.1-4.4): account identity key (AIK),
//! device-auth key, recovery phrase, signed device list v1 and phrase wrap.
//!
//! All secrets live in one fixed-layout row of the engine's storage under
//! [`ROW_KEY`], so they travel in the sealed snapshot with the MLS state and
//! nowhere else. Only public values and, once, the phrase leave the library.
//!
//! Row layout (`"KEN1" ‖ u8 status ‖ …`, big-endian):
//! `account[16] ‖ device[16] ‖ u8 platform ‖ u64 timestamp ‖ aikSeed[32] ‖
//! authScalar[32] ‖ kdfSalt[32] ‖ entropy[16] ‖ challenge[3]`. A confirmed
//! row has status 2 and zeroed entropy and challenge.

use crate::codec::{self, to_b64};
use crate::ops::Code;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::Signer as _;
use hkdf::Hkdf;
use kachd_secure_core_spike::{Diff, Engine};
use serde::Serialize;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Storage row for the ceremony; distinct from every spike and OpenMLS key.
pub(crate) const ROW_KEY: &[u8] = b"kachd-native/v1/enrollment";
pub(crate) const WORDS: usize = 12;
pub(crate) const CHALLENGE_WORDS: usize = 3;
/// Largest accepted answer, before trimming (the longest English word is 8).
pub(crate) const MAX_ANSWER_BYTES: usize = 32;
/// JavaScript `Number.MAX_SAFE_INTEGER`.
pub(crate) const MAX_TIMESTAMP: u64 = (1 << 53) - 1;

const MAGIC: &[u8; 4] = b"KEN1";
const ROW_LEN: usize = 4 + 1 + 16 + 16 + 1 + 8 + 32 + 32 + 32 + 16 + 3;
const DRAFT: u8 = 1;
const CONFIRMED: u8 = 2;
const GENERATION: u32 = 1;

const LIST_DOMAIN: &[u8] = b"kachd/devlist/v1\0";
const WRAP_INFO: &[u8] = b"kachd/v1/aik-wrap/phrase";
const WRAP_AAD: &[u8] = b"kachd/v1/aik-wrap";
const AUTH_DOMAIN: &[u8] = b"kachd/ds-auth/v1";

/// Platform of an account's FIRST device (first enrollment, which creates
/// the AIK). `web` is deliberately absent: a browser never creates or holds
/// the AIK (owner decision 2, `docs/secure/WEB-MLS-PLAN.md`), so
/// `create_enrollment_draft` with `"web"` is `invalid_input` in every build.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Platform {
    Android = 1,
    Ios = 2,
    Macos = 3,
    Windows = 4,
    Linux = 5,
}

impl Platform {
    pub fn parse(s: &str) -> Result<Platform, Code> {
        Ok(match s {
            "android" => Platform::Android,
            "ios" => Platform::Ios,
            "macos" => Platform::Macos,
            "windows" => Platform::Windows,
            "linux" => Platform::Linux,
            _ => return Err(Code::InvalidInput),
        })
    }

    fn from_u8(b: u8) -> Result<Platform, Code> {
        Ok(match b {
            1 => Platform::Android,
            2 => Platform::Ios,
            3 => Platform::Macos,
            4 => Platform::Windows,
            5 => Platform::Linux,
            _ => return Err(Code::Internal),
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Platform::Android => "android",
            Platform::Ios => "ios",
            Platform::Macos => "macos",
            Platform::Windows => "windows",
            Platform::Linux => "linux",
        }
    }
}

/// Whether this build of the engine may run first enrollment at all. The
/// wasm32 build is the browser engine: it refuses `create_enrollment_draft`
/// and `confirm_enrollment` outright (`command_failed`), whatever platform
/// the host claims. Web devices join an existing account by recovery
/// admission only.
pub(crate) const FIRST_ENROLLMENT: bool = !cfg!(target_arch = "wasm32");

/// Platform of a device that JOINS an existing account (recovery admission).
/// `web` is accepted here. The wasm32 (browser) engine accepts only `web`, so
/// a browser cannot list itself as an app device.
pub(crate) fn join_platform(s: &str) -> Result<(), Code> {
    match s {
        "web" => Ok(()),
        _ if !FIRST_ENROLLMENT => Err(Code::CommandFailed),
        _ => Platform::parse(s).map(|_| ()),
    }
}

/// Canonical lowercase UUID text (8-4-4-4-12) to its 16 raw bytes.
pub(crate) fn uuid(s: &str) -> Result<[u8; 16], Code> {
    let b = s.as_bytes();
    if b.len() != 36 {
        return Err(Code::InvalidInput);
    }
    let mut digits = [0u8; 32];
    let mut n = 0;
    for (i, &c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return Err(Code::InvalidInput);
            }
        } else {
            digits[n] = c;
            n += 1;
        }
    }
    let s = std::str::from_utf8(&digits).map_err(|_| Code::InvalidInput)?;
    let id = codec::fixed_hex::<16>(s)?;
    if !(1..=5).contains(&(id[6] >> 4)) || id[8] & 0xc0 != 0x80 {
        return Err(Code::InvalidInput);
    }
    Ok(id)
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct Row {
    status: u8,
    account: [u8; 16],
    device: [u8; 16],
    platform: u8,
    timestamp: u64,
    aik_seed: [u8; 32],
    auth_scalar: [u8; 32],
    kdf_salt: [u8; 32],
    entropy: [u8; 16],
    challenge: [u8; 3],
}

impl Row {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ROW_LEN);
        out.extend_from_slice(MAGIC);
        out.push(self.status);
        out.extend_from_slice(&self.account);
        out.extend_from_slice(&self.device);
        out.push(self.platform);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.aik_seed);
        out.extend_from_slice(&self.auth_scalar);
        out.extend_from_slice(&self.kdf_salt);
        out.extend_from_slice(&self.entropy);
        out.extend_from_slice(&self.challenge);
        debug_assert_eq!(out.len(), ROW_LEN);
        out
    }

    fn decode(b: &[u8]) -> Result<Row, Code> {
        if b.len() != ROW_LEN || &b[..4] != MAGIC {
            return Err(Code::Internal);
        }
        let mut row = Row {
            status: b[4],
            account: [0; 16],
            device: [0; 16],
            platform: b[37],
            timestamp: u64::from_be_bytes(b[38..46].try_into().map_err(|_| Code::Internal)?),
            aik_seed: [0; 32],
            auth_scalar: [0; 32],
            kdf_salt: [0; 32],
            entropy: [0; 16],
            challenge: [0; 3],
        };
        row.account.copy_from_slice(&b[5..21]);
        row.device.copy_from_slice(&b[21..37]);
        row.aik_seed.copy_from_slice(&b[46..78]);
        row.auth_scalar.copy_from_slice(&b[78..110]);
        row.kdf_salt.copy_from_slice(&b[110..142]);
        row.entropy.copy_from_slice(&b[142..158]);
        row.challenge.copy_from_slice(&b[158..161]);
        if !matches!(row.status, DRAFT | CONFIRMED) || row.timestamp > MAX_TIMESTAMP
            || (row.status == CONFIRMED && (row.entropy != [0; 16] || row.challenge != [0; 3])) {
            return Err(Code::Internal);
        }
        Platform::from_u8(row.platform)?;
        row.auth()?;
        if row.status == DRAFT && !(row.challenge[0] < row.challenge[1]
            && row.challenge[1] < row.challenge[2] && row.challenge[2] < WORDS as u8) {
            return Err(Code::Internal);
        }
        Ok(row)
    }

    fn put(&self) -> Diff {
        Diff {
            puts: vec![(ROW_KEY.to_vec(), self.encode())],
            deletes: vec![],
        }
    }

    /// The row must belong to the open session; the snapshot is already
    /// bound to it, so a mismatch means corrupted state.
    fn check_scope(&self, account: &[u8; 16], device: &[u8; 16]) -> Result<(), Code> {
        if &self.account != account || &self.device != device {
            return Err(Code::SnapshotRejected);
        }
        Ok(())
    }

    fn aik(&self) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&self.aik_seed)
    }

    fn auth(&self) -> Result<p256::ecdsa::SigningKey, Code> {
        p256::ecdsa::SigningKey::from_slice(&self.auth_scalar).map_err(|_| Code::Internal)
    }

    fn mnemonic(&self) -> Result<bip39::Mnemonic, Code> {
        bip39::Mnemonic::from_entropy(&self.entropy).map_err(|_| Code::Internal)
    }
}

fn load(engine: &Engine) -> Result<Option<Row>, Code> {
    let values = engine.storage().values.read().map_err(|_| Code::Internal)?;
    values.get(ROW_KEY).map(|v| Row::decode(v).map_err(|_| Code::SnapshotRejected)).transpose()
}

// ------------------------------------------------------------------ results

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PhraseWrap {
    v: u8,
    kind: &'static str,
    kdf_salt: String,
    nonce: String,
    wrapped: String,
    generation: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    realm_id: Option<String>,
}

pub(crate) struct Draft {
    pub diff: Diff,
    pub created_identity: bool,
    pub phrase: String,
    pub challenge: [u8; CHALLENGE_WORDS],
}

pub(crate) struct Bundle {
    pub diff: Diff,
    pub list_body: String,
    pub list_signature: String,
    pub wrap: PhraseWrap,
}

/// Three distinct word indexes, each uniform over `0..12` (rejection
/// sampling: bytes 252..=255 are redrawn), sorted ascending.
fn challenge() -> Result<[u8; CHALLENGE_WORDS], Code> {
    let mut out = [0u8; CHALLENGE_WORDS];
    let mut n = 0;
    while n < CHALLENGE_WORDS {
        let [b] = codec::random::<1>()?;
        if b >= 252 {
            continue;
        }
        let i = b % WORDS as u8;
        if !out[..n].contains(&i) {
            out[n] = i;
            n += 1;
        }
    }
    out.sort_unstable();
    Ok(out)
}

fn auth_scalar() -> Result<[u8; 32], Code> {
    loop {
        let mut b = codec::random::<32>()?;
        // Rejects zero and values >= the group order; retry is ~2^-32 likely.
        if p256::SecretKey::from_slice(&b).is_ok() {
            return Ok(b);
        }
        b.zeroize();
    }
}

/// `create_enrollment_draft`: generates every key and the phrase. Refuses
/// when any enrollment row exists. Creates the MLS identity if absent.
pub(crate) fn draft(
    engine: &mut Engine,
    identity: &[u8],
    account: &[u8; 16],
    device: &[u8; 16],
    platform: Platform,
    timestamp: u64,
) -> Result<Draft, Code> {
    if load(engine)?.is_some() {
        return Err(Code::CommandFailed);
    }
    if crate::recovery::has_state(engine)? { return Err(Code::CommandFailed); }
    let mut diff = Diff::default();
    let created_identity = engine.signature_public_key().is_none();
    if created_identity {
        diff = engine.create_identity(identity).map_err(|_| Code::CommandFailed)?;
    }
    let row = Row {
        status: DRAFT,
        account: *account,
        device: *device,
        platform: platform as u8,
        timestamp,
        aik_seed: codec::random()?,
        auth_scalar: auth_scalar()?,
        kdf_salt: codec::random()?,
        entropy: codec::random()?,
        challenge: challenge()?,
    };
    let mnemonic = row.mnemonic()?;
    // Exact capacity so the phrase is never left in a reallocated buffer.
    let len = mnemonic.words().map(str::len).sum::<usize>() + WORDS - 1;
    let mut phrase = String::with_capacity(len);
    for (i, w) in mnemonic.words().enumerate() {
        if i > 0 {
            phrase.push(' ');
        }
        phrase.push_str(w);
    }
    drop(mnemonic);
    diff.merge(row.put());
    Ok(Draft {
        diff,
        created_identity,
        phrase,
        challenge: row.challenge,
    })
}

/// Normalizes one answer: ASCII whitespace trimmed, ASCII lowercased.
fn answer_matches(answer: &str, word: &str) -> bool {
    let a = answer.trim_matches(|c: char| c.is_ascii_whitespace());
    a.len() == word.len() && a.bytes().zip(word.bytes()).all(|(x, y)| x.to_ascii_lowercase() == y)
}

/// Reconstruct the deterministic public enrollment anchor from local sealed
/// keys and the bound MLS identity. No DS bytes or host-selected AIK enter it.
fn initial_list(engine: &Engine, row: &Row, account_text: &str, device_text: &str)
    -> Result<crate::device_lists::SignedList, Code>
{
    let mls = engine.signature_public_key().ok_or(Code::CommandFailed)?;
    if mls.len() != 32 { return Err(Code::Internal); }
    let aik = row.aik();
    let aik_pub = aik.verifying_key().to_bytes();
    let auth_pub = row.auth()?.verifying_key().to_encoded_point(false);
    let platform = Platform::from_u8(row.platform)?;
    let list_body = format!(
        concat!(
            r#"{{"v":1,"user":"{user}","aik":"{aik}","gen":{gen},"seq":1,"prev":"{prev}","ts":{ts},"#,
            r#""devices":[{{"id":"{id}","mls":"{mls}","auth":"{auth}","platform":"{platform}","#,
            r#""approve":false,"added":{ts}}}]}}"#
        ),
        user = account_text,
        aik = to_b64(&aik_pub),
        gen = GENERATION,
        prev = to_b64(&[0u8; 32]),
        ts = row.timestamp,
        id = device_text,
        mls = to_b64(&mls),
        auth = to_b64(auth_pub.as_bytes()),
        platform = platform.as_str(),
    );
    let mut signed = Vec::with_capacity(LIST_DOMAIN.len() + list_body.len());
    signed.extend_from_slice(LIST_DOMAIN);
    signed.extend_from_slice(list_body.as_bytes());
    let signature = aik.sign(&signed).to_bytes();

    Ok(crate::device_lists::SignedList {
        list_body: to_b64(list_body.as_bytes()),
        list_signature: to_b64(&signature),
    })
}

pub(crate) fn confirmed_list(engine: &Engine, account_text: &str, device_text: &str)
    -> Result<crate::device_lists::SignedList, Code>
{
    let row = load(engine)?.ok_or(Code::CommandFailed)?;
    row.check_scope(&uuid(account_text)?, &uuid(device_text)?)?;
    if row.status != CONFIRMED { return Err(Code::CommandFailed); }
    initial_list(engine, &row, account_text, device_text)
}

/// Used only by the native-owned proposal builder, after full pinned policy
/// checks. No host-provided roster/body reaches this helper through the ABI.
pub(crate) fn sign_ordered_proposal(engine:&Engine,account:&str,device:&str,
    expected_aik:&str,body:&[u8])->Result<crate::device_lists::SignedList,Code> {
    let row=load(engine)?.ok_or(Code::CommandFailed)?;
    row.check_scope(&uuid(account)?,&uuid(device)?)?;
    if row.status!=CONFIRMED || body.is_empty() || body.len()>16384 {return Err(Code::CommandFailed)}
    let key=row.aik();
    if to_b64(&key.verifying_key().to_bytes())!=expected_aik {return Err(Code::CommandFailed)}
    let mut message=b"kachd/devlist/v2\0".to_vec();message.extend_from_slice(body);
    Ok(crate::device_lists::SignedList{list_body:to_b64(body),list_signature:to_b64(&key.sign(&message).to_bytes())})
}

/// `confirm_enrollment`: checks the challenged words, then signs list v1 and
/// wraps the AIK seed under the phrase. On success the row keeps the AIK and
/// auth key but no longer holds the phrase entropy or challenge.
pub(crate) fn confirm(
    engine: &Engine,
    account: &[u8; 16],
    device: &[u8; 16],
    account_text: &str,
    device_text: &str,
    answers: &[&str; CHALLENGE_WORDS],
) -> Result<Bundle, Code> {
    let mut row = load(engine)?.ok_or(Code::CommandFailed)?;
    if row.status != DRAFT {
        return Err(Code::CommandFailed);
    }
    row.check_scope(account, device)?;
    let mls = engine.signature_public_key().ok_or(Code::CommandFailed)?;
    if mls.len() != 32 {
        return Err(Code::Internal);
    }
    let mnemonic = row.mnemonic()?;
    let mut all = true;
    for (answer, &index) in answers.iter().zip(row.challenge.iter()) {
        let word = mnemonic.words().nth(index as usize).ok_or(Code::Internal)?;
        all &= answer_matches(answer, word);
    }
    drop(mnemonic);
    if !all {
        return Err(Code::CommandFailed);
    }

    let initial = initial_list(engine, &row, account_text, device_text)?;
    let aik_pub = row.aik().verifying_key().to_bytes();

    // Phrase KEK = HKDF-SHA-256(entropy, kdfSalt, info ‖ user); wraps the seed.
    let mut info = Vec::with_capacity(WRAP_INFO.len() + 16);
    let realm = crate::realm::current(engine)?;
    info.extend_from_slice(if realm.is_some() { b"kachd/v2/aik-wrap/phrase" } else { WRAP_INFO });
    if let Some(id) = &realm { info.extend_from_slice(id); }
    info.extend_from_slice(account);
    let mut kek = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&row.kdf_salt[..]), &row.entropy)
        .expand(&info, &mut kek[..])
        .map_err(|_| Code::Internal)?;
    let mut aad = Vec::with_capacity(WRAP_AAD.len() + 16 + 4 + 32);
    aad.extend_from_slice(if realm.is_some() { b"kachd/v2/aik-wrap" } else { WRAP_AAD });
    if let Some(id) = &realm { aad.extend_from_slice(id); }
    aad.extend_from_slice(account);
    aad.extend_from_slice(&GENERATION.to_be_bytes());
    aad.extend_from_slice(&aik_pub);
    let nonce: [u8; 12] = codec::random()?;
    let mut wrapped = Zeroizing::new(Vec::with_capacity(48));
    wrapped.extend_from_slice(&row.aik_seed);
    let tag = Aes256Gcm::new((&*kek).into())
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut wrapped)
        .map_err(|_| Code::Internal)?;
    wrapped.extend_from_slice(&tag);

    row.status = CONFIRMED;
    row.entropy.zeroize();
    row.challenge.zeroize();
    Ok(Bundle {
        diff: row.put(),
        list_body: initial.list_body,
        list_signature: initial.list_signature,
        wrap: PhraseWrap {
            v: if realm.is_some() { 2 } else { 1 },
            kind: "phrase",
            kdf_salt: to_b64(&row.kdf_salt),
            nonce: to_b64(&nonce),
            wrapped: to_b64(&wrapped),
            generation: GENERATION,
            realm_id: realm.as_ref().map(|id| codec::to_hex(id)),
        },
    })
}

/// `sign_device_challenge`: ECDSA-P256-SHA256 over
/// `"kachd/ds-auth/v1" ‖ nonce ‖ device`, raw `r ‖ s`. Confirmed devices only.
pub(crate) fn sign_challenge(
    engine: &Engine,
    account_text: &str,
    device_text: &str,
    nonce: &[u8; 32],
) -> Result<String, Code> {
    let account = uuid(account_text)?;
    let device = uuid(device_text)?;
    if !crate::device_lists::local_auth_allowed(engine, account_text, device_text)? {
        return Err(Code::CommandFailed);
    }
    let Some(row) = load(engine)? else { return crate::recovery_admission::sign_challenge(engine,account_text,device_text,nonce); };
    if row.status != CONFIRMED {
        return Err(Code::CommandFailed);
    }
    row.check_scope(&account, &device)?;
    let mut msg = [0u8; AUTH_DOMAIN.len() + 32 + 16];
    msg[..AUTH_DOMAIN.len()].copy_from_slice(AUTH_DOMAIN);
    msg[AUTH_DOMAIN.len()..AUTH_DOMAIN.len() + 32].copy_from_slice(nonce);
    msg[AUTH_DOMAIN.len() + 32..].copy_from_slice(&device);
    let signature: p256::ecdsa::Signature = row.auth()?.sign(&msg);
    Ok(to_b64(&signature.to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_is_canonical_lowercase() {
        let u = "0f8fad5b-d9cb-469f-a165-70867728950e";
        assert_eq!(uuid(u).unwrap()[..2], [0x0f, 0x8f]);
        assert!(uuid(&u.to_uppercase()).is_err());
        assert!(uuid("0f8fad5bd9cb469fa16570867728950e").is_err());
        assert!(uuid("0f8fad5b-d9cb-469f-a16570867728950e-").is_err());
        assert!(uuid("0f8fad5b-d9cb-469f-a165-70867728950g").is_err());
        assert!(uuid("acct-alice").is_err());
        assert!(uuid("0f8fad5b-d9cb-769f-a165-70867728950e").is_err());
        assert!(uuid("0f8fad5b-d9cb-469f-7165-70867728950e").is_err());
    }

    #[test]
    fn challenge_is_three_distinct_sorted_indexes() {
        for _ in 0..200 {
            let c = challenge().unwrap();
            assert!(c[0] < c[1] && c[1] < c[2] && c[2] < WORDS as u8);
        }
    }

    #[test]
    fn answers_trim_and_lowercase_ascii_only() {
        assert!(answer_matches("  Abandon\t", "abandon"));
        assert!(!answer_matches("abandon x", "abandon"));
        assert!(!answer_matches("abando", "abandon"));
        assert!(!answer_matches("\u{00a0}abandon", "abandon"));
    }

    #[test]
    fn row_roundtrip_and_rejection() {
        let row = Row {
            status: DRAFT,
            account: [1; 16],
            device: [2; 16],
            platform: Platform::Linux as u8,
            timestamp: MAX_TIMESTAMP,
            aik_seed: [3; 32],
            auth_scalar: [4; 32],
            kdf_salt: [5; 32],
            entropy: [6; 16],
            challenge: [0, 5, 11],
        };
        let enc = row.encode();
        let back = Row::decode(&enc).unwrap();
        assert!(back.encode() == enc);
        assert!(Row::decode(&enc[..ROW_LEN - 1]).is_err());
        let mut bad = enc.clone();
        bad[4] = 9;
        assert!(Row::decode(&bad).is_err());
        let mut confirmed = row;
        confirmed.status = CONFIRMED;
        assert!(Row::decode(&confirmed.encode()).is_err());
        confirmed.entropy.zeroize();
        confirmed.challenge.zeroize();
        assert!(Row::decode(&confirmed.encode()).is_ok());
        confirmed.entropy[0] = 1;
        assert!(Row::decode(&confirmed.encode()).is_err());
        confirmed.entropy.zeroize();
        confirmed.challenge[0] = 1;
        assert!(Row::decode(&confirmed.encode()).is_err());
    }
    fn confirmed_test_engine() -> (Engine, Row) {
        let account = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
        let device = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
        let mut engine = Engine::new(kachd_secure_core_spike::WirePolicy::PureCiphertext);
        engine.create_identity(format!("kachd/v1/{account}/{device}").as_bytes()).unwrap();
        let row = Row { status: CONFIRMED, account: uuid(account).unwrap(), device: uuid(device).unwrap(),
            platform: Platform::Macos as u8, timestamp: 1760000000000, aik_seed: [3;32],
            auth_scalar: [4;32], kdf_salt: [5;32], entropy: [0;16], challenge:[0;3] };
        engine.storage().values.write().unwrap().insert(ROW_KEY.to_vec(),row.encode());
        (engine,row)
    }
    #[test]
    fn own_anchor_has_reserved_capacity_after_peer_limit() {
        let (engine,_) = confirmed_test_engine();
        for i in 0..1024u128 {
            let mut key=b"kachd-native/v1/contact/".to_vec();key.extend_from_slice(&i.to_be_bytes());
            engine.storage().values.write().unwrap().insert(key,vec![]);
        }
        let before=engine.storage().values.read().unwrap().clone();
        let (diff,state)=crate::device_lists::read_own(&engine,"6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b","1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d").unwrap();
        assert_eq!(diff.puts[0].0,b"kachd-native/v1/own-list");
        assert_eq!(serde_json::to_value(state).unwrap()["status"],"pinned_enrollment");
        assert!(*engine.storage().values.read().unwrap()==before); // no mutation before host persistence
    }
    #[test]
    fn corrupt_enrollment_or_own_row_is_refused_without_state_changes() {
        let (engine,_) = confirmed_test_engine();
        let a="6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";let d="1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
        engine.storage().values.write().unwrap().insert(b"kachd-native/v1/own-list".to_vec(),vec![0]);
        let before=engine.storage().values.read().unwrap().clone();
        assert!(matches!(crate::device_lists::read_own(&engine,a,d),Err(Code::SnapshotRejected)));
        assert!(*engine.storage().values.read().unwrap()==before);
        engine.storage().values.write().unwrap().insert(ROW_KEY.to_vec(),vec![0]);
        let before=engine.storage().values.read().unwrap().clone();
        assert!(matches!(crate::device_lists::read_own(&engine,a,d),Err(Code::SnapshotRejected)));
        assert!(*engine.storage().values.read().unwrap()==before);
    }

}
