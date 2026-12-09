//! Strict cryptographic inspection of a signed revocation intent
//! (`kachd/revoke/v1`). Wire per
//! `docs/realign/NATIVE-REVOCATION-CONTRACT-CANDIDATE-20261025.md`; meaning per
//! `docs/realign/NATIVE-REVOCATION-ADMISSION-CANDIDATE-20261025.md`.
//!
//! A verified intent is only a PENDING, well-formed, correctly signed request
//! bound to one exact reference list. It is NOT an effective revocation, not a
//! tombstone and not an authority/admission decision: it never consults
//! cutoffs, freshness, other intents or the pinned authority history. The
//! caller must already hold the native cached, complete, pinned authority
//! history containing the reference head before calling, and must present the
//! result as pending admission (`effective: false`). The reference list is
//! never a pin; the expected user, AIK and generation come from that history.

use crate::device_lists::{self, Device, SignedList};
use crate::{codec, ops::Code};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(crate) const MAX_BODY_BYTES: usize = 2048;
const MAX_INTEGER: u64 = (1 << 53) - 1;
const DOMAIN: &[u8] = b"kachd/revoke/v1\0";

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignedIntent {
    pub statement_body: String,
    pub statement_signature: String,
}

/// An exact device tuple: UUID, MLS Ed25519 key, uncompressed P-256 auth key.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Tuple {
    pub(crate) id: String,
    pub(crate) mls: String,
    pub(crate) auth: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum Signer {
    /// Signs with its MLS Ed25519 key; the P-256 auth key never signs.
    Device { id: String, mls: String, auth: String },
    /// Signs with the expected trusted AIK. A struct variant so that unknown
    /// fields are refused (a unit variant would ignore them).
    Aik {},
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Body {
    v: u8,
    user: String,
    aik: String,
    gen: u32,
    reference: String,
    target: Tuple,
    signer: Signer,
    ts: u64,
}

/// Creates only a pending negative-authority artifact. It does not admit the
/// intent, advance a list or mutate retirement/cutoff policy.
pub(crate) fn create(engine:&kachd_secure_core_spike::Engine,user:&str,device:&str,
    target:&str,expected_head:&str,timestamp:u64)->Result<(u64,SignedIntent,VerifiedIntent),Code> {
    let (reference,target)=crate::ordered_history::own_intent_reference(engine,user,device,target)?;
    if reference.head!=expected_head || timestamp>MAX_INTEGER {return Err(Code::CommandFailed)}
    let local=reference.list.devices.iter().find(|d|d.id==device).ok_or(Code::CommandFailed)?;
    let public=engine.signature_public_key().ok_or(Code::CommandFailed)?;
    if codec::to_b64(&public)!=local.mls {return Err(Code::CommandFailed)}
    let body=Body{v:1,user:user.into(),aik:reference.list.aik.clone(),gen:1,
        reference:reference.head.clone(),target,
        signer:Signer::Device{id:local.id.clone(),mls:local.mls.clone(),auth:local.auth.clone()},ts:timestamp};
    let bytes=serde_json::to_vec(&body).map_err(|_|Code::Internal)?;
    let signature=engine.sign_revocation_intent(&bytes).map_err(|_|Code::CommandFailed)?;
    let intent=SignedIntent{statement_body:codec::to_b64(&bytes),statement_signature:codec::to_b64(&signature)};
    let checked=verify_at_reference(&intent,&reference,user,&reference.list.aik,1)?;
    Ok((reference.list.seq,intent,checked))
}

/// Inspection result. `hash` identifies the exact signed bytes, so a
/// reordered (still valid) body is a distinct intent. `timestamp` is the
/// signer's claim only; it establishes no order or freshness.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VerifiedIntent {
    pub(crate) hash: String,
    pub(crate) reference: String,
    pub(crate) target: Tuple,
    pub(crate) signer: Signer,
    pub(crate) timestamp: u64,
}

fn bytes(text: &str, size: usize) -> Result<Vec<u8>, Code> {
    let bytes = codec::b64(text, size)?;
    if bytes.len() != size || codec::to_b64(&bytes) != text {
        return Err(Code::InvalidInput);
    }
    Ok(bytes)
}

fn key(text: &str) -> Result<VerifyingKey, Code> {
    let raw: [u8; 32] = bytes(text, 32)?.try_into().map_err(|_| Code::InvalidInput)?;
    VerifyingKey::from_bytes(&raw).map_err(|_| Code::InvalidInput)
}

fn tuple(id: &str, mls: &str, auth: &str) -> Result<(), Code> {
    device_lists::user_id(id)?;
    bytes(mls, 32)?;
    let auth = bytes(auth, 65)?;
    if auth[0] != 4 || p256::PublicKey::from_sec1_bytes(&auth).is_err() {
        return Err(Code::InvalidInput);
    }
    Ok(())
}

fn listed(devices: &[Device], id: &str, mls: &str, auth: &str) -> bool {
    devices
        .iter()
        .any(|d| d.id == id && d.mls == mls && d.auth == auth)
}

/// Encoding bounds only, for request parsing; proves nothing about content.
pub(crate) fn bounded(input: &SignedIntent) -> Result<(), Code> {
    let body = codec::b64(&input.statement_body, MAX_BODY_BYTES)?;
    if body.is_empty() || codec::to_b64(&body) != input.statement_body {
        return Err(Code::InvalidInput);
    }
    bytes(&input.statement_signature, 64)?;
    Ok(())
}

/// Verifies `input` against the expected context `user`/`aik`/`generation`
/// (from the caller's pinned authority history, never from `reference`) and
/// the exact signed `reference` list whose head the body binds.
///
/// Errors: `InvalidInput` for any malformed/non-canonical encoding or an
/// unsupported generation; `CommandFailed` for a well-formed intent that does
/// not bind this context, reference or membership, or whose signature fails.
/// Approval privilege is not consulted: any listed device may sign for itself
/// or a sibling.
pub(crate) fn verify(
    input: &SignedIntent,
    reference: &SignedList,
    user: &str,
    aik: &str,
    generation: u32,
) -> Result<VerifiedIntent, Code> {
    bounded(input)?;
    device_lists::user_id(user)?;
    key(aik)?;
    if generation != 1 {
        return Err(Code::InvalidInput);
    }
    let checked = device_lists::verify(reference, user)?;
    if checked.list.aik != aik || checked.list.gen != generation {
        return Err(Code::CommandFailed);
    }

    verify_at_reference(input, &checked, user, aik, generation)
}

pub(crate) fn verify_at_reference(input: &SignedIntent, checked: &device_lists::Verified, user: &str, aik: &str, generation: u32) -> Result<VerifiedIntent, Code> {
    bounded(input)?;
    device_lists::user_id(user)?;
    if generation != 1 || checked.list.user != user || checked.list.aik != aik || checked.list.gen != generation { return Err(Code::CommandFailed); }
    let aik_key = key(aik)?;
    let raw = codec::b64(&input.statement_body, MAX_BODY_BYTES)?;
    // Compact ASCII only: no whitespace/escapes, no arrays (serde would accept
    // a struct as a sequence) and no negative literals (`-0` aliases 0).
    // Struct deserialization rejects duplicate/unknown keys and float or
    // exponent integers. Field order is free; signed bytes are never rebuilt.
    if raw
        .iter()
        .any(|b| !b.is_ascii() || b.is_ascii_whitespace() || matches!(b, b'\\' | b'['))
        || raw.windows(2).any(|w| w == b":-")
        || raw.first() != Some(&b'{')
    {
        return Err(Code::InvalidInput);
    }
    let body: Body = serde_json::from_slice(&raw).map_err(|_| Code::InvalidInput)?;
    if body.v != 1 || body.gen == 0 || body.ts > MAX_INTEGER {
        return Err(Code::InvalidInput);
    }
    device_lists::user_id(&body.user)?;
    bytes(&body.aik, 32)?;
    bytes(&body.reference, 32)?;
    tuple(&body.target.id, &body.target.mls, &body.target.auth)?;
    let signer_key = match &body.signer {
        Signer::Device { id, mls, auth } => {
            tuple(id, mls, auth)?;
            key(mls)?
        }
        Signer::Aik {} => aik_key,
    };
    let signature = Signature::from_slice(&bytes(&input.statement_signature, 64)?)
        .map_err(|_| Code::InvalidInput)?;

    if body.user != user
        || body.aik != aik
        || body.gen != generation
        || body.reference != checked.head
        || !listed(&checked.list.devices, &body.target.id, &body.target.mls, &body.target.auth)
    {
        return Err(Code::CommandFailed);
    }
    if let Signer::Device { id, mls, auth } = &body.signer {
        if !listed(&checked.list.devices, id, mls, auth) {
            return Err(Code::CommandFailed);
        }
    }
    let mut signed = DOMAIN.to_vec();
    signed.extend_from_slice(&raw);
    signer_key
        .verify_strict(&signed, &signature)
        .map_err(|_| Code::CommandFailed)?;

    let mut hash = Sha256::new();
    hash.update(&signed);
    hash.update(signature.to_bytes());
    Ok(VerifiedIntent {
        hash: codec::to_b64(&hash.finalize()),
        reference: body.reference,
        target: body.target,
        signer: body.signer,
        timestamp: body.ts,
    })
}

#[cfg(test)]
#[path = "revocation_intent_tests.rs"]
mod tests;
