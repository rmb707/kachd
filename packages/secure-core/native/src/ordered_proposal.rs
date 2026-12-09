//! One retained own proposal per parent. A journal acknowledgement is not a
//! cancellation: a previously released signature may still reach a server.
use crate::{codec,device_lists::{self,Device},enrollment,ops::Code,
    ordered_admission::{Admission,Batch,State},ordered_history,revocation_intent};
use kachd_secure_core_spike::{Diff,Engine};
use serde::{Deserialize,Serialize};
pub(crate) const KEY:&[u8]=b"kachd-native/v1/ordered-proposal";
const MAX_BYTES:usize=128*1024;
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Stored {v:u8,user:String,parent_head:String,batch:Batch}
#[derive(Serialize)]
#[serde(rename_all="camelCase")]
pub(crate) struct Observation {status:&'static str,parent_head:Option<String>,batch:Option<Batch>}
#[derive(Serialize)]
struct Body<'a> {v:u8,user:&'a str,aik:&'a str,gen:u32,seq:u64,prev:&'a str,ts:u64,
    devices:&'a [Device],admissions:crate::admission_commitment::Commitment}
fn error(_:crate::ordered_admission::Error)->Code {Code::SnapshotRejected}
fn stored(engine:&Engine,user:&str)->Result<Option<Stored>,Code> {
    let values=engine.storage().values.read().map_err(|_|Code::Internal)?;
    let Some(bytes)=values.get(KEY) else{return Ok(None)};
    if bytes.len()>MAX_BYTES{return Err(Code::SnapshotRejected)}
    let record:Stored=serde_json::from_slice(bytes).map_err(|_|Code::SnapshotRejected)?;
    if record.v!=1 || record.user!=user{return Err(Code::SnapshotRejected)}
    Ok(Some(record))
}
fn validate(record:&Stored,state:&State,user:&str)->Result<State,Code> {
    let (list,_)=device_lists::verify_ordered(&record.batch.list,user).map_err(|_|Code::SnapshotRejected)?;
    if record.parent_head!=list.list.prev {return Err(Code::SnapshotRejected)}
    state.apply(&record.batch).map_err(error)
}
pub(crate) fn read(engine:&Engine,user:&str,device:&str)->Result<Observation,Code> {
    let Some(record)=stored(engine,user)? else{return Ok(Observation{status:"none",parent_head:None,batch:None})};
    let (_,state,blocked)=ordered_history::own_policy(engine,user,device)?;
    let candidate=validate(&record,&state,user)?;
    let current=state.view().map_err(error)?;
    let status=if blocked {"blocked"}else if current.sequence<candidate.view().map_err(error)?.sequence {"queued"}else{"observed"};
    Ok(Observation{status,parent_head:Some(record.parent_head),batch:Some(record.batch)})
}
/// Used by native admission to preserve a signed queued sibling as evidence.
/// Returns only an exact validated next policy; never supplies a new pin.
pub(crate) fn queued_policy(engine:&Engine,user:&str,state:&State)->Result<Option<State>,Code> {
    let Some(record)=stored(engine,user)? else{return Ok(None)};
    let candidate=validate(&record,state,user)?;
    if candidate.view().map_err(error)?.sequence>state.view().map_err(error)?.sequence {Ok(Some(candidate))}else{Ok(None)}
}
pub(crate) fn create(engine:&Engine,user:&str,device:&str,expected:&str,timestamp:u64,
    admissions:&[Admission],expected_body_hash:Option<&str>)->Result<(Diff,Observation),Code> {
    let (anchor,state,blocked)=ordered_history::own_policy(engine,user,device)?;
    let view=state.view().map_err(error)?;
    let local=anchor.local.as_ref().ok_or(Code::CommandFailed)?;
    if blocked || anchor.self_retired || view.head!=expected ||
        !view.eligible.iter().any(|d|d.id==local.id&&d.mls==local.mls&&d.auth==local.auth) {
        return Err(Code::CommandFailed);
    }
    if view.sequence>=crate::history_archive::MAX_LISTS as u64 {return Err(Code::StateTooLarge)}
    let current=device_lists::verify(&state.cached(view.sequence).map_err(error)?,user)
        .or_else(|_|device_lists::verify_ordered(&state.cached(view.sequence).map_err(error)?,user).map(|v|v.0))?;
    if timestamp>enrollment::MAX_TIMESTAMP{return Err(Code::InvalidInput)}
    let mut entries=Vec::with_capacity(admissions.len());
    for admission in admissions {
        let signed=state.cached(admission.reference_sequence).map_err(|_|Code::CommandFailed)?;
        let reference=device_lists::verify(&signed,user).or_else(|_|device_lists::verify_ordered(&signed,user).map(|v|v.0))?;
        let intent=revocation_intent::verify_at_reference(&admission.intent,&reference,user,&current.list.aik,1)?;
        entries.push((codec::b64(&intent.hash,32)?,intent.hash,admission.clone()));
    }
    entries.sort_by(|a,b|a.0.cmp(&b.0));
    let hashes=entries.iter().map(|v|v.1.clone()).collect::<Vec<_>>();
    let sorted=entries.into_iter().map(|v|v.2).collect::<Vec<_>>();
    let commitment=crate::admission_commitment::advance(&view.admissions.root,view.admissions.count,&hashes).map_err(|_|Code::CommandFailed)?;
    let body=serde_json::to_vec(&Body{v:2,user,aik:&current.list.aik,gen:1,seq:view.sequence+1,
        prev:&view.head,ts:timestamp,devices:&current.list.devices,admissions:commitment}).map_err(|_|Code::Internal)?;
    if expected_body_hash.is_some_and(|expected| {
        use sha2::{Digest,Sha256};
        codec::to_b64(&Sha256::digest(&body))!=expected
    }) {return Err(Code::CommandFailed)}
    if let Some(old)=stored(engine,user)? {
        let candidate=validate(&old,&state,user)?;
        if candidate.view().map_err(error)?.sequence>view.sequence {
            if codec::to_b64(&body)!=old.batch.list.list_body || sorted!=old.batch.admissions {return Err(Code::CommandFailed)}
            return Ok((Diff::default(),read(engine,user,device)?));
        }
    }
    let list=enrollment::sign_ordered_proposal(engine,user,device,&current.list.aik,&body)?;
    let batch=Batch{list,admissions:sorted};
    // Full native policy (including cutoff/global intent replay) must accept
    // before this signature can be persisted or released to the host.
    state.apply(&batch).map_err(|e|if e==crate::ordered_admission::Error::Limit{Code::StateTooLarge}else{Code::CommandFailed})?;
    let record=Stored{v:1,user:user.into(),parent_head:view.head.clone(),batch:batch.clone()};
    let bytes=serde_json::to_vec(&record).map_err(|_|Code::Internal)?;
    if bytes.len()>MAX_BYTES{return Err(Code::StateTooLarge)}
    Ok((Diff{puts:vec![(KEY.to_vec(),bytes)],deletes:vec![]},
        Observation{status:"queued",parent_head:Some(view.head),batch:Some(batch)}))
}
