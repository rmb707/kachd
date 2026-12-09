//! Sealed transaction adapter for the pure ordered policy. The existing
//! history slot is replaced, never duplicated; the v1 pin becomes a fenced
//! immutable origin. This is not a network freshness or MLS send policy.
use crate::{authority_history, device_lists::{self, OrderedAnchor, SignedList},
    ordered_admission::{Batch, Error, State as Policy}, ops::Code};
use kachd_secure_core_spike::{Diff, Engine};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Evidence { trusted: SignedList, conflicting: SignedList }
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
struct Stored {
    v: u8, user: String, aik: String, base_head: String, head: String,
    // Raw JSON avoids an extra base64 expansion of the compressed checkpoint.
    proof: Box<RawValue>, blocked: Option<Evidence>,
}
#[derive(Serialize)]
#[serde(rename_all="camelCase")]
pub(crate) struct Observation {
    user_id: String, status: &'static str,
    sequence: Option<u64>, head: Option<String>,
    admissions: Option<crate::admission_commitment::Commitment>,
    cutoff_count: usize, eligible_count: usize,
    self_retired: Option<bool>, evidence: Option<Evidence>,
}
fn empty(user:&str,status:&'static str)->Observation {
    Observation {user_id:user.into(),status,sequence:None,head:None,admissions:None,
        cutoff_count:0,eligible_count:0,self_retired:None,evidence:None}
}
fn err(error:Error)->Code { if error==Error::Limit {Code::StateTooLarge} else {Code::CommandFailed} }
fn checked(signed:&SignedList,user:&str)->Result<device_lists::Verified,Code> {
    device_lists::verify(signed,user).or_else(|_|device_lists::verify_ordered(signed,user).map(|(v,_)|v))
}
fn bytes(engine:&Engine,user:&str)->Result<Vec<u8>,Code> {
    engine.storage().values.read().map_err(|_|Code::Internal)?
        .get(&authority_history::key(user)?).cloned().ok_or(Code::CommandFailed)
}
fn load(engine:&Engine,user:&str,anchor:&OrderedAnchor)->Result<(Stored,Policy),Code> {
    let input=bytes(engine,user)?;
    if input.len()>crate::snapshot::MAX_SNAPSHOT_BYTES {return Err(Code::SnapshotRejected)}
    let stored:Stored=serde_json::from_slice(&input).map_err(|_|Code::SnapshotRejected)?;
    let origin=device_lists::verify(&anchor.signed,user).map_err(|_|Code::SnapshotRejected)?;
    if !anchor.active || stored.v!=4 || stored.user!=user || stored.aik!=origin.list.aik
        || stored.base_head!=origin.head || origin.list.gen!=1 {return Err(Code::SnapshotRejected)}
    let state=Policy::rebuild(user,&origin.list.aik,&origin.head,&stored.head,stored.proof.get().as_bytes())
        .map_err(|_|Code::SnapshotRejected)?;
    if let Some(e)=&stored.blocked {
        let trusted=checked(&e.trusted,user).map_err(|_|Code::SnapshotRejected)?;
        let incoming=checked(&e.conflicting,user).map_err(|_|Code::SnapshotRejected)?;
        if trusted.list.aik!=origin.list.aik || incoming.list.aik!=origin.list.aik
            || trusted.list.gen!=1 || incoming.list.gen!=1 || trusted.list.seq!=incoming.list.seq
            || trusted.head==incoming.head || state.cached(trusted.list.seq).map_err(|_|Code::SnapshotRejected)?!=e.trusted {
            return Err(Code::SnapshotRejected);
        }
    }
    Ok((stored,state))
}
fn retired(anchor:&OrderedAnchor,view:&crate::ordered_admission::View)->bool {
    anchor.self_retired || anchor.local.as_ref().is_some_and(|local|
        !view.eligible.iter().any(|d|d.id==local.id && d.mls==local.mls && d.auth==local.auth))
}
fn observation(user:&str,anchor:&OrderedAnchor,stored:&Stored,state:&Policy)->Result<Observation,Code> {
    let view=state.view().map_err(err)?;
    let own_retired=anchor.local.as_ref().map(|_|retired(anchor,&view));
    Ok(Observation {user_id:user.into(),status:if stored.blocked.is_some(){"blocked"}else{"ordered"},
        sequence:Some(view.sequence),head:Some(view.head),admissions:Some(view.admissions),
        cutoff_count:view.cutoffs.len(),eligible_count:if stored.blocked.is_some(){0}else{view.eligible.len()},
        self_retired:own_retired,
        evidence:stored.blocked.clone()})
}
pub(crate) fn read(engine:&Engine,user:&str,account:&str,device:&str)->Result<Observation,Code> {
    let Some(anchor)=device_lists::ordered_anchor(engine,user,account,device)? else {return Ok(empty(user,"unknown"))};
    if anchor.blocked {return Ok(empty(user,"blocked"))}
    if !anchor.active {return Ok(empty(user,"not_activated"))}
    let (stored,state)=load(engine,user,&anchor)?;
    observation(user,&anchor,&stored,&state)
}
pub(crate) fn verify(engine:&Engine,user:&str,account:&str,device:&str,batch:&Batch)->Result<(Diff,Observation),Code> {
    let anchor=device_lists::ordered_anchor(engine,user,account,device)?.ok_or(Code::CommandFailed)?;
    if anchor.blocked {return Ok((Diff::default(),empty(user,"blocked")))}
    let (mut stored,mut state)=if anchor.active {load(engine,user,&anchor)?} else {
        let origin=device_lists::verify(&anchor.signed,user)?;
        if origin.list.gen!=1 {return Err(Code::CommandFailed)}
        // Full authenticated genesis->existing native pin, never caller TOFU.
        let state=Policy::from_compressed_v1_history(user,&origin.list.aik,&origin.head,&bytes(engine,user)?).map_err(err)?;
        let stored=Stored {v:4,user:user.into(),aik:origin.list.aik,base_head:origin.head.clone(),head:origin.head,
            proof:RawValue::from_string(String::from_utf8(state.proof().map_err(err)?).map_err(|_|Code::Internal)?).map_err(|_|Code::Internal)?,blocked:None};
        (stored,state)
    };
    if stored.blocked.is_some() {return Ok((Diff::default(),observation(user,&anchor,&stored,&state)?))}
    if user==account {
        // A persisted proposal is already an authenticated signed statement.
        // A valid sibling at that sequence must become sticky fork evidence,
        // not silently replace it merely because network admission arrived first.
        if let Some(proposal)=crate::ordered_proposal::queued_policy(engine,account,&state)? {
            let incoming=checked(&batch.list,user)?;
            let proposed=proposal.view().map_err(err)?;
            if incoming.list.seq==proposed.sequence && incoming.list.aik==stored.aik && incoming.list.gen==1 {
                state=proposal;
            }
        }
    }
    let next=match state.apply(batch) {
        Ok(next)=>next,
        Err(Error::Fork)=>{
            // The core authenticates same-AIK/gen/sequence contradiction first.
            // Persist both exact signed artifacts instead of aborting the block.
            let incoming=checked(&batch.list,user)?;
            stored.blocked=Some(Evidence {trusted:state.cached(incoming.list.seq).map_err(err)?,conflicting:batch.list.clone()});
            state
        },
        Err(error)=>return Err(err(error)),
    };
    let view=next.view().map_err(err)?;
    stored.head=view.head.clone();
    stored.proof=RawValue::from_string(String::from_utf8(next.proof().map_err(err)?).map_err(|_|Code::Internal)?).map_err(|_|Code::Internal)?;
    let encoded=serde_json::to_vec(&stored).map_err(|_|Code::Internal)?;
    if encoded.len()>crate::snapshot::MAX_SNAPSHOT_BYTES {return Err(Code::StateTooLarge)}
    let mut diff=device_lists::activate_ordered(engine,user,account,retired(&anchor,&view))?;
    diff.puts.push((authority_history::key(user)?,encoded));
    // The outer transaction applies both rows and enforces aggregate8MiB,
    // including every other peer, MLS key and journal receipt before staging.
    Ok((diff,observation(user,&anchor,&stored,&next)?))
}
/// None means v1 remains active. An ordered origin never falls back to v1.
pub(crate) fn own_auth_allowed(engine:&Engine,account:&str,device:&str)->Result<Option<bool>,Code> {
    let Some(anchor)=device_lists::ordered_anchor(engine,account,account,device)? else {return Ok(None)};
    if !anchor.active {return Ok(None)}
    let (stored,state)=load(engine,account,&anchor)?;
    Ok(Some(!anchor.blocked && stored.blocked.is_none() && !retired(&anchor,&state.view().map_err(err)?)))
}

/// Full own proof for creation/readback. Callers decide whether retirement
/// permits their operation; reading a queued public proposal does not sign.
pub(crate) fn own_policy(engine:&Engine,account:&str,device:&str)
    ->Result<(OrderedAnchor,Policy,bool),Code> {
    effective_policy(engine,account,account,device)
}

/// Current complete proof under an existing native pin. Never creates TOFU and
/// never falls back to v1 after ordered activation. Callers enforce own role.
pub(crate) fn effective_policy(engine:&Engine,user:&str,account:&str,device:&str)
    ->Result<(OrderedAnchor,Policy,bool),Code> {
    let anchor=device_lists::ordered_anchor(engine,user,account,device)?.ok_or(Code::CommandFailed)?;
    let (state,blocked)=if anchor.active {
        let (stored,state)=load(engine,user,&anchor)?;
        (state,stored.blocked.is_some() || anchor.blocked)
    } else {
        let origin=device_lists::verify(&anchor.signed,user)?;
        if origin.list.gen!=1{return Err(Code::CommandFailed)}
        (Policy::from_compressed_v1_history(user,&origin.list.aik,&origin.head,&bytes(engine,user)?).map_err(err)?,anchor.blocked)
    };
    Ok((anchor,state,blocked))
}

/// A signing reference comes only from a complete native-owned proof. No DS
/// list, host-selected tuple/key or first-use pin can enter this operation.
pub(crate) fn own_intent_reference(engine:&Engine,account:&str,device:&str,target:&str)
    ->Result<(device_lists::Verified,crate::revocation_intent::Tuple),Code> {
    let (anchor,state,blocked)=own_policy(engine,account,device)?;
    let view=state.view().map_err(err)?;
    if blocked || retired(&anchor,&view){return Err(Code::CommandFailed)}
    let target=view.eligible.iter().find(|d|d.id==target).ok_or(Code::CommandFailed)?;
    let reference=checked(&state.cached(view.sequence).map_err(err)?,account)?;
    Ok((reference,crate::revocation_intent::Tuple{id:target.id.clone(),mls:target.mls.clone(),auth:target.auth.clone()}))
}


/// Own-account removal UI only. These IDs are not recipient tuples, MLS send
/// permission, a server freshness claim, or an effective revocation.
#[derive(Serialize)]
#[serde(rename_all="camelCase")]
pub(crate) struct DeviceManagement {
    user_id: String, sequence: u64, head: String, devices: Vec<RemovalTarget>,
}
#[derive(Serialize)]
#[serde(rename_all="camelCase")]
struct RemovalTarget { device_id: String, is_this_device: bool, platform: String }
pub(crate) fn own_device_management(engine:&Engine,account:&str,device:&str)->Result<DeviceManagement,Code> {
    let (anchor,state,blocked)=own_policy(engine,account,device)?;
    let view=state.view().map_err(err)?;
    if blocked || retired(&anchor,&view){return Err(Code::CommandFailed)}
    let local=anchor.local.as_ref().ok_or(Code::CommandFailed)?;
    // The platform is the signed token of the same verified list entry.
    let listed=state.eligible_platforms().map_err(err)?;
    if listed.len()!=view.eligible.len() || listed.iter().zip(&view.eligible).any(|((t,_),e)|t!=e) {return Err(Code::Internal)}
    let mut devices=listed.into_iter().map(|(d,platform)|RemovalTarget {
        is_this_device:d.id==local.id && d.mls==local.mls && d.auth==local.auth,
        device_id:d.id,
        platform,
    }).collect::<Vec<_>>();
    devices.sort_by(|a,b|a.device_id.cmp(&b.device_id));
    Ok(DeviceManagement {user_id:account.into(),sequence:view.sequence,head:view.head,devices})
}

/// Install only a fully verified retained recovery transition. No server pin.
pub(crate) fn install_recovered(user:&str,aik:&str,base_head:&str,state:&Policy)->Result<Diff,Code>{
    let view=state.view().map_err(err)?;
    let stored=Stored{v:4,user:user.into(),aik:aik.into(),base_head:base_head.into(),head:view.head,
        proof:RawValue::from_string(String::from_utf8(state.proof().map_err(err)?).map_err(|_|Code::Internal)?).map_err(|_|Code::Internal)?,blocked:None};
    let encoded=serde_json::to_vec(&stored).map_err(|_|Code::Internal)?;
    Ok(Diff{puts:vec![(authority_history::key(user)?,encoded)],deletes:vec![]})
}
