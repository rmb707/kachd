//! Recoverable initial DM commit, never delivery acceptance or send permission.
use crate::{codec,command::{MAX_WIRE_BYTES,MAX_WELCOME_BYTES},enrollment,ops::Code,recipient_keys};
use kachd_secure_core_spike::{Diff,Engine};
use kachd_secure_core_spike::roster::{KachdRosterV1,RosterJson};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::collections::{BTreeMap,BTreeSet};
use crate::snapshot::RowView;

const PREFIX:&[u8]=b"kachd-native/v1/dm-candidate/";
const CLOSURE_PREFIX:&[u8]=b"kachd-native/v1/dm-closure/";
const ADMISSION_PREFIX:&[u8]=b"kachd-native/v1/dm-admission/";
const PROOF_PREFIX:&[u8]=b"kachd-native/v1/dm-proof/";
const USE_PREFIX:&[u8]=b"kachd-native/v1/dm-kp-use/";
const MAX_PENDING:usize=32;
const MAX_RECORDS:usize=4096;
const MAX_ROW:usize=2*1024*1024;
const MAX_HEADER:usize=16384;
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Body {
    pub(crate) conversation_id:String,pub(crate) peer_user_id:String,pub(crate) creator_user_id:String,pub(crate) creator_device_id:String,
    pub(crate) group_id:String,pub(crate) own_head:String,pub(crate) peer_head:String,pub(crate) epoch:u64,
    pub(crate) header:String,pub(crate) commit:String,pub(crate) welcome:String,pub(crate) group_info:String,pub(crate) key_package_refs:Vec<String>,
    /// Group DMs only: every user of the roster (sorted, the creator, who is
    /// the owner, included) with the head the creator used. Then
    /// `peer_user_id` and `peer_head` are empty. Absent for a one-to-one DM,
    /// whose bytes and hash are unchanged.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub(crate) roster:Option<Vec<UserHead>>,
}
/// A roster user and the head of its verified device policy.
#[derive(Clone,Debug,Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct UserHead {pub(crate) u:String,pub(crate) h:String}
/// Group DM roster size (design §6.4: 3 to 10 people, the owner included).
pub(crate) const MIN_GROUP_USERS:usize=3;
pub(crate) const MAX_GROUP_USERS:usize=10;
impl Body {
    pub(crate) fn is_group(&self)->bool {self.roster.is_some()}
    /// Every user at creation with its creation head: (creator, peer) for a
    /// one-to-one DM, the sorted roster for a group DM.
    pub(crate) fn users(&self)->Vec<(String,String)> {
        match &self.roster {
            Some(r)=>r.iter().map(|x|(x.u.clone(),x.h.clone())).collect(),
            None=>vec![(self.creator_user_id.clone(),self.own_head.clone()),(self.peer_user_id.clone(),self.peer_head.clone())],
        }
    }
    pub(crate) fn has_user(&self,user:&str)->bool {self.users().iter().any(|(u,_)|u==user)}
    /// The `kachd_roster_v1` the group was created with.
    pub(crate) fn creation_roster(&self)->Result<RosterJson,Code> {
        match &self.roster {
            None=>roster(&self.conversation_id,&self.creator_user_id,&self.peer_user_id),
            Some(r)=>group_roster(&self.conversation_id,&self.creator_user_id,r.iter().map(|x|x.u.as_str()),1),
        }
    }
}
/// A group DM roster (kind 2): the owner and every user, no name commitment.
pub(crate) fn group_roster<'a>(conversation:&str,owner:&str,users:impl Iterator<Item=&'a str>,version:u32)->Result<RosterJson,Code>{
    let mut members=users.map(|u|Ok(codec::to_hex(&enrollment::uuid(u)?))).collect::<Result<Vec<_>,Code>>()?;members.sort();
    Ok(RosterJson {kind:2,conversation_id:codec::to_hex(&enrollment::uuid(conversation)?),
        owner:codec::to_hex(&enrollment::uuid(owner)?),members,meta_commitment:codec::to_hex(&[0u8;32]),version})
}
/// Shape of a group roster: 3 to 10 sorted, unique users with canonical
/// 32-byte heads, the owner among them.
pub(crate) fn check_users(users:&[UserHead],owner:&str)->Result<(),Code>{
    if !(MIN_GROUP_USERS..=MAX_GROUP_USERS).contains(&users.len()){return Err(Code::InvalidInput)}
    let mut previous:Option<&str>=None;
    for x in users {
        enrollment::uuid(&x.u)?;
        let h=codec::b64(&x.h,32)?;
        if h.len()!=32||codec::to_b64(&h)!=x.h||previous.is_some_and(|p|p>=x.u.as_str()){return Err(Code::InvalidInput)}
        previous=Some(&x.u);
    }
    if !users.iter().any(|x|x.u==owner){return Err(Code::InvalidInput)}
    Ok(())
}
/// The public shape of a creation body that does not depend on who reads
/// it: peer fields for a one-to-one DM, the roster for a group DM.
pub(crate) fn check_shape(b:&Body)->Result<(),Code>{
    match &b.roster {
        None=>{enrollment::uuid(&b.peer_user_id)?;if b.creator_user_id==b.peer_user_id{return Err(Code::InvalidInput)}}
        Some(r)=>{
            check_users(r,&b.creator_user_id)?;
            if !b.peer_user_id.is_empty()||!b.peer_head.is_empty()||r.iter().find(|x|x.u==b.creator_user_id).map(|x|&x.h)!=Some(&b.own_head){return Err(Code::InvalidInput)}
        }
    }
    Ok(())
}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Candidate {pub(crate) body:Body,pub(crate) hash:String}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Record {v:u8,request_digest:String,candidate:Candidate}
#[derive(Serialize)]
pub(crate) struct Observation {status:&'static str,candidate:Option<Candidate>}
impl Observation{pub(crate) fn status_for_inbound(&self)->&str{self.status}}
#[derive(Clone,Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Add {pub(crate) u:String,pub(crate) d:String}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Header {pub(crate) v:u8,pub(crate) epoch:u64,pub(crate) kind:String,pub(crate) notify:bool,pub(crate) adds:Vec<Add>,pub(crate) removes:Vec<String>}

pub(crate) fn has_state(rows:&dyn RowView)->bool {
    [PREFIX,USE_PREFIX,ADMISSION_PREFIX,CLOSURE_PREFIX,PROOF_PREFIX].iter().any(|p|rows.any_prefix(p))||crate::dm_inbound::has_state(rows)||crate::dm_members::has_state(rows)
}
pub(crate) fn has_admission(rows:&dyn RowView)->bool {rows.any_prefix(ADMISSION_PREFIX)}
pub(crate) fn has_closure(rows:&dyn RowView)->bool {rows.any_prefix(CLOSURE_PREFIX)}
/// Row-key prefix of retained candidates (keyed by the raw group id).
pub(crate) const CANDIDATE_PREFIX:&[u8]=PREFIX;
/// The conversation of a retained candidate row. Index use only: the row is
/// fully validated wherever a command uses it.
pub(crate) fn conversation_of(value:&[u8])->Option<String>{
    #[derive(Deserialize)] struct B{#[serde(rename="conversationId")] conversation_id:String}
    #[derive(Deserialize)] struct C{body:B}
    #[derive(Deserialize)] struct R{candidate:C}
    serde_json::from_slice::<R>(value).ok().map(|r|r.candidate.body.conversation_id)
}
fn proof_key(gid:&[u8])->Vec<u8>{let mut k=PROOF_PREFIX.to_vec();k.extend_from_slice(gid);k}
fn closure_key(gid:&[u8])->Vec<u8>{let mut k=CLOSURE_PREFIX.to_vec();k.extend_from_slice(gid);k}
fn admission_key(gid:&[u8])->Vec<u8>{let mut k=ADMISSION_PREFIX.to_vec();k.extend_from_slice(gid);k}
fn key(gid:&[u8])->Vec<u8>{let mut k=PREFIX.to_vec();k.extend_from_slice(gid);k}
pub(crate) fn hash(body:&Body)->Result<String,Code>{
    // A group body has its own domain and appends the roster (users, heads).
    let mut h=Sha256::new();
    h.update(if body.roster.is_some(){b"kachd/native/dm-candidate/v2\0".as_slice()}else{b"kachd/native/dm-candidate/v1\0".as_slice()});
    h.update(body.epoch.to_be_bytes());
    for field in [&body.conversation_id,&body.peer_user_id,&body.creator_user_id,&body.creator_device_id,
        &body.group_id,&body.own_head,&body.peer_head,&body.header,&body.commit,&body.welcome,&body.group_info] {
        h.update((field.len() as u32).to_be_bytes());h.update(field.as_bytes());
    }
    h.update((body.key_package_refs.len() as u32).to_be_bytes());
    for field in &body.key_package_refs{h.update((field.len() as u32).to_be_bytes());h.update(field.as_bytes());}
    if let Some(r)=&body.roster {
        h.update((r.len() as u32).to_be_bytes());
        for x in r {for field in [&x.u,&x.h]{h.update((field.len() as u32).to_be_bytes());h.update(field.as_bytes());}}
    }
    Ok(codec::to_b64(&h.finalize()))
}
fn use_key(reference:&str)->Result<Vec<u8>,Code>{
    let bytes=codec::b64(reference,32)?;
    if bytes.len()!=32 || codec::to_b64(&bytes)!=reference{return Err(Code::SnapshotRejected)}
    let mut k=USE_PREFIX.to_vec();k.extend_from_slice(&bytes);Ok(k)
}

pub(crate) fn roster(conversation:&str,account:&str,peer:&str)->Result<RosterJson,Code>{
    let mut members=vec![codec::to_hex(&enrollment::uuid(account)?),codec::to_hex(&enrollment::uuid(peer)?)];members.sort();
    Ok(RosterJson {kind:1,conversation_id:codec::to_hex(&enrollment::uuid(conversation)?),
        owner:codec::to_hex(&[0u8;16]),members,meta_commitment:codec::to_hex(&[0u8;32]),version:1})
}
fn uuid()->Result<String,Code>{
    let mut bytes:[u8;16]=codec::random()?;bytes[6]=(bytes[6]&15)|64;bytes[8]=(bytes[8]&63)|128;
    let h=codec::to_hex(&bytes);Ok(format!("{}-{}-{}-{}-{}",&h[..8],&h[8..12],&h[12..16],&h[16..20],&h[20..]))
}
fn observation(candidate:Option<Candidate>)->Observation {
    Observation {status:if candidate.is_some(){"pending"}else{"none"},candidate}
}
/// The current library refuses every prototype state-advancing path for a
/// policy-owned candidate. This does not qualify an older native binary.
pub(crate) fn allow_prototype(engine:&Engine,gid:&[u8])->Result<(),Code>{
    if engine.storage().values.read().map_err(|_|Code::Internal)?.contains_key(&key(gid)) || crate::dm_inbound::owns_group(engine,gid)? {
        return Err(Code::CommandFailed)
    }
    Ok(())
}
fn validate(engine:&Engine,k:&[u8],row:&Record,account:&str,device:&str,require_markers:bool,admitted:bool)->Result<(),Code>{
    let b=&row.candidate.body;
    let bad=||Code::SnapshotRejected;
    let gid=enrollment::uuid(&b.group_id).map_err(|_|bad())?;
    enrollment::uuid(&b.conversation_id).map_err(|_|bad())?;
    check_shape(b).map_err(|_|bad())?;
    if row.v!=1 || codec::fixed_hex::<32>(&row.request_digest).is_err() || gid[6]>>4!=4 ||
        k!=key(&gid) || b.creator_user_id!=account || b.creator_device_id!=device ||
        b.peer_user_id==account || b.epoch!=0 || row.candidate.hash!=hash(b)? {
        return Err(bad())
    }
    for h in if b.is_group(){vec![&b.own_head]}else{vec![&b.own_head,&b.peer_head]} {
        let bytes=codec::b64(h,32).map_err(|_|bad())?;
        if bytes.len()!=32 || codec::to_b64(&bytes)!=*h{return Err(bad())}
    }
    let header=codec::b64(&b.header,MAX_HEADER).map_err(|_|bad())?;
    if codec::to_b64(&header)!=b.header{return Err(bad())}
    let h:Header=serde_json::from_slice(&header).map_err(|_|bad())?;
    if h.v!=1 || h.epoch!=0 || h.kind!="commit" || h.notify || !h.removes.is_empty() ||
        !(1..=63).contains(&h.adds.len()) || serde_json::to_vec(&h).map_err(|_|bad())?!=header {
        return Err(bad())
    }
    if b.key_package_refs.len()!=h.adds.len(){return Err(bad())}
    let mut refs=BTreeSet::new();
    for reference in &b.key_package_refs {
        let k=use_key(reference).map_err(|_|bad())?;
        if !refs.insert(reference){return Err(bad())}
        if require_markers && engine.storage().values.read().map_err(|_|Code::Internal)?.get(&k).map(Vec::as_slice)!=Some(gid.as_slice()) {
            return Err(bad())
        }
    }
    let mut seen=BTreeSet::new();let mut previous=None;
    for add in &h.adds {
        enrollment::uuid(&add.d).map_err(|_|bad())?;
        if !b.has_user(&add.u) || (add.u==account && add.d==device) ||
            !seen.insert((&add.u,&add.d)) || previous.is_some_and(|p|p>=(&add.u,&add.d)) {return Err(bad())}
        previous=Some((&add.u,&add.d));
    }
    // Every other user (the peer, or each roster user) has a device in it.
    if b.users().iter().any(|(u,_)|u!=account&&!h.adds.iter().any(|a|&a.u==u)){return Err(bad())}
    let wire=codec::hex_nonempty(&b.commit,MAX_WIRE_BYTES).map_err(|_|bad())?;
    codec::hex_nonempty(&b.welcome,MAX_WELCOME_BYTES).map_err(|_|bad())?;
    codec::hex_nonempty(&b.group_info,MAX_WELCOME_BYTES).map_err(|_|bad())?;
    let actual=kachd_secure_core_spike::engine::private_message_header(&wire).map_err(|_|bad())?;
    let mut aad=b"kachd/dh/v1".to_vec();aad.extend_from_slice(&Sha256::digest(&header));
    if actual.group_id!=gid || actual.epoch!=0 || !actual.is_commit || actual.aad!=aad {return Err(bad())}
    // Stage 5: after a membership commit (or with one pending) the engine
    // must match the recorded membership history instead of epoch 1.
    // (check_engine also checks the roster of the latest epoch.)
    if admitted && crate::dm_members::changed(engine,&gid)? {
        crate::dm_members::check_engine(engine,account,device,&row.candidate).map_err(|_|bad())?;
        return Ok(())
    } else if engine.epoch(&gid).map_err(|_|bad())?!=u64::from(admitted) || engine.has_pending_commit(&gid).map_err(|_|bad())?==admitted {
        return Err(bad())
    }
    let actual=engine.roster(&gid).map_err(|_|bad())?.ok_or_else(bad)?;
    let expected=b.creation_roster().map_err(|_|bad())?;
    if actual.kind!=expected.kind || actual.conversation_id!=expected.conversation_id ||
        actual.owner!=expected.owner || actual.members!=expected.members ||
        actual.meta_commitment!=expected.meta_commitment || actual.version!=expected.version {return Err(bad())}
    Ok(())
}
fn rows(engine:&Engine,account:&str,device:&str)->Result<Vec<(Vec<u8>,Record)>,Code>{
    let entries=engine.storage().values.read().map_err(|_|Code::Internal)?.iter()
        .filter(|(k,_)|k.starts_with(PREFIX)).map(|(k,v)|(k.clone(),v.clone())).collect::<Vec<_>>();
    if entries.len()>MAX_RECORDS{return Err(Code::SnapshotRejected)}
    // Admission rows are never meaningful without their exact retained candidate.
    {let values=engine.storage().values.read().map_err(|_|Code::Internal)?;
     for k in values.keys().filter(|k|k.starts_with(ADMISSION_PREFIX)||k.starts_with(CLOSURE_PREFIX)||k.starts_with(PROOF_PREFIX)) {
         let prefix=if k.starts_with(ADMISSION_PREFIX){ADMISSION_PREFIX}else if k.starts_with(CLOSURE_PREFIX){CLOSURE_PREFIX}else{PROOF_PREFIX};
         let gid=&k[prefix.len()..];
         if gid.len()!=16 || !values.contains_key(&key(gid)){return Err(Code::SnapshotRejected)}
     }}
    let records=entries.into_iter().map(|(k,v)|{
        if v.len()>MAX_ROW{return Err(Code::SnapshotRejected)}
        let row:Record=serde_json::from_slice(&v).map_err(|_|Code::SnapshotRejected)?;
        let admission=load_admission(engine,&row,account,device)?;
        let closure=load_closure(engine,&row,account,device)?;
        if admission.is_some()&&closure.is_some(){return Err(Code::SnapshotRejected)}
        validate(engine,&k,&row,account,device,true,admission.is_some())?;load_proof(engine,&row)?;Ok((k,row))
    }).collect::<Result<Vec<_>,Code>>()?;
    let mut active=BTreeSet::new();let mut closed_orders=BTreeSet::new();let mut pending=0;
    for(_,row)in &records{
        let conversation=&row.candidate.body.conversation_id;
        if let Some(closed)=load_closure(engine,row,account,device)?{
            if !closed_orders.insert((conversation.clone(),closed.order)){return Err(Code::SnapshotRejected)}
        }else{
            if !active.insert(conversation){return Err(Code::SnapshotRejected)}
            pending+=usize::from(load_admission(engine,row,account,device)?.is_none());
        }
    }
    let mut counters=BTreeMap::<String,u32>::new();
    for(conversation,order)in closed_orders{let expected=counters.entry(conversation).or_default();*expected+=1;if order!=*expected{return Err(Code::SnapshotRejected)}}
    if pending>MAX_PENDING{return Err(Code::SnapshotRejected)}
    Ok(records)
}
pub(crate) fn read(engine:&Engine,account:&str,device:&str,conversation:&str)->Result<Observation,Code>{
    let mut active=None;let mut closed=None;let mut latest=0;
    for(_,row)in rows(engine,account,device)?{
        if row.candidate.body.conversation_id!=conversation{continue}
        if let Some(closure)=load_closure(engine,&row,account,device)?{
            if closure.order>latest{latest=closure.order;closed=Some(row.candidate);}
        }else{
            let admitted=load_admission(engine,&row,account,device)?.is_some();
            active=Some(Observation{status:if admitted{"admitted"}else{"pending"},candidate:Some(row.candidate)});
        }
    }
    if let Some(active)=active{return Ok(active)}
    if let Some(candidate)=closed{return Ok(Observation{status:"closed",candidate:Some(candidate)})}
    Ok(observation(None))
}
pub(crate) fn admitted_candidate(engine:&Engine,account:&str,device:&str,conversation:&str,group:&str)->Result<Option<Candidate>,Code>{
 let observed=read(engine,account,device,conversation)?;
 Ok(observed.candidate.filter(|c|observed.status=="admitted"&&c.body.group_id==group))
}
/// A new first-generation group must never shadow retained history. Only
/// definitively closed, never-admitted local candidates may share this CID.
pub(crate) fn reject_existing_conversation(engine:&Engine,account:&str,device:&str,conversation:&str)->Result<(),Code>{
    let mut closed=BTreeSet::new();
    for(_,row)in rows(engine,account,device)?{
        if row.candidate.body.conversation_id==conversation&&load_closure(engine,&row,account,device)?.is_some(){closed.insert(codec::to_hex(&enrollment::uuid(&row.candidate.body.group_id)?));}
    }
    let cid=codec::to_hex(&enrollment::uuid(conversation)?);
    for group in engine.group_ids().map_err(|_|Code::CommandFailed)?{
        let gid=codec::hex_nonempty(&group,crate::command::MAX_GROUP_ID_BYTES)?;
        let roster=engine.roster(&gid).map_err(|_|Code::CommandFailed)?.ok_or(Code::CommandFailed)?;
        if roster.conversation_id==cid&&!closed.contains(&group){return Err(Code::CommandFailed)}
    }Ok(())
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare(engine:&Engine,account:&str,device:&str,conversation:&str,peer:&str,
    own_head:&str,peer_head:&str,packages:&[Vec<u8>],request:&[u8;32])->Result<(Diff,Observation),Code>{
    prepare_with(engine,account,device,conversation,Peers::One{peer,own_head,peer_head},packages,request)
}
/// Group DM creation: this account is the owner; `users` is the whole
/// roster (this account included) with the heads the host just synced.
pub(crate) fn prepare_group(engine:&Engine,account:&str,device:&str,conversation:&str,users:&[UserHead],
    packages:&[Vec<u8>],request:&[u8;32])->Result<(Diff,Observation),Code>{
    check_users(users,account)?;
    prepare_with(engine,account,device,conversation,Peers::Group(users),packages,request)
}
enum Peers<'a>{One{peer:&'a str,own_head:&'a str,peer_head:&'a str},Group(&'a [UserHead])}
fn prepare_with(engine:&Engine,account:&str,device:&str,conversation:&str,peers:Peers,
    packages:&[Vec<u8>],request:&[u8;32])->Result<(Diff,Observation),Code>{
    if crate::dm_inbound::contains_conversation(engine,account,device,conversation)?||crate::dm_members::contains_conversation(engine,account,device,conversation)?{return Err(Code::CommandFailed)}
    let resolved=match &peers {
        Peers::One{peer,own_head,peer_head}=>recipient_keys::resolve(engine,account,device,peer,own_head,peer_head,packages)?,
        Peers::Group(users)=>recipient_keys::resolve_group(engine,account,device,users,packages)?,
    };
    let records=rows(engine,account,device)?;
    for (_,row) in &records {
        if row.candidate.body.conversation_id==conversation {
            if load_closure(engine,row,account,device)?.is_some(){continue}
            if load_admission(engine,row,account,device)?.is_some(){return Err(Code::CommandFailed)}
            if row.request_digest!=codec::to_hex(request){return Err(Code::CommandFailed)}
            return Ok((Diff::default(),observation(Some(row.candidate.clone()))))
        }
    }
    reject_existing_conversation(engine,account,device,conversation)?;
    let pending=records.iter().try_fold(0usize,|n,(_,row)|->Result<usize,Code>{Ok(n+usize::from(load_admission(engine,row,account,device)?.is_none()&&load_closure(engine,row,account,device)?.is_none()))})?;
    if pending>=MAX_PENDING || records.len()>=MAX_RECORDS{return Err(Code::StateTooLarge)}
    for recipient in &resolved.inspection.devices {
        if engine.storage().values.read().map_err(|_|Code::Internal)?.contains_key(&use_key(&recipient.key_package_ref)?) {
            return Err(Code::CommandFailed)
        }
    }
    let group=uuid()?;let gid=enrollment::uuid(&group)?;
    if engine.group_ids().map_err(|_|Code::CommandFailed)?.contains(&codec::to_hex(&gid)) {return Err(Code::CommandFailed)}
    let (peer_user,peer_head,listed)=match &peers {
        Peers::One{peer,peer_head,..}=>(peer.to_string(),peer_head.to_string(),None),
        Peers::Group(users)=>(String::new(),String::new(),Some(users.to_vec())),
    };
    let expected=match &listed {None=>roster(conversation,account,&peer_user)?,Some(users)=>group_roster(conversation,account,users.iter().map(|x|x.u.as_str()),1)?};
    let roster=KachdRosterV1::try_from(&expected).map_err(|_|Code::CommandFailed)?
        .encode().map_err(|_|Code::CommandFailed)?;
    let header=Header {v:1,epoch:0,kind:"commit".into(),notify:false,
        adds:resolved.inspection.devices.iter().map(|d|Add {u:d.user_id.clone(),d:d.device_id.clone()}).collect(),removes:vec![]};
    let header=serde_json::to_vec(&header).map_err(|_|Code::Internal)?;
    if header.len()>MAX_HEADER{return Err(Code::StateTooLarge)}
    let mut aad=b"kachd/dh/v1".to_vec();aad.extend_from_slice(&Sha256::digest(&header));
    let mut diff=engine.create_group(&gid,&roster).map_err(|_|Code::CommandFailed)?;
    let (out,commit_diff)=engine.commit(&gid,&resolved.packages,&[],None,&aad,false).map_err(|_|Code::CommandFailed)?;
    diff.merge(commit_diff);
    let body=Body {conversation_id:conversation.into(),peer_user_id:peer_user,creator_user_id:account.into(),creator_device_id:device.into(),
        group_id:group,own_head:resolved.inspection.own_head,peer_head:if listed.is_some(){peer_head}else{resolved.inspection.peer_head},epoch:out.epoch,
        header:codec::to_b64(&header),commit:out.commit,welcome:out.welcome.ok_or(Code::CommandFailed)?,group_info:out.group_info.ok_or(Code::CommandFailed)?,
        key_package_refs:resolved.inspection.devices.iter().map(|d|d.key_package_ref.clone()).collect(),roster:listed};
    let candidate=Candidate {hash:hash(&body)?,body};
    let row=Record {v:1,request_digest:codec::to_hex(request),candidate};let k=key(&gid);
    validate(engine,&k,&row,account,device,false,false)?;
    let bytes=serde_json::to_vec(&row).map_err(|_|Code::Internal)?;
    if bytes.len()>MAX_ROW{return Err(Code::StateTooLarge)}
    for reference in &row.candidate.body.key_package_refs {
        diff.puts.push((use_key(reference)?,gid.to_vec()));
    }
    diff.puts.push((k,bytes));
    Ok((diff,observation(Some(row.candidate))))
}

/// This public hash binds delivery metadata to the exact retained artifact. It
/// is not a server signature and cannot authorize recipients or message sending.
#[derive(Clone,Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Acceptance {
    pub conversation_id:String,pub group_id:String,pub reservation_id:String,
    pub candidate_hash:String,pub acceptance_hash:String,pub epoch:u64,pub sequence:u64,
}
#[derive(Clone,Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Admission {
    acceptance:Acceptance,
    creator_user_id:String,creator_device_id:String,
}
#[derive(Serialize)]
pub(crate) struct AdmissionObservation {status:&'static str,admission:Option<Admission>}
fn admission_observation(admission:Option<Admission>)->AdmissionObservation {
    AdmissionObservation{status:if admission.is_some(){"admitted"}else{"none"},admission}
}
pub(crate) fn validate_acceptance_input(a:&Acceptance)->Result<(),Code>{
    for id in [&a.conversation_id,&a.group_id,&a.reservation_id]{enrollment::uuid(id).map_err(|_|Code::InvalidInput)?;}
    for h in [&a.candidate_hash,&a.acceptance_hash]{
        let bytes=codec::b64(h,32).map_err(|_|Code::InvalidInput)?;
        if bytes.len()!=32||codec::to_b64(&bytes)!=*h{return Err(Code::InvalidInput)}
    }
    if a.epoch!=1||a.sequence!=1{return Err(Code::InvalidInput)}Ok(())
}
pub(crate) fn acceptance_hash(a:&Acceptance,account:&str,device:&str)->String {
    let mut h=Sha256::new();h.update(b"kachd/ds/dm-acceptance/v1\0");h.update(a.sequence.to_be_bytes());h.update(a.epoch.to_be_bytes());
    for f in [&a.conversation_id,&a.group_id,&a.reservation_id,&a.candidate_hash,account,device]{h.update((f.len() as u32).to_be_bytes());h.update(f.as_bytes());}
    codec::to_b64(&h.finalize())
}
fn validate_admission(a:&Admission,row:&Record,account:&str,device:&str)->Result<(),Code>{
    let b=&row.candidate.body;let x=&a.acceptance;
    validate_acceptance_input(x).map_err(|_|Code::SnapshotRejected)?;
    if a.creator_user_id!=account||a.creator_device_id!=device||x.conversation_id!=b.conversation_id||x.group_id!=b.group_id||
       x.candidate_hash!=row.candidate.hash||x.acceptance_hash!=acceptance_hash(x,account,device){return Err(Code::SnapshotRejected)}Ok(())
}
fn load_admission(engine:&Engine,row:&Record,account:&str,device:&str)->Result<Option<Admission>,Code>{
    let gid=enrollment::uuid(&row.candidate.body.group_id).map_err(|_|Code::SnapshotRejected)?;
    let values=engine.storage().values.read().map_err(|_|Code::Internal)?;
    let Some(bytes)=values.get(&admission_key(&gid))else{return Ok(None)};
    if bytes.len()>4096{return Err(Code::SnapshotRejected)}
    let a:Admission=serde_json::from_slice(bytes).map_err(|_|Code::SnapshotRejected)?;
    validate_admission(&a,row,account,device)?;Ok(Some(a))
}
pub(crate) fn read_admission(engine:&Engine,account:&str,device:&str,conversation:&str)->Result<AdmissionObservation,Code>{
    let mut found=None;let mut seen=false;
    for (_,row) in rows(engine,account,device)?{
        if row.candidate.body.conversation_id==conversation{
            if load_closure(engine,&row,account,device)?.is_some(){continue}
            if seen{return Err(Code::SnapshotRejected)}seen=true;
            found=load_admission(engine,&row,account,device)?;
        }
    }
    Ok(admission_observation(found))
}
pub(crate) fn admit(engine:&Engine,account:&str,device:&str,a:&Acceptance)->Result<(Diff,AdmissionObservation),Code>{
    let records=rows(engine,account,device)?;
    let mut found=None;
    for (_,row) in records{
        if row.candidate.body.conversation_id==a.conversation_id&&row.candidate.body.group_id==a.group_id{
            if found.is_some(){return Err(Code::SnapshotRejected)}found=Some(row);
        }
    }
    let row=found.ok_or(Code::CommandFailed)?;
    if load_closure(engine,&row,account,device)?.is_some(){return Err(Code::CommandFailed)}
    let admitted=Admission{acceptance:a.clone(),creator_user_id:account.into(),creator_device_id:device.into()};
    validate_admission(&admitted,&row,account,device).map_err(|_|Code::CommandFailed)?;
    if let Some(existing)=load_admission(engine,&row,account,device)?{
        if existing!=admitted{return Err(Code::CommandFailed)}
        return Ok((Diff::default(),admission_observation(Some(existing))))
    }
    let gid=enrollment::uuid(&a.group_id)?;
    // Engine is reconstructed for this disposable transaction; host must persist
    // the resulting sealed snapshot before confirm releases any admission result.
    let mut diff=engine.merge_pending(&gid).map_err(|_|Code::CommandFailed)?;
    validate(engine,&key(&gid),&row,account,device,true,true)?;
    diff.puts.push((admission_key(&gid),serde_json::to_vec(&admitted).map_err(|_|Code::Internal)?));
    Ok((diff,admission_observation(Some(admitted))))
}

/// Closed metadata never erases/clears/merges private MLS state. The original
/// candidate and local one-use markers stay retained and prototype-fenced.
#[derive(Clone,Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Resolution {
    pub conversation_id:String,pub group_id:String,pub reservation_id:String,
    pub candidate_hash:String,pub reason:String,pub resolution_hash:String,
}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Closure {
    resolution:Resolution,creator_user_id:String,creator_device_id:String,order:u32,
}
#[derive(Serialize)]
pub(crate) struct ClosureObservation{status:&'static str,closure:Option<Closure>}
fn closure_observation(closure:Option<Closure>)->ClosureObservation{
    ClosureObservation{status:if closure.is_some(){"closed"}else{"none"},closure}
}
pub(crate) fn validate_resolution_input(r:&Resolution)->Result<(),Code>{
    for id in [&r.conversation_id,&r.group_id,&r.reservation_id]{enrollment::uuid(id).map_err(|_|Code::InvalidInput)?;}
    for h in [&r.candidate_hash,&r.resolution_hash]{let bytes=codec::b64(h,32).map_err(|_|Code::InvalidInput)?;if bytes.len()!=32||codec::to_b64(&bytes)!=*h{return Err(Code::InvalidInput)}}
    if !["expired","superseded"].contains(&r.reason.as_str()){return Err(Code::InvalidInput)}Ok(())
}
fn resolution_hash(r:&Resolution,account:&str,device:&str)->String{
    let mut h=Sha256::new();h.update(b"kachd/ds/dm-resolution/v1\0");
    for f in [&r.conversation_id,&r.group_id,&r.reservation_id,&r.candidate_hash,account,device,&r.reason]{h.update((f.len() as u32).to_be_bytes());h.update(f.as_bytes());}
    codec::to_b64(&h.finalize())
}
fn validate_closure(c:&Closure,row:&Record,account:&str,device:&str)->Result<(),Code>{
    let b=&row.candidate.body;let r=&c.resolution;
    validate_resolution_input(r).map_err(|_|Code::SnapshotRejected)?;
    if c.creator_user_id!=account||c.creator_device_id!=device||c.order==0||c.order as usize>MAX_RECORDS||
       r.conversation_id!=b.conversation_id||r.group_id!=b.group_id||r.candidate_hash!=row.candidate.hash||r.resolution_hash!=resolution_hash(r,account,device){return Err(Code::SnapshotRejected)}Ok(())
}
fn load_closure(engine:&Engine,row:&Record,account:&str,device:&str)->Result<Option<Closure>,Code>{
    let gid=enrollment::uuid(&row.candidate.body.group_id).map_err(|_|Code::SnapshotRejected)?;
    let values=engine.storage().values.read().map_err(|_|Code::Internal)?;let Some(bytes)=values.get(&closure_key(&gid))else{return Ok(None)};
    if bytes.len()>4096{return Err(Code::SnapshotRejected)}
    let c:Closure=serde_json::from_slice(bytes).map_err(|_|Code::SnapshotRejected)?;validate_closure(&c,row,account,device)?;Ok(Some(c))
}
pub(crate) fn read_closure(engine:&Engine,account:&str,device:&str,conversation:&str)->Result<ClosureObservation,Code>{
    let mut latest=None;let mut order=0;
    for(_,row)in rows(engine,account,device)?{if row.candidate.body.conversation_id==conversation{
        if let Some(closed)=load_closure(engine,&row,account,device)?{if closed.order>order{order=closed.order;latest=Some(closed);}}
    }}Ok(closure_observation(latest))
}
pub(crate) fn close(engine:&Engine,account:&str,device:&str,r:&Resolution)->Result<(Diff,ClosureObservation),Code>{
    let records=rows(engine,account,device)?;let mut found=None;let mut latest=0;
    for(_,row)in records{if row.candidate.body.conversation_id==r.conversation_id{
        if let Some(closed)=load_closure(engine,&row,account,device)?{latest=latest.max(closed.order);}
        if row.candidate.body.group_id==r.group_id{found=Some(row);}
    }}
    let row=found.ok_or(Code::CommandFailed)?;
    if load_admission(engine,&row,account,device)?.is_some(){return Err(Code::CommandFailed)}
    if let Some(existing)=load_closure(engine,&row,account,device)?{
        if existing.resolution!=*r{return Err(Code::CommandFailed)}
        return Ok((Diff::default(),closure_observation(Some(existing))))
    }
    if latest as usize>=MAX_RECORDS{return Err(Code::StateTooLarge)}
    let closed=Closure{resolution:r.clone(),creator_user_id:account.into(),creator_device_id:device.into(),order:latest.checked_add(1).ok_or(Code::StateTooLarge)?};
    validate_closure(&closed,&row,account,device).map_err(|_|Code::CommandFailed)?;
    let gid=enrollment::uuid(&r.group_id)?;let mut diff=Diff::default();
    diff.puts.push((closure_key(&gid),serde_json::to_vec(&closed).map_err(|_|Code::Internal)?));
    Ok((diff,closure_observation(Some(closed))))
}

#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct ProofInput {pub conversation_id:String,pub group_id:String,pub candidate_hash:String}
#[derive(Clone,Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct CandidateProof {pub(crate) conversation_id:String,pub(crate) group_id:String,pub(crate) candidate_hash:String,pub(crate) signature:String}
pub(crate) fn validate_proof_input(p:&ProofInput)->Result<(),Code>{
    enrollment::uuid(&p.conversation_id)?;enrollment::uuid(&p.group_id)?;
    let h=codec::b64(&p.candidate_hash,32)?;
    if h.len()!=32||codec::to_b64(&h)!=p.candidate_hash{return Err(Code::InvalidInput)}Ok(())
}
fn load_proof(engine:&Engine,row:&Record)->Result<Option<CandidateProof>,Code>{
    use ed25519_dalek::{Signature,VerifyingKey};
    let b=&row.candidate.body;let gid=enrollment::uuid(&b.group_id)?;
    let values=engine.storage().values.read().map_err(|_|Code::Internal)?;
    let Some(bytes)=values.get(&proof_key(&gid))else{return Ok(None)};
    if bytes.len()>512{return Err(Code::SnapshotRejected)}
    let proof:CandidateProof=serde_json::from_slice(bytes).map_err(|_|Code::SnapshotRejected)?;
    if proof.conversation_id!=b.conversation_id||proof.group_id!=b.group_id||proof.candidate_hash!=row.candidate.hash{return Err(Code::SnapshotRejected)}
    let public:[u8;32]=engine.signature_public_key().ok_or(Code::SnapshotRejected)?.try_into().map_err(|_|Code::SnapshotRejected)?;
    let signature=codec::b64(&proof.signature,64).map_err(|_|Code::SnapshotRejected)?;
    if codec::to_b64(&signature)!=proof.signature{return Err(Code::SnapshotRejected)}
    let signature=Signature::from_slice(&signature).map_err(|_|Code::SnapshotRejected)?;
    let mut message=b"kachd/native/dm-candidate-proof/v1\0".to_vec();message.extend_from_slice(&codec::b64(&proof.candidate_hash,32)?);
    VerifyingKey::from_bytes(&public).map_err(|_|Code::SnapshotRejected)?.verify_strict(&message,&signature).map_err(|_|Code::SnapshotRejected)?;
    Ok(Some(proof))
}
pub(crate) fn prove(engine:&Engine,account:&str,device:&str,p:&ProofInput)->Result<(Diff,CandidateProof),Code>{
    let observed=read(engine,account,device,&p.conversation_id)?;
    let status=observed.status;
    let c=observed.candidate.ok_or(Code::CommandFailed)?;let b=&c.body;
    if b.group_id!=p.group_id||c.hash!=p.candidate_hash{return Err(Code::CommandFailed)}
    let records=rows(engine,account,device)?;
    let row=records.iter().find(|(_,r)|r.candidate.body.group_id==p.group_id).ok_or(Code::CommandFailed)?;
    if let Some(proof)=load_proof(engine,&row.1)?{return Ok((Diff::default(),proof))}
    if !matches!(status,"pending"|"admitted"){return Err(Code::CommandFailed)}
    let expected=match &b.roster {
        None=>recipient_keys::current_bindings(engine,account,device,&b.peer_user_id,&b.own_head,&b.peer_head)?,
        Some(users)=>recipient_keys::group_bindings(engine,account,device,users)?,
    };
    let header:Header=serde_json::from_slice(&codec::b64(&b.header,MAX_HEADER)?).map_err(|_|Code::CommandFailed)?;
    let mut actual=header.adds.iter().map(|a|(a.u.clone(),a.d.clone())).collect::<BTreeSet<_>>();
    if !actual.insert((account.into(),device.into()))||actual!=expected.keys().cloned().collect(){return Err(Code::CommandFailed)}
    let digest:[u8;32]=codec::b64(&c.hash,32)?.try_into().map_err(|_|Code::CommandFailed)?;
    let signature=engine.sign_dm_candidate_hash(&digest).map_err(|_|Code::CommandFailed)?;
    let proof=CandidateProof{conversation_id:b.conversation_id.clone(),group_id:b.group_id.clone(),candidate_hash:c.hash,signature:codec::to_b64(&signature)};
    let gid=enrollment::uuid(&proof.group_id)?;let mut diff=Diff::default();
    diff.puts.push((proof_key(&gid),serde_json::to_vec(&proof).map_err(|_|Code::Internal)?));
    Ok((diff,proof))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kachd_secure_core_spike::{hex,WirePolicy};
    const ACCOUNT:&str="10000000-0000-4000-8000-000000000001";
    const DEVICE:&str="20000000-0000-4000-8000-000000000001";
    const PEER:&str="10000000-0000-4000-8000-000000000002";
    const REMOTE:&str="20000000-0000-4000-8000-000000000002";
    const CONVERSATION:&str="30000000-0000-4000-8000-000000000001";
    fn fixture()->(Engine,Record,Vec<u8>) {
        let mut e=Engine::new(WirePolicy::PureCiphertext);e.create_identity(format!("kachd/v1/{ACCOUNT}/{DEVICE}").as_bytes()).unwrap();
        let mut remote=Engine::new(WirePolicy::PureCiphertext);remote.create_identity(format!("kachd/v1/{PEER}/{REMOTE}").as_bytes()).unwrap();
        let kp=hex::decode(&remote.key_packages(1,false).unwrap().0[0]).unwrap();
        let reference=codec::to_b64(&e.key_package_binding(&kp).unwrap().reference);
        let group=uuid().unwrap();let gid=enrollment::uuid(&group).unwrap();
        let r=KachdRosterV1::try_from(&roster(CONVERSATION,ACCOUNT,PEER).unwrap()).unwrap().encode().unwrap();
        let header=serde_json::to_vec(&Header {v:1,epoch:0,kind:"commit".into(),notify:false,adds:vec![Add {u:PEER.into(),d:REMOTE.into()}],removes:vec![]}).unwrap();
        let mut aad=b"kachd/dh/v1".to_vec();aad.extend_from_slice(&Sha256::digest(&header));
        e.create_group(&gid,&r).unwrap();let(out,_)=e.commit(&gid,&[kp],&[],None,&aad,false).unwrap();
        let body=Body {conversation_id:CONVERSATION.into(),peer_user_id:PEER.into(),creator_user_id:ACCOUNT.into(),creator_device_id:DEVICE.into(),
            group_id:group,own_head:codec::to_b64(&[1u8;32]),peer_head:codec::to_b64(&[2u8;32]),epoch:out.epoch,
            header:codec::to_b64(&header),commit:out.commit,welcome:out.welcome.unwrap(),group_info:out.group_info.unwrap(),key_package_refs:vec![reference],roster:None};
        let row=Record {v:1,request_digest:codec::to_hex(&[0u8;32]),candidate:Candidate {hash:hash(&body).unwrap(),body}};
        let k=key(&gid);let used=use_key(&row.candidate.body.key_package_refs[0]).unwrap();
        {let mut values=e.storage().values.write().unwrap();values.insert(k.clone(),serde_json::to_vec(&row).unwrap());values.insert(used,gid.to_vec());}
        (e,row,k)
    }
    #[test]
    fn archived_candidate_proof_rejects_scope_signature_corruption_and_orphan_rows(){
        for change in 0..5 {
            let(e,row,k)=fixture();let b=&row.candidate.body;let gid=enrollment::uuid(&b.group_id).unwrap();
            let digest:[u8;32]=codec::b64(&row.candidate.hash,32).unwrap().try_into().unwrap();
            let proof=CandidateProof{conversation_id:b.conversation_id.clone(),group_id:b.group_id.clone(),candidate_hash:row.candidate.hash.clone(),signature:codec::to_b64(&e.sign_dm_candidate_hash(&digest).unwrap())};
            let pk=proof_key(&gid);e.storage().values.write().unwrap().insert(pk.clone(),serde_json::to_vec(&proof).unwrap());
            assert!(read(&e,ACCOUNT,DEVICE,CONVERSATION).is_ok());
            let mut value=serde_json::to_value(&proof).unwrap();
            match change {
                0=>value["candidateHash"]=serde_json::json!(codec::to_b64(&[0u8;32])),
                1=>value["conversationId"]=serde_json::json!(PEER),
                2=>value["signature"]=serde_json::json!(codec::to_b64(&[0u8;64])),
                3=>value["untrusted"]=serde_json::json!(true),
                4=>{e.storage().values.write().unwrap().remove(&k);},
                _=>unreachable!(),
            }
            e.storage().values.write().unwrap().insert(pk,serde_json::to_vec(&value).unwrap());
            assert_eq!(read(&e,ACCOUNT,DEVICE,CONVERSATION).err(),Some(Code::SnapshotRejected));
        }
    }
    #[test]
    fn queued_candidate_rejects_rehashed_header_context_and_missing_use_markers() {
        for change in 0..5 {
            let(e,mut row,k)=fixture();assert!(read(&e,ACCOUNT,DEVICE,CONVERSATION).is_ok());
            match change {
                0=>row.candidate.body.conversation_id="30000000-0000-4000-8000-000000000002".into(),
                1=>{let mut h:Header=serde_json::from_slice(&codec::b64(&row.candidate.body.header,MAX_HEADER).unwrap()).unwrap();
                    h.adds[0].d="20000000-0000-4000-8000-000000000003".into();row.candidate.body.header=codec::to_b64(&serde_json::to_vec(&h).unwrap());},
                2=>{let used=use_key(&row.candidate.body.key_package_refs[0]).unwrap();e.storage().values.write().unwrap().remove(&used);},
                3=>{e.merge_pending(&enrollment::uuid(&row.candidate.body.group_id).unwrap()).unwrap();},
                4=>row.request_digest="bad".into(),
                _=>unreachable!(),
            }
            row.candidate.hash=hash(&row.candidate.body).unwrap();e.storage().values.write().unwrap().insert(k,serde_json::to_vec(&row).unwrap());
            assert_eq!(read(&e,ACCOUNT,DEVICE,CONVERSATION).err(),Some(Code::SnapshotRejected));
        }
    }
    #[test]
    fn queued_candidate_rejects_hash_changes_and_overfull_reserved_rows_without_mutation() {
        let(e,mut row,k)=fixture();row.candidate.hash=codec::to_b64(&[0u8;32]);
        e.storage().values.write().unwrap().insert(k,serde_json::to_vec(&row).unwrap());
        assert_eq!(read(&e,ACCOUNT,DEVICE,CONVERSATION).err(),Some(Code::SnapshotRejected));
        for n in 0..33 {let mut k=PREFIX.to_vec();k.extend_from_slice(&[n;16]);e.storage().values.write().unwrap().insert(k,b"invalid-private-row".to_vec());}
        let before=e.dump_rows();assert_eq!(read(&e,ACCOUNT,DEVICE,CONVERSATION).err(),Some(Code::SnapshotRejected));assert!(e.dump_rows()==before);
    }

    #[test]
    fn admission_rejects_corrupted_receipts_or_orphans_without_touching_retained_wire(){
        for change in 0..5{
            let(e,row,k)=fixture();let b=&row.candidate.body;
            let mut a=Acceptance{conversation_id:b.conversation_id.clone(),group_id:b.group_id.clone(),reservation_id:"40000000-0000-4000-8000-000000000001".into(),candidate_hash:row.candidate.hash.clone(),acceptance_hash:String::new(),epoch:1,sequence:1};
            a.acceptance_hash=acceptance_hash(&a,ACCOUNT,DEVICE);
            let (diff,_)=admit(&e,ACCOUNT,DEVICE,&a).unwrap();
            {let mut values=e.storage().values.write().unwrap();for(key,value)in diff.puts{values.insert(key,value);}}
            assert_eq!(read_admission(&e,ACCOUNT,DEVICE,CONVERSATION).unwrap().status,"admitted");
            let ak=admission_key(&enrollment::uuid(&a.group_id).unwrap());
            {let mut values=e.storage().values.write().unwrap();let mut receipt:Admission=serde_json::from_slice(&values[&ak]).unwrap();
             match change{0=>receipt.acceptance.acceptance_hash=codec::to_b64(&[0u8;32]),1=>receipt.creator_device_id="20000000-0000-4000-8000-000000000002".into(),2=>receipt.acceptance.reservation_id="40000000-0000-4000-8000-000000000002".into(),3=>{values.remove(&k);},4=>{values.remove(&ak);},_=>unreachable!()}
             if change<3{values.insert(ak,serde_json::to_vec(&receipt).unwrap());}}
            let before=e.dump_rows();assert_eq!(read_admission(&e,ACCOUNT,DEVICE,CONVERSATION).err(),Some(Code::SnapshotRejected));assert!(e.dump_rows()==before);
        }
    }

    fn resolution_for(row:&Record)->Resolution{
        let b=&row.candidate.body;let mut r=Resolution{conversation_id:b.conversation_id.clone(),group_id:b.group_id.clone(),reservation_id:"40000000-0000-4000-8000-000000000001".into(),candidate_hash:row.candidate.hash.clone(),reason:"expired".into(),resolution_hash:String::new()};r.resolution_hash=resolution_hash(&r,ACCOUNT,DEVICE);r
    }
    #[test]
    fn closure_adds_only_metadata_and_retains_every_private_engine_row_and_use_marker(){
        let(e,row,_)=fixture();let before=e.dump_rows();let r=resolution_for(&row);let(diff,out)=close(&e,ACCOUNT,DEVICE,&r).unwrap();assert_eq!(out.status,"closed");
        assert!(diff.deletes.is_empty());assert_eq!(diff.puts.len(),1);assert!(e.dump_rows()==before);
        {let mut values=e.storage().values.write().unwrap();for(k,v)in diff.puts{values.insert(k,v);}}
        let after=e.dump_rows();for(k,v)in before.puts{assert!(after.puts.iter().any(|(ak,av)|ak==&k&&av==&v),"retained engine row changed");}
        assert_eq!(read(&e,ACCOUNT,DEVICE,CONVERSATION).unwrap().status,"closed");assert!(e.has_pending_commit(&enrollment::uuid(&r.group_id).unwrap()).unwrap());
    }
    #[test]
    fn closure_record_corruption_or_orphan_refuses_without_mutating_private_rows(){
        for change in 0..6{
            let(e,row,k)=fixture();let r=resolution_for(&row);let(diff,_)=close(&e,ACCOUNT,DEVICE,&r).unwrap();
            {let mut values=e.storage().values.write().unwrap();for(k,v)in diff.puts{values.insert(k,v);}}
            let ck=closure_key(&enrollment::uuid(&r.group_id).unwrap());
            {let mut values=e.storage().values.write().unwrap();let mut c:Closure=serde_json::from_slice(&values[&ck]).unwrap();
             match change{0=>c.resolution.resolution_hash=codec::to_b64(&[0u8;32]),1=>c.order=0,2=>c.creator_user_id=PEER.into(),3=>c.resolution.candidate_hash=codec::to_b64(&[0u8;32]),4=>{values.remove(&k);},5=>c.order=2,_=>unreachable!()}
             if change!=4{values.insert(ck,serde_json::to_vec(&c).unwrap());}}
            let before=e.dump_rows();assert_eq!(read_closure(&e,ACCOUNT,DEVICE,CONVERSATION).err(),Some(Code::SnapshotRejected));assert!(e.dump_rows()==before);
        }
    }
}
