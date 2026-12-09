//! Policy-owned initial Welcome admission. No application send authority.
use crate::{codec,dm_group::{self,Candidate,CandidateProof,Acceptance,Header},enrollment,ops::Code,recipient_keys};
use kachd_secure_core_spike::{Engine,Diff};
use kachd_secure_core_spike::roster::{KachdRosterV1,RosterJson};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::collections::{BTreeMap,BTreeSet};
const PREFIX:&[u8]=b"kachd-native/v1/dm-inbound/";
const USE_PREFIX:&[u8]=b"kachd-native/v1/dm-inbound-use/";
const MAX_ROW:usize=2162688;
const MAX_RECORDS:usize=4096;
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Package {wire:String,key_package_ref:String,expires_at:u64}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct JoinInput {candidate:Candidate,creator_proof:CandidateProof,acceptance:Acceptance,key_package:Package}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Binding {user_id:String,device_id:String,mls:String}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Record {v:u8,input:JoinInput,recipient_user_id:String,recipient_device_id:String,devices:Vec<Binding>}
#[derive(Serialize)]
#[serde(rename_all="camelCase")]
pub(crate) struct Joined {acceptance:Acceptance,creator_user_id:String,creator_device_id:String,
 recipient_user_id:String,recipient_device_id:String,own_head:String,peer_head:String,key_package_ref:String}
#[derive(Serialize)]
pub(crate) struct Observation {status:&'static str,joined:Option<Joined>}
fn observation(row:Option<&Record>)->Observation {Observation{status:if row.is_some(){"joined"}else{"none"},joined:row.map(|r|{
 let b=&r.input.candidate.body;let group_head=b.users().into_iter().find(|(u,_)|*u==r.recipient_user_id).map(|(_,h)|h).unwrap_or_default();let empty=String::new();
 let (own,peer)=if b.is_group(){(&group_head,&empty)}else if r.recipient_user_id==b.creator_user_id{(&b.own_head,&b.peer_head)}else{(&b.peer_head,&b.own_head)};
 Joined{acceptance:r.input.acceptance.clone(),creator_user_id:b.creator_user_id.clone(),creator_device_id:b.creator_device_id.clone(),recipient_user_id:r.recipient_user_id.clone(),recipient_device_id:r.recipient_device_id.clone(),own_head:own.clone(),peer_head:peer.clone(),key_package_ref:r.input.key_package.key_package_ref.clone()}
})}}
fn key(gid:&[u8])->Vec<u8>{let mut k=PREFIX.to_vec();k.extend_from_slice(gid);k}
fn reference(s:&str)->Result<Vec<u8>,Code>{let b=codec::b64(s,32)?;if b.len()!=32||codec::to_b64(&b)!=s{return Err(Code::InvalidInput)}Ok(b)}
fn use_key(s:&str)->Result<Vec<u8>,Code>{let mut k=USE_PREFIX.to_vec();k.extend_from_slice(&reference(s)?);Ok(k)}
pub(crate) fn has_state(rows:&dyn crate::snapshot::RowView)->bool{rows.any_prefix(PREFIX)||rows.any_prefix(USE_PREFIX)||crate::dm_members::has_late(rows)}
/// Row-key prefix of inbound records (keyed by the raw group id).
pub(crate) const RECORD_PREFIX:&[u8]=PREFIX;
/// The conversation of an inbound record row (index use only).
pub(crate) fn conversation_of(value:&[u8])->Option<String>{
 #[derive(Deserialize)] struct B{#[serde(rename="conversationId")] conversation_id:String}
 #[derive(Deserialize)] struct C{body:B}
 #[derive(Deserialize)] struct I{candidate:C}
 #[derive(Deserialize)] struct R{input:I}
 serde_json::from_slice::<R>(value).ok().map(|r|r.input.candidate.body.conversation_id)
}
pub(crate) fn owns_group(engine:&Engine,gid:&[u8])->Result<bool,Code>{Ok(engine.storage().values.read().map_err(|_|Code::Internal)?.contains_key(&key(gid)))}
pub(crate) fn validate_input(input:&JoinInput)->Result<(),Code>{basic(input).map(|_|())}
fn basic(input:&JoinInput)->Result<Header,Code>{
 let fail=||Code::InvalidInput;let c=&input.candidate;let b=&c.body;let a=&input.acceptance;let p=&input.creator_proof;
 for id in [&b.conversation_id,&b.group_id,&b.creator_user_id,&b.creator_device_id]{enrollment::uuid(id)?;}
 dm_group::check_shape(b)?;
 let gid=enrollment::uuid(&b.group_id)?;
 if gid[6]>>4!=4||b.epoch!=0||c.hash!=dm_group::hash(b)?{return Err(fail())}
 reference(&c.hash)?;reference(&b.own_head)?;if !b.is_group(){reference(&b.peer_head)?;}
 let header=codec::b64(&b.header,16384)?;if codec::to_b64(&header)!=b.header{return Err(fail())}
 let h:Header=serde_json::from_slice(&header).map_err(|_|fail())?;
 if h.v!=1||h.epoch!=0||h.kind!="commit"||h.notify||!h.removes.is_empty()||!(1..=63).contains(&h.adds.len())||h.adds.len()!=b.key_package_refs.len()||serde_json::to_vec(&h).map_err(|_|fail())?!=header{return Err(fail())}
 let mut previous=None;let mut refs=BTreeSet::new();
 for(add,r)in h.adds.iter().zip(&b.key_package_refs){
  enrollment::uuid(&add.d)?;
  if !b.has_user(&add.u)||(add.u==b.creator_user_id&&add.d==b.creator_device_id)||previous.is_some_and(|p|p>=(&add.u,&add.d))||!refs.insert(reference(r)?){return Err(fail())}
  previous=Some((&add.u,&add.d));
 }
 // Every user other than the creator (the peer, or each roster user) has a device in it.
 if b.users().iter().any(|(u,_)|*u!=b.creator_user_id&&!h.adds.iter().any(|a|&a.u==u)){return Err(fail())}
 let commit=codec::hex_nonempty(&b.commit,crate::command::MAX_WIRE_BYTES)?;
 codec::hex_nonempty(&b.welcome,crate::command::MAX_WELCOME_BYTES)?;codec::hex_nonempty(&b.group_info,crate::command::MAX_WELCOME_BYTES)?;
 let actual=kachd_secure_core_spike::engine::private_message_header(&commit).map_err(|_|fail())?;
 let mut aad=b"kachd/dh/v1".to_vec();aad.extend_from_slice(&Sha256::digest(&header));
 if actual.group_id!=gid||actual.epoch!=0||!actual.is_commit||actual.aad!=aad{return Err(fail())}
 dm_group::validate_acceptance_input(a)?;
 if a.conversation_id!=b.conversation_id||a.group_id!=b.group_id||a.candidate_hash!=c.hash||a.acceptance_hash!=dm_group::acceptance_hash(a,&b.creator_user_id,&b.creator_device_id)||
  p.conversation_id!=b.conversation_id||p.group_id!=b.group_id||p.candidate_hash!=c.hash{return Err(fail())}
 let signature=codec::b64(&p.signature,64)?;if signature.len()!=64||codec::to_b64(&signature)!=p.signature{return Err(fail())}
 let pkg=&input.key_package;codec::hex_nonempty(&pkg.wire,crate::command::MAX_KEY_PACKAGE_BYTES)?;reference(&pkg.key_package_ref)?;
 if pkg.expires_at==0||pkg.expires_at>9007199254740991||serde_json::to_vec(c).map_err(|_|fail())?.len()>2097152||serde_json::to_vec(input).map_err(|_|fail())?.len()>MAX_ROW{return Err(fail())}Ok(h)
}
fn bindings(devices:&[Binding],input:&JoinInput,account:&str,device:&str)->Result<BTreeMap<(String,String),String>,Code>{
 let b=&input.candidate.body;let h=basic(input)?;let mut expected=BTreeMap::new();let mut keys=BTreeSet::new();let mut previous=None;
 if !(2..=64).contains(&devices.len())||!b.has_user(account)||(account==b.creator_user_id&&device==b.creator_device_id){return Err(Code::CommandFailed)}
 for d in devices{
  enrollment::uuid(&d.user_id)?;enrollment::uuid(&d.device_id)?;reference(&d.mls)?;
  let tuple=(d.user_id.clone(),d.device_id.clone());
  if !b.has_user(&d.user_id)||previous.as_ref().is_some_and(|p|p>=&tuple)||!keys.insert(d.mls.clone())||expected.insert(tuple.clone(),d.mls.clone()).is_some(){return Err(Code::CommandFailed)}previous=Some(tuple);
 }
 let mut actual=h.adds.iter().map(|d|(d.u.clone(),d.d.clone())).collect::<BTreeSet<_>>();
 if !actual.insert((b.creator_user_id.clone(),b.creator_device_id.clone()))||actual!=expected.keys().cloned().collect(){return Err(Code::CommandFailed)}
 let local=h.adds.iter().position(|d|d.u==account&&d.d==device).ok_or(Code::CommandFailed)?;
 if b.key_package_refs[local]!=input.key_package.key_package_ref||!expected.contains_key(&(account.into(),device.into())){return Err(Code::CommandFailed)}
 let creator=expected.get(&(b.creator_user_id.clone(),b.creator_device_id.clone())).ok_or(Code::CommandFailed)?;
 let public:[u8;32]=reference(creator)?.try_into().map_err(|_|Code::CommandFailed)?;
 let signature=ed25519_dalek::Signature::from_slice(&codec::b64(&input.creator_proof.signature,64)?).map_err(|_|Code::CommandFailed)?;
 let mut message=b"kachd/native/dm-candidate-proof/v1\0".to_vec();message.extend_from_slice(&reference(&input.candidate.hash)?);
 ed25519_dalek::VerifyingKey::from_bytes(&public).map_err(|_|Code::CommandFailed)?.verify_strict(&message,&signature).map_err(|_|Code::CommandFailed)?;Ok(expected)
}
fn expected_roster(input:&JoinInput)->Result<RosterJson,Code>{input.candidate.body.creation_roster()}
fn check_record(engine:&Engine,row:&Record,account:&str,device:&str,markers:bool)->Result<(),Code>{
 let fail=||Code::SnapshotRejected;let b=&row.input.candidate.body;
 if row.v!=1||row.recipient_user_id!=account||row.recipient_device_id!=device{return Err(fail())}
 let expected=bindings(&row.devices,&row.input,account,device).map_err(|_|fail())?;let gid=enrollment::uuid(&b.group_id)?;
 let mut actual=BTreeMap::new();let mut own=false;let local=engine.own_leaf(&gid).map_err(|_|fail())?;
 for(index,identity,key)in engine.member_bindings(&gid).map_err(|_|fail())?{
  let identity=std::str::from_utf8(&identity).map_err(|_|fail())?;let parts=identity.split('/').collect::<Vec<_>>();
  if parts.len()!=4||parts[0]!="kachd"||parts[1]!="v1"||(index==0&&(parts[2]!=b.creator_user_id||parts[3]!=b.creator_device_id)){return Err(fail())}
  if index==local{own=parts[2]==account&&parts[3]==device;}
  if actual.insert((parts[2].into(),parts[3].into()),codec::to_b64(&key)).is_some(){return Err(fail())}
 }
 let expected_local=expected.get(&(account.into(),device.into()));
 if !own||engine.signature_public_key().map(|p|codec::to_b64(&p)).as_ref()!=expected_local{return Err(fail())}
 // Stage 5: after a membership commit (or with one pending) the engine must
 // match the recorded membership history; before it, the creation members.
 // (check_engine also checks the roster of the latest epoch.)
 let changed=crate::dm_members::changed(engine,&gid)?;
 if changed{crate::dm_members::check_engine(engine,account,device,&row.input.candidate).map_err(|_|fail())?;}
 else if actual!=expected||engine.epoch(&gid).map_err(|_|fail())?!=1||engine.has_pending_commit(&gid).map_err(|_|fail())?{return Err(fail())}
 let actual=engine.roster(&gid).map_err(|_|fail())?.ok_or_else(fail)?;
 let actual=KachdRosterV1::try_from(&actual).map_err(|_|fail())?.encode().map_err(|_|fail())?;
 let expected=KachdRosterV1::try_from(&expected_roster(&row.input)?).map_err(|_|fail())?.encode().map_err(|_|fail())?;
 if !changed&&actual!=expected{return Err(fail())}
 if markers&&engine.storage().values.read().map_err(|_|Code::Internal)?.get(&use_key(&row.input.key_package.key_package_ref)?).map(Vec::as_slice)!=Some(gid.as_slice()){return Err(fail())}Ok(())
}
fn rows(engine:&Engine,account:&str,device:&str)->Result<Vec<Record>,Code>{
 let entries={let values=engine.storage().values.read().map_err(|_|Code::Internal)?;
  for(k,v)in values.iter().filter(|(k,_)|k.starts_with(USE_PREFIX)){
   if k.len()!=USE_PREFIX.len()+32||v.len()!=16{return Err(Code::SnapshotRejected)}
   // Per-group loading: a marker whose group is not loaded here is checked
   // whenever that group is loaded, and always at open (full load).
   if crate::partition::loaded(v)&&!values.contains_key(&key(v)){return Err(Code::SnapshotRejected)}
  }
  values.iter().filter(|(k,_)|k.starts_with(PREFIX)).map(|(k,v)|(k.clone(),v.clone())).collect::<Vec<_>>()};
 if entries.len()>MAX_RECORDS{return Err(Code::SnapshotRejected)}let mut conversations=BTreeSet::new();let mut used=BTreeSet::new();let mut records=Vec::new();
 for(k,v)in entries{
  if v.len()>MAX_ROW{return Err(Code::SnapshotRejected)}let row:Record=serde_json::from_slice(&v).map_err(|_|Code::SnapshotRejected)?;
  check_record(engine,&row,account,device,true)?;let b=&row.input.candidate.body;
  if k!=key(&enrollment::uuid(&b.group_id)?)||!conversations.insert(b.conversation_id.clone())||!used.insert(row.input.key_package.key_package_ref.clone()){return Err(Code::SnapshotRejected)}
  records.push(row);
 }
 // No orphan/extra use marker may be hidden behind a valid record.
 let values=engine.storage().values.read().map_err(|_|Code::Internal)?;
 if values.iter().filter(|(k,v)|k.starts_with(USE_PREFIX)&&crate::partition::loaded(v)).count()!=records.len(){return Err(Code::SnapshotRejected)}Ok(records)
}
pub(crate) fn read(engine:&Engine,account:&str,device:&str,conversation:&str)->Result<Observation,Code>{let records=rows(engine,account,device)?;Ok(observation(records.iter().find(|r|r.input.candidate.body.conversation_id==conversation)))}
pub(crate) fn joined_candidate(engine:&Engine,account:&str,device:&str,conversation:&str,group:&str)->Result<Option<Candidate>,Code>{
 Ok(rows(engine,account,device)?.into_iter().find(|r|r.input.candidate.body.conversation_id==conversation&&r.input.candidate.body.group_id==group).map(|r|r.input.candidate))
}
pub(crate) fn contains_conversation(engine:&Engine,account:&str,device:&str,conversation:&str)->Result<bool,Code>{Ok(rows(engine,account,device)?.iter().any(|r|r.input.candidate.body.conversation_id==conversation))}
pub(crate) fn join(engine:&Engine,account:&str,device:&str,input:&JoinInput)->Result<(Diff,Observation),Code>{
 basic(input)?;let records=rows(engine,account,device)?;let b=&input.candidate.body;
 if let Some(existing)=records.iter().find(|r|r.input.candidate.body.conversation_id==b.conversation_id){
  if serde_json::to_vec(&existing.input).map_err(|_|Code::Internal)?!=serde_json::to_vec(input).map_err(|_|Code::Internal)?{return Err(Code::CommandFailed)}
  return Ok((Diff::default(),observation(Some(existing))))
 }
 if records.len()>=MAX_RECORDS{return Err(Code::StateTooLarge)}
 if crate::dm_members::contains_conversation(engine,account,device,&b.conversation_id)?{return Err(Code::CommandFailed)}
 let retained=dm_group::read(engine,account,device,&b.conversation_id)?;
 if !matches!(retained.status_for_inbound(),"none"|"closed"){return Err(Code::CommandFailed)}
 dm_group::reject_existing_conversation(engine,account,device,&b.conversation_id)?;
 let gid=enrollment::uuid(&b.group_id)?;
 if engine.group_ids().map_err(|_|Code::CommandFailed)?.contains(&codec::to_hex(&gid))||engine.storage().values.read().map_err(|_|Code::Internal)?.contains_key(&use_key(&input.key_package.key_package_ref)?){return Err(Code::CommandFailed)}
 if !b.has_user(account){return Err(Code::CommandFailed)}
 let (peer,own_head,peer_head)=if b.is_group(){(&b.peer_user_id,&b.own_head,&b.peer_head)}else if account==b.creator_user_id{(&b.peer_user_id,&b.own_head,&b.peer_head)}else{(&b.creator_user_id,&b.peer_head,&b.own_head)};
 let kp=engine.key_package_binding(&codec::hex_nonempty(&input.key_package.wire,crate::command::MAX_KEY_PACKAGE_BYTES)?).map_err(|_|Code::CommandFailed)?;
 let roster=KachdRosterV1::try_from(&expected_roster(input)?).map_err(|_|Code::CommandFailed)?.encode().map_err(|_|Code::CommandFailed)?;
 let references=b.key_package_refs.iter().map(|r|reference(r)).collect::<Result<Vec<_>,_>>()?;
 let welcome=codec::hex_nonempty(&b.welcome,crate::command::MAX_WELCOME_BYTES)?;let group_info=codec::hex_nonempty(&b.group_info,crate::command::MAX_WELCOME_BYTES)?;
 let creator=format!("kachd/v1/{}/{}",b.creator_user_id,b.creator_device_id).into_bytes();
 let kp_ok=|local:&str|kp.identity==format!("kachd/v1/{account}/{device}").as_bytes()&&codec::to_b64(&kp.signature_key)==local&&codec::to_b64(&kp.reference)==input.key_package.key_package_ref&&kp.expires_at==input.key_package.expires_at;
 let exact=match &b.roster{
  // Group DMs: every roster user's view still at the creator's head.
  Some(users)=>recipient_keys::group_bindings(engine,account,device,users),
  None=>recipient_keys::current_bindings(engine,account,device,peer,own_head,peer_head),
 };
 let (devices,mut diff)=match exact{
  // Both accounts' views are still the ones the creator used: the exact
  // creation members, as in Stage 4.
  Ok(expected)=>{
   let devices=expected.iter().map(|((u,d),mls)|Binding{user_id:u.clone(),device_id:d.clone(),mls:mls.clone()}).collect::<Vec<_>>();
   bindings(&devices,input,account,device)?;
   if !kp_ok(expected.get(&(account.into(),device.into())).ok_or(Code::CommandFailed)?){return Err(Code::CommandFailed)}
   let members=expected.iter().map(|((u,d),key)|Ok((format!("kachd/v1/{u}/{d}").into_bytes(),reference(key)?))).collect::<Result<Vec<_>,Code>>()?;
   let(_,diff)=engine.join_welcome_bound(&welcome,&group_info,&gid,&roster,&creator,&members,&references,&kp.reference).map_err(|_|Code::CommandFailed)?;
   (devices,diff)
  }
  // Stage 5b: a view moved since creation (a device was added or removed
  // on either account). This device was listed at creation, so it joins
  // the creation epoch from its own Welcome and then applies every later
  // commit from the log, in order, like any member that was offline. The
  // creation members are checked against the newer views with the Stage 5
  // receiver rule: each is eligible with the same MLS key, or retired. No
  // send is possible until the applied members equal both current views.
  Err(_)=>{
   crate::dm_members::local_current(engine,account,device)?;
   let local=engine.signature_public_key().map(|k|codec::to_b64(&k)).ok_or(Code::CommandFailed)?;
   if !kp_ok(&local){return Err(Code::CommandFailed)}
   let mut seen=None;
   let(_,diff)=engine.join_welcome_bound_with(&welcome,&group_info,&gid,&roster,&creator,None,&references,&kp.reference,|actual|{
    let no=||kachd_secure_core_spike::CoreError::code("E_MEMBER_POLICY");
    let mut tree=BTreeMap::new();
    for(identity,key)in actual{
     let s=std::str::from_utf8(identity).map_err(|_|no())?;let p=s.split('/').collect::<Vec<_>>();
     if p.len()!=4||p[0]!="kachd"||p[1]!="v1"{return Err(no())}
     tree.insert((p[2].to_owned(),p[3].to_owned()),codec::to_b64(key));
    }
    crate::dm_members::creation_acceptable(engine,account,device,&input.candidate,&tree).map_err(|_|no())?;
    seen=Some(tree);Ok(())
   }).map_err(|_|Code::CommandFailed)?;
   let devices=seen.ok_or(Code::CommandFailed)?.into_iter().map(|((u,d),mls)|Binding{user_id:u,device_id:d,mls}).collect::<Vec<_>>();
   // The creator proof verifies under the tree's creator key.
   bindings(&devices,input,account,device)?;
   (devices,diff)
  }
 };
 let row=Record{v:1,input:input.clone(),recipient_user_id:account.into(),recipient_device_id:device.into(),devices};check_record(engine,&row,account,device,false)?;
 let bytes=serde_json::to_vec(&row).map_err(|_|Code::Internal)?;if bytes.len()>MAX_ROW{return Err(Code::StateTooLarge)}
 diff.puts.push((key(&gid),bytes));diff.puts.push((use_key(&input.key_package.key_package_ref)?,gid.to_vec()));Ok((diff,observation(Some(&row))))
}

pub(crate) fn validate_state(engine:&Engine,account:&str,device:&str)->Result<(),Code>{rows(engine,account,device).map(|_|())}
