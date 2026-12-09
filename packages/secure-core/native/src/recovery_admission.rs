//! Versioned AIK-authorized single-device recovery transition. No AIK retention.
use crate::{codec,device_lists::{self,Device,SignedList},enrollment,ops::Code,ordered_admission::{Batch,State},recovery};
use kachd_secure_core_spike::{Diff,Engine};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use ed25519_dalek::Signer as _;
use p256::ecdsa::signature::Signer as _;
use zeroize::Zeroizing;
const ROW:&[u8]=b"kachd-native/v1/recovered-device";
const AUTH:&[u8]=b"kachd-native/v1/recovered-device-auth";
const DOMAIN:&[u8]=b"kachd/recovery-admission/v1\0";
const POP:&[u8]=b"kachd/recovery-admission/pop/v1\0";
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Challenge {pub v:u8,pub realm_id:String,pub user:String,pub operation_id:String,pub nonce:String,pub parent_head:String,pub parent_sequence:u64,pub issued_at:u64,pub expires_at:u64}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Prepare {pub recovery:recovery::Input,pub challenge:Challenge,pub platform:String}
impl Prepare {pub fn validate(&self)->Result<(),Code>{self.recovery.validate()?;self.challenge.validate()?;enrollment::join_platform(&self.platform)?;Ok(())}}
impl Challenge {fn validate(&self)->Result<(),Code>{
    if self.v!=1 || !(1..4096).contains(&self.parent_sequence) || self.issued_at>enrollment::MAX_TIMESTAMP || self.expires_at<=self.issued_at || self.expires_at-self.issued_at>300_000 || self.expires_at>enrollment::MAX_TIMESTAMP {return Err(Code::InvalidInput)}
    crate::realm::parse(&self.realm_id)?;enrollment::uuid(&self.user)?;codec::operation_id(&self.operation_id)?;
    if codec::b64(&self.nonce,32)?.len()!=32 || codec::b64(&self.parent_head,32)?.len()!=32 {return Err(Code::InvalidInput)}Ok(())
}}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Intent {v:u8,realm_id:String,user:String,aik:String,gen:u32,parent_head:String,parent_sequence:u64,operation_id:String,nonce:String,issued_at:u64,expires_at:u64,device:Device}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Payload {pub intent_body:String,pub intent_signature:String,pub auth_signature:String,pub mls_signature:String,pub batch:Batch}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Receipt {pub v:u8,pub published:bool,pub realm_id:String,pub operation_id:String,pub payload_hash:String,pub payload:Payload}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Admit {pub receipt:Receipt}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Stored {v:u8,account:String,device:String,realm:String,base_head:String,parent_head:String,proof:Vec<u8>,payload:Payload,admitted:bool,#[serde(default)] retired:bool}
#[derive(Serialize)]
#[serde(rename_all="camelCase")]
pub(crate) struct Observation {pub device_admitted:bool,pub operation_id:String,pub realm_id:String,pub payload_hash:String,pub payload:Payload}
#[derive(Serialize)]
struct ListBody<'a>{v:u8,user:&'a str,aik:&'a str,gen:u32,seq:u64,prev:&'a str,ts:u64,devices:&'a[Device],admissions:crate::admission_commitment::Commitment}
fn fail(_:crate::ordered_admission::Error)->Code{Code::CommandFailed}
fn payload_hash(p:&Payload)->Result<String,Code>{Ok(codec::to_b64(&Sha256::digest(serde_json::to_vec(p).map_err(|_|Code::Internal)?)))}
fn intent(p:&Payload)->Result<Intent,Code>{
    let bytes=codec::b64(&p.intent_body,4096)?;
    let i:Intent=serde_json::from_slice(&bytes).map_err(|_|Code::SnapshotRejected)?;
    if serde_json::to_vec(&i).map_err(|_|Code::Internal)?!=bytes{return Err(Code::SnapshotRejected)}
    Ok(i)
}
fn load(engine:&Engine)->Result<Option<Stored>,Code>{
    let rows=engine.storage().values.read().map_err(|_|Code::Internal)?;
    rows.get(ROW).map(|v|serde_json::from_slice(v).map_err(|_|Code::SnapshotRejected)).transpose()
}
fn put(s:&Stored)->Result<Diff,Code>{let bytes=serde_json::to_vec(s).map_err(|_|Code::Internal)?;if bytes.len()>4*1024*1024{return Err(Code::StateTooLarge)}Ok(Diff{puts:vec![(ROW.to_vec(),bytes)],deletes:vec![]})}
fn auth(engine:&Engine)->Result<p256::ecdsa::SigningKey,Code>{
    let bytes=Zeroizing::new(engine.storage().values.read().map_err(|_|Code::Internal)?.get(AUTH).cloned().ok_or(Code::CommandFailed)?);
    p256::ecdsa::SigningKey::from_slice(&bytes).map_err(|_|Code::SnapshotRejected)
}
fn checked(s:&SignedList,account:&str)->Result<device_lists::Verified,Code>{device_lists::verify(s,account).or_else(|_|device_lists::verify_ordered(s,account).map(|x|x.0))}
fn transition(s:&Stored,account:&str,device:&str)->Result<(State,Intent,Device),Code>{
    if s.v!=1 || s.account!=account || s.device!=device{return Err(Code::SnapshotRejected)}
    let i=intent(&s.payload)?;
    if i.v!=1 || i.gen!=1 || i.user!=account || i.realm_id!=s.realm || i.device.id!=device || i.parent_head!=s.parent_head || i.device.approve || i.device.added!=i.issued_at{return Err(Code::SnapshotRejected)}
    Challenge{v:1,realm_id:i.realm_id.clone(),user:i.user.clone(),operation_id:i.operation_id.clone(),nonce:i.nonce.clone(),parent_head:i.parent_head.clone(),parent_sequence:i.parent_sequence,issued_at:i.issued_at,expires_at:i.expires_at}.validate()?;
    let state=State::rebuild(account,&i.aik,&s.base_head,&s.parent_head,&s.proof).map_err(fail)?;
    if state.view().map_err(fail)?.sequence!=i.parent_sequence{return Err(Code::SnapshotRejected)}
    // Never resurrect any ID or key observed anywhere in the pinned chain.
    for seq in 1..=i.parent_sequence {for d in checked(&state.cached(seq).map_err(fail)?,account)?.list.devices {if d.id==i.device.id || d.mls==i.device.mls || d.auth==i.device.auth{return Err(Code::CommandFailed)}}}
    let body=codec::b64(&s.payload.intent_body,4096)?;let mut msg=DOMAIN.to_vec();msg.extend_from_slice(&body);
    let aik: [u8;32]=codec::b64(&i.aik,32)?.try_into().map_err(|_|Code::InvalidInput)?;
    ed25519_dalek::VerifyingKey::from_bytes(&aik).map_err(|_|Code::InvalidInput)?.verify_strict(&msg,&ed25519_dalek::Signature::from_slice(&codec::b64(&s.payload.intent_signature,64)?).map_err(|_|Code::InvalidInput)?).map_err(|_|Code::CommandFailed)?;
    let mut pop=POP.to_vec();pop.extend_from_slice(&body);
    let mls:[u8;32]=codec::b64(&i.device.mls,32)?.try_into().map_err(|_|Code::InvalidInput)?;
    ed25519_dalek::VerifyingKey::from_bytes(&mls).map_err(|_|Code::InvalidInput)?.verify_strict(&pop,&ed25519_dalek::Signature::from_slice(&codec::b64(&s.payload.mls_signature,64)?).map_err(|_|Code::InvalidInput)?).map_err(|_|Code::CommandFailed)?;
    use p256::ecdsa::signature::Verifier as _;
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&codec::b64(&i.device.auth,65)?).map_err(|_|Code::InvalidInput)?.verify(&pop,&p256::ecdsa::Signature::from_slice(&codec::b64(&s.payload.auth_signature,64)?).map_err(|_|Code::InvalidInput)?).map_err(|_|Code::CommandFailed)?;
    let parent=checked(&state.cached(i.parent_sequence).map_err(fail)?,account)?;
    let mut devices=parent.list.devices.clone();devices.push(i.device.clone());devices.sort_by(|a,b|a.id.cmp(&b.id));
    let view=state.view().map_err(fail)?;
    let canonical=serde_json::to_vec(&ListBody{v:2,user:account,aik:&i.aik,gen:1,seq:i.parent_sequence+1,prev:&i.parent_head,ts:i.issued_at,devices:&devices,admissions:view.admissions}).map_err(|_|Code::Internal)?;
    if codec::to_b64(&canonical)!=s.payload.batch.list.list_body || !s.payload.batch.admissions.is_empty(){return Err(Code::CommandFailed)}
    let next=state.apply(&s.payload.batch).map_err(fail)?;
    if !next.view().map_err(fail)?.eligible.iter().any(|d|d.id==i.device.id&&d.mls==i.device.mls&&d.auth==i.device.auth){return Err(Code::CommandFailed)}
    Ok((next,i.clone(),i.device))
}
fn observation(s:&Stored)->Result<Observation,Code>{let i=intent(&s.payload)?;Ok(Observation{device_admitted:s.admitted,operation_id:i.operation_id,realm_id:s.realm.clone(),payload_hash:payload_hash(&s.payload)?,payload:s.payload.clone()})}
pub(crate) fn prepare(engine:&mut Engine,account:&str,device:&str,p:&Prepare)->Result<(Diff,Observation),Code>{
    p.validate()?;let realm=crate::realm::current(engine)?.ok_or(Code::CommandFailed)?;let c=&p.challenge;
    if codec::to_hex(&realm)!=c.realm_id || c.user!=account || p.recovery.expected_head!=c.parent_head || p.recovery.expected_sequence!=c.parent_sequence{return Err(Code::CommandFailed)}
    let (base_head,parent)=recovery::anchored_state(engine,account)?;
    if parent.view().map_err(fail)?.head!=c.parent_head{return Err(Code::CommandFailed)}
    if let Some(old)=load(engine)? {transition(&old,account,device)?;let i=intent(&old.payload)?;
        if serde_json::to_vec(&Challenge{v:1,realm_id:i.realm_id,user:i.user,operation_id:i.operation_id,nonce:i.nonce,parent_head:i.parent_head,parent_sequence:i.parent_sequence,issued_at:i.issued_at,expires_at:i.expires_at}).map_err(|_|Code::Internal)?!=serde_json::to_vec(c).map_err(|_|Code::Internal)? || i.device.platform!=p.platform{return Err(Code::CommandFailed)}
        return Ok((Diff::default(),observation(&old)?));
    }
    if engine.signature_public_key().is_some(){return Err(Code::CommandFailed)}
    let (mut diff,_)=recovery::inspect(engine,account,&p.recovery)?;
    let aik=recovery::recover_key(engine,account,&p.recovery)?;
    let identity=format!("kachd/v1/{account}/{device}");diff.merge(engine.create_identity(identity.as_bytes()).map_err(|_|Code::CommandFailed)?);
    let mut scalar=Zeroizing::new(codec::random::<32>()?);
    let key=loop {if let Ok(key)=p256::ecdsa::SigningKey::from_slice(&scalar[..]){break key;}*scalar=codec::random()?;};
    let d=Device{id:device.into(),mls:codec::to_b64(&engine.signature_public_key().ok_or(Code::Internal)?),auth:codec::to_b64(key.verifying_key().to_encoded_point(false).as_bytes()),platform:p.platform.clone(),approve:false,added:c.issued_at};
    let i=Intent{v:1,realm_id:c.realm_id.clone(),user:account.into(),aik:p.recovery.expected_aik.clone(),gen:1,parent_head:c.parent_head.clone(),parent_sequence:c.parent_sequence,operation_id:c.operation_id.clone(),nonce:c.nonce.clone(),issued_at:c.issued_at,expires_at:c.expires_at,device:d.clone()};
    let body=serde_json::to_vec(&i).map_err(|_|Code::Internal)?;let mut msg=DOMAIN.to_vec();msg.extend_from_slice(&body);let signature=aik.sign(&msg);
    let mut pop=POP.to_vec();pop.extend_from_slice(&body);let auth_signature:p256::ecdsa::Signature=key.sign(&pop);
    let current=checked(&parent.cached(c.parent_sequence).map_err(fail)?,account)?;let mut devices=current.list.devices;devices.push(d);devices.sort_by(|a,b|a.id.cmp(&b.id));
    let list_body=serde_json::to_vec(&ListBody{v:2,user:account,aik:&i.aik,gen:1,seq:c.parent_sequence+1,prev:&c.parent_head,ts:c.issued_at,devices:&devices,admissions:parent.view().map_err(fail)?.admissions}).map_err(|_|Code::Internal)?;
    let mut list_msg=b"kachd/devlist/v2\0".to_vec();list_msg.extend_from_slice(&list_body);
    let payload=Payload{intent_body:codec::to_b64(&body),intent_signature:codec::to_b64(&signature.to_bytes()),auth_signature:codec::to_b64(&auth_signature.to_bytes()),mls_signature:codec::to_b64(&engine.sign_recovery_admission(&body).map_err(|_|Code::CommandFailed)?),batch:Batch{list:SignedList{list_body:codec::to_b64(&list_body),list_signature:codec::to_b64(&aik.sign(&list_msg).to_bytes())},admissions:vec![]}};
    drop(aik);
    let stored=Stored{v:1,account:account.into(),device:device.into(),realm:c.realm_id.clone(),base_head,parent_head:c.parent_head.clone(),proof:parent.proof().map_err(fail)?,payload,admitted:false,retired:false};
    transition(&stored,account,device)?;diff.merge(put(&stored)?);diff.puts.push((AUTH.to_vec(),scalar.to_vec()));
    Ok((diff,observation(&stored)?))
}
pub(crate) fn admit(engine:&Engine,account:&str,device:&str,input:&Admit)->Result<(Diff,Observation),Code>{
    let mut s=load(engine)?.ok_or(Code::CommandFailed)?;let (next,i,_)=transition(&s,account,device)?;let r=&input.receipt;
    if r.v!=1 || !r.published || r.realm_id!=s.realm || r.operation_id!=i.operation_id || r.payload_hash!=payload_hash(&s.payload)? || serde_json::to_vec(&r.payload).map_err(|_|Code::Internal)?!=serde_json::to_vec(&s.payload).map_err(|_|Code::Internal)?{return Err(Code::CommandFailed)}
    if s.admitted{if !crate::device_lists::local_auth_allowed(engine,account,device)?{return Err(Code::CommandFailed)}return Ok((Diff::default(),observation(&s)?))}
    s.admitted=true;let mut diff=put(&s)?;
    diff.merge(crate::ordered_history::install_recovered(account,&i.aik,&s.base_head,&next)?);
    Ok((diff,observation(&s)?))
}
/// Fallback own anchor only after the retained exact transition was admitted.
pub(crate) fn anchor(engine:&Engine,account:&str,device:&str)->Result<Option<device_lists::OrderedAnchor>,Code>{
    let Some(s)=load(engine)? else{return Ok(None)};if !s.admitted{return Ok(None)}
    let (_,i,local)=transition(&s,account,device)?;
    let parent=State::rebuild(account,&i.aik,&s.base_head,&s.parent_head,&s.proof).map_err(fail)?;
    // Use the same retained v1 base pin as the complete ordered checkpoint.
    let mut seq=i.parent_sequence;let origin=loop{let signed=parent.cached(seq).map_err(fail)?;if device_lists::verify(&signed,account).is_ok(){break signed}if seq==1{return Err(Code::SnapshotRejected)}seq-=1;};
    Ok(Some(device_lists::OrderedAnchor{signed:origin,active:true,blocked:false,local:Some(local),self_retired:s.retired}))
}
pub(crate) fn sign_challenge(engine:&Engine,account:&str,device:&str,nonce:&[u8;32])->Result<String,Code>{
    if anchor(engine,account,device)?.is_none(){return Err(Code::CommandFailed)}
    let mut bytes=b"kachd/ds-auth/v1".to_vec();bytes.extend_from_slice(nonce);bytes.extend_from_slice(&enrollment::uuid(device)?);
    let signature:p256::ecdsa::Signature=auth(engine)?.sign(&bytes);Ok(codec::to_b64(&signature.to_bytes()))
}
pub(crate) fn validate_state(engine:&Engine,account:&str,device:&str)->Result<(),Code>{
    if let Some(s)=load(engine)? {if crate::realm::current(engine)?.map(|v|codec::to_hex(&v))!=Some(s.realm.clone()){return Err(Code::SnapshotRejected)}
        let (_,_,d)=transition(&s,account,device)?;
        if codec::to_b64(auth(engine)?.verifying_key().to_encoded_point(false).as_bytes())!=d.auth || engine.signature_public_key().map(|v|codec::to_b64(&v))!=Some(d.mls){return Err(Code::SnapshotRejected)}
        if s.admitted {crate::ordered_history::own_policy(engine,account,device)?;}
    }else if engine.storage().values.read().map_err(|_|Code::Internal)?.contains_key(AUTH){return Err(Code::SnapshotRejected)}Ok(())
}

/// Sticky own retirement shares the same atomic ordered-history transaction.
pub(crate) fn mark_retired(engine:&Engine,account:&str,retire:bool)->Result<Diff,Code>{
    let mut s=load(engine)?.ok_or(Code::CommandFailed)?;
    if s.account!=account || !s.admitted{return Err(Code::CommandFailed)}
    if retire && !s.retired {s.retired=true;put(&s)}else{Ok(Diff::default())}
}

/// Retained upload survives journal acknowledgement and process restart.
pub(crate) fn read(engine:&Engine,account:&str,device:&str)->Result<Observation,Code>{
    let s=load(engine)?.ok_or(Code::CommandFailed)?;transition(&s,account,device)?;
    if s.admitted && !crate::device_lists::local_auth_allowed(engine,account,device)?{return Err(Code::CommandFailed)}observation(&s)
}
