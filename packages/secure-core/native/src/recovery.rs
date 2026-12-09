//! Continuity inspection only: no device admission, reset or send authority.
use crate::{codec, device_lists, enrollment, ops::Code, ordered_admission::{Batch, State}};
use aes_gcm::{aead::{AeadInPlace, KeyInit}, Aes256Gcm, Nonce, Tag};
use hkdf::Hkdf;
use kachd_secure_core_spike::{Diff, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};
const ROW: &[u8] = b"kachd-native/v1/recovery-continuity";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
pub(crate) struct Wrap {
    pub v:u8, pub kind:String, pub kdf_salt:String, pub nonce:String, pub wrapped:String,
    pub generation:u32, #[serde(default, skip_serializing_if="Option::is_none")] pub realm_id:Option<String>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
pub(crate) struct Input {
    pub phrase:String, pub expected_aik:String, pub expected_head:String, pub expected_sequence:u64,
    pub wrap:Wrap, pub base_history:Vec<device_lists::SignedList>, pub ordered_batches:Vec<Batch>,
}
impl Drop for Input { fn drop(&mut self) { self.phrase.zeroize(); } }
impl Input {
    pub fn validate(&self)->Result<(),Code> {
        if self.phrase.len()>256 || self.base_history.is_empty() || self.base_history.len()>4096 || self.ordered_batches.len()>4095
            || !(1..=4096).contains(&self.expected_sequence) { return Err(Code::InvalidInput); }
        for s in [&self.expected_aik,&self.expected_head] { if codec::b64(s,32)?.len()!=32 {return Err(Code::InvalidInput)} }
        if self.wrap.kind!="phrase" || self.wrap.generation!=1 {return Err(Code::InvalidInput)}
        Ok(())
    }
    pub fn digest(&self)->[u8;32] {
        // Do not serialize a plaintext copy of the phrase.
        let mut h=Sha256::new();
        for s in [&self.phrase,&self.expected_aik,&self.expected_head,&self.wrap.kdf_salt,&self.wrap.nonce,&self.wrap.wrapped] {
            h.update((s.len() as u32).to_be_bytes()); h.update(s.as_bytes());
        }
        h.update(self.expected_sequence.to_be_bytes()); h.update([self.wrap.v]); h.update(self.wrap.generation.to_be_bytes());
        if let Some(id)=&self.wrap.realm_id {h.update(id.as_bytes());}
        h.update(serde_json::to_vec(&self.base_history).expect("signed public history"));
        h.update(serde_json::to_vec(&self.ordered_batches).expect("signed public batches"));
        h.finalize().into()
    }
}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Record { aik:String, base_head:String, head:String, sequence:u64, proof:Vec<u8> }
#[derive(Serialize)]
#[serde(rename_all="camelCase")]
pub(crate) struct Observation {
    pub account_id:String, pub aik:String, pub head:String, pub sequence:u64,
    pub generation:u32, pub device_admitted:bool,
}
pub(crate) fn has_state(engine:&Engine)->Result<bool,Code> {
    Ok(engine.storage().values.read().map_err(|_|Code::Internal)?.contains_key(ROW))
}
fn stored(engine:&Engine,account:&str)->Result<Option<Record>,Code> {
    let rows=engine.storage().values.read().map_err(|_|Code::Internal)?;
    let Some(bytes)=rows.get(ROW) else {return Ok(None)};
    let record:Record=serde_json::from_slice(bytes).map_err(|_|Code::SnapshotRejected)?;
    let state=State::rebuild(account,&record.aik,&record.base_head,&record.head,&record.proof).map_err(|_|Code::SnapshotRejected)?;
    if state.view().map_err(|_|Code::SnapshotRejected)?.sequence!=record.sequence {return Err(Code::SnapshotRejected)}
    Ok(Some(record))
}
pub(crate) fn validate_state(engine:&Engine,account:&str)->Result<(),Code> {
    if has_state(engine)? && crate::realm::current(engine)?.is_none() {return Err(Code::SnapshotRejected)}
    stored(engine,account).map(|_|())
}
fn head(list:&device_lists::SignedList,account:&str)->Result<String,Code> {
    if let Ok(v)=device_lists::verify(list,account) {return Ok(v.head)}
    device_lists::verify_ordered(list,account).map(|(v,_)|v.head)
}
/// Fixed-purpose caller must independently enforce its retained continuity pin.
pub(crate) fn recover_key(engine:&Engine,account:&str,input:&Input)->Result<ed25519_dalek::SigningKey,Code> {
    input.validate()?;
    let account_raw=enrollment::uuid(account)?;
    let realm=crate::realm::current(engine)?;
    match (&realm,input.wrap.v,&input.wrap.realm_id) {
        (Some(id),2,Some(encoded)) if codec::to_hex(id)==*encoded=>{},
        _=>return Err(Code::CommandFailed),
    }
    let phrase=Zeroizing::new(input.phrase.trim().to_ascii_lowercase());
    let mnemonic=bip39::Mnemonic::parse_in_normalized(bip39::Language::English,phrase.as_str()).map_err(|_|Code::CommandFailed)?;
    if mnemonic.word_count()!=12 {return Err(Code::CommandFailed)}
    let (bytes,len)=mnemonic.to_entropy_array();
    let entropy=Zeroizing::new(bytes);
    if len!=16 {return Err(Code::CommandFailed)}
    let salt=codec::b64(&input.wrap.kdf_salt,32)?; if salt.len()!=32 {return Err(Code::InvalidInput)}
    let nonce=codec::b64(&input.wrap.nonce,12)?; if nonce.len()!=12 {return Err(Code::InvalidInput)}
    let mut seed=Zeroizing::new(codec::b64(&input.wrap.wrapped,48)?); if seed.len()!=48 {return Err(Code::InvalidInput)}
    let aik=codec::b64(&input.expected_aik,32)?;
    let mut info=if realm.is_some(){b"kachd/v2/aik-wrap/phrase".to_vec()}else{b"kachd/v1/aik-wrap/phrase".to_vec()};
    if let Some(id)=&realm {info.extend_from_slice(id);} info.extend_from_slice(&account_raw);
    let mut kek=Zeroizing::new([0u8;32]);
    Hkdf::<Sha256>::new(Some(&salt),&entropy[..len]).expand(&info,&mut kek[..]).map_err(|_|Code::Internal)?;
    let mut aad=if realm.is_some(){b"kachd/v2/aik-wrap".to_vec()}else{b"kachd/v1/aik-wrap".to_vec()};
    if let Some(id)=&realm {aad.extend_from_slice(id);}
    aad.extend_from_slice(&account_raw);aad.extend_from_slice(&1u32.to_be_bytes());aad.extend_from_slice(&aik);
    let tag=Tag::clone_from_slice(&seed[32..]);seed.truncate(32);
    Aes256Gcm::new((&*kek).into()).decrypt_in_place_detached(Nonce::from_slice(&nonce),&aad,&mut *seed,&tag).map_err(|_|Code::CommandFailed)?;
    let mut raw=Zeroizing::new([0u8;32]);raw.copy_from_slice(&seed);
    let signing=ed25519_dalek::SigningKey::from_bytes(&raw);
    if signing.verifying_key().as_bytes().as_slice()!=aik.as_slice() {return Err(Code::CommandFailed)}
    Ok(signing)
}
pub(crate) fn anchored_state(engine:&Engine,account:&str)->Result<(String,State),Code> {
    let record=stored(engine,account)?.ok_or(Code::CommandFailed)?;
    let state=State::rebuild(account,&record.aik,&record.base_head,&record.head,&record.proof).map_err(|_|Code::SnapshotRejected)?;
    Ok((record.base_head,state))
}
pub(crate) fn inspect(engine:&Engine,account:&str,input:&Input)->Result<(Diff,Observation),Code> {
    let _signing=recover_key(engine,account,input)?;
    // Expected AIK/head must be independently retained/user-confirmed. A server
    // latest-head claim is not a pin, even if its chain is self-consistent.
    let base_head=head(input.base_history.last().ok_or(Code::InvalidInput)?,account)?;
    let mut state=State::from_v1_history(account,&input.expected_aik,&base_head,&input.base_history).map_err(|_|Code::CommandFailed)?;
    for batch in &input.ordered_batches {state=state.apply(batch).map_err(|_|Code::CommandFailed)?;}
    let view=state.view().map_err(|_|Code::CommandFailed)?;
    if view.sequence!=input.expected_sequence || view.head!=input.expected_head {return Err(Code::CommandFailed)}
    if let Some(old)=stored(engine,account)? {
        if old.aik!=input.expected_aik || old.sequence>view.sequence || head(&state.cached(old.sequence).map_err(|_|Code::CommandFailed)?,account)?!=old.head {return Err(Code::CommandFailed)}
    }
    let record=Record{aik:input.expected_aik.clone(),base_head,head:view.head.clone(),sequence:view.sequence,proof:state.proof().map_err(|_|Code::StateTooLarge)?};
    let bytes=serde_json::to_vec(&record).map_err(|_|Code::Internal)?;
    if bytes.len()>4*1024*1024 {return Err(Code::StateTooLarge)}
    Ok((Diff{puts:vec![(ROW.to_vec(),bytes)],deletes:vec![]},Observation{
        account_id:account.into(),aik:record.aik,head:record.head,sequence:record.sequence,generation:1,device_admitted:false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;
    use serde_json::json;
    const ACCOUNT:&str="6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
    fn fixture()->(Engine,Input,device_lists::SignedList) {
        let engine=Engine::new(kachd_secure_core_spike::WirePolicy::PureCiphertext);
        engine.storage().values.write().unwrap().insert(crate::realm::ROW.to_vec(),vec![1u8;32]);
        let signing=ed25519_dalek::SigningKey::from_bytes(&[3u8;32]);
        let aik=codec::to_b64(signing.verifying_key().as_bytes());
        let mls=codec::to_b64(ed25519_dalek::SigningKey::from_bytes(&[4u8;32]).verifying_key().as_bytes());
        let auth=p256::ecdsa::SigningKey::from_slice(&[5u8;32]).unwrap();
        let device=json!({"id":"1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d","mls":mls,
            "auth":codec::to_b64(auth.verifying_key().to_encoded_point(false).as_bytes()),"platform":"linux","approve":false,"added":1});
        let list=|seq:u64,prev:String,ts:u64| {
            let body=serde_json::to_vec(&json!({"v":1,"user":ACCOUNT,"aik":aik,"gen":1,"seq":seq,"prev":prev,"ts":ts,"devices":[device]})).unwrap();
            let mut bytes=b"kachd/devlist/v1\0".to_vec();bytes.extend_from_slice(&body);
            device_lists::SignedList{list_body:codec::to_b64(&body),list_signature:codec::to_b64(&signing.sign(&bytes).to_bytes())}
        };
        let first=list(1,codec::to_b64(&[0;32]),1);let first_head=head(&first,ACCOUNT).unwrap();
        let second=list(2,first_head.clone(),2);let fork=list(2,first_head,3);
        let entropy=[2u8;16];let phrase=bip39::Mnemonic::from_entropy(&entropy).unwrap().words().collect::<Vec<_>>().join(" ");
        let salt=[6u8;32];let nonce=[7u8;12];let mut kek=Zeroizing::new([0u8;32]);
        let account=enrollment::uuid(ACCOUNT).unwrap();
        let mut info=b"kachd/v2/aik-wrap/phrase".to_vec();info.extend_from_slice(&[1u8;32]);info.extend_from_slice(&account);
        Hkdf::<Sha256>::new(Some(&salt),&entropy).expand(&info,&mut kek[..]).unwrap();
        let mut aad=b"kachd/v2/aik-wrap".to_vec();aad.extend_from_slice(&[1u8;32]);aad.extend_from_slice(&account);aad.extend_from_slice(&1u32.to_be_bytes());aad.extend_from_slice(signing.verifying_key().as_bytes());
        let mut wrapped=vec![3u8;32];let tag=Aes256Gcm::new((&*kek).into()).encrypt_in_place_detached(Nonce::from_slice(&nonce),&aad,&mut wrapped).unwrap();wrapped.extend_from_slice(&tag);
        let input=Input{phrase,expected_aik:aik,expected_head:head(&second,ACCOUNT).unwrap(),expected_sequence:2,
            wrap:Wrap{v:2,kind:"phrase".into(),kdf_salt:codec::to_b64(&salt),nonce:codec::to_b64(&nonce),wrapped:codec::to_b64(&wrapped),generation:1,realm_id:Some(codec::to_hex(&[1u8;32]))},
            base_history:vec![first,second],ordered_batches:vec![]};
        (engine,input,fork)
    }
    #[test]
    fn signed_continuity_is_monotonic_and_never_resets_device_identity() {
        let (mut engine,input,fork)=fixture();let (diff,result)=inspect(&engine,ACCOUNT,&input).unwrap();
        assert!(!result.device_admitted && !has_state(&engine).unwrap());
        for (k,v) in diff.puts {engine.storage().values.write().unwrap().insert(k,v);}
        assert!(validate_state(&engine,ACCOUNT).is_ok());
        assert!(inspect(&engine,ACCOUNT,&input).is_ok());
        let mut rollback=input.clone();rollback.base_history.pop();rollback.expected_sequence=1;rollback.expected_head=head(&rollback.base_history[0],ACCOUNT).unwrap();
        assert!(inspect(&engine,ACCOUNT,&rollback).is_err());
        let mut conflict=input.clone();conflict.base_history[1]=fork;conflict.expected_head=head(&conflict.base_history[1],ACCOUNT).unwrap();
        assert!(inspect(&engine,ACCOUNT,&conflict).is_err());
        let mut rotation=input.clone();rotation.wrap.generation=2;assert!(inspect(&engine,ACCOUNT,&rotation).is_err());
        let mut bad=input.clone();bad.base_history[1].list_signature=codec::to_b64(&[0u8;64]);assert!(inspect(&engine,ACCOUNT,&bad).is_err());
        assert!(enrollment::draft(&mut engine,b"synthetic",&enrollment::uuid(ACCOUNT).unwrap(),&enrollment::uuid("1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d").unwrap(),enrollment::Platform::Linux,1).is_err());
    }
    #[test]
    fn cross_realm_and_legacy_wrap_downgrades_are_rejected() {
        let (engine,input,_)=fixture();
        engine.storage().values.write().unwrap().insert(crate::realm::ROW.to_vec(),vec![2u8;32]);
        assert!(inspect(&engine,ACCOUNT,&input).is_err());
        let mut spoof=input.clone();spoof.wrap.realm_id=Some(codec::to_hex(&[2u8;32]));
        assert!(inspect(&engine,ACCOUNT,&spoof).is_err());
        let mut downgrade=input;downgrade.wrap.v=1;downgrade.wrap.realm_id=None;
        assert!(inspect(&engine,ACCOUNT,&downgrade).is_err());
    }
}
