//! Pure verified-chain policy. Caller must anchor `base_head` to an existing
//! native pin and persist/confirm the full proof before using any result.
//! This module adds no C ABI, recovery, network freshness or send permission.
use crate::{admission_commitment::{self, Commitment}, codec, device_lists::{self, Verified}, revocation_intent};
use serde::{Deserialize, Serialize};
use crate::{history_archive::Archive,ops::Code};
use flate2::{write::ZlibEncoder,Compression,Decompress,FlushDecompress,Status};
use std::io::Write;
use std::collections::{BTreeMap, HashSet};
pub use crate::device_lists::SignedList;
pub use crate::revocation_intent::SignedIntent;
const MAX_HISTORY: usize = crate::history_archive::MAX_LISTS;
const MAX_ADMISSIONS: usize = 4096;
const MAX_ADMISSION_BYTES: usize = 4 * 1024 * 1024; // decoded admission-map limit
const MAX_CHECKPOINT_BYTES: usize = crate::snapshot::MAX_SNAPSHOT_BYTES;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error { Invalid, Limit, Fork }
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Admission { pub reference_sequence: u64, pub intent: SignedIntent }
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Batch { pub list: SignedList, pub admissions: Vec<Admission> }
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Checkpoint {
    v:u8,user:String,aik:String,base_sequence:u64,base_head:String,head:String,
    history:Archive,admissions:String,
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Tuple { pub id: String, pub mls: String, pub auth: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub sequence: u64, pub head: String, pub admissions: Commitment,
    pub cutoffs: BTreeMap<String, u64>, pub eligible: Vec<Tuple>,
}
#[derive(Clone)]
pub struct State {
    user: String, aik: String, sequence: u64, head: String, base_sequence: u64,
    history: Archive, batches: BTreeMap<u64, Vec<Admission>>,
    commitment: Commitment, cutoffs: BTreeMap<String, u64>, seen: HashSet<String>, admission_bytes: usize,
}
fn keys(id: &str, mls: &str, auth: &str) -> [String; 3] {
    [format!("id/{id}"), format!("mls/{mls}"), format!("auth/{auth}")]
}
fn retire(cutoffs: &mut BTreeMap<String,u64>, id: &str, mls: &str, auth: &str, seq: u64) {
    for key in keys(id,mls,auth) { cutoffs.entry(key).and_modify(|old| *old=(*old).min(seq)).or_insert(seq); }
}
fn cutoff(cutoffs: &BTreeMap<String,u64>, id: &str, mls: &str, auth: &str) -> Option<u64> {
    keys(id,mls,auth).iter().filter_map(|k| cutoffs.get(k)).copied().min()
}
fn removals(cutoffs: &mut BTreeMap<String,u64>, parent: &Verified, next: &Verified) {
    for d in &parent.list.devices {
        if !next.list.devices.iter().any(|n| n.id==d.id && n.mls==d.mls && n.auth==d.auth) {
            retire(cutoffs,&d.id,&d.mls,&d.auth,next.list.seq);
        }
    }
}
fn policy_error(code:Code)->Error { if code==Code::StateTooLarge { Error::Limit } else { Error::Invalid } }
fn native_error(error:Error)->Code { if error==Error::Limit { Code::StateTooLarge } else { Code::SnapshotRejected } }
fn any(s: &SignedList, user: &str) -> Result<(Verified,Option<Commitment>), Error> {
    if let Ok(v)=device_lists::verify(s,user) { return Ok((v,None)); }
    device_lists::verify_ordered(s,user).map(|(v,c)|(v,Some(c))).map_err(|_|Error::Invalid)
}
impl State {
    /// Expected user/AIK/head MUST come from an existing native pin. Supplied
    /// proofs cannot establish TOFU. Generation recovery is not implemented.
    pub fn from_v1_history(user: &str, aik: &str, base_head: &str, lists: &[SignedList]) -> Result<Self, Error> {
        if lists.is_empty() || lists.len()>MAX_HISTORY { return Err(Error::Limit); }
        let mut archive=Archive::new(user,aik,1);
        for page in lists.chunks(32) { archive.add(page).map_err(policy_error)?; }
        archive.encode().map_err(policy_error)?;
        Self::from_base(user,aik,base_head,archive)
    }
    /// Consumes the existing native-owned compressed v1 history without a raw
    /// full-history Vec. The caller still owns pin/checkpoint authentication.
    pub fn from_compressed_v1_history(user:&str,aik:&str,base_head:&str,bytes:&[u8])->Result<Self,Error> {
        Self::from_base(user,aik,base_head,Archive::decode(bytes,user,aik,1).map_err(policy_error)?)
    }
    fn from_base(user:&str,aik:&str,base_head:&str,archive:Archive)->Result<Self,Error> {
        if archive.len()==0 || archive.len()>MAX_HISTORY { return Err(Error::Limit); }
        let mut sequence=0;let mut head=codec::to_b64(&[0;32]);let mut cutoffs=BTreeMap::new();
        let mut parent:Option<Verified>=None;
        archive.visit(|seq,_signed,next| {
            if next.list.v!=1 || next.list.gen!=1 || next.list.aik!=aik || seq!=sequence+1 || next.list.seq!=seq || next.list.prev!=head { return Err(Code::CommandFailed); }
            if let Some(old)=&parent { removals(&mut cutoffs,old,&next); }
            sequence=seq;head=next.head.clone();parent=Some(next);Ok(())
        }).map_err(policy_error)?;
        if head!=base_head { return Err(Error::Invalid); }
        let state=Self { user:user.into(),aik:aik.into(),sequence,head,base_sequence:sequence,
            history:archive.into_ordered(),batches:BTreeMap::new(),commitment:admission_commitment::initial(),cutoffs,seen:HashSet::new(),admission_bytes:0 };
        state.proof()?;
        Ok(state)
    }
    pub(crate) fn cached(&self,sequence:u64)->Result<SignedList,Error> {
        self.history.get(sequence).map_err(policy_error)?.ok_or(Error::Invalid)
    }
    /// Atomic append: validates the entire batch against the parent state;
    /// failures never change `self`. Persist a successful proof before use.
    pub fn apply(&self, batch: &Batch) -> Result<Self, Error> {
        let (next,commitment)=any(&batch.list,&self.user)?;
        if next.list.aik!=self.aik || next.list.gen!=1 { return Err(Error::Invalid); }
        if next.list.seq<=self.sequence {
            let known=self.cached(next.list.seq)?;
            if any(&known,&self.user)?.0.head!=next.head { return Err(Error::Fork); }
            return if self.batches.get(&next.list.seq)==Some(&batch.admissions) { Ok(self.clone()) } else { Err(Error::Invalid) };
        }
        let commitment=commitment.ok_or(Error::Invalid)?; // no v1 continuation/downgrade
        if next.list.seq!=self.sequence+1 || next.list.prev!=self.head || batch.admissions.len()>admission_commitment::MAX_BATCH { return Err(Error::Invalid); }
        if self.history.len()>=MAX_HISTORY || self.seen.len()+batch.admissions.len()>MAX_ADMISSIONS { return Err(Error::Limit); }
        let mut checked=Vec::with_capacity(batch.admissions.len());
        let mut bytes=self.admission_bytes;
        for admission in &batch.admissions {
            if admission.reference_sequence>self.sequence { return Err(Error::Invalid); }
            let reference=self.cached(admission.reference_sequence)?;
            let reference=any(&reference,&self.user)?.0;
            let intent=revocation_intent::verify_at_reference(&admission.intent,&reference,&self.user,&self.aik,1).map_err(|_|Error::Invalid)?;
            if self.seen.contains(&intent.hash) { return Err(Error::Invalid); }
            if let revocation_intent::Signer::Device{id,mls,auth}=&intent.signer {
                if cutoff(&self.cutoffs,id,mls,auth).is_some_and(|at|admission.reference_sequence>=at) { return Err(Error::Invalid); }
            }
            bytes=bytes.checked_add(admission.intent.statement_body.len()+admission.intent.statement_signature.len()+8).filter(|n|*n<=MAX_ADMISSION_BYTES).ok_or(Error::Limit)?;
            checked.push(intent);
        }
        let hashes=checked.iter().map(|v|v.hash.clone()).collect::<Vec<_>>();
        let computed=admission_commitment::advance(&self.commitment.root,self.commitment.count,&hashes).map_err(|_|Error::Invalid)?;
        if computed!=commitment { return Err(Error::Invalid); }
        let parent=any(&self.cached(self.sequence)?,&self.user)?.0;
        let mut state=self.clone();
        removals(&mut state.cutoffs,&parent,&next);
        for intent in checked {
            retire(&mut state.cutoffs,&intent.target.id,&intent.target.mls,&intent.target.auth,next.list.seq);
            state.seen.insert(intent.hash);
        }
        state.sequence=next.list.seq; state.head=next.head; state.commitment=commitment;state.admission_bytes=bytes;
        state.history.add(&[batch.list.clone()]).map_err(policy_error)?;
        state.history.encode().map_err(policy_error)?;
        state.batches.insert(state.sequence,batch.admissions.clone());
        state.proof()?;
        Ok(state)
    }
    /// The eligible devices of the current verified list with their signed
    /// `platform` token (same filter as [`State::view`]).
    pub fn eligible_platforms(&self) -> Result<Vec<(Tuple,String)>,Error> {
        let current=any(&self.cached(self.sequence)?,&self.user)?.0;
        Ok(current.list.devices.iter().filter(|d|cutoff(&self.cutoffs,&d.id,&d.mls,&d.auth).is_none())
            .map(|d|(Tuple{id:d.id.clone(),mls:d.mls.clone(),auth:d.auth.clone()},d.platform.clone())).collect())
    }
    pub fn view(&self) -> Result<View,Error> {
        let current=any(&self.cached(self.sequence)?,&self.user)?.0;
        let eligible=current.list.devices.iter().filter(|d|cutoff(&self.cutoffs,&d.id,&d.mls,&d.auth).is_none())
            .map(|d|Tuple{id:d.id.clone(),mls:d.mls.clone(),auth:d.auth.clone()}).collect();
        Ok(View { sequence:self.sequence,head:self.head.clone(),admissions:self.commitment.clone(),cutoffs:self.cutoffs.clone(),eligible })
    }
    /// Exact proof, not trusted serialized policy. Reopen must reverify/replay
    /// from native-owned pins and compare the sealed final checkpoint.
    pub fn proof(&self) -> Result<Vec<u8>,Error> {
        let plain=serde_json::to_vec(&self.batches).map_err(|_|Error::Invalid)?;
        if plain.len()>MAX_ADMISSION_BYTES { return Err(Error::Limit); }
        let mut encoder=ZlibEncoder::new(Vec::new(),Compression::new(6));
        encoder.write_all(&plain).map_err(|_|Error::Invalid)?;
        let compressed=encoder.finish().map_err(|_|Error::Invalid)?;
        if compressed.len()>MAX_ADMISSION_BYTES { return Err(Error::Limit); }
        let checkpoint=Checkpoint {v:1,user:self.user.clone(),aik:self.aik.clone(),base_sequence:self.base_sequence,
            base_head:self.history.head(self.base_sequence).ok_or(Error::Invalid)?.head.clone(),head:self.head.clone(),
            history:self.history.clone(),admissions:codec::to_b64(&compressed)};
        let bytes=serde_json::to_vec(&checkpoint).map_err(|_|Error::Invalid)?;
        if bytes.len()>MAX_CHECKPOINT_BYTES { return Err(Error::Limit); }
        Ok(bytes)
    }
    pub fn rebuild(user:&str,aik:&str,base_head:&str,expected_head:&str,bytes:&[u8])->Result<Self,Error> {
        if bytes.len()>MAX_CHECKPOINT_BYTES { return Err(Error::Limit); }
        let checkpoint:Checkpoint=serde_json::from_slice(bytes).map_err(|_|Error::Invalid)?;
        if checkpoint.v!=1 || checkpoint.user!=user || checkpoint.aik!=aik || checkpoint.base_head!=base_head || checkpoint.head!=expected_head || checkpoint.base_sequence==0 { return Err(Error::Invalid); }
        let archive=Archive::decode_ordered(&serde_json::to_vec(&checkpoint.history).map_err(|_|Error::Invalid)?,user,aik,1).map_err(policy_error)?;
        if checkpoint.base_sequence>archive.len() as u64 { return Err(Error::Invalid); }
        let compressed=codec::b64(&checkpoint.admissions,MAX_ADMISSION_BYTES).map_err(policy_error)?;
        if compressed.is_empty() || codec::to_b64(&compressed)!=checkpoint.admissions { return Err(Error::Invalid); }
        let mut decoder=Decompress::new(true);let mut plain=Vec::with_capacity(MAX_ADMISSION_BYTES+1);
        let status=decoder.decompress_vec(&compressed,&mut plain,FlushDecompress::Finish).map_err(|_|Error::Invalid)?;
        if status!=Status::StreamEnd || plain.len()>MAX_ADMISSION_BYTES || decoder.total_in()!=compressed.len() as u64 { return Err(Error::Invalid); }
        let mut batches:BTreeMap<u64,Vec<Admission>>=serde_json::from_slice(&plain).map_err(|_|Error::Invalid)?;
        if serde_json::to_vec(&batches).map_err(|_|Error::Invalid)?!=plain { return Err(Error::Invalid); }
        let mut prefix=Some(Archive::new(user,aik,1));let mut page=Vec::with_capacity(32);let mut state:Option<Self>=None;
        archive.visit(|seq,signed,verified| {
            if seq<=checkpoint.base_sequence {
                // The base is always v1, even when read from a v3 archive.
                if verified.list.v!=1 { return Err(Code::SnapshotRejected); }
                page.push(signed);
                if page.len()==32 || seq==checkpoint.base_sequence {
                    prefix.as_mut().ok_or(Code::SnapshotRejected)?.add(&page)?;page.clear();
                }
                if seq==checkpoint.base_sequence { state=Some(Self::from_base(user,aik,base_head,prefix.take().ok_or(Code::SnapshotRejected)?).map_err(native_error)?); }
            } else {
                let admissions=batches.remove(&seq).ok_or(Code::SnapshotRejected)?;
                let next=state.as_ref().ok_or(Code::SnapshotRejected)?.apply(&Batch{list:signed,admissions}).map_err(native_error)?;
                state=Some(next);
            }
            Ok(())
        }).map_err(policy_error)?;
        let state=state.ok_or(Error::Invalid)?;
        if !batches.is_empty() || state.head!=expected_head { return Err(Error::Invalid); }
        Ok(state)
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/fixtures/ordered-admission-v2.json")).unwrap()
    }
    #[test]
    fn shared_v2_wire_vectors_and_v1_separation() {
        let fixture=fixture();
        for row in fixture["wireCases"].as_array().unwrap() {
            let signed=SignedList { list_body:row["listBody"].as_str().unwrap().into(),list_signature:row["listSignature"].as_str().unwrap().into() };
            let result=device_lists::verify_ordered(&signed,"f829e31a-147e-4a49-8dd5-46b50902350a");
            assert_eq!(result.is_ok(),row["valid"].as_bool().unwrap(),"{}",row["name"]);
            if let Ok((v,_))=result { assert_eq!(v.head,row["head"].as_str().unwrap()); assert!(device_lists::verify(&signed,&v.list.user).is_err()); }
        }
    }
    #[test]
    fn ordered_authority_cutoffs_and_proof_replay() {
        let fixture=fixture();
        for row in fixture["policyCases"].as_array().unwrap() {
            let user=row["user"].as_str().unwrap();let aik=row["aik"].as_str().unwrap();let head=row["baseHead"].as_str().unwrap();
            let base:Vec<SignedList>=serde_json::from_value(row["base"].clone()).unwrap();
            let initial=State::from_v1_history(user,aik,head,&base);
            if row["invalidBase"]==true { assert!(initial.is_err(),"{}",row["name"]);continue; }
            let mut state=initial.unwrap();
            for action in row["actions"].as_array().unwrap() {
                let batch:Batch=serde_json::from_value(action["batch"].clone()).unwrap();
                let before=serde_json::to_value(state.view().unwrap()).unwrap();
                let prior=state.proof().unwrap();
                let result=state.apply(&batch);
                if action["accept"]==true {
                    state=result.unwrap_or_else(|error|panic!("{}: {error:?}",row["name"]));
                    let view=state.view().unwrap();
                    let ids=view.eligible.iter().map(|d|d.id.clone()).collect::<Vec<_>>();
                    assert_eq!(serde_json::to_value(ids).unwrap(),action["eligible"],"{}",row["name"]);
                    if let Some(cutoffs)=action.get("cutoffs") { assert_eq!(serde_json::to_value(&view.cutoffs).unwrap(),*cutoffs,"{}",row["name"]); }
                    let encoded=state.proof().unwrap();
                    let reopened=State::rebuild(user,aik,head,&state.head,&encoded).unwrap();
                    assert!(State::rebuild(user,aik,head,&state.head,&encoded[..encoded.len()-1]).is_err());
                    if before["head"]!=state.head {
                        let mut stale:serde_json::Value=serde_json::from_slice(&prior).unwrap();
                        stale["head"]=serde_json::Value::String(state.head.clone());
                        assert!(State::rebuild(user,aik,head,&state.head,&serde_json::to_vec(&stale).unwrap()).is_err());
                    }
                    assert_eq!(serde_json::to_value(view).unwrap(),serde_json::to_value(reopened.view().unwrap()).unwrap());
                } else {
                    let error=result.err().unwrap_or_else(||panic!("{} accepted invalid transition",row["name"]));
                    assert_eq!(format!("{error:?}"),action["error"].as_str().unwrap(),"{}",row["name"]);
                    assert_eq!(before,serde_json::to_value(state.view().unwrap()).unwrap());
                }
            }
        }
    }
    #[test]
    fn bounded_policy_fails_without_changing_the_parent() {
        let fixture=fixture();let row=&fixture["policyCases"][0];
        let base:Vec<SignedList>=serde_json::from_value(row["base"].clone()).unwrap();
        let mut state=State::from_v1_history(row["user"].as_str().unwrap(),row["aik"].as_str().unwrap(),row["baseHead"].as_str().unwrap(),&base).unwrap();
        state.admission_bytes=MAX_ADMISSION_BYTES;
        let batch:Batch=serde_json::from_value(row["actions"][0]["batch"].clone()).unwrap();
        let before=serde_json::to_value(state.view().unwrap()).unwrap();
        assert!(matches!(state.apply(&batch),Err(Error::Limit)));
        assert_eq!(before,serde_json::to_value(state.view().unwrap()).unwrap());
    }
    #[test]
    fn compressed_checkpoints_reject_corruption_and_legacy_downgrade() {
        let fixture=fixture();let row=&fixture["policyCases"][0];
        let user=row["user"].as_str().unwrap();let aik=row["aik"].as_str().unwrap();let base_head=row["baseHead"].as_str().unwrap();
        let base:Vec<SignedList>=serde_json::from_value(row["base"].clone()).unwrap();
        let state=State::from_v1_history(user,aik,base_head,&base).unwrap().apply(&serde_json::from_value(row["actions"][0]["batch"].clone()).unwrap()).unwrap();
        let encoded=state.proof().unwrap();let value:serde_json::Value=serde_json::from_slice(&encoded).unwrap();
        let history=serde_json::to_vec(&value["history"]).unwrap();
        assert!(Archive::decode(&history,user,aik,1).is_err());
        assert!(State::from_compressed_v1_history(user,aik,base_head,&history).is_err());
        let raw=codec::b64(value["admissions"].as_str().unwrap(),MAX_ADMISSION_BYTES).unwrap();
        let mut trailing=raw.clone();trailing.push(0);
        let mut truncated=raw.clone();truncated.pop();
        let zip=|bytes:&[u8]| { let mut z=ZlibEncoder::new(Vec::new(),Compression::new(6));z.write_all(bytes).unwrap();z.finish().unwrap() };
        for broken in [trailing,truncated,zip(b"{}"),zip(&vec![b'x';MAX_ADMISSION_BYTES+1])] {
            let mut changed=value.clone();changed["admissions"]=serde_json::Value::String(codec::to_b64(&broken));
            assert!(State::rebuild(user,aik,base_head,&state.head,&serde_json::to_vec(&changed).unwrap()).is_err());
        }
        let mut wrong_version=value.clone();wrong_version["history"]["v"]=serde_json::json!(2);
        let mut wrong_head=value.clone();wrong_head["history"]["index"]["2"]["head"]=serde_json::json!(codec::to_b64(&[0;32]));
        let mut unknown=value.clone();unknown["extra"]=serde_json::json!(true);
        for changed in [wrong_version,wrong_head,unknown] {
            assert!(State::rebuild(user,aik,base_head,&state.head,&serde_json::to_vec(&changed).unwrap()).is_err());
        }
    }
    #[test]
    fn compressed_policy_migrates_4096_revisions_with_32_changing_devices() {
        use ed25519_dalek::{Signer,SigningKey};
        use sha2::{Digest,Sha256};
        let fixture=fixture();let row=&fixture["policyCases"][0];let user=row["user"].as_str().unwrap();let aik=row["aik"].as_str().unwrap();
        let original:SignedList=serde_json::from_value(row["base"][0].clone()).unwrap();
        let mut body:serde_json::Value=serde_json::from_slice(&codec::b64(&original.list_body,device_lists::MAX_LIST_BYTES).unwrap()).unwrap();
        let seed=SigningKey::from_bytes(&[0x11;32]);
        let sign=|body:&serde_json::Value| { let raw=serde_json::to_vec(body).unwrap();let mut bytes=format!("kachd/devlist/v{}\0",body["v"].as_u64().unwrap()).into_bytes();bytes.extend_from_slice(&raw);SignedList{list_body:codec::to_b64(&raw),list_signature:codec::to_b64(&seed.sign(&bytes).to_bytes())} };
        let head=|signed:&SignedList| {let mut hash=Sha256::new();hash.update(codec::b64(&signed.list_body,device_lists::MAX_LIST_BYTES).unwrap());hash.update(codec::b64(&signed.list_signature,64).unwrap());codec::to_b64(&hash.finalize())};
        let changing=|i:u32| {let mut scalar=[0u8;32];scalar[28..].copy_from_slice(&(i+1).to_be_bytes());let key=SigningKey::from_bytes(&Sha256::digest(i.to_be_bytes()).into());let auth=p256::ecdsa::SigningKey::from_slice(&scalar).unwrap();serde_json::json!({"id":format!("10000000-0000-4000-8000-{:012x}",i),"mls":codec::to_b64(&key.verifying_key().to_bytes()),"auth":codec::to_b64(auth.verifying_key().to_encoded_point(false).as_bytes()),"platform":"android","approve":false,"added":1760000000000u64})};
        let own=body["devices"][0].clone();let mut devices=vec![own.clone()];for i in 0..31 {devices.push(changing(i));}
        body["devices"]=serde_json::json!([own]);let first=sign(&body);let mut latest=head(&first);let mut page=vec![first];let mut archive=Archive::new(user,aik,1);
        for seq in 2..=4095u64 {
            devices[1+(seq as usize%31)]=changing(100+seq as u32);
            body["devices"]=serde_json::json!(devices);body["seq"]=serde_json::json!(seq);body["prev"]=serde_json::json!(latest);
            let signed=sign(&body);latest=head(&signed);page.push(signed);
            if page.len()==32 {archive.add(&page).unwrap();page.clear();}
        }
        if !page.is_empty(){archive.add(&page).unwrap();}
        let legacy=archive.encode().unwrap();assert!(legacy.len()<=crate::history_archive::MAX_BYTES);
        let full_v1_checkpoint_bytes={
            let mut full=archive.clone();let mut last=body.clone();last["seq"]=serde_json::json!(4096);last["prev"]=serde_json::json!(latest);
            let signed=sign(&last);let expected=head(&signed);full.add(&[signed]).unwrap();
            let state=State::from_compressed_v1_history(user,aik,&expected,&full.encode().unwrap()).unwrap();
            assert_eq!(state.sequence,4096);assert_eq!(state.view().unwrap().eligible.len(),32);
            state.proof().unwrap().len()
        };
        let state=State::from_compressed_v1_history(user,aik,&latest,&legacy).unwrap();
        assert_eq!(state.sequence,4095);assert_eq!(state.view().unwrap().eligible.len(),32);assert!(state.cutoffs.len()>12000);
        body["v"]=serde_json::json!(2);body["seq"]=serde_json::json!(4096);body["prev"]=serde_json::json!(latest);body["admissions"]=serde_json::to_value(admission_commitment::initial()).unwrap();
        let state=state.apply(&Batch{list:sign(&body),admissions:vec![]}).unwrap();let encoded=state.proof().unwrap();
        assert!(encoded.len()<MAX_CHECKPOINT_BYTES);
        let reopened=State::rebuild(user,aik,&latest,&state.head,&encoded).unwrap();
        assert_eq!(serde_json::to_value(state.view().unwrap()).unwrap(),serde_json::to_value(reopened.view().unwrap()).unwrap());
        body["seq"]=serde_json::json!(4097);body["prev"]=serde_json::json!(state.head);
        assert!(matches!(state.apply(&Batch{list:sign(&body),admissions:vec![]}),Err(Error::Limit)));
        println!("ordered-archive-scale: revisions=4096 devices=32 legacyBytes={} checkpointBytes={} fullV1CheckpointBytes={} cutoffs={}",legacy.len(),encoded.len(),full_v1_checkpoint_bytes,state.cutoffs.len());
    }

}
