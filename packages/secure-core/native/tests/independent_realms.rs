//! BUILD-READY: run only under the master's serialized Cargo lease.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use kachd_secure::{kachd_secure_call,kachd_secure_free};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
mod support;
use support::Store;
const ACCOUNT:&str="6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const DEVICE:&str="1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
fn call(value:Value)->Value {
    let input=value.to_string().into_bytes();let mut length=0;
    // SAFETY: live initialized input and writable length, freed exactly once.
    let ptr=unsafe{kachd_secure_call(input.as_ptr(),input.len(),&mut length)};
    assert!(!ptr.is_null());
    // SAFETY: buffer and size are the native-owned result of the preceding call.
    let result=serde_json::from_slice(unsafe{std::slice::from_raw_parts(ptr,length)}).unwrap();
    // SAFETY: this exact returned pointer/size has not been freed before.
    unsafe{kachd_secure_free(ptr,length)};result
}
fn data(value:Value)->Value {assert!(value["ok"]==true,"native operation failed");value["data"].clone()}
struct Host {realm:String,device:String,handle:String,snapshot:Store,next:u32}
impl Host {
    fn open(realm:&str,device:&str,mut snapshot:Store)->Self {
        let mut request=json!({"op":"open","accountId":ACCOUNT,"deviceId":device,
            "storageKey":URL_SAFE_NO_PAD.encode([7u8;32]),"realmId":realm});snapshot.open_fields(&mut request);
        let response=data(call(request));snapshot.opened(&response);
        assert!(response["realmId"]==realm);
        Self{realm:realm.into(),device:device.into(),handle:response["handle"].as_str().unwrap().into(),snapshot,next:0}
    }
    fn request(&self,op:&str)->Value {json!({"op":op,"accountId":ACCOUNT,"deviceId":self.device,"handle":self.handle})}
    fn execute(&mut self,command:Value)->Value {
        self.next+=1;let operation=format!("realm-test-{:08}",self.next);let mut request=self.request("prepare");request["operationId"]=json!(operation);request["command"]=command;
        let prepared=call(request);if prepared["ok"]!=true{return prepared;}
        let p=data(prepared);
        if p["replayed"]==true {
            let pending=data(call(self.request("pending")));
            return pending["results"].as_array().unwrap().iter().find(|e|e["operationId"]==operation).unwrap()["result"].clone();
        }
        self.snapshot.persist(&p);
        let mut confirm=self.request("confirm");confirm["transactionId"]=p["transactionId"].clone();confirm["snapshotSha256"]=p["snapshotSha256"].clone();
        data(call(confirm))["result"].clone()
    }
    fn enroll(&mut self)->(String,Value) {
        let draft=self.execute(json!({"create_enrollment_draft":{"platform":"linux","timestamp":1760000000000u64}}));
        let phrase=draft["phrase"].as_str().unwrap().to_owned();
        let words:Vec<_>=phrase.split(' ').collect();
        let answers:Vec<_>=draft["challenge"].as_array().unwrap().iter().map(|n|words[n.as_u64().unwrap() as usize]).collect();
        let bundle=self.execute(json!({"confirm_enrollment":{"words":answers}}));
        assert!(bundle["wrap"]["v"]==2 && bundle["wrap"]["realmId"]==self.realm);
        (phrase,bundle)
    }
    fn close(&self){assert!(call(self.request("close"))["ok"]==true);}
}
#[test]
fn colliding_scopes_are_isolated_and_recovery_never_admits_a_device() {
    let a="11".repeat(32);let b="22".repeat(32);
    let mut alice=Host::open(&a,DEVICE,Store::default());let mut other=Host::open(&b,DEVICE,Store::default());
    let (phrase,bundle)=alice.enroll();let (_,other_bundle)=other.enroll();
    assert!(bundle["listBody"]!=other_bundle["listBody"],"independent keys must differ");
    let saved=alice.snapshot.clone();alice.close();
    let mut copied=json!({"op":"open","accountId":ACCOUNT,"deviceId":DEVICE,"storageKey":URL_SAFE_NO_PAD.encode([7u8;32]),"realmId":b});saved.open_fields(&mut copied);
    let copied=call(copied);
    assert!(copied["error"]["code"]=="snapshot_rejected");
    let mut unscoped=json!({"op":"open","accountId":ACCOUNT,"deviceId":DEVICE,"storageKey":URL_SAFE_NO_PAD.encode([7u8;32])});saved.open_fields(&mut unscoped);
    let unscoped=call(unscoped);
    assert!(unscoped["error"]["code"]=="snapshot_rejected");
    let resumed=Host::open(&a,DEVICE,saved);resumed.close();
    let body=URL_SAFE_NO_PAD.decode(bundle["listBody"].as_str().unwrap()).unwrap();
    let list:Value=serde_json::from_slice(&body).unwrap();
    let mut signed=body;signed.extend(URL_SAFE_NO_PAD.decode(bundle["listSignature"].as_str().unwrap()).unwrap());
    let head=URL_SAFE_NO_PAD.encode(Sha256::digest(&signed));
    let input=json!({"phrase":phrase,"expectedAik":list["aik"],"expectedHead":head,"expectedSequence":1,
        "wrap":bundle["wrap"],"baseHistory":[{"listBody":bundle["listBody"],"listSignature":bundle["listSignature"]}],"orderedBatches":[]});
    let rejected=other.execute(json!({"verify_recovery_continuity":input}));assert!(rejected["error"]["code"]=="command_failed");other.close();
    let new_device="1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5e";
    let mut recovery=Host::open(&a,new_device,Store::default());
    let result=recovery.execute(json!({"verify_recovery_continuity":input}));
    assert!(result["kind"]=="recovery_continuity" && result["deviceAdmitted"]==false);
    assert!(recovery.execute(json!({"create_identity":{}}))["error"]["code"]=="command_failed");
    assert!(recovery.execute(json!({"create_enrollment_draft":{"platform":"linux","timestamp":1760000000000u64}}))["error"]["code"]=="command_failed");
    assert!(recovery.execute(json!({"sign_device_challenge":{"nonce":URL_SAFE_NO_PAD.encode([9u8;32])}}))["error"]["code"]=="command_failed");
    let mut rotated=input.clone();rotated["wrap"]["generation"]=json!(2);
    assert!(recovery.execute(json!({"verify_recovery_continuity":rotated}))["ok"]==false);
    let mut forged=input.clone();forged["expectedHead"]=json!(URL_SAFE_NO_PAD.encode([0u8;32]));
    assert!(recovery.execute(json!({"verify_recovery_continuity":forged}))["error"]["code"]=="command_failed");
    let snapshot=recovery.snapshot.clone();recovery.close();
    let mut reopened=Host::open(&a,new_device,snapshot);
    assert!(reopened.execute(json!({"verify_recovery_continuity":input}))["kind"]=="recovery_continuity");reopened.close();
}
