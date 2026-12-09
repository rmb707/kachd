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
struct Host {realm:String,account:String,device:String,handle:String,snapshot:Store,next:u32}
impl Host {
    fn open(realm:&str,device:&str,snapshot:Store)->Self {Self::open_as(realm,ACCOUNT,device,snapshot)}
    fn open_as(realm:&str,account:&str,device:&str,mut snapshot:Store)->Self {
        let mut request=json!({"op":"open","accountId":account,"deviceId":device,
            "storageKey":URL_SAFE_NO_PAD.encode([7u8;32]),"realmId":realm});snapshot.open_fields(&mut request);
        let response=data(call(request));snapshot.opened(&response);
        assert!(response["realmId"]==realm);
        Self{realm:realm.into(),account:account.into(),device:device.into(),handle:response["handle"].as_str().unwrap().into(),snapshot,next:0}
    }
    fn request(&self,op:&str)->Value {json!({"op":op,"accountId":self.account,"deviceId":self.device,"handle":self.handle})}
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
fn admission_is_durable_exact_and_never_authorized_by_continuity_alone() {
    let realm="33".repeat(32);let mut original=Host::open(&realm,DEVICE,Store::default());
    let (phrase,bundle)=original.enroll();let original_saved=original.snapshot.clone();let original_next=original.next;original.close();
    let body=URL_SAFE_NO_PAD.decode(bundle["listBody"].as_str().unwrap()).unwrap();
    let list:Value=serde_json::from_slice(&body).unwrap();let mut hashed=body;
    hashed.extend(URL_SAFE_NO_PAD.decode(bundle["listSignature"].as_str().unwrap()).unwrap());
    let head=URL_SAFE_NO_PAD.encode(Sha256::digest(&hashed));
    let input=json!({"phrase":phrase,"expectedAik":list["aik"],"expectedHead":head,"expectedSequence":1,
        "wrap":bundle["wrap"],"baseHistory":[{"listBody":bundle["listBody"],"listSignature":bundle["listSignature"]}],"orderedBatches":[]});
    let new_device="1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5e";let mut device=Host::open(&realm,new_device,Store::default());
    assert!(device.execute(json!({"verify_recovery_continuity":input}))["deviceAdmitted"]==false);
    let operation=format!("realm-test-{:08}",device.next+1);
    let challenge=json!({"v":1,"realmId":realm,"user":ACCOUNT,"operationId":operation,"nonce":URL_SAFE_NO_PAD.encode([8u8;32]),
        "parentHead":head,"parentSequence":1,"issuedAt":1760000001000u64,"expiresAt":1760000301000u64});
    let prepared=device.execute(json!({"prepare_recovered_device":{"recovery":input,"challenge":challenge,"platform":"linux"}}));
    assert!(prepared["kind"]=="recovered_device" && prepared["deviceAdmitted"]==false);
    assert!(prepared.get("phrase").is_none() && prepared.get("seed").is_none());
    assert!(device.execute(json!({"sign_device_challenge":{"nonce":URL_SAFE_NO_PAD.encode([9u8;32])}}))["error"]["code"]=="command_failed");
    assert!(device.execute(json!({"recovered_device":{}}))["payloadHash"]==prepared["payloadHash"]);
    let receipt=json!({"v":1,"published":true,"realmId":realm,"operationId":operation,"payloadHash":prepared["payloadHash"],"payload":prepared["payload"]});
    let mut altered=receipt.clone();altered["payload"]["authSignature"]=json!(URL_SAFE_NO_PAD.encode([0u8;64]));
    assert!(device.execute(json!({"admit_recovered_device":{"receipt":altered}}))["error"]["code"]=="command_failed");
    let admitted=device.execute(json!({"admit_recovered_device":{"receipt":receipt}}));assert!(admitted["deviceAdmitted"]==true);
    assert!(device.execute(json!({"own_identity":{}}))["selfListed"]==true);
    assert!(device.execute(json!({"sign_device_challenge":{"nonce":URL_SAFE_NO_PAD.encode([9u8;32])}}))["kind"]=="device_proof");
    // Admission retry never rewrites a newer authority checkpoint.
    assert!(device.execute(json!({"admit_recovered_device":{"receipt":receipt}}))["deviceAdmitted"]==true);
    let saved=device.snapshot.clone();let next=device.next;device.close();let mut resumed=Host::open(&realm,new_device,saved);resumed.next=next;
    assert!(resumed.execute(json!({"own_identity":{}}))["selfListed"]==true);
    assert!(resumed.execute(json!({"sign_device_challenge":{"nonce":URL_SAFE_NO_PAD.encode([9u8;32])}}))["kind"]=="device_proof");
    let mut authority=Host::open(&realm,DEVICE,original_saved);authority.next=original_next;
    assert!(authority.execute(json!({"own_identity":{}}))["selfListed"]==true);
    authority.execute(json!({"verify_device_history":{"userId":ACCOUNT,"lists":[{"listBody":bundle["listBody"],"listSignature":bundle["listSignature"]}]}}));
    authority.execute(json!({"verify_ordered_admission":{"userId":ACCOUNT,"batch":prepared["payload"]["batch"]}}));
    let signed=URL_SAFE_NO_PAD.decode(prepared["payload"]["batch"]["list"]["listBody"].as_str().unwrap()).unwrap();
    let mut hash=signed;hash.extend(URL_SAFE_NO_PAD.decode(prepared["payload"]["batch"]["list"]["listSignature"].as_str().unwrap()).unwrap());
    let recovered_head=URL_SAFE_NO_PAD.encode(Sha256::digest(&hash));
    let revoke=authority.execute(json!({"create_revocation_intent":{"targetDeviceId":new_device,"expectedHead":recovered_head,"timestamp":1760000002000u64}}));
    assert!(revoke["kind"]=="revocation_intent_created");
    let removal=authority.execute(json!({"create_ordered_proposal":{"expectedHead":recovered_head,"timestamp":1760000003000u64,
        "admissions":[{"referenceSequence":2,"intent":revoke["intent"]}]}}));
    assert!(removal["batch"].is_object());authority.close();
    resumed.execute(json!({"verify_ordered_admission":{"userId":ACCOUNT,"batch":removal["batch"]}}));
    assert!(resumed.execute(json!({"sign_device_challenge":{"nonce":URL_SAFE_NO_PAD.encode([9u8;32])}}))["error"]["code"]=="command_failed");
    assert!(resumed.execute(json!({"admit_recovered_device":{"receipt":receipt}}))["error"]["code"]=="command_failed");
    let pending=data(call(resumed.request("pending")));
    assert!(pending["results"].as_array().unwrap().iter().all(|e|e["result"]["deviceAdmitted"]!=true && e["result"]["kind"]!="device_proof"));
    let retired=resumed.snapshot.clone();let next=resumed.next;resumed.close();let mut resumed=Host::open(&realm,new_device,retired);resumed.next=next;
    assert!(resumed.execute(json!({"own_identity":{}}))["selfRetired"]==true);
    let mut stale=challenge;stale["operationId"]=json!(format!("realm-test-{:08}",resumed.next+1));stale["nonce"]=json!(URL_SAFE_NO_PAD.encode([7u8;32]));
    assert!(resumed.execute(json!({"prepare_recovered_device":{"recovery":input,"challenge":stale,"platform":"linux"}}))["error"]["code"]=="command_failed");resumed.close();
}

/// Stage 3 (web device enrollment): a browser joins an existing account only
/// by recovery admission with `platform: "web"`. It is listed in the account's
/// signed device list, which the app device and a peer verify with the
/// existing verifiers; the app then revokes it. First enrollment refuses
/// `web` in the engine itself.
#[test]
fn web_device_joins_by_recovery_is_seen_by_app_and_peer_then_revoked() {
    let realm="44".repeat(32);
    // First enrollment as "web" is refused by the engine (no AIK on web).
    let mut refused=Host::open(&realm,"1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c60",Store::default());
    assert!(refused.execute(json!({"create_enrollment_draft":{"platform":"web","timestamp":1760000000000u64}}))["error"]["code"]=="invalid_input");
    refused.close();

    // The account is set up in the app (its first device holds the AIK).
    let mut app=Host::open(&realm,DEVICE,Store::default());
    let (phrase,bundle)=app.enroll();
    let body=URL_SAFE_NO_PAD.decode(bundle["listBody"].as_str().unwrap()).unwrap();
    let list:Value=serde_json::from_slice(&body).unwrap();let mut hashed=body;
    hashed.extend(URL_SAFE_NO_PAD.decode(bundle["listSignature"].as_str().unwrap()).unwrap());
    let head=URL_SAFE_NO_PAD.encode(Sha256::digest(&hashed));
    let initial=json!({"listBody":bundle["listBody"],"listSignature":bundle["listSignature"]});
    assert!(app.execute(json!({"own_identity":{}}))["selfListed"]==true);
    app.execute(json!({"verify_device_history":{"userId":ACCOUNT,"lists":[initial]}}));
    let input=json!({"phrase":phrase,"expectedAik":list["aik"],"expectedHead":head,"expectedSequence":1,
        "wrap":bundle["wrap"],"baseHistory":[initial],"orderedBatches":[]});

    // A peer account pins this account's chain (first use) on its own device.
    let peer_account="7a1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";let peer_device="2b2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
    let mut peer=Host::open_as(&realm,peer_account,peer_device,Store::default());peer.enroll();
    assert!(peer.execute(json!({"verify_device_chain":{"userId":ACCOUNT,"lists":[initial],"allowFirstUse":true}}))["status"]=="pinned_first");

    // The web device: continuity, then admission with platform "web".
    let web_device="1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5f";let mut web=Host::open(&realm,web_device,Store::default());
    assert!(web.execute(json!({"verify_recovery_continuity":input}))["deviceAdmitted"]==false);
    let operation=format!("realm-test-{:08}",web.next+1);
    let challenge=json!({"v":1,"realmId":realm,"user":ACCOUNT,"operationId":operation,"nonce":URL_SAFE_NO_PAD.encode([6u8;32]),
        "parentHead":head,"parentSequence":1,"issuedAt":1760000001000u64,"expiresAt":1760000301000u64});
    let prepared=web.execute(json!({"prepare_recovered_device":{"recovery":input,"challenge":challenge,"platform":"web"}}));
    assert!(prepared["kind"]=="recovered_device" && prepared["deviceAdmitted"]==false,"{prepared}");
    let intent:Value=serde_json::from_slice(&URL_SAFE_NO_PAD.decode(prepared["payload"]["intentBody"].as_str().unwrap()).unwrap()).unwrap();
    assert!(intent["device"]["platform"]=="web" && intent["device"]["id"]==web_device && intent["device"]["approve"]==false);
    let batch=prepared["payload"]["batch"].clone();
    let listed:Value=serde_json::from_slice(&URL_SAFE_NO_PAD.decode(batch["list"]["listBody"].as_str().unwrap()).unwrap()).unwrap();
    let platforms:Vec<_>=listed["devices"].as_array().unwrap().iter().map(|d|(d["id"].as_str().unwrap().to_owned(),d["platform"].as_str().unwrap().to_owned())).collect();
    assert!(platforms.contains(&(web_device.to_owned(),"web".to_owned())) && platforms.contains(&(DEVICE.to_owned(),"linux".to_owned())),"{platforms:?}");
    // The web device keeps no AIK: it cannot author list changes.
    assert!(web.execute(json!({"create_ordered_proposal":{"expectedHead":head,"timestamp":1760000002000u64,"admissions":[]}}))["ok"]==false);
    let receipt=json!({"v":1,"published":true,"realmId":realm,"operationId":operation,"payloadHash":prepared["payloadHash"],"payload":prepared["payload"]});
    assert!(web.execute(json!({"admit_recovered_device":{"receipt":receipt}}))["deviceAdmitted"]==true);
    let own=web.execute(json!({"own_identity":{}}));
    assert!(own["selfListed"]==true && own["selfRetired"]==false,"{own}");
    assert!(web.execute(json!({"sign_device_challenge":{"nonce":URL_SAFE_NO_PAD.encode([9u8;32])}}))["kind"]=="device_proof");
    assert!(web.execute(json!({"outbound_key_packages":{"expectedHead":listed_head(&batch),"count":2}}))["kind"]=="outbound_key_packages");

    // The app device sees "Web" join through its own-history verification.
    assert!(app.execute(json!({"verify_ordered_admission":{"userId":ACCOUNT,"batch":batch}}))["status"]=="ordered");
    let managed=app.execute(json!({"own_device_management":{}}));
    let ids:Vec<_>=managed["devices"].as_array().unwrap().iter().map(|d|d["deviceId"].as_str().unwrap().to_owned()).collect();
    assert_eq!(ids,{let mut v=vec![DEVICE.to_owned(),web_device.to_owned()];v.sort();v});
    // Each entry carries the platform from the same verified list.
    for d in managed["devices"].as_array().unwrap() {
        let expected=if d["deviceId"]==json!(web_device){"web"}else{"linux"};
        assert_eq!(d["platform"],expected,"{managed}");
        assert_eq!(d.as_object().unwrap().len(),3,"{managed}");
    }
    // The verified head is exactly the signed list that names it "web".
    assert_eq!(managed["head"],json!(listed_head(&batch)));assert_eq!(managed["sequence"],2);
    // The peer sees the same device through the contact verifier.
    peer.execute(json!({"authority_history":{"userId":ACCOUNT}}));
    assert!(peer.execute(json!({"verify_ordered_admission":{"userId":ACCOUNT,"batch":batch}}))["status"]=="ordered");
    let seen=peer.execute(json!({"ordered_authority":{"userId":ACCOUNT}}));
    assert!(seen["head"]==json!(listed_head(&batch)) && seen["eligibleCount"]==2,"{seen}");

    // Revocation from the app: intent, ordered proposal, then the web device
    // processes the batch and is retired (no device proof any more).
    let recovered_head=listed_head(&batch);
    let revoke=app.execute(json!({"create_revocation_intent":{"targetDeviceId":web_device,"expectedHead":recovered_head,"timestamp":1760000003000u64}}));
    assert!(revoke["kind"]=="revocation_intent_created","{revoke}");
    let removal=app.execute(json!({"create_ordered_proposal":{"expectedHead":recovered_head,"timestamp":1760000004000u64,
        "admissions":[{"referenceSequence":2,"intent":revoke["intent"]}]}}));
    assert!(removal["batch"].is_object(),"{removal}");
    // A proposal is not effective until the published batch is verified.
    assert!(app.execute(json!({"own_device_management":{}}))["devices"].as_array().unwrap().len()==2);
    assert!(app.execute(json!({"verify_ordered_admission":{"userId":ACCOUNT,"batch":removal["batch"]}}))["status"]=="ordered");
    let managed=app.execute(json!({"own_device_management":{}}));
    assert!(managed["devices"].as_array().unwrap().iter().all(|d|d["deviceId"]!=web_device),"{managed}");
    web.execute(json!({"verify_ordered_admission":{"userId":ACCOUNT,"batch":removal["batch"]}}));
    assert!(web.execute(json!({"own_identity":{}}))["selfRetired"]==true);
    assert!(web.execute(json!({"sign_device_challenge":{"nonce":URL_SAFE_NO_PAD.encode([9u8;32])}}))["error"]["code"]=="command_failed");
    assert!(peer.execute(json!({"verify_ordered_admission":{"userId":ACCOUNT,"batch":removal["batch"]}}))["status"]=="ordered");
    let seen=peer.execute(json!({"ordered_authority":{"userId":ACCOUNT}}));
    assert!(seen["head"]==json!(listed_head(&removal["batch"])) && seen["eligibleCount"]==1,"{seen}");
    // Retired state survives a reopen from records.
    let saved=web.snapshot.clone();let next=web.next;web.close();let mut web=Host::open(&realm,web_device,saved);web.next=next;
    assert!(web.execute(json!({"own_identity":{}}))["selfRetired"]==true);
    web.close();app.close();peer.close();
}

fn listed_head(batch:&Value)->String{
    let mut h=URL_SAFE_NO_PAD.decode(batch["list"]["listBody"].as_str().unwrap()).unwrap();
    h.extend(URL_SAFE_NO_PAD.decode(batch["list"]["listSignature"].as_str().unwrap()).unwrap());
    URL_SAFE_NO_PAD.encode(Sha256::digest(&h))
}
