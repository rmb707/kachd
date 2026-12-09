//! Public upload material with native-derived RFC references and expiry.
//! Issuance is neither server publication nor authority to send a DM.
use crate::{codec, ops::Code, ordered_history};
use kachd_secure_core_spike::{Diff, Engine};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Serialize)]
#[serde(rename_all="camelCase")]
pub(crate) struct Issued {
    user_id:String, device_id:String, head:String, key_packages:Vec<Package>,
}
#[derive(Serialize)]
#[serde(rename_all="camelCase")]
struct Package {wire:String, key_package_ref:String, expires_at:u64}

pub(crate) fn issue(engine:&Engine,account:&str,device:&str,expected_head:&str,count:u8)
    ->Result<(Diff,Issued),Code> {
    let (anchor,policy,blocked)=ordered_history::own_policy(engine,account,device)?;
    let view=policy.view().map_err(|_|Code::CommandFailed)?;
    let local=anchor.local.as_ref().ok_or(Code::CommandFailed)?;
    if blocked || anchor.self_retired || view.head!=expected_head || local.id!=device ||
        !view.eligible.iter().any(|d|d.id==local.id && d.mls==local.mls && d.auth==local.auth) {
        return Err(Code::CommandFailed)
    }
    // Engine mutates only the disposable prepare instance. A validation error
    // below cannot advance the committed handle or release private init keys.
    let (wires,diff)=engine.key_packages(count as usize,false).map_err(|_|Code::CommandFailed)?;
    let mut references=BTreeSet::new();let mut init_keys=BTreeSet::new();let mut key_packages=Vec::new();
    for wire in wires {
        let bytes=codec::hex_nonempty(&wire,crate::command::MAX_KEY_PACKAGE_BYTES)?;
        let binding=engine.key_package_binding(&bytes).map_err(|_|Code::CommandFailed)?;
        if binding.identity!=format!("kachd/v1/{account}/{device}").as_bytes() ||
            codec::to_b64(&binding.signature_key)!=local.mls || binding.reference.len()!=32 ||
            !references.insert(binding.reference.clone()) || !init_keys.insert(binding.init_key) {
            return Err(Code::CommandFailed)
        }
        key_packages.push(Package {wire,key_package_ref:codec::to_b64(&binding.reference),expires_at:binding.expires_at});
    }
    Ok((diff,Issued {user_id:account.into(),device_id:device.into(),head:view.head,key_packages}))
}
