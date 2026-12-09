//! Native-owned complete DM KeyPackage binding. Inspection is not permission
//! to send: future MLS creation/commit policy must call this implementation
//! itself against current committed state, never trust a replayed observation.
use std::collections::{BTreeMap, BTreeSet};
use crate::{codec, device_lists, ops::Code, ordered_history};
use kachd_secure_core_spike::Engine;
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all="camelCase")]
pub(crate) struct Inspection {
    pub(crate) own_head:String, pub(crate) peer_head:String, pub(crate) local_device_id:String,
    pub(crate) devices:Vec<Recipient>,
}
#[derive(Serialize)]
#[serde(rename_all="camelCase")]
pub(crate) struct Recipient {pub(crate) user_id:String,pub(crate) device_id:String,pub(crate) key_package_ref:String}

pub(crate) fn inspect(engine:&Engine,account:&str,device:&str,peer:&str,
    expected_own:&str,expected_peer:&str,packages:&[Vec<u8>])->Result<Inspection,Code> {
    Ok(resolve(engine,account,device,peer,expected_own,expected_peer,packages)?.inspection)
}

pub(crate) struct Resolved {pub inspection:Inspection,pub packages:Vec<Vec<u8>>}
pub(crate) fn resolve(engine:&Engine,account:&str,device:&str,peer:&str,
    expected_own:&str,expected_peer:&str,packages:&[Vec<u8>])->Result<Resolved,Code> {
    let mut expected=current_bindings(engine,account,device,peer,expected_own,expected_peer)?;
    expected.remove(&(account.to_owned(),device.to_owned())).ok_or(Code::CommandFailed)?;
    if expected.len()!=packages.len() {return Err(Code::CommandFailed)}
    let mut seen=BTreeSet::new();let mut refs=BTreeSet::new();let mut init_keys=BTreeSet::new();
    let mut devices=Vec::new();
    for bytes in packages {
        let kp=engine.key_package_binding(bytes).map_err(|_|Code::CommandFailed)?;
        let identity=std::str::from_utf8(&kp.identity).map_err(|_|Code::CommandFailed)?;
        let parts=identity.split('/').collect::<Vec<_>>();
        if parts.len()!=4 || parts[0]!="kachd" || parts[1]!="v1" {return Err(Code::CommandFailed)}
        device_lists::user_id(parts[2]).map_err(|_|Code::CommandFailed)?;
        device_lists::user_id(parts[3]).map_err(|_|Code::CommandFailed)?;
        let tuple=(parts[2].to_owned(),parts[3].to_owned());
        if expected.get(&tuple)!=Some(&codec::to_b64(&kp.signature_key)) ||
            !seen.insert(tuple.clone()) || !refs.insert(kp.reference.clone()) ||
            !init_keys.insert(kp.init_key) {return Err(Code::CommandFailed)}
        devices.push((Recipient{user_id:tuple.0,device_id:tuple.1,key_package_ref:codec::to_b64(&kp.reference)},bytes.clone()));
    }
    devices.sort_by(|a,b|(&a.0.user_id,&a.0.device_id).cmp(&(&b.0.user_id,&b.0.device_id)));
    let (devices,packages)=devices.into_iter().unzip();
    Ok(Resolved {inspection:Inspection {own_head:expected_own.into(),peer_head:expected_peer.into(),local_device_id:device.into(),devices},packages})
}

/// Fresh exact policy for both users, including the local device. A returned
/// map is internal to this disposable operation, never host authority.
pub(crate) fn current_bindings(engine:&Engine,account:&str,device:&str,peer:&str,
    expected_own:&str,expected_peer:&str)->Result<BTreeMap<(String,String),String>,Code> {
    if peer==account {return Err(Code::CommandFailed)}
    let (anchor,own,own_blocked)=ordered_history::own_policy(engine,account,device)?;
    let (_,other,other_blocked)=ordered_history::effective_policy(engine,peer,account,device)?;
    let own=own.view().map_err(|_|Code::CommandFailed)?;
    let other=other.view().map_err(|_|Code::CommandFailed)?;
    let local=anchor.local.as_ref().ok_or(Code::CommandFailed)?;
    if own_blocked || other_blocked || anchor.self_retired ||
        own.head!=expected_own || other.head!=expected_peer || other.eligible.is_empty() ||
        !own.eligible.iter().any(|d|d.id==local.id && d.mls==local.mls && d.auth==local.auth) {
        return Err(Code::CommandFailed)
    }
    if engine.signature_public_key().as_ref().map(|p|codec::to_b64(p))!=Some(local.mls.clone()) {return Err(Code::CommandFailed)}
    let mut expected=BTreeMap::new();let mut signature_keys=BTreeSet::new();
    for (user,devices) in [(account,&own.eligible),(peer,&other.eligible)] {
        for d in devices {
            if !signature_keys.insert(d.mls.clone()) {return Err(Code::CommandFailed)}
            expected.insert((user.to_owned(),d.id.clone()),d.mls.clone());
        }
    }
    Ok(expected)
}

/// Group DM form of [`current_bindings`]: every roster user's exact current
/// eligible devices (this device included), each user at the head given.
/// Any blocked, unknown or deviceless user, a retired local device, or a
/// signature key listed twice refuses.
pub(crate) fn group_bindings(engine:&Engine,account:&str,device:&str,users:&[crate::dm_group::UserHead])
    ->Result<BTreeMap<(String,String),String>,Code> {
    if !users.iter().any(|x|x.u==account) {return Err(Code::CommandFailed)}
    let (anchor,own,own_blocked)=ordered_history::own_policy(engine,account,device)?;
    let own=own.view().map_err(|_|Code::CommandFailed)?;
    let local=anchor.local.as_ref().ok_or(Code::CommandFailed)?;
    if own_blocked || anchor.self_retired || !own.eligible.iter().any(|d|d.id==local.id && d.mls==local.mls && d.auth==local.auth) {return Err(Code::CommandFailed)}
    if engine.signature_public_key().as_ref().map(|p|codec::to_b64(p))!=Some(local.mls.clone()) {return Err(Code::CommandFailed)}
    let mut expected=BTreeMap::new();let mut signature_keys=BTreeSet::new();
    for x in users {
        let (head,eligible)=if x.u==account {(own.head.clone(),own.eligible.clone())} else {
            let (_,other,blocked)=ordered_history::effective_policy(engine,&x.u,account,device)?;
            if blocked {return Err(Code::CommandFailed)}
            let v=other.view().map_err(|_|Code::CommandFailed)?;(v.head,v.eligible)
        };
        if head!=x.h || eligible.is_empty() {return Err(Code::CommandFailed)}
        for d in eligible {
            if !signature_keys.insert(d.mls.clone()) {return Err(Code::CommandFailed)}
            expected.insert((x.u.clone(),d.id.clone()),d.mls.clone());
        }
    }
    Ok(expected)
}

/// [`resolve`] for a group DM: one KeyPackage for every device of every
/// roster user except this one.
pub(crate) fn resolve_group(engine:&Engine,account:&str,device:&str,users:&[crate::dm_group::UserHead],packages:&[Vec<u8>])->Result<Resolved,Code> {
    let mut expected=group_bindings(engine,account,device,users)?;
    expected.remove(&(account.to_owned(),device.to_owned())).ok_or(Code::CommandFailed)?;
    if expected.len()!=packages.len() || packages.len()>63 {return Err(Code::CommandFailed)}
    let mut seen=BTreeSet::new();let mut refs=BTreeSet::new();let mut init_keys=BTreeSet::new();
    let mut devices=Vec::new();
    for bytes in packages {
        let kp=engine.key_package_binding(bytes).map_err(|_|Code::CommandFailed)?;
        let identity=std::str::from_utf8(&kp.identity).map_err(|_|Code::CommandFailed)?;
        let parts=identity.split('/').collect::<Vec<_>>();
        if parts.len()!=4 || parts[0]!="kachd" || parts[1]!="v1" {return Err(Code::CommandFailed)}
        let tuple=(parts[2].to_owned(),parts[3].to_owned());
        if expected.get(&tuple)!=Some(&codec::to_b64(&kp.signature_key)) ||
            !seen.insert(tuple.clone()) || !refs.insert(kp.reference.clone()) ||
            !init_keys.insert(kp.init_key) {return Err(Code::CommandFailed)}
        devices.push((Recipient{user_id:tuple.0,device_id:tuple.1,key_package_ref:codec::to_b64(&kp.reference)},bytes.clone()));
    }
    devices.sort_by(|a,b|(&a.0.user_id,&a.0.device_id).cmp(&(&b.0.user_id,&b.0.device_id)));
    let (devices,packages)=devices.into_iter().unzip();
    let own_head=users.iter().find(|x|x.u==account).map(|x|x.h.clone()).ok_or(Code::CommandFailed)?;
    Ok(Resolved {inspection:Inspection {own_head,peer_head:String::new(),local_device_id:device.into(),devices},packages})
}
