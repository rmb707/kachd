//! Typed commands: JSON shapes, validation, canonical digest, and execution
//! against a freshly rebuilt spike [`Engine`].

use crate::codec::{self, hex, hex_nonempty, to_hex};
use crate::device_lists::{self, SignedList};
use crate::enrollment::{self, PhraseWrap, Platform, CHALLENGE_WORDS, MAX_ANSWER_BYTES, MAX_TIMESTAMP};
use crate::ops::Code;
use crate::authority_history;
use crate::revocation_intent::{self, SignedIntent};
use kachd_secure_core_spike::roster::{KachdRosterV1, RosterJson};
use kachd_secure_core_spike::{Diff, Engine, Processed};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_GROUP_ID_BYTES: usize = 64;
pub const MAX_KEY_PACKAGES: u8 = 10;
pub const MAX_ADDS: usize = 32;
pub const MAX_REMOVES: usize = 32;
pub const MAX_KEY_PACKAGE_BYTES: usize = 16 * 1024;
pub const MAX_AAD_BYTES: usize = 512;
pub const MAX_PLAINTEXT_BYTES: usize = 64 * 1024;
pub const MAX_WIRE_BYTES: usize = 64 * 1024;
pub const MAX_WELCOME_BYTES: usize = 1024 * 1024;
pub const MAX_ROSTER_MEMBERS: usize = 256;

// Serde structs otherwise accept positional JSON arrays too. These new
// signing interfaces deliberately require an object before field validation.
fn object_input<'de,D,T>(deserializer:D)->Result<T,D::Error>
where D:serde::Deserializer<'de>,T:serde::de::DeserializeOwned {
    let raw=Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
    if !raw.get().trim_start().starts_with('{') {
        return Err(serde::de::Error::custom("object required"));
    }
    serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)
}

// ------------------------------------------------------------------ JSON in

/// `{"<command>": {...}}` (externally tagged, so no field is buffered).
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CommandIn<'a> {
    RecoveredDevice(#[serde(deserialize_with="object_input")] Empty),
    PrepareRecoveredDevice(#[serde(deserialize_with="object_input")] crate::recovery_admission::Prepare),
    AdmitRecoveredDevice(#[serde(deserialize_with="object_input")] crate::recovery_admission::Admit),
    VerifyRecoveryContinuity(#[serde(deserialize_with="object_input")] crate::recovery::Input),
    ReceiveDmText(#[serde(deserialize_with="object_input")] crate::dm_receive::Input),
    ReadDmTextCursor(#[serde(deserialize_with="object_input")] crate::dm_receive::GroupInput),
    ReadDmReceivedText(#[serde(deserialize_with="object_input")] crate::dm_receive::ReadInput),
    PrepareDmText(#[serde(deserialize_with="object_input")] crate::dm_text::Input),
    PrepareDmMembers(#[serde(deserialize_with="object_input")] crate::dm_members::PrepareInput),
    JoinDmMembers(#[serde(deserialize_with="object_input")] crate::dm_members::JoinInput),
    DmMembers(#[serde(deserialize_with="object_input")] crate::dm_receive::GroupInput),
    DmMembersJoined(#[serde(deserialize_with="object_input")] DmReadIn),
    ReadDmText(#[serde(deserialize_with="object_input")] TextReadIn),
    CreateIdentity(Empty),
    KeyPackages(KeyPackagesIn),
    OutboundKeyPackages(#[serde(deserialize_with="object_input")] OutboundKeyPackagesIn),
    #[serde(borrow)]
    CreateGroup(CreateGroupIn<'a>),
    #[serde(borrow)]
    Commit(CommitIn<'a>),
    #[serde(borrow)]
    MergePending(GroupIn<'a>),
    #[serde(borrow)]
    ClearPending(GroupIn<'a>),
    #[serde(borrow)]
    JoinWelcome(WireIn<'a>),
    #[serde(borrow)]
    Encrypt(EncryptIn<'a>),
    #[serde(borrow)]
    Process(ProcessIn<'a>),
    #[serde(borrow)]
    AcknowledgeResult(AckIn<'a>),
    #[serde(borrow)]
    CreateEnrollmentDraft(DraftIn<'a>),
    #[serde(borrow)]
    ConfirmEnrollment(ConfirmEnrollmentIn<'a>),
    #[serde(borrow)]
    SignDeviceChallenge(DeviceChallengeIn<'a>),
    #[serde(borrow)]
    VerifyDeviceChain(PeerChainIn<'a>),
    #[serde(borrow)]
    PeerIdentity(PeerIn<'a>),
    OwnIdentity(Empty),
    VerifyOwnDeviceChain(OwnChainIn),
    VerifyDeviceHistory(HistoryIn),
    AuthorityHistory(HistoryStateIn),
    InspectRevocationIntent(IntentIn),
    VerifyOrderedAdmission(OrderedIn),
    OrderedAuthority(HistoryStateIn),
    CreateRevocationIntent(#[serde(deserialize_with="object_input")] CreateIntentIn),
    CreateOrderedProposal(#[serde(deserialize_with="object_input")] ProposalIn),
    OwnOrderedProposal(#[serde(deserialize_with="object_input")] Empty),
    OwnDeviceManagement(#[serde(deserialize_with="object_input")] Empty),
    InspectDmRecipients(#[serde(deserialize_with="object_input")] RecipientKeysIn),
    JoinDmGroup(#[serde(deserialize_with="object_input")] crate::dm_inbound::JoinInput),
    DmInboundGroup(#[serde(deserialize_with="object_input")] DmReadIn),
    DmCandidateProof(#[serde(deserialize_with="object_input")] crate::dm_group::ProofInput),
    PrepareDmGroup(#[serde(deserialize_with="object_input")] DmPrepareIn),
    PrepareGroupDm(#[serde(deserialize_with="object_input")] GroupDmPrepareIn),
    CloseDmGroup(#[serde(deserialize_with="object_input")] crate::dm_group::Resolution),
    DmGroupClosure(#[serde(deserialize_with="object_input")] DmReadIn),
    AdmitDmGroup(#[serde(deserialize_with="object_input")] crate::dm_group::Acceptance),
    DmGroupAdmission(#[serde(deserialize_with="object_input")] DmReadIn),
    DmGroupCandidate(#[serde(deserialize_with="object_input")] DmReadIn),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct DmPrepareIn {
    conversation_id:String, peer_user_id:String,expected_own_head:String,
    expected_peer_head:String,key_packages:Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct DmReadIn {conversation_id:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct GroupDmMemberIn {user_id:String,expected_head:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct GroupDmPrepareIn {conversation_id:String,members:Vec<GroupDmMemberIn>,key_packages:Vec<String>}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct OutboundKeyPackagesIn { count:u8, expected_head:String }

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
pub(crate) struct RecipientKeysIn {
    peer_user_id: String, expected_own_head: String, expected_peer_head: String,
    key_packages: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
pub(crate) struct CreateIntentIn { target_device_id:String, expected_head:String, timestamp:u64 }
#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct ProposalIn { expected_head:String,timestamp:u64,admissions:Vec<crate::ordered_admission::Admission>,
    #[serde(default,deserialize_with="present_string")] expected_body_hash:Option<String> }
fn present_string<'de,D:serde::Deserializer<'de>>(deserializer:D)->Result<Option<String>,D::Error> {
    Ok(Some(String::deserialize(deserializer)?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
pub(crate) struct OrderedIn { user_id: String, batch: crate::ordered_admission::Batch }
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
pub(crate) struct IntentIn { user_id: String, reference_sequence: u64, intent: SignedIntent }
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
pub(crate) struct HistoryIn { user_id:String, lists:Vec<SignedList> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
pub(crate) struct HistoryStateIn { user_id:String }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnChainIn { lists: Vec<SignedList> }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyPackagesIn {
    count: u8,
}

/// The spike's `RosterJson` shape (snake_case, lowercase hex ids).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RosterIn<'a> {
    kind: u8,
    conversation_id: &'a str,
    owner: &'a str,
    #[serde(borrow)]
    members: Vec<&'a str>,
    meta_commitment: &'a str,
    version: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct CreateGroupIn<'a> {
    group_id: &'a str,
    #[serde(borrow)]
    roster: RosterIn<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct CommitIn<'a> {
    group_id: &'a str,
    #[serde(borrow, default)]
    adds: Vec<&'a str>,
    #[serde(default)]
    removes: Vec<u32>,
    #[serde(borrow, default)]
    roster: Option<RosterIn<'a>>,
    #[serde(default)]
    aad: &'a str,
    #[serde(default)]
    force_path: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct GroupIn<'a> {
    group_id: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireIn<'a> {
    wire: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct EncryptIn<'a> {
    group_id: &'a str,
    plaintext: &'a str,
    #[serde(default)]
    aad: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ProcessIn<'a> {
    group_id: &'a str,
    wire: &'a str,
    /// Required; `""` means the message must carry an empty AAD.
    expected_aad: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct AckIn<'a> {
    target_operation_id: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DraftIn<'a> {
    platform: &'a str,
    timestamp: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConfirmEnrollmentIn<'a> {
    #[serde(borrow)]
    words: Vec<&'a str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeviceChallengeIn<'a> {
    nonce: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct PeerChainIn<'a> {
    user_id: &'a str,
    lists: Vec<SignedList>,
    #[serde(default)]
    allow_first_use: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct PeerIn<'a> {
    user_id: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct TextReadIn {message_id:String}

// ------------------------------------------------------------------ validated

pub(crate) enum Command {
    RecoveredDevice,
    PrepareRecoveredDevice(crate::recovery_admission::Prepare),
    AdmitRecoveredDevice(crate::recovery_admission::Admit),
    VerifyRecoveryContinuity(crate::recovery::Input),
    ReceiveDmText(crate::dm_receive::Input),
    ReadDmTextCursor(crate::dm_receive::GroupInput),
    ReadDmReceivedText(crate::dm_receive::ReadInput),
    PrepareDmText(crate::dm_text::Input),
    PrepareDmMembers(crate::dm_members::PrepareInput),
    JoinDmMembers(crate::dm_members::JoinInput),
    DmMembers(crate::dm_receive::GroupInput),
    DmMembersJoined{conversation:String},
    ReadDmText{message:String},
    JoinDmGroup(crate::dm_inbound::JoinInput),
    DmInboundGroup{conversation:String},
    DmCandidateProof(crate::dm_group::ProofInput),
    PrepareDmGroup {conversation:String,peer:String,own_head:String,peer_head:String,packages:Vec<Vec<u8>>},
    PrepareGroupDm {conversation:String,users:Vec<crate::dm_group::UserHead>,packages:Vec<Vec<u8>>},
    DmGroupCandidate {conversation:String},
    AdmitDmGroup(crate::dm_group::Acceptance),
    CloseDmGroup(crate::dm_group::Resolution),
    DmGroupClosure{conversation:String},
    DmGroupAdmission {conversation:String},
    InspectDmRecipients { peer:String, own_head:String, peer_head:String, packages:Vec<Vec<u8>> },
    CreateIdentity,
    OutboundKeyPackages {count:u8,head:String},
    KeyPackages {
        count: u8,
    },
    CreateGroup {
        gid: Vec<u8>,
        roster: Vec<u8>,
    },
    Commit {
        gid: Vec<u8>,
        adds: Vec<Vec<u8>>,
        removes: Vec<u32>,
        roster: Option<Vec<u8>>,
        aad: Vec<u8>,
        force_path: bool,
    },
    MergePending {
        gid: Vec<u8>,
    },
    ClearPending {
        gid: Vec<u8>,
    },
    JoinWelcome {
        wire: Vec<u8>,
    },
    Encrypt {
        gid: Vec<u8>,
        plaintext: Zeroizing<Vec<u8>>,
        aad: Vec<u8>,
    },
    Process {
        gid: Vec<u8>,
        wire: Vec<u8>,
        expected_aad: Vec<u8>,
    },
    AcknowledgeResult {
        target: String,
    },
    CreateEnrollmentDraft {
        platform: Platform,
        timestamp: u64,
    },
    /// `words[i]` answers challenge index `i`.
    ConfirmEnrollment {
        words: [Zeroizing<String>; CHALLENGE_WORDS],
    },
    SignDeviceChallenge {
        nonce: [u8; 32],
    },
    VerifyDeviceChain { user: String, lists: Vec<SignedList>, allow_first_use: bool },
    PeerIdentity { user: String },
    OwnIdentity,
    VerifyOwnDeviceChain { lists: Vec<SignedList> },
    VerifyDeviceHistory { user:String, lists:Vec<SignedList> },
    AuthorityHistory { user:String },
    InspectRevocationIntent { user:String, sequence:u64, intent:SignedIntent },
    VerifyOrderedAdmission { user:String, batch:crate::ordered_admission::Batch },
    OrderedAuthority { user:String },
    CreateRevocationIntent { target:String, expected_head:String, timestamp:u64 },
    CreateOrderedProposal { expected_head:String,timestamp:u64,admissions:Vec<crate::ordered_admission::Admission>,expected_body_hash:Option<String> },
    OwnOrderedProposal,
    OwnDeviceManagement,
}

fn gid(s: &str) -> Result<Vec<u8>, Code> {
    hex_nonempty(s, MAX_GROUP_ID_BYTES)
}

/// Encoded `kachd_roster_v1` (members sorted and deduplicated by the spike).
fn roster(r: &RosterIn<'_>) -> Result<Vec<u8>, Code> {
    if r.members.len() > MAX_ROSTER_MEMBERS {
        return Err(Code::InvalidInput);
    }
    codec::fixed_hex::<16>(r.conversation_id)?;
    codec::fixed_hex::<16>(r.owner)?;
    codec::fixed_hex::<32>(r.meta_commitment)?;
    for m in &r.members {
        codec::fixed_hex::<16>(m)?;
    }
    let j = RosterJson {
        kind: r.kind,
        conversation_id: r.conversation_id.to_owned(),
        owner: r.owner.to_owned(),
        members: r.members.iter().map(|m| (*m).to_owned()).collect(),
        meta_commitment: r.meta_commitment.to_owned(),
        version: r.version,
    };
    KachdRosterV1::try_from(&j)
        .and_then(|r| r.encode())
        .map_err(|_| Code::InvalidInput)
}

impl Command {
    pub fn parse(c: &CommandIn<'_>) -> Result<Command, Code> {
        Ok(match c {
            CommandIn::CreateIdentity(Empty {}) => Command::CreateIdentity,
            CommandIn::OutboundKeyPackages(k) => {
                if !(1..=MAX_KEY_PACKAGES).contains(&k.count) {return Err(Code::InvalidInput)}
                codec::b64_key(&k.expected_head,&mut [0u8;32])?;
                Command::OutboundKeyPackages {count:k.count,head:k.expected_head.clone()}
            }
            CommandIn::KeyPackages(k) => {
                if !(1..=MAX_KEY_PACKAGES).contains(&k.count) {
                    return Err(Code::InvalidInput);
                }
                Command::KeyPackages { count: k.count }
            }
            CommandIn::CreateGroup(g) => Command::CreateGroup {
                gid: gid(g.group_id)?,
                roster: roster(&g.roster)?,
            },
            CommandIn::Commit(c) => {
                if c.adds.len() > MAX_ADDS || c.removes.len() > MAX_REMOVES {
                    return Err(Code::InvalidInput);
                }
                Command::Commit {
                    gid: gid(c.group_id)?,
                    adds: c
                        .adds
                        .iter()
                        .map(|a| hex_nonempty(a, MAX_KEY_PACKAGE_BYTES))
                        .collect::<Result<_, _>>()?,
                    removes: c.removes.clone(),
                    roster: c.roster.as_ref().map(roster).transpose()?,
                    aad: hex(c.aad, MAX_AAD_BYTES)?,
                    force_path: c.force_path,
                }
            }
            CommandIn::MergePending(g) => Command::MergePending { gid: gid(g.group_id)? },
            CommandIn::ClearPending(g) => Command::ClearPending { gid: gid(g.group_id)? },
            CommandIn::JoinWelcome(w) => Command::JoinWelcome {
                wire: hex_nonempty(w.wire, MAX_WELCOME_BYTES)?,
            },
            CommandIn::Encrypt(e) => Command::Encrypt {
                gid: gid(e.group_id)?,
                plaintext: Zeroizing::new(hex(e.plaintext, MAX_PLAINTEXT_BYTES)?),
                aad: hex(e.aad, MAX_AAD_BYTES)?,
            },
            CommandIn::Process(p) => Command::Process {
                gid: gid(p.group_id)?,
                wire: hex_nonempty(p.wire, MAX_WIRE_BYTES)?,
                expected_aad: hex(p.expected_aad, MAX_AAD_BYTES)?,
            },
            CommandIn::AcknowledgeResult(a) => Command::AcknowledgeResult {
                target: codec::operation_id(a.target_operation_id)?.to_owned(),
            },
            CommandIn::CreateEnrollmentDraft(d) => {
                // The browser engine never creates an AIK (see FIRST_ENROLLMENT).
                if !crate::enrollment::FIRST_ENROLLMENT {
                    return Err(Code::CommandFailed);
                }
                if d.timestamp > MAX_TIMESTAMP {
                    return Err(Code::InvalidInput);
                }
                Command::CreateEnrollmentDraft {
                    platform: Platform::parse(d.platform)?,
                    timestamp: d.timestamp,
                }
            }
            CommandIn::ConfirmEnrollment(c) => {
                if !crate::enrollment::FIRST_ENROLLMENT {
                    return Err(Code::CommandFailed);
                }
                if c.words.len() != CHALLENGE_WORDS || c.words.iter().any(|w| w.len() > MAX_ANSWER_BYTES) {
                    return Err(Code::InvalidInput);
                }
                let w = |i: usize| Zeroizing::new(c.words[i].to_owned());
                Command::ConfirmEnrollment { words: [w(0), w(1), w(2)] }
            }
            CommandIn::SignDeviceChallenge(c) => {
                let v = codec::b64(c.nonce, 32)?;
                Command::SignDeviceChallenge {
                    nonce: v.try_into().map_err(|_| Code::InvalidInput)?,
                }
            }
            CommandIn::VerifyDeviceChain(c) => {
                device_lists::user_id(c.user_id)?;
                if !(1..=device_lists::MAX_CHAIN_LISTS).contains(&c.lists.len()) {
                    return Err(Code::InvalidInput);
                }
                for list in &c.lists { device_lists::bounded(list)?; }
                Command::VerifyDeviceChain { user: c.user_id.to_owned(), lists: c.lists.clone(), allow_first_use: c.allow_first_use }
            }
            CommandIn::VerifyDeviceHistory(c) => {
                device_lists::user_id(&c.user_id)?;
                if !(1..=device_lists::MAX_CHAIN_LISTS).contains(&c.lists.len()) {return Err(Code::InvalidInput)}
                for list in &c.lists {device_lists::bounded(list)?;}
                Command::VerifyDeviceHistory{user:c.user_id.clone(),lists:c.lists.clone()}
            }
            CommandIn::OwnOrderedProposal(_) => Command::OwnOrderedProposal,
            CommandIn::CreateOrderedProposal(c) => {
                let head=codec::b64(&c.expected_head,32)?;
                if head.len()!=32 || codec::to_b64(&head)!=c.expected_head || c.timestamp>MAX_TIMESTAMP || c.admissions.len()>crate::admission_commitment::MAX_BATCH {
                    return Err(Code::InvalidInput);
                }
                if let Some(expected)=&c.expected_body_hash {
                    let bytes=codec::b64(expected,32)?;
                    if bytes.len()!=32 || codec::to_b64(&bytes)!=*expected {return Err(Code::InvalidInput)}
                }
                for a in &c.admissions {
                    if a.reference_sequence==0 || a.reference_sequence>4096 {return Err(Code::InvalidInput)}
                    revocation_intent::bounded(&a.intent)?;
                }
                Command::CreateOrderedProposal{expected_head:c.expected_head.clone(),timestamp:c.timestamp,admissions:c.admissions.clone(),expected_body_hash:c.expected_body_hash.clone()}
            }
            CommandIn::CreateRevocationIntent(c) => {
                device_lists::user_id(&c.target_device_id)?;
                let head=codec::b64(&c.expected_head,32)?;
                if head.len()!=32 || codec::to_b64(&head)!=c.expected_head || c.timestamp>MAX_TIMESTAMP {
                    return Err(Code::InvalidInput);
                }
                Command::CreateRevocationIntent{target:c.target_device_id.clone(),expected_head:c.expected_head.clone(),timestamp:c.timestamp}
            }
            CommandIn::PrepareDmGroup(c) => {
                device_lists::user_id(&c.conversation_id)?;device_lists::user_id(&c.peer_user_id)?;
                for head in [&c.expected_own_head,&c.expected_peer_head] {
                    let bytes=codec::b64(head,32)?;
                    if bytes.len()!=32 || codec::to_b64(&bytes)!=*head {return Err(Code::InvalidInput)}
                }
                if !(1..=63).contains(&c.key_packages.len()) {return Err(Code::InvalidInput)}
                let packages=c.key_packages.iter().map(|s|hex_nonempty(s,MAX_KEY_PACKAGE_BYTES)).collect::<Result<Vec<_>,_>>()?;
                Command::PrepareDmGroup {conversation:c.conversation_id.clone(),peer:c.peer_user_id.clone(),own_head:c.expected_own_head.clone(),peer_head:c.expected_peer_head.clone(),packages}
            }
            CommandIn::PrepareGroupDm(c) => {
                device_lists::user_id(&c.conversation_id)?;
                let mut users=c.members.iter().map(|m|crate::dm_group::UserHead{u:m.user_id.clone(),h:m.expected_head.clone()}).collect::<Vec<_>>();
                users.sort_by(|a,b|a.u.cmp(&b.u));
                if users.windows(2).any(|w|w[0].u==w[1].u) {return Err(Code::InvalidInput)}
                for u in &users {device_lists::user_id(&u.u)?;}
                let owner=users.first().map(|u|u.u.clone()).unwrap_or_default();
                crate::dm_group::check_users(&users,&owner)?;
                if !(2..=63).contains(&c.key_packages.len()) {return Err(Code::InvalidInput)}
                let packages=c.key_packages.iter().map(|s|hex_nonempty(s,MAX_KEY_PACKAGE_BYTES)).collect::<Result<Vec<_>,_>>()?;
                Command::PrepareGroupDm {conversation:c.conversation_id.clone(),users,packages}
            }
            CommandIn::RecoveredDevice(_) => Command::RecoveredDevice,
            CommandIn::PrepareRecoveredDevice(c) => {c.validate()?;Command::PrepareRecoveredDevice(c.clone())}
            CommandIn::AdmitRecoveredDevice(c) => Command::AdmitRecoveredDevice(c.clone()),
            CommandIn::VerifyRecoveryContinuity(c) => {c.validate()?;Command::VerifyRecoveryContinuity(c.clone())}
            CommandIn::ReceiveDmText(c) => {crate::dm_receive::validate_input(c)?;Command::ReceiveDmText(c.clone())}
            CommandIn::ReadDmTextCursor(c) => {crate::dm_receive::validate_group(&c.conversation_id,&c.group_id)?;Command::ReadDmTextCursor(c.clone())}
            CommandIn::ReadDmReceivedText(c) => {crate::dm_receive::validate_read(c)?;Command::ReadDmReceivedText(c.clone())}
            CommandIn::PrepareDmText(c) => {crate::dm_text::validate_input(c)?;Command::PrepareDmText(c.clone())}
            CommandIn::PrepareDmMembers(c) => {crate::dm_members::validate_prepare(c)?;Command::PrepareDmMembers(c.clone())}
            CommandIn::JoinDmMembers(c) => {crate::dm_members::validate_join(c)?;Command::JoinDmMembers(c.clone())}
            CommandIn::DmMembers(c) => {crate::dm_receive::validate_group(&c.conversation_id,&c.group_id)?;Command::DmMembers(c.clone())}
            CommandIn::DmMembersJoined(c) => {device_lists::user_id(&c.conversation_id)?;Command::DmMembersJoined{conversation:c.conversation_id.clone()}}
            CommandIn::ReadDmText(c) => {crate::dm_message_envelope::message_id(&c.message_id).map_err(|_|Code::InvalidInput)?;Command::ReadDmText{message:c.message_id.clone()}}
            CommandIn::JoinDmGroup(c) => {crate::dm_inbound::validate_input(c)?;Command::JoinDmGroup(c.clone())}
            CommandIn::DmInboundGroup(c) => {device_lists::user_id(&c.conversation_id)?;Command::DmInboundGroup{conversation:c.conversation_id.clone()}}
            CommandIn::DmCandidateProof(c) => {crate::dm_group::validate_proof_input(c)?;Command::DmCandidateProof(c.clone())}
            CommandIn::CloseDmGroup(c) => {crate::dm_group::validate_resolution_input(c)?;Command::CloseDmGroup(c.clone())}
            CommandIn::DmGroupClosure(c) => {device_lists::user_id(&c.conversation_id)?;Command::DmGroupClosure{conversation:c.conversation_id.clone()}}
            CommandIn::AdmitDmGroup(c) => {crate::dm_group::validate_acceptance_input(c)?;Command::AdmitDmGroup(c.clone())}
            CommandIn::DmGroupAdmission(c) => {device_lists::user_id(&c.conversation_id)?;Command::DmGroupAdmission{conversation:c.conversation_id.clone()}}
            CommandIn::DmGroupCandidate(c) => {device_lists::user_id(&c.conversation_id)?;Command::DmGroupCandidate{conversation:c.conversation_id.clone()}}
            CommandIn::InspectDmRecipients(c) => {
                device_lists::user_id(&c.peer_user_id)?;
                for head in [&c.expected_own_head,&c.expected_peer_head] {
                    let bytes=codec::b64(head,32)?;
                    if bytes.len()!=32 || codec::to_b64(&bytes)!=*head {return Err(Code::InvalidInput)}
                }
                if !(1..=63).contains(&c.key_packages.len()) {return Err(Code::InvalidInput)}
                let packages=c.key_packages.iter().map(|s|hex_nonempty(s,MAX_KEY_PACKAGE_BYTES)).collect::<Result<Vec<_>,_>>()?;
                Command::InspectDmRecipients {peer:c.peer_user_id.clone(),own_head:c.expected_own_head.clone(),peer_head:c.expected_peer_head.clone(),packages}
            }
            CommandIn::OwnDeviceManagement(_) => Command::OwnDeviceManagement,
            CommandIn::OrderedAuthority(c) => {
                device_lists::user_id(&c.user_id)?;
                Command::OrderedAuthority {user:c.user_id.clone()}
            }
            CommandIn::VerifyOrderedAdmission(c) => {
                device_lists::user_id(&c.user_id)?;
                device_lists::bounded(&c.batch.list)?;
                if c.batch.admissions.len()>crate::admission_commitment::MAX_BATCH {return Err(Code::InvalidInput)}
                for a in &c.batch.admissions {
                    if a.reference_sequence==0 || a.reference_sequence>(1u64<<53)-1 {return Err(Code::InvalidInput)}
                    revocation_intent::bounded(&a.intent)?;
                }
                Command::VerifyOrderedAdmission {user:c.user_id.clone(),batch:c.batch.clone()}
            }
            CommandIn::InspectRevocationIntent(c) => {
                device_lists::user_id(&c.user_id)?;
                if c.reference_sequence == 0 || c.reference_sequence > (1u64 << 53)-1 { return Err(Code::InvalidInput); }
                revocation_intent::bounded(&c.intent)?;
                Command::InspectRevocationIntent { user:c.user_id.clone(), sequence:c.reference_sequence, intent:c.intent.clone() }
            }
            CommandIn::AuthorityHistory(c) => {
                device_lists::user_id(&c.user_id)?;Command::AuthorityHistory{user:c.user_id.clone()}
            }
            CommandIn::OwnIdentity(_) => Command::OwnIdentity,
            CommandIn::VerifyOwnDeviceChain(c) => {
                if !(1..=device_lists::MAX_CHAIN_LISTS).contains(&c.lists.len()) {
                    return Err(Code::InvalidInput);
                }
                for list in &c.lists { device_lists::bounded(list)?; }
                Command::VerifyOwnDeviceChain { lists: c.lists.clone() }
            }
            CommandIn::PeerIdentity(c) => {
                device_lists::user_id(c.user_id)?;
                Command::PeerIdentity { user: c.user_id.to_owned() }
            }

        })
    }

    /// Enrollment and contact trust require lowercase UUID account/device scopes.
    pub fn needs_uuid_scope(&self) -> bool {
        matches!(
            self,
            Command::RecoveredDevice | Command::PrepareRecoveredDevice(..) | Command::AdmitRecoveredDevice(..) | Command::VerifyRecoveryContinuity(..) |
            Command::ReceiveDmText(..) | Command::ReadDmTextCursor(..) | Command::ReadDmReceivedText(..) | Command::PrepareDmText(..) | Command::PrepareDmMembers(..) | Command::JoinDmMembers(..) | Command::DmMembers(..) | Command::DmMembersJoined{..} | Command::ReadDmText{..} | Command::CreateEnrollmentDraft { .. } | Command::ConfirmEnrollment { .. } | Command::SignDeviceChallenge { .. } | Command::VerifyDeviceChain { .. } | Command::PeerIdentity { .. } | Command::OwnIdentity | Command::VerifyOwnDeviceChain { .. } | Command::VerifyDeviceHistory { .. } | Command::AuthorityHistory { .. } | Command::InspectRevocationIntent { .. } | Command::VerifyOrderedAdmission { .. } | Command::OrderedAuthority { .. } | Command::OwnDeviceManagement | Command::InspectDmRecipients{..} | Command::PrepareDmGroup{..} | Command::PrepareGroupDm{..} | Command::DmGroupCandidate{..} | Command::OutboundKeyPackages{..} | Command::AdmitDmGroup(..) | Command::DmGroupAdmission{..} | Command::CloseDmGroup(..) | Command::DmGroupClosure{..} | Command::DmCandidateProof(..) | Command::JoinDmGroup(..) | Command::DmInboundGroup{..}
        )
    }

    pub fn is_ack(&self) -> bool {
        matches!(self, Command::AcknowledgeResult { .. })
    }

    /// Only resumable trust observations, retained proposal results and nonce
    /// proofs may use the one overflow slot. Unadmitted artifacts never do.
    pub fn uses_control_slot(&self) -> bool {
        matches!(self, Command::RecoveredDevice | Command::PrepareRecoveredDevice(..) | Command::AdmitRecoveredDevice(..) | Command::VerifyRecoveryContinuity(..) | Command::SignDeviceChallenge { .. } | Command::ReadDmTextCursor(..) | Command::OwnIdentity
            | Command::PeerIdentity { .. } | Command::VerifyDeviceChain { .. }
            | Command::VerifyOwnDeviceChain { .. } | Command::AuthorityHistory { .. }
            | Command::VerifyDeviceHistory { .. } | Command::OrderedAuthority { .. }
            | Command::VerifyOrderedAdmission { .. } | Command::CreateOrderedProposal { .. }
            | Command::OwnOrderedProposal | Command::AdmitDmGroup(..) | Command::DmGroupAdmission{..} | Command::CloseDmGroup(..) | Command::DmGroupClosure{..} | Command::JoinDmGroup(..) | Command::DmInboundGroup{..})
    }

    /// SHA-256 over a domain tag, the command tag and length-prefixed fields
    /// of the validated (decoded) command. Equal digests = same command.
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"kachd-secure-native/command/v1\0");
        let f = |h: &mut Sha256, b: &[u8]| {
            h.update((b.len() as u32).to_be_bytes());
            h.update(b);
        };
        match self {
            Command::RecoveredDevice => h.update([46]),
            Command::PrepareRecoveredDevice(input) => {h.update([44]);h.update(input.recovery.digest());h.update(serde_json::to_vec(&input.challenge).expect("public challenge"));h.update(input.platform.as_bytes());}
            Command::AdmitRecoveredDevice(input) => {h.update([45]);h.update(serde_json::to_vec(input).expect("public receipt"));}
            Command::VerifyRecoveryContinuity(input) => {h.update([43]);h.update(input.digest());}
            Command::CreateIdentity => h.update([1]),
            Command::KeyPackages { count } => h.update([2, *count]),
            Command::OutboundKeyPackages {count,head} => {h.update([30,*count]);f(&mut h,head.as_bytes());}
            Command::CreateGroup { gid, roster } => {
                h.update([3]);
                f(&mut h, gid);
                f(&mut h, roster);
            }
            Command::Commit {
                gid,
                adds,
                removes,
                roster,
                aad,
                force_path,
            } => {
                h.update([4]);
                f(&mut h, gid);
                h.update((adds.len() as u32).to_be_bytes());
                for a in adds {
                    f(&mut h, a);
                }
                h.update((removes.len() as u32).to_be_bytes());
                for r in removes {
                    h.update(r.to_be_bytes());
                }
                match roster {
                    Some(r) => {
                        h.update([1]);
                        f(&mut h, r);
                    }
                    None => h.update([0]),
                }
                f(&mut h, aad);
                h.update([*force_path as u8]);
            }
            Command::MergePending { gid } => {
                h.update([5]);
                f(&mut h, gid);
            }
            Command::ClearPending { gid } => {
                h.update([10]);
                f(&mut h, gid);
            }
            Command::JoinWelcome { wire } => {
                h.update([6]);
                f(&mut h, wire);
            }
            Command::Encrypt { gid, plaintext, aad } => {
                h.update([7]);
                f(&mut h, gid);
                f(&mut h, plaintext);
                f(&mut h, aad);
            }
            Command::Process {
                gid,
                wire,
                expected_aad,
            } => {
                h.update([8]);
                f(&mut h, gid);
                f(&mut h, wire);
                f(&mut h, expected_aad);
            }
            Command::AcknowledgeResult { target } => {
                h.update([9]);
                f(&mut h, target.as_bytes());
            }
            Command::CreateEnrollmentDraft { platform, timestamp } => {
                h.update([11, *platform as u8]);
                h.update(timestamp.to_be_bytes());
            }
            // The answers are deliberately not digested: the journal would
            // otherwise keep a hash of three phrase words. Success is
            // single-use, so the same operationId simply replays.
            Command::ConfirmEnrollment { .. } => h.update([12]),
            Command::SignDeviceChallenge { nonce } => {
                h.update([13]);
                f(&mut h, nonce);
            }
            Command::VerifyDeviceChain { user, lists, allow_first_use } => {
                h.update([14, u8::from(*allow_first_use)]);
                f(&mut h, user.as_bytes());
                h.update((lists.len() as u32).to_be_bytes());
                // These base64url fields have one canonical encoding.
                for list in lists {
                    f(&mut h, list.list_body.as_bytes());
                    f(&mut h, list.list_signature.as_bytes());
                }
            }
            Command::PeerIdentity { user } => { h.update([15]); f(&mut h, user.as_bytes()); }
            Command::OwnIdentity => h.update([16]),
            Command::VerifyOwnDeviceChain { lists } => {
                h.update([17]); h.update((lists.len() as u32).to_be_bytes());
                for list in lists { f(&mut h, list.list_body.as_bytes()); f(&mut h, list.list_signature.as_bytes()); }
            }
            Command::VerifyDeviceHistory{user,lists} => {
                h.update([18]);f(&mut h,user.as_bytes());h.update((lists.len() as u32).to_be_bytes());
                for list in lists {f(&mut h,list.list_body.as_bytes());f(&mut h,list.list_signature.as_bytes());}
            }
            Command::AuthorityHistory{user} => {h.update([19]);f(&mut h,user.as_bytes());}
            Command::OrderedAuthority {user} => {h.update([22]);f(&mut h,user.as_bytes());}
            Command::OwnOrderedProposal => h.update([25]),
            Command::OwnDeviceManagement => h.update([26]),
        Command::JoinDmGroup(p) => {h.update([36]);f(&mut h,&serde_json::to_vec(p).expect("typed join serialization"));}
            Command::PrepareDmText(p) => {h.update([38]);let bytes=zeroize::Zeroizing::new(serde_json::to_vec(p).expect("validated native text"));f(&mut h,&bytes);}
            Command::ReceiveDmText(p) => {h.update([40]);f(&mut h,&serde_json::to_vec(p).expect("validated receive"));}
            Command::PrepareDmMembers(p) => {h.update([47]);f(&mut h,&serde_json::to_vec(p).expect("validated members"));}
            Command::JoinDmMembers(p) => {h.update([48]);f(&mut h,&serde_json::to_vec(p).expect("validated members join"));}
            Command::DmMembers(p) => {h.update([49]);f(&mut h,&serde_json::to_vec(p).expect("validated members read"));}
            Command::DmMembersJoined{conversation} => {h.update([50]);f(&mut h,conversation.as_bytes());}
            Command::ReadDmTextCursor(p) => {h.update([41]);f(&mut h,&serde_json::to_vec(p).expect("validated cursor"));}
            Command::ReadDmReceivedText(p) => {h.update([42]);f(&mut h,&serde_json::to_vec(p).expect("validated received read"));}
            Command::ReadDmText{message} => {h.update([39]);f(&mut h,message.as_bytes());}
            Command::DmInboundGroup{conversation} => {h.update([37]);f(&mut h,conversation.as_bytes());}
            Command::DmCandidateProof(p) => {h.update([35]);for field in [&p.conversation_id,&p.group_id,&p.candidate_hash]{f(&mut h,field.as_bytes());}}
            Command::DmGroupClosure{conversation} => {h.update([34]);f(&mut h,conversation.as_bytes());}
            Command::CloseDmGroup(r) => {h.update([33]);for field in [&r.conversation_id,&r.group_id,&r.reservation_id,&r.candidate_hash,&r.reason,&r.resolution_hash]{f(&mut h,field.as_bytes());}}
            Command::DmGroupAdmission{conversation} => {h.update([32]);f(&mut h,conversation.as_bytes());}
            Command::AdmitDmGroup(a) => {h.update([31]);
                for field in [&a.conversation_id,&a.group_id,&a.reservation_id,&a.candidate_hash,&a.acceptance_hash]{f(&mut h,field.as_bytes());}
                h.update(a.epoch.to_be_bytes());h.update(a.sequence.to_be_bytes());}
            Command::DmGroupCandidate{conversation} => {h.update([29]);f(&mut h,conversation.as_bytes());}
            Command::PrepareGroupDm{conversation,users,packages} => {
                h.update([51]);f(&mut h,conversation.as_bytes());
                h.update((users.len() as u32).to_be_bytes());for u in users {f(&mut h,u.u.as_bytes());f(&mut h,u.h.as_bytes());}
                h.update((packages.len() as u32).to_be_bytes());for p in packages {f(&mut h,p);}
            }
            Command::PrepareDmGroup{conversation,peer,own_head,peer_head,packages} => {
                h.update([28]);f(&mut h,conversation.as_bytes());f(&mut h,peer.as_bytes());f(&mut h,own_head.as_bytes());f(&mut h,peer_head.as_bytes());
                h.update((packages.len() as u32).to_be_bytes());for p in packages{f(&mut h,p);}
            }

            Command::InspectDmRecipients{peer,own_head,peer_head,packages} => {
                h.update([27]);f(&mut h,peer.as_bytes());f(&mut h,own_head.as_bytes());f(&mut h,peer_head.as_bytes());
                h.update((packages.len() as u32).to_be_bytes());
                for p in packages {f(&mut h,p);}
            }

            Command::CreateOrderedProposal {expected_head,timestamp,admissions,expected_body_hash} => {
                h.update([24]);f(&mut h,expected_head.as_bytes());h.update(timestamp.to_be_bytes());
                h.update((admissions.len() as u32).to_be_bytes());
                for a in admissions {h.update(a.reference_sequence.to_be_bytes());f(&mut h,a.intent.statement_body.as_bytes());f(&mut h,a.intent.statement_signature.as_bytes());}
                // Preserve legacy v2 digests exactly when the optional guard is absent.
                if let Some(expected)=expected_body_hash {h.update([1]);f(&mut h,expected.as_bytes());}
            }
            Command::CreateRevocationIntent {target,expected_head,timestamp} => {
                h.update([23]);f(&mut h,target.as_bytes());f(&mut h,expected_head.as_bytes());h.update(timestamp.to_be_bytes());
            }
            Command::VerifyOrderedAdmission {user,batch} => {
                h.update([21]);f(&mut h,user.as_bytes());
                f(&mut h,batch.list.list_body.as_bytes());f(&mut h,batch.list.list_signature.as_bytes());
                h.update((batch.admissions.len() as u32).to_be_bytes());
                for a in &batch.admissions {
                    h.update(a.reference_sequence.to_be_bytes());
                    f(&mut h,a.intent.statement_body.as_bytes());f(&mut h,a.intent.statement_signature.as_bytes());
                }
            }
            Command::InspectRevocationIntent {user,sequence,intent} => {
                h.update([20]);f(&mut h,user.as_bytes());h.update(sequence.to_be_bytes());
                f(&mut h,intent.statement_body.as_bytes());f(&mut h,intent.statement_signature.as_bytes());
            }




        }
        h.finalize().into()
    }
}

// ------------------------------------------------------------------ results

/// Journaled result JSON: `{"kind": "...", ...}`. Bytes are lowercase hex.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", rename_all_fields = "camelCase")]
pub(crate) enum OpResult {
    RecoveredDevice { #[serde(flatten)] state: crate::recovery_admission::Observation },
    RecoveryContinuity { #[serde(flatten)] state: crate::recovery::Observation },
    DmTextReception {#[serde(flatten)] state:crate::dm_receive::Observation},
    DmTextCursor {#[serde(flatten)] state:crate::dm_receive::CursorObservation},
    DmTextPreparation {#[serde(flatten)] state:crate::dm_text::Observation},
    DmMembers {#[serde(flatten)] state:crate::dm_members::Observation},
    DmMembersJoin {#[serde(flatten)] state:crate::dm_members::JoinObservation},
    DmInboundGroup {#[serde(flatten)] state:crate::dm_inbound::Observation},
    DmCandidateProof {#[serde(flatten)] state:crate::dm_group::CandidateProof},
    IdentityCreated {},
    OutboundKeyPackages { #[serde(flatten)] state:crate::outbound_key_packages::Issued },
    KeyPackages {
        key_packages: Vec<String>,
    },
    GroupCreated {
        group_id: String,
        epoch: u64,
    },
    /// Pending until a separate `merge_pending` after the DS accepted it.
    Commit {
        group_id: String,
        epoch: u64,
        commit: String,
        welcome: Option<String>,
        group_info: Option<String>,
    },
    Merged {
        group_id: String,
        epoch: u64,
    },
    PendingCleared {
        group_id: String,
        epoch: u64,
    },
    Joined {
        group_id: String,
        epoch: u64,
    },
    Ciphertext {
        group_id: String,
        epoch: u64,
        wire: String,
    },
    Application {
        group_id: String,
        epoch: u64,
        sender: String,
        aad: String,
        plaintext: String,
    },
    Proposal {
        group_id: String,
        epoch: u64,
        sender: String,
        aad: String,
        what: String,
    },
    /// `rosterAfter` is the raw GroupContext roster, NOT a signed/authorized roster.
    CommitProcessed {
        group_id: String,
        epoch: u64,
        new_epoch: u64,
        sender: String,
        aad: String,
        external: bool,
        adds: Vec<String>,
        removes: Vec<u32>,
        roster_after: Option<RosterJson>,
        self_removed: bool,
    },
    OwnMessage {
        group_id: String,
        epoch: u64,
        aad: String,
    },
    OwnPendingCommit {
        group_id: String,
        epoch: u64,
    },
    /// Inbound message rejected after it advanced receiver state.
    Rejected {
        group_id: String,
        epoch: Option<u64>,
        reason: &'static str,
    },
    Acknowledged {
        target_operation_id: String,
        removed: bool,
    },
    /// Shown once; removed from the journal by a successful confirmation.
    EnrollmentDraft {
        phrase: String,
        challenge: [u8; CHALLENGE_WORDS],
    },
    /// `listBody` is base64url of the exact signed UTF-8 JSON bytes.
    EnrollmentBundle {
        list_body: String,
        list_signature: String,
        wrap: PhraseWrap,
    },
    DeviceProof {
        signature: String,
    },
    RevocationIntentCreated {
        reference_sequence:u64,
        intent:SignedIntent,
        hash:String,
        effective:bool,
    },
    OwnIdentity {
        #[serde(flatten)]
        state: device_lists::OwnIdentity,
    },
    DmGroupClosure {
        #[serde(flatten)] state:crate::dm_group::ClosureObservation,
    },
    DmGroupAdmission {
        #[serde(flatten)] state:crate::dm_group::AdmissionObservation,
    },
    DmGroupCandidate {
        #[serde(flatten)] state:crate::dm_group::Observation,
    },
    DmRecipients {
        #[serde(flatten)]
        state: crate::recipient_keys::Inspection,
    },
    OwnDeviceManagement {
        #[serde(flatten)]
        state: crate::ordered_history::DeviceManagement,
    },
    OrderedAuthority {
        #[serde(flatten)]
        state: crate::ordered_history::Observation,
    },
    OrderedProposal {
        #[serde(flatten)]
        state:crate::ordered_proposal::Observation,
    },
    RevocationIntent {
        status: &'static str,
        effective: bool,
        intent: revocation_intent::VerifiedIntent,
    },
    AuthorityHistory {
        #[serde(flatten)]
        state: authority_history::State,
    },
    PeerIdentity {
        #[serde(flatten)]
        state: device_lists::PeerIdentity,
    },
}

/// Serde writes the kind tag first for every native-produced proof receipt.
pub(crate) const DEVICE_PROOF_RESULT_PREFIX: &[u8] = br#"{"kind":"device_proof","#;
pub(crate) fn requires_current_auth_result(result:&[u8])->bool {
    result.starts_with(DEVICE_PROOF_RESULT_PREFIX) || result.starts_with(br#"{"kind":"recovered_device","deviceAdmitted":true,"#)
}


/// Native-produced serde tags corresponding exactly to uses_control_slot.
/// No caller selects a result kind or whether its command uses the reserve.
/// Observation/proposal receipts remain persisted until explicitly acknowledged.
pub(crate) fn is_control_result(result: &[u8]) -> bool {
    [br#"{"kind":"recovered_device","# .as_slice(), br#"{"kind":"recovery_continuity","# .as_slice(), br#"{"kind":"device_proof","# .as_slice(),
     br#"{"kind":"own_identity","# .as_slice(),
     br#"{"kind":"peer_identity","# .as_slice(),
     br#"{"kind":"authority_history","# .as_slice(),
     br#"{"kind":"ordered_authority","# .as_slice(),
     br#"{"kind":"ordered_proposal","# .as_slice(),
     br#"{"kind":"dm_group_admission","# .as_slice(),
     br#"{"kind":"dm_group_closure","# .as_slice(),
     br#"{"kind":"dm_text_cursor","# .as_slice(),
     br#"{"kind":"dm_inbound_group","# .as_slice()]
        .iter().any(|prefix| result.starts_with(prefix))
}

/// Prefix of every journaled `enrollment_draft` result (serde writes the tag first).
pub(crate) const DRAFT_RESULT_PREFIX: &[u8] = br#"{"kind":"enrollment_draft","#;

/// Result of running one command on a rebuilt engine.
pub(crate) struct Outcome {
    pub diff: Diff,
    pub result: OpResult,
    pub identity: bool,
}

fn failed<E>(_: E) -> Code {
    Code::CommandFailed
}

/// MLS credential identity, bound to the open account/device (never caller-chosen).
fn identity(account: &str, device: &str) -> Vec<u8> {
    format!("kachd/v1/{account}/{device}").into_bytes()
}

/// Runs a non-ack command. `Err` means nothing changed (the spike rolled
/// back); a processed message that advanced state is always `Ok`.
pub(crate) fn execute(
    engine: &mut Engine,
    cmd: &Command,
    has_identity: bool,
    account: &str,
    device: &str,
) -> Result<Outcome, Code> {
    let ok = |diff, result| Outcome {
        diff,
        result,
        identity: has_identity,
    };
    match cmd {
        Command::RecoveredDevice => Ok(ok(Diff::default(),OpResult::RecoveredDevice{state:crate::recovery_admission::read(engine,account,device)?})),
        Command::PrepareRecoveredDevice(input) => {
            let (diff,state)=crate::recovery_admission::prepare(engine,account,device,input)?;
            Ok(Outcome{diff,result:OpResult::RecoveredDevice{state},identity:true})
        }
        Command::AdmitRecoveredDevice(input) => {
            let (diff,state)=crate::recovery_admission::admit(engine,account,device,input)?;
            Ok(ok(diff,OpResult::RecoveredDevice{state}))
        }
        Command::VerifyRecoveryContinuity(input) => {
            if has_identity { return Err(Code::CommandFailed); }
            let (diff,state)=crate::recovery::inspect(engine,account,input)?;
            Ok(ok(diff,OpResult::RecoveryContinuity{state}))
        }
        Command::CreateIdentity => {
            if has_identity || crate::recovery::has_state(engine)? {
                return Err(Code::CommandFailed);
            }
            let diff = engine
                .create_identity(&identity(account, device))
                .map_err(failed)?;
            Ok(Outcome {
                diff,
                result: OpResult::IdentityCreated {},
                identity: true,
            })
        }
        Command::OutboundKeyPackages {count,head} => {
            let (diff,state)=crate::outbound_key_packages::issue(engine,account,device,head,*count)?;
            Ok(ok(diff,OpResult::OutboundKeyPackages {state}))
        }
        Command::KeyPackages { count } => {
            let (kps, diff) = engine.key_packages(*count as usize, false).map_err(failed)?;
            Ok(ok(diff, OpResult::KeyPackages { key_packages: kps }))
        }
        Command::CreateGroup { gid, roster } => {
            crate::dm_group::allow_prototype(engine,gid)?;
            let diff = engine.create_group(gid, roster).map_err(failed)?;
            let epoch = engine.epoch(gid).map_err(failed)?;
            Ok(ok(
                diff,
                OpResult::GroupCreated {
                    group_id: to_hex(gid),
                    epoch,
                },
            ))
        }
        Command::Commit {
            gid,
            adds,
            removes,
            roster,
            aad,
            force_path,
        } => {
            crate::dm_group::allow_prototype(engine,gid)?;
            let (out, diff) = engine
                .commit(gid, adds, removes, roster.as_deref(), aad, *force_path)
                .map_err(failed)?;
            Ok(ok(
                diff,
                OpResult::Commit {
                    group_id: to_hex(gid),
                    epoch: out.epoch,
                    commit: out.commit,
                    welcome: out.welcome,
                    group_info: out.group_info,
                },
            ))
        }
        Command::MergePending { gid } => {
            crate::dm_group::allow_prototype(engine,gid)?;
            let diff = engine.merge_pending(gid).map_err(failed)?;
            let epoch = engine.epoch(gid).map_err(failed)?;
            Ok(ok(
                diff,
                OpResult::Merged {
                    group_id: to_hex(gid),
                    epoch,
                },
            ))
        }
        Command::ClearPending { gid } => {
            crate::dm_group::allow_prototype(engine,gid)?;
            let diff = engine.clear_pending(gid).map_err(failed)?;
            let epoch = engine.epoch(gid).map_err(failed)?;
            Ok(ok(diff, OpResult::PendingCleared { group_id: to_hex(gid), epoch }))
        }
        Command::JoinWelcome { wire } => {
            let (gid, diff) = engine.join_welcome(wire).map_err(failed)?;
            crate::dm_group::allow_prototype(engine,&gid)?;
            let epoch = engine.epoch(&gid).map_err(failed)?;
            Ok(ok(
                diff,
                OpResult::Joined {
                    group_id: to_hex(&gid),
                    epoch,
                },
            ))
        }
        Command::Encrypt { gid, plaintext, aad } => {
            crate::dm_group::allow_prototype(engine,gid)?;
            let epoch = engine.epoch(gid).map_err(failed)?;
            let (wire, diff) = engine.encrypt(gid, plaintext, aad).map_err(failed)?;
            Ok(ok(
                diff,
                OpResult::Ciphertext {
                    group_id: to_hex(gid),
                    epoch,
                    wire,
                },
            ))
        }
        Command::Process {
            gid,
            wire,
            expected_aad,
        } => {
            crate::dm_group::allow_prototype(engine,gid)?;
            debug_assert!(engine.reject_member_public);
            // run_keep semantics: the diff is kept even when processing fails.
            let (r, diff) = engine.process_checked(gid, wire, expected_aad);
            let group_id = to_hex(gid);
            let rejected = |engine: &Engine, reason| OpResult::Rejected {
                group_id: group_id.clone(),
                epoch: engine.epoch(gid).ok(),
                reason,
            };
            let processed = match r {
                Ok(p) => p,
                Err(error) if error.code == "E_AAD_MISMATCH" => return Ok(ok(diff, rejected(engine, "aad_mismatch"))),
                Err(_) if diff.is_empty() => return Err(Code::CommandFailed),
                Err(_) => return Ok(ok(diff, rejected(engine, "invalid_message"))),
            };
            Ok(ok(diff, processed_result(group_id, processed)))
        }
        Command::CreateEnrollmentDraft { platform, timestamp } => {
            let d = enrollment::draft(
                engine,
                &identity(account, device),
                &enrollment::uuid(account)?,
                &enrollment::uuid(device)?,
                *platform,
                *timestamp,
            )?;
            Ok(Outcome {
                diff: d.diff,
                result: OpResult::EnrollmentDraft {
                    phrase: d.phrase,
                    challenge: d.challenge,
                },
                identity: has_identity || d.created_identity,
            })
        }
        Command::ConfirmEnrollment { words } => {
            let answers = [words[0].as_str(), words[1].as_str(), words[2].as_str()];
            let b = enrollment::confirm(
                engine,
                &enrollment::uuid(account)?,
                &enrollment::uuid(device)?,
                account,
                device,
                &answers,
            )?;
            Ok(ok(
                b.diff,
                OpResult::EnrollmentBundle {
                    list_body: b.list_body,
                    list_signature: b.list_signature,
                    wrap: b.wrap,
                },
            ))
        }
        Command::ReceiveDmText(p) => {let(diff,state)=crate::dm_receive::receive(engine,account,device,p)?;Ok(ok(diff,OpResult::DmTextReception{state}))}
        Command::ReadDmTextCursor(p) => {Ok(ok(Diff::default(),OpResult::DmTextCursor{state:crate::dm_receive::read_cursor(engine,account,device,&p.conversation_id,&p.group_id)?}))}
        Command::ReadDmReceivedText(p) => {Ok(ok(Diff::default(),OpResult::DmTextReception{state:crate::dm_receive::read(engine,account,device,p)?}))}
        Command::PrepareDmText(p) => {let(diff,state)=crate::dm_text::prepare(engine,account,device,p)?;Ok(ok(diff,OpResult::DmTextPreparation{state}))}
        Command::PrepareDmMembers(p) => {let(diff,state)=crate::dm_members::prepare(engine,account,device,p)?;Ok(ok(diff,OpResult::DmMembers{state}))}
        Command::JoinDmMembers(p) => {let(diff,state)=crate::dm_members::join(engine,account,device,p)?;Ok(ok(diff,OpResult::DmMembersJoin{state}))}
        Command::DmMembers(p) => {Ok(ok(Diff::default(),OpResult::DmMembers{state:crate::dm_members::read(engine,account,device,&p.conversation_id,&p.group_id)?}))}
        Command::DmMembersJoined{conversation} => {Ok(ok(Diff::default(),OpResult::DmMembersJoin{state:crate::dm_members::read_late(engine,account,device,conversation)?}))}
        Command::ReadDmText{message} => {Ok(ok(Diff::default(),OpResult::DmTextPreparation{state:crate::dm_text::read(engine,account,device,message)?}))}
        Command::JoinDmGroup(p) => {let(diff,state)=crate::dm_inbound::join(engine,account,device,p)?;Ok(ok(diff,OpResult::DmInboundGroup{state}))}
        Command::DmInboundGroup{conversation} => {Ok(ok(Diff::default(),OpResult::DmInboundGroup{state:crate::dm_inbound::read(engine,account,device,conversation)?}))}
        Command::DmCandidateProof(p) => {let(diff,state)=crate::dm_group::prove(engine,account,device,p)?;Ok(ok(diff,OpResult::DmCandidateProof{state}))}
        Command::CloseDmGroup(r) => {let(diff,state)=crate::dm_group::close(engine,account,device,r)?;Ok(ok(diff,OpResult::DmGroupClosure{state}))}
        Command::DmGroupClosure{conversation} => {Ok(ok(Diff::default(),OpResult::DmGroupClosure{state:crate::dm_group::read_closure(engine,account,device,conversation)?}))}
        Command::AdmitDmGroup(a) => {
            let(diff,state)=crate::dm_group::admit(engine,account,device,a)?;
            Ok(ok(diff,OpResult::DmGroupAdmission{state}))
        }
        Command::DmGroupAdmission{conversation} => {
            Ok(ok(Diff::default(),OpResult::DmGroupAdmission{state:crate::dm_group::read_admission(engine,account,device,conversation)?}))
        }
        Command::PrepareDmGroup{conversation,peer,own_head,peer_head,packages} => {
            let (diff,state)=crate::dm_group::prepare(engine,account,device,conversation,peer,own_head,peer_head,packages,&cmd.digest())?;
            Ok(ok(diff,OpResult::DmGroupCandidate{state}))
        }
        Command::PrepareGroupDm{conversation,users,packages} => {
            let (diff,state)=crate::dm_group::prepare_group(engine,account,device,conversation,users,packages,&cmd.digest())?;
            Ok(ok(diff,OpResult::DmGroupCandidate{state}))
        }
        Command::DmGroupCandidate{conversation} => {
            Ok(ok(Diff::default(),OpResult::DmGroupCandidate{state:crate::dm_group::read(engine,account,device,conversation)?}))
        }
        Command::InspectDmRecipients{peer,own_head,peer_head,packages} => {
            let state=crate::recipient_keys::inspect(engine,account,device,peer,own_head,peer_head,packages)?;
            Ok(ok(Diff::default(),OpResult::DmRecipients{state}))
        }
        Command::OwnDeviceManagement => {
            let state=crate::ordered_history::own_device_management(engine,account,device)?;
            Ok(ok(Diff::default(),OpResult::OwnDeviceManagement{state}))
        }
        Command::OwnOrderedProposal => {
            Ok(ok(Diff::default(),OpResult::OrderedProposal{state:crate::ordered_proposal::read(engine,account,device)?}))
        }
        Command::CreateOrderedProposal { expected_head,timestamp,admissions,expected_body_hash } => {
            let (diff,state)=crate::ordered_proposal::create(engine,account,device,expected_head,*timestamp,admissions,expected_body_hash.as_deref())?;
            Ok(ok(diff,OpResult::OrderedProposal{state}))
        }
        Command::CreateRevocationIntent { target,expected_head,timestamp } => {
            let (reference_sequence,intent,checked)=revocation_intent::create(engine,account,device,target,expected_head,*timestamp)?;
            Ok(ok(Diff::default(),OpResult::RevocationIntentCreated{reference_sequence,intent,hash:checked.hash,effective:false}))
        }
        Command::SignDeviceChallenge { nonce } => {
            let signature =
                enrollment::sign_challenge(engine, account, device, nonce)?;
            Ok(ok(Diff::default(), OpResult::DeviceProof { signature }))
        }
        Command::VerifyDeviceHistory{user,lists} => {
            let (diff,state)=authority_history::synchronize(engine,user,account,device,lists)?;
            Ok(ok(diff,OpResult::AuthorityHistory{state}))
        }
        Command::OrderedAuthority {user} => {
            let state=crate::ordered_history::read(engine,user,account,device)?;
            Ok(ok(Diff::default(),OpResult::OrderedAuthority {state}))
        }
        Command::VerifyOrderedAdmission {user,batch} => {
            let (diff,state)=crate::ordered_history::verify(engine,user,account,device,batch)?;
            Ok(ok(diff,OpResult::OrderedAuthority {state}))
        }
        Command::InspectRevocationIntent {user,sequence,intent} => {
            let inspected=authority_history::inspect_intent(engine,user,account,device,*sequence,intent)?;
            Ok(ok(Diff::default(),OpResult::RevocationIntent {status:"pending_admission",effective:false,intent:inspected}))
        }
        Command::AuthorityHistory{user} => {
            let (diff,state)=authority_history::synchronize(engine,user,account,device,&[])?;
            Ok(ok(diff,OpResult::AuthorityHistory{state}))
        }
        Command::OwnIdentity => {
            let (diff, state) = device_lists::read_own(engine, account, device)?;
            Ok(ok(diff, OpResult::OwnIdentity { state }))
        }
        Command::VerifyOwnDeviceChain { lists } => {
            let (diff, state) = device_lists::update_own(engine, account, device, lists)?;
            Ok(ok(diff, OpResult::OwnIdentity { state }))
        }
        Command::VerifyDeviceChain { user, lists, allow_first_use } => {
            // Own-account trust must come from native enrollment, never DS TOFU.
            if user == account { return Err(Code::InvalidInput); }
            let (diff, state) = device_lists::update(engine, user, lists, *allow_first_use)?;
            Ok(ok(diff, OpResult::PeerIdentity { state }))
        }
        Command::PeerIdentity { user } => {
            if user == account { return Err(Code::InvalidInput); }
            let state = device_lists::read(engine, user)?;
            Ok(ok(Diff::default(), OpResult::PeerIdentity { state }))
        }
        Command::AcknowledgeResult { .. } => Err(Code::Internal),
    }
}

fn processed_result(group_id: String, p: Processed) -> OpResult {
    match p {
        Processed::App {
            plaintext,
            aad,
            sender,
            epoch,
        } => OpResult::Application {
            group_id,
            epoch,
            sender,
            aad,
            plaintext,
        },
        Processed::Proposal {
            what,
            aad,
            sender,
            epoch,
        } => OpResult::Proposal {
            group_id,
            epoch,
            sender,
            aad,
            what,
        },
        Processed::Commit {
            summary, aad, epoch, ..
        } => OpResult::CommitProcessed {
            group_id,
            epoch,
            new_epoch: summary.new_epoch,
            sender: summary.sender,
            aad,
            external: summary.external,
            adds: summary.adds,
            removes: summary.removes,
            roster_after: summary.roster_after,
            self_removed: summary.self_removed,
        },
        Processed::Own { aad, epoch } => OpResult::OwnMessage {
            group_id,
            epoch,
            aad,
        },
        Processed::OwnPendingCommit { epoch } => OpResult::OwnPendingCommit { group_id, epoch },
    }
}

/// Serializes a result into an exactly-sized zeroizing buffer.
pub(crate) fn encode_result(r: &OpResult) -> Result<Zeroizing<Vec<u8>>, Code> {
    let n = crate::response::measure(r)?;
    let mut out = Zeroizing::new(Vec::with_capacity(n));
    serde_json::to_writer(&mut *out, r).map_err(|_| Code::Internal)?;
    Ok(out)
}

/// Zeroizes an `OpResult`'s strings that may carry plaintext or wire bytes.
pub(crate) fn wipe(r: &mut OpResult) {
    match r {
        OpResult::Application { plaintext, .. } => plaintext.zeroize(),
        OpResult::EnrollmentDraft { phrase, .. } => phrase.zeroize(),
        OpResult::Ciphertext { wire, .. } => wire.zeroize(),
        OpResult::KeyPackages { key_packages } => key_packages.iter_mut().for_each(|k| k.zeroize()),
        _ => {}
    }
}
