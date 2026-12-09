//! OpenMLS configuration and the byte-oriented operations (design §5.1–5.2).
//!
//! Rules this file follows (design §5.3):
//! - every mutating call runs inside `store::run` and returns its `Diff`;
//! - `MlsGroup::load` runs inside each operation; groups are never cached.

use openmls::prelude::tls_codec::{Deserialize as _,Serialize as _};
use openmls::prelude::*;
use openmls::treesync::LeafNodeSource;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::SignatureScheme;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::roster::{roster_ext_type, KachdRosterV1, RosterJson};
use crate::store::{self, Diff};
use crate::{err, hex, CoreError};

pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const SELF_KEY: &[u8] = b"kachd/v1/self";
const GROUPS_KEY: &[u8] = b"kachd/v1/groups";
const KP_LIFETIME_SECS: u64 = 30 * 24 * 3600;

/// Design §5.1 says MIXED_CIPHERTEXT (+ a wrapper that rejects non-external
/// PublicMessages). G0 also exercises PURE_CIPHERTEXT, see the report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WirePolicy {
    MixedCiphertext,
    PureCiphertext,
    /// Only for API-fact tests: a (malicious) member that sends PublicMessage handshakes.
    MixedPlaintext,
}

impl WirePolicy {
    fn openmls(self) -> WireFormatPolicy {
        match self {
            WirePolicy::MixedCiphertext => MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY,
            WirePolicy::PureCiphertext => PURE_CIPHERTEXT_WIRE_FORMAT_POLICY,
            WirePolicy::MixedPlaintext => MIXED_PLAINTEXT_WIRE_FORMAT_POLICY,
        }
    }
}

struct Me {
    signer: SignatureKeyPair,
    cred: CredentialWithKey,
}

#[derive(Serialize, Deserialize)]
struct SelfRow {
    identity: Vec<u8>,
    sig_pub: Vec<u8>,
}

/// Public facts extracted only after OpenMLS validates both signatures,
/// protocol, lifetime and extension support. This is not account authorization.
pub struct KeyPackageBinding {
    pub identity: Vec<u8>,
    pub signature_key: Vec<u8>,
    pub init_key: Vec<u8>,
    pub reference: Vec<u8>,
    /// Unix seconds from the signature-validated MLS leaf lifetime.
    pub expires_at: u64,
}

/// Unverified routing metadata only. Parsing this never authenticates a
/// network message; OpenMLS must still verify/decrypt it before acceptance.
pub struct PrivateMessageHeader {
    pub group_id: Vec<u8>, pub epoch:u64, pub aad:Vec<u8>, pub is_commit:bool, pub is_application:bool,
}
pub fn private_message_header(bytes:&[u8])->Result<PrivateMessageHeader,CoreError> {
    let message=parse_msg(bytes)?.try_into_protocol_message().map_err(err("E_NOT_PROTOCOL"))?;
    let group_id=message.group_id().as_slice().to_vec();
    let epoch=message.epoch().as_u64();let is_commit=message.content_type()==ContentType::Commit;let is_application=message.content_type()==ContentType::Application;
    match message {
        ProtocolMessage::PrivateMessage(m)=>Ok(PrivateMessageHeader {group_id,epoch,aad:m.aad().to_vec(),is_commit,is_application}),
        _=>Err(CoreError::code("E_NOT_PRIVATE_MESSAGE")),
    }
}

pub struct Engine {
    provider: OpenMlsRustCrypto,
    me: Option<Me>,
    wire: WirePolicy,
    /// Design §5.1 wrapper: reject every PublicMessage that is not an external commit.
    pub reject_member_public: bool,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct CommitOut {
    pub commit: String,
    pub welcome: Option<String>,
    pub group_info: Option<String>,
    pub epoch: u64,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct CommitSummary {
    pub sender: String,
    pub external: bool,
    pub adds: Vec<String>,
    pub removes: Vec<u32>,
    pub gce_senders: Vec<String>,
    pub roster_after: Option<RosterJson>,
    pub self_removed: bool,
    pub new_epoch: u64,
}

/// Authenticated facts of a member's commit, read before it is merged.
/// Identities are Basic credential bytes; keys are MLS signature keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitFacts {
    pub committer: Vec<u8>,
    pub adds: Vec<(Vec<u8>, Vec<u8>)>,
    pub removes: Vec<Vec<u8>>,
    pub self_removed: bool,
    pub old_epoch: u64,
    pub new_epoch: u64,
    /// The encoded `kachd_roster_v1` after the commit, when the commit
    /// changes it (one GroupContextExtensions proposal that changes only the
    /// roster). Native policy decides whether the committer may do that.
    pub roster_after: Option<Vec<u8>>,
}

impl PartialEq for RosterJson {
    fn eq(&self, o: &Self) -> bool {
        serde_json::to_string(self).ok() == serde_json::to_string(o).ok()
    }
}
impl Eq for RosterJson {}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Processed {
    App {
        plaintext: String,
        aad: String,
        sender: String,
        epoch: u64,
    },
    Proposal {
        what: String,
        aad: String,
        sender: String,
        epoch: u64,
    },
    Commit {
        summary: CommitSummary,
        aad: String,
        epoch: u64,
    },
    /// Our own PrivateMessage (app, proposal or commit) fanned back by the DS.
    Own {
        aad: String,
        epoch: u64,
    },
    OwnPendingCommit {
        epoch: u64,
    },
}

fn caps() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&[roster_ext_type(), ExtensionType::LastResort]),
        None,
        Some(&[CredentialType::Basic]),
    )
}

fn sender_str(s: &Sender) -> String {
    match s {
        Sender::Member(i) => format!("member:{}", i.u32()),
        Sender::External(_) => "external".into(),
        Sender::NewMemberProposal => "new_member_proposal".into(),
        Sender::NewMemberCommit => "new_member_commit".into(),
    }
}

fn to_hex(m: &MlsMessageOut) -> Result<String, CoreError> {
    Ok(hex::encode(&m.to_bytes().map_err(err("E_ENCODE"))?))
}

fn parse_msg(bytes: &[u8]) -> Result<MlsMessageIn, CoreError> {
    MlsMessageIn::tls_deserialize_exact(bytes).map_err(err("E_DECODE"))
}

impl Engine {
    pub fn new(wire: WirePolicy) -> Self {
        Engine {
            provider: OpenMlsRustCrypto::default(),
            me: None,
            wire,
            reject_member_public: true,
        }
    }

    /// Rebuild an engine from persisted rows (what the host read from IndexedDB).
    pub fn from_rows(rows: &Diff, wire: WirePolicy) -> Result<Self, CoreError> {
        let mut e = Engine::new(wire);
        e.load_rows(rows)?;
        Ok(e)
    }

    /// Like [`Engine::from_rows`], from borrowed rows: each row is copied
    /// once, straight into storage, with no intermediate `Diff`.
    pub fn from_row_refs<'a>(
        rows: impl ExactSizeIterator<Item = (&'a Vec<u8>, &'a Vec<u8>)>,
        wire: WirePolicy,
    ) -> Result<Self, CoreError> {
        let mut e = Engine::new(wire);
        {
            let mut values = e.provider.storage().values.write().expect("lock");
            values.reserve(rows.len());
            for (k, v) in rows {
                values.insert(k.clone(), v.clone());
            }
        }
        if let Err(err) = e.load_identity() {
            for v in e.provider.storage().values.write().expect("lock").values_mut() {
                v.zeroize();
            }
            return Err(err);
        }
        Ok(e)
    }

    pub fn load_rows(&mut self, rows: &Diff) -> Result<(), CoreError> {
        store::load(self.provider.storage(), rows);
        self.load_identity()
    }

    pub fn dump_rows(&self) -> Diff {
        store::dump(self.provider.storage())
    }

    pub fn storage(&self) -> &openmls_memory_storage::MemoryStorage {
        self.provider.storage()
    }

    fn load_identity(&mut self) -> Result<(), CoreError> {
        let row = self
            .provider
            .storage()
            .values
            .read()
            .expect("lock")
            .get(SELF_KEY)
            .cloned();
        let Some(row) = row else { return Ok(()) };
        let row: SelfRow = serde_json::from_slice(&row).map_err(err("E_SELF_ROW"))?;
        let signer = SignatureKeyPair::read(
            self.provider.storage(),
            &row.sig_pub,
            SignatureScheme::ED25519,
        )
        .ok_or(CoreError::code("E_SIGNER_MISSING"))?;
        self.me = Some(Me::new(signer, &row.identity));
        Ok(())
    }

    fn me(&self) -> Result<&Me, CoreError> {
        self.me.as_ref().ok_or(CoreError::code("E_NO_IDENTITY"))
    }

    /// Public half of this device's MLS signature key, if an identity exists.
    /// The private key is never exported.
    pub fn signature_public_key(&self) -> Option<Vec<u8>> {
        self.me.as_ref().map(|me| me.signer.to_public_vec())
    }

    /// Domain-restricted revocation signing for the native admission layer.
    /// Caller validates pinned context/membership; no arbitrary-domain signing
    /// or private signature key export is exposed by the native C ABI.
    pub fn sign_revocation_intent(&self, statement: &[u8]) -> Result<Vec<u8>, CoreError> {
        use openmls_traits::signatures::Signer as _;
        if statement.is_empty() || statement.len() > 2048 {
            return Err(CoreError::code("E_INTENT_SIZE"));
        }
        let mut message = Vec::with_capacity(16 + statement.len());
        message.extend_from_slice(b"kachd/revoke/v1\0");
        message.extend_from_slice(statement);
        self.me()?.signer.sign(&message).map_err(err("E_INTENT_SIGN"))
    }

    /// Possession of this new device's MLS key, restricted to recovery admission.
    pub fn sign_recovery_admission(&self, body:&[u8])->Result<Vec<u8>,CoreError> {
        use openmls_traits::signatures::Signer as _;
        if body.is_empty() || body.len()>4096 {return Err(CoreError::code("E_RECOVERY_SIZE"))}
        let mut msg=b"kachd/recovery-admission/pop/v1\0".to_vec();msg.extend_from_slice(body);
        self.me()?.signer.sign(&msg).map_err(err("E_RECOVERY_SIGN"))
    }

    /// Native-only fixed-domain proof of a retained candidate's SHA-256 digest.
    /// Native policy chooses the digest; this is not arbitrary-domain signing.
    pub fn sign_dm_candidate_hash(&self, digest: &[u8; 32]) -> Result<Vec<u8>, CoreError> {
        use openmls_traits::signatures::Signer as _;
        let mut message = b"kachd/native/dm-candidate-proof/v1\0".to_vec();
        message.extend_from_slice(digest);
        self.me()?.signer.sign(&message).map_err(err("E_DM_PROOF_SIGN"))
    }

    /// Fixed-purpose witness for an immutable native outgoing text archive.
    pub fn sign_dm_text_hash(&self, digest: &[u8; 32]) -> Result<Vec<u8>, CoreError> {
        use openmls_traits::signatures::Signer as _;
        let mut message = b"kachd/native/dm-outgoing-text/v1\0".to_vec();
        message.extend_from_slice(digest);
        self.me()?.signer.sign(&message).map_err(err("E_DM_TEXT_SIGN"))
    }

    /// Fixed-purpose witness for the native receive log/cursor; never a host signer.
    pub fn sign_dm_receive_hash(&self, digest:&[u8;32])->Result<Vec<u8>,CoreError>{
        use openmls_traits::signatures::Signer as _;
        let mut message=b"kachd/native/dm-receive/v1\0".to_vec();message.extend_from_slice(digest);
        self.me()?.signer.sign(&message).map_err(err("E_DM_RECEIVE_SIGN"))
    }

    fn join_config(&self) -> MlsGroupJoinConfig {
        MlsGroupJoinConfig::builder()
            .wire_format_policy(self.wire.openmls())
            .use_ratchet_tree_extension(true)
            .max_past_epochs(0)
            .padding_size(0)
            .build()
    }

    fn load_group(&self, gid: &[u8]) -> Result<MlsGroup, CoreError> {
        MlsGroup::load(self.provider.storage(), &GroupId::from_slice(gid))
            .map_err(err("E_STORAGE"))?
            .ok_or(CoreError::code("E_NO_GROUP"))
    }

    fn index_group(&self, gid: &[u8], present: bool) -> Result<(), CoreError> {
        let mut values = self.provider.storage().values.write().expect("lock");
        let mut ids: Vec<String> = match values.get(GROUPS_KEY) {
            Some(v) => serde_json::from_slice(v).map_err(err("E_INDEX"))?,
            None => vec![],
        };
        let h = hex::encode(gid);
        ids.retain(|x| x != &h);
        if present {
            ids.push(h);
        }
        values.insert(
            GROUPS_KEY.to_vec(),
            serde_json::to_vec(&ids).map_err(err("E_INDEX"))?,
        );
        Ok(())
    }

    pub fn group_ids(&self) -> Result<Vec<String>, CoreError> {
        match self
            .provider
            .storage()
            .values
            .read()
            .expect("lock")
            .get(GROUPS_KEY)
        {
            Some(v) => serde_json::from_slice(v).map_err(err("E_INDEX")),
            None => Ok(vec![]),
        }
    }

    // ---------------------------------------------------------------- identity

    pub fn create_identity(&mut self, identity: &[u8]) -> Result<Diff, CoreError> {
        let storage = self.provider.storage();
        let (me, diff) = store::run(storage, || {
            let signer =
                SignatureKeyPair::new(SignatureScheme::ED25519).map_err(err("E_KEYGEN"))?;
            signer.store(storage).map_err(err("E_STORAGE"))?;
            let row = SelfRow {
                identity: identity.to_vec(),
                sig_pub: signer.to_public_vec(),
            };
            storage.values.write().expect("lock").insert(
                SELF_KEY.to_vec(),
                serde_json::to_vec(&row).map_err(err("E_SELF_ROW"))?,
            );
            Ok(Me::new(signer, identity))
        })?;
        self.me = Some(me);
        Ok(diff)
    }

    pub fn key_packages(
        &self,
        n: usize,
        last_resort: bool,
    ) -> Result<(Vec<String>, Diff), CoreError> {
        let me = self.me()?;
        store::run(self.provider.storage(), || {
            (0..n)
                .map(|i| {
                    let mut b = KeyPackage::builder()
                        .leaf_node_capabilities(caps())
                        .key_package_lifetime(Lifetime::new(KP_LIFETIME_SECS));
                    if last_resort && i + 1 == n {
                        b = b.mark_as_last_resort();
                    }
                    let bundle = b
                        .build(CIPHERSUITE, &self.provider, &me.signer, me.cred.clone())
                        .map_err(err("E_KEYPACKAGE"))?;
                    to_hex(&MlsMessageOut::from(bundle.key_package().clone()))
                })
                .collect()
        })
    }

    // ---------------------------------------------------------------- groups

    pub fn create_group(&self, gid: &[u8], roster: &[u8]) -> Result<Diff, CoreError> {
        let me = self.me()?;
        let roster = KachdRosterV1::decode(roster)?;
        let ((), diff) = store::run(self.provider.storage(), || {
            let ext = Extensions::from_vec(vec![
                Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                    &[roster_ext_type()],
                    &[],
                    &[CredentialType::Basic],
                )),
                roster.extension()?,
            ])
            .map_err(err("E_EXTENSIONS"))?;
            MlsGroup::builder()
                .with_group_id(GroupId::from_slice(gid))
                .ciphersuite(CIPHERSUITE)
                .with_wire_format_policy(self.wire.openmls())
                .use_ratchet_tree_extension(true)
                .max_past_epochs(0)
                .padding_size(0)
                .with_capabilities(caps())
                .with_group_context_extensions(ext)
                .build(&self.provider, &me.signer, me.cred.clone())
                .map_err(err("E_CREATE_GROUP"))?;
            self.index_group(gid, true)
        })?;
        Ok(diff)
    }

    /// One commit that may carry Adds, Removes, a roster change (GCE proposal,
    /// inline) and a path. `aad` = `"kachd/dh/v1" ‖ SHA-256(header)` in M1.
    /// The commit stays PENDING until `merge_pending` (after the DS says 200).
    pub fn commit(
        &self,
        gid: &[u8],
        adds: &[Vec<u8>],
        removes: &[u32],
        roster: Option<&[u8]>,
        aad: &[u8],
        force_path: bool,
    ) -> Result<(CommitOut, Diff), CoreError> {
        let me = self.me()?;
        store::run(self.provider.storage(), || {
            let mut group = self.load_group(gid)?;
            let kps = adds
                .iter()
                .map(|b| self.parse_key_package(b))
                .collect::<Result<Vec<_>, _>>()?;
            let new_ext = match roster {
                Some(r) => {
                    let r = KachdRosterV1::decode(r)?;
                    let mut ext = group.extensions().clone();
                    ext.add_or_replace(r.extension()?)
                        .map_err(err("E_EXTENSIONS"))?;
                    Some(ext)
                }
                None => None,
            };
            group.set_aad(aad.to_vec());
            let mut b = group
                .commit_builder()
                .propose_adds(kps)
                .propose_removals(removes.iter().map(|&i| LeafNodeIndex::new(i)))
                .force_self_update(force_path);
            if let Some(ext) = new_ext {
                b = b
                    .propose_group_context_extensions(ext)
                    .map_err(err("E_GCE"))?;
            }
            let bundle = b
                .load_psks(self.provider.storage())
                .map_err(err("E_PSK"))?
                .build(
                    self.provider.rand(),
                    self.provider.crypto(),
                    &me.signer,
                    |_| true,
                )
                .map_err(err("E_COMMIT_BUILD"))?
                .stage_commit(&self.provider)
                .map_err(err("E_COMMIT_STAGE"))?;
            let epoch = group.epoch().as_u64();
            Ok(CommitOut {
                commit: to_hex(bundle.commit())?,
                welcome: bundle.to_welcome_msg().map(|w| to_hex(&w)).transpose()?,
                group_info: bundle
                    .group_info()
                    .map(|gi| to_hex(&MlsMessageOut::from(gi.clone())))
                    .transpose()?,
                epoch,
            })
        })
    }

    /// The next sender commits queued (by-reference) proposals, e.g. a leave.
    pub fn commit_pending_proposals(
        &self,
        gid: &[u8],
        aad: &[u8],
    ) -> Result<(CommitOut, Diff), CoreError> {
        self.commit(gid, &[], &[], None, aad, false)
    }

    pub fn merge_pending(&self, gid: &[u8]) -> Result<Diff, CoreError> {
        let ((), d) = store::run(self.provider.storage(), || {
            let mut g = self.load_group(gid)?;
            g.merge_pending_commit(&self.provider)
                .map_err(err("E_MERGE"))
        })?;
        Ok(d)
    }

    pub fn clear_pending(&self, gid: &[u8]) -> Result<Diff, CoreError> {
        let ((), d) = store::run(self.provider.storage(), || {
            let mut g = self.load_group(gid)?;
            g.clear_pending_commit(self.provider.storage())
                .map_err(err("E_STORAGE"))
        })?;
        Ok(d)
    }

    pub fn has_pending_commit(&self, gid: &[u8]) -> Result<bool, CoreError> {
        Ok(self.load_group(gid)?.pending_commit().is_some())
    }

    pub fn join_welcome(&self, welcome: &[u8]) -> Result<(Vec<u8>, Diff), CoreError> {
        store::run(self.provider.storage(), || {
            let welcome = match parse_msg(welcome)?.extract() {
                MlsMessageBodyIn::Welcome(w) => w,
                _ => return Err(CoreError::code("E_NOT_WELCOME")),
            };
            let staged =
                StagedWelcome::new_from_welcome(&self.provider, &self.join_config(), welcome, None)
                    .map_err(err("E_WELCOME"))?;
            // Policy hook (R2): the roster must be present and match what we expect.
            KachdRosterV1::from_extensions(staged.group_context().extensions())?
                .ok_or(CoreError::code("E_NO_ROSTER"))?;
            let group = staged
                .into_group(&self.provider)
                .map_err(err("E_WELCOME"))?;
            let gid = group.group_id().as_slice().to_vec();
            self.index_group(&gid, true)?;
            Ok(gid)
        })
    }

    /// Native policy supplies exact authenticated bindings. All rejection,
    /// including checks after KeyPackage consumption, rolls storage back.
    #[allow(clippy::too_many_arguments)]
    pub fn join_welcome_bound(&self, welcome:&[u8], group_info:&[u8], gid:&[u8],
        roster:&[u8], creator:&[u8], members:&[(Vec<u8>,Vec<u8>)],
        references:&[Vec<u8>], local_reference:&[u8])->Result<(Vec<u8>,Diff),CoreError>{
        let creator_key=members.iter().find(|(id,_)|id.as_slice()==creator).map(|m|m.1.clone()).ok_or_else(||CoreError::code("E_WELCOME_POLICY"))?;
        let expected=members.iter().cloned().collect::<std::collections::BTreeMap<_,_>>();
        if expected.len()!=members.len(){return Err(CoreError::code("E_WELCOME_MEMBERS"))}
        self.join_welcome_bound_with(welcome,group_info,gid,roster,creator,Some(creator_key),references,local_reference,|actual|{
            if *actual!=expected{return Err(CoreError::code("E_WELCOME_MEMBERS"))}Ok(())})
    }

    /// The creation Welcome (epoch 1, sender leaf 0 = creator) with a policy
    /// check on the actual tree (identity -> signature key) before merging.
    /// With no supplied creator key, the tree's own creator key verifies the
    /// GroupInfo; the caller then binds that key itself (Stage 5b).
    #[allow(clippy::too_many_arguments)]
    pub fn join_welcome_bound_with(&self, welcome:&[u8], group_info:&[u8], gid:&[u8],
        roster:&[u8], creator:&[u8], creator_key:Option<Vec<u8>>,
        references:&[Vec<u8>], local_reference:&[u8],
        check:impl FnOnce(&std::collections::BTreeMap<Vec<u8>,Vec<u8>>)->Result<(),CoreError>)->Result<(Vec<u8>,Diff),CoreError>{
        store::run(self.provider.storage(),||{
            let fail=||CoreError::code("E_WELCOME_POLICY");
            let welcome=match parse_msg(welcome)?.extract(){MlsMessageBodyIn::Welcome(w)=>w,_=>return Err(fail())};
            if welcome.ciphersuite()!=CIPHERSUITE{return Err(fail())}
            let refs=welcome.secrets().iter().map(|s|s.new_member().as_slice().to_vec()).collect::<std::collections::BTreeSet<_>>();
            let expected=references.iter().cloned().collect::<std::collections::BTreeSet<_>>();
            if refs.len()!=welcome.secrets().len()||refs!=expected||!refs.contains(local_reference){return Err(CoreError::code("E_WELCOME_REFERENCES"))}
            let supplied=match parse_msg(group_info)?.extract(){MlsMessageBodyIn::GroupInfo(g)=>g,_=>return Err(fail())};
            let processed=ProcessedWelcome::new_from_welcome(&self.provider,&self.join_config(),welcome).map_err(err("E_WELCOME"))?;
            let selected=processed.own_key_package().ok_or_else(fail)?;
            if selected.hash_ref(self.provider.crypto()).map_err(err("E_KEYPACKAGE_REF"))?.as_slice()!=local_reference{return Err(CoreError::code("E_WELCOME_KEYPACKAGE"))}
            use openmls::ciphersuite::{signable::Verifiable,signature::OpenMlsSignaturePublicKey};
            // Welcome and external GroupInfo may carry different signed
            // extensions. GroupInfoTBS is context, extensions, confirmation
            // tag, signer (RFC9420); compare the exposed context and the
            // remaining signed tag/signer using OpenMLS's TLS encoders.
            let encrypted=processed.unverified_group_info();
            let encrypted_context=encrypted.group_context().tls_serialize_detached().map_err(err("E_TLS"))?;
            let supplied_context=supplied.group_context().tls_serialize_detached().map_err(err("E_TLS"))?;
            let encrypted_payload=encrypted.unsigned_payload().map_err(err("E_TLS"))?;
            let supplied_payload=supplied.unsigned_payload().map_err(err("E_TLS"))?;
            let encrypted_offset=encrypted_context.len()+encrypted.extensions().tls_serialize_detached().map_err(err("E_TLS"))?.len();
            let supplied_offset=supplied_context.len()+supplied.extensions().tls_serialize_detached().map_err(err("E_TLS"))?.len();
            if encrypted_context!=supplied_context||encrypted_payload.get(encrypted_offset..)!=supplied_payload.get(supplied_offset..)||encrypted_offset>=encrypted_payload.len(){return Err(CoreError::code("E_WELCOME_GROUPINFO"))}
            let staged=processed.into_staged_welcome(&self.provider,None).map_err(err("E_WELCOME"))?;
            let tree_creator=staged.members().find(|m|m.index.u32()==0).map(|m|m.signature_key.clone()).ok_or_else(fail)?;
            let public=OpenMlsSignaturePublicKey::new(creator_key.unwrap_or(tree_creator).into(),SignatureScheme::ED25519).map_err(err("E_SIGNATURE_KEY"))?;
            supplied.verify(self.provider.crypto(),&public).map_err(err("E_WELCOME_GROUPINFO_SIGNATURE"))?;
            let context=staged.group_context();
            if context.ciphersuite()!=CIPHERSUITE||context.group_id().as_slice()!=gid||context.epoch().as_u64()!=1||staged.welcome_sender_index().u32()!=0{return Err(CoreError::code("E_WELCOME_CONTEXT"))}
            let actual=KachdRosterV1::from_extensions(context.extensions())?.ok_or_else(fail)?.encode()?;
            if actual!=roster{return Err(CoreError::code("E_WELCOME_ROSTER"))}
            let mut actual=std::collections::BTreeMap::new();
            for m in staged.members(){
                let identity=BasicCredential::try_from(m.credential.clone()).map_err(err("E_CREDENTIAL"))?.identity().to_vec();
                if m.index.u32()==0&&identity!=creator{return Err(fail())}
                if actual.insert(identity,m.signature_key.clone()).is_some(){return Err(fail())}
            }
            check(&actual)?;
            let group=staged.into_group(&self.provider).map_err(err("E_WELCOME"))?;
            let local=group.members().find(|m|m.index==group.own_leaf_index()).ok_or_else(fail)?;
            let me=self.me()?;
            if local.credential!=me.cred.credential||local.signature_key!=me.signer.to_public_vec(){return Err(CoreError::code("E_WELCOME_LOCAL"))}
            self.index_group(gid,true)?;Ok(gid.to_vec())
        })
    }

    /// Read actual Basic credentials and MLS signature keys from a retained tree.
    pub fn member_bindings(&self,gid:&[u8])->Result<Vec<(u32,Vec<u8>,Vec<u8>)>,CoreError>{
        self.load_group(gid)?.members().map(|m|Ok((m.index.u32(),
            BasicCredential::try_from(m.credential).map_err(err("E_CREDENTIAL"))?.identity().to_vec(),m.signature_key))).collect()
    }

    /// External join / resync (design §6.4). NB: OpenMLS merges the external
    /// commit locally inside `finalize`; if the DS rejects it the caller must
    /// `delete_group` and retry.
    pub fn external_join(
        &self,
        group_info: &[u8],
        aad: &[u8],
    ) -> Result<((Vec<u8>, CommitOut), Diff), CoreError> {
        let me = self.me()?;
        store::run(self.provider.storage(), || {
            let vgi = match parse_msg(group_info)?.extract() {
                MlsMessageBodyIn::GroupInfo(g) => g,
                _ => return Err(CoreError::code("E_NOT_GROUP_INFO")),
            };
            let (group, bundle) = MlsGroup::external_commit_builder()
                .with_config(self.join_config())
                .with_aad(aad.to_vec())
                .build_group(&self.provider, vgi, me.cred.clone())
                .map_err(err("E_EXTERNAL_BUILD"))?
                .leaf_node_parameters(
                    LeafNodeParameters::builder()
                        .with_capabilities(caps())
                        .build(),
                )
                .load_psks(self.provider.storage())
                .map_err(err("E_PSK"))?
                .build(
                    self.provider.rand(),
                    self.provider.crypto(),
                    &me.signer,
                    |_| true,
                )
                .map_err(err("E_EXTERNAL_COMMIT"))?
                .finalize(&self.provider)
                .map_err(err("E_EXTERNAL_FINALIZE"))?;
            let gid = group.group_id().as_slice().to_vec();
            self.index_group(&gid, true)?;
            let out = CommitOut {
                commit: to_hex(bundle.commit())?,
                welcome: None,
                group_info: bundle
                    .group_info()
                    .map(|gi| to_hex(&MlsMessageOut::from(gi.clone())))
                    .transpose()?,
                epoch: group.epoch().as_u64(),
            };
            Ok((gid, out))
        })
    }

    pub fn delete_group(&self, gid: &[u8]) -> Result<Diff, CoreError> {
        let ((), d) = store::run(self.provider.storage(), || {
            let mut g = self.load_group(gid)?;
            g.delete(self.provider.storage())
                .map_err(err("E_STORAGE"))?;
            self.index_group(gid, false)
        })?;
        Ok(d)
    }

    // ---------------------------------------------------------------- messages

    pub fn encrypt(
        &self,
        gid: &[u8],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(String, Diff), CoreError> {
        let me = self.me()?;
        store::run(self.provider.storage(), || {
            let mut g = self.load_group(gid)?;
            g.set_aad(aad.to_vec());
            let m = g
                .create_message(&self.provider, &me.signer, plaintext)
                .map_err(err("E_ENCRYPT"))?;
            to_hex(&m)
        })
    }

    /// Leave: a Remove proposal for our own leaf, sent by reference (PrivateMessage).
    pub fn leave(&self, gid: &[u8], aad: &[u8]) -> Result<(String, Diff), CoreError> {
        let me = self.me()?;
        store::run(self.provider.storage(), || {
            let mut g = self.load_group(gid)?;
            g.set_aad(aad.to_vec());
            to_hex(
                &g.leave_group(&self.provider, &me.signer)
                    .map_err(err("E_LEAVE"))?,
            )
        })
    }

    /// A Remove proposal by reference for any leaf (a leaver removing its
    /// sibling devices; also used by tests as a policy-rejected proposal).
    pub fn propose_remove(
        &self,
        gid: &[u8],
        leaf: u32,
        aad: &[u8],
    ) -> Result<(String, Diff), CoreError> {
        let me = self.me()?;
        store::run(self.provider.storage(), || {
            let mut g = self.load_group(gid)?;
            g.set_aad(aad.to_vec());
            let (m, _) = g
                .propose_remove_member(&self.provider, &me.signer, LeafNodeIndex::new(leaf))
                .map_err(err("E_PROPOSE"))?;
            to_hex(&m)
        })
    }

    /// The draft SelfRemove proposal (always a PublicMessage). Exposed only to
    /// record how it interacts with the ciphertext wire policies.
    pub fn leave_via_self_remove(&self, gid: &[u8]) -> Result<(String, Diff), CoreError> {
        let me = self.me()?;
        store::run(self.provider.storage(), || {
            let mut g = self.load_group(gid)?;
            to_hex(
                &g.leave_group_via_self_remove(&self.provider, &me.signer)
                    .map_err(err("E_SELF_REMOVE"))?,
            )
        })
    }

    /// Process one inbound message. Uses `run_keep`: a message that decrypts
    /// but fails validation still burns its secret-tree key (see store.rs).
    pub fn process(&self, gid: &[u8], bytes: &[u8]) -> (Result<Processed, CoreError>, Diff) {
        store::run_keep(self.provider.storage(), || self.process_inner(gid, bytes, None))
    }

    /// Native adapter entry: authenticate routing context before a staged
    /// commit is merged or a proposal is queued. Receiver secret-tree writes
    /// are retained on rejection, exactly as for the existing process path.
    pub fn process_checked(&self, gid: &[u8], bytes: &[u8], expected_aad: &[u8]) -> (Result<Processed, CoreError>, Diff) {
        store::run_keep(self.provider.storage(), || self.process_inner(gid, bytes, Some(expected_aad)))
    }

    /// A member's commit for a Kachd membership change (Stage 5). The staged
    /// commit's facts are given to `policy` BEFORE the merge; any error rolls
    /// every storage write back. Only Add and Remove proposals (and the
    /// committer's own path) are allowed, plus at most one GroupContextExtensions
    /// proposal that changes only the roster extension (group DMs; reported as
    /// `roster_after`). Our own echoed commit is `E_OWN_COMMIT`: native policy merges
    /// its retained pending commit instead.
    pub fn process_member_commit(
        &self,
        gid: &[u8],
        bytes: &[u8],
        expected_aad: &[u8],
        policy: impl FnOnce(&CommitFacts) -> Result<(), CoreError>,
    ) -> Result<(CommitFacts, Diff), CoreError> {
        store::run(self.provider.storage(), || {
            let proto = parse_msg(bytes)?
                .try_into_protocol_message()
                .map_err(err("E_NOT_PROTOCOL_MESSAGE"))?;
            if proto.group_id().as_slice() != gid || !matches!(proto, ProtocolMessage::PrivateMessage(_)) {
                return Err(CoreError::code("E_COMMIT_FRAME"));
            }
            let mut g = self.load_group(gid)?;
            let before = g.extensions().clone();
            let processed = g.process_message(&self.provider, proto).map_err(err("E_PROCESS"))?;
            if processed.aad() != expected_aad {
                return Err(CoreError::code("E_AAD_MISMATCH"));
            }
            let sender = processed.sender().clone();
            let old_epoch = processed.epoch().as_u64();
            let staged = match processed.into_content() {
                ProcessedMessageContent::StagedCommitMessage(sc) => sc,
                ProcessedMessageContent::OwnPendingCommit => return Err(CoreError::code("E_OWN_COMMIT")),
                _ => return Err(CoreError::code("E_NOT_COMMIT")),
            };
            let committer = match sender {
                Sender::Member(i) => g.member(i).ok_or(CoreError::code("E_COMMITTER"))?.clone(),
                _ => return Err(CoreError::code("E_COMMITTER")),
            };
            let identity = |c: &Credential| -> Result<Vec<u8>, CoreError> {
                Ok(BasicCredential::try_from(c.clone()).map_err(err("E_CREDENTIAL"))?.identity().to_vec())
            };
            let mut adds = Vec::new();
            for a in staged.add_proposals() {
                let leaf = a.add_proposal().key_package().leaf_node();
                adds.push((identity(leaf.credential())?, leaf.signature_key().as_slice().to_vec()));
            }
            let mut removes = Vec::new();
            for r in staged.remove_proposals() {
                let leaf = r.remove_proposal().removed();
                removes.push(identity(g.member(leaf).ok_or(CoreError::code("E_REMOVED"))?)?);
            }
            let allowed = staged.queued_proposals().all(|q| matches!(q.proposal(), Proposal::Add(_) | Proposal::Remove(_) | Proposal::GroupContextExtensions(_)));
            let gce = staged.queued_proposals().filter(|q| matches!(q.proposal(), Proposal::GroupContextExtensions(_))).count();
            let after = staged.group_context().extensions();
            let roster_after = if after != &before {
                let (mut a, mut b) = (after.clone(), before.clone());
                a.remove(roster_ext_type());
                b.remove(roster_ext_type());
                if gce != 1 || a != b {
                    return Err(CoreError::code("E_COMMIT_CONTENT"));
                }
                Some(KachdRosterV1::from_extensions(after)?.ok_or(CoreError::code("E_COMMIT_CONTENT"))?.encode()?)
            } else {
                None
            };
            if !allowed || gce > 1 || (gce == 1 && roster_after.is_none()) {
                return Err(CoreError::code("E_COMMIT_CONTENT"));
            }
            let facts = CommitFacts {
                committer: identity(&committer)?,
                adds,
                removes,
                self_removed: staged.self_removed(),
                old_epoch,
                new_epoch: staged.group_context().epoch().as_u64(),
                roster_after,
            };
            policy(&facts)?;
            g.merge_staged_commit(&self.provider, *staged).map_err(err("E_MERGE"))?;
            Ok(facts)
        })
    }

    /// Join from the Welcome of a later membership commit (Stage 5). Like
    /// [`Engine::join_welcome_bound`], but at `epoch` and from `committer`'s
    /// leaf (not leaf 0). Native policy checks the tree's members in `check`.
    #[allow(clippy::too_many_arguments)]
    pub fn join_welcome_at(&self, welcome:&[u8], group_info:&[u8], gid:&[u8], roster:&[u8], epoch:u64,
        committer:&[u8], local_reference:&[u8],
        check:impl FnOnce(&std::collections::BTreeMap<Vec<u8>,Vec<u8>>)->Result<(),CoreError>)->Result<(Vec<u8>,Diff),CoreError>{
        store::run(self.provider.storage(),||{
            let fail=||CoreError::code("E_WELCOME_POLICY");
            let welcome=match parse_msg(welcome)?.extract(){MlsMessageBodyIn::Welcome(w)=>w,_=>return Err(fail())};
            if welcome.ciphersuite()!=CIPHERSUITE{return Err(fail())}
            let supplied=match parse_msg(group_info)?.extract(){MlsMessageBodyIn::GroupInfo(g)=>g,_=>return Err(fail())};
            let processed=ProcessedWelcome::new_from_welcome(&self.provider,&self.join_config(),welcome).map_err(err("E_WELCOME"))?;
            let selected=processed.own_key_package().ok_or_else(fail)?;
            if selected.hash_ref(self.provider.crypto()).map_err(err("E_KEYPACKAGE_REF"))?.as_slice()!=local_reference{return Err(CoreError::code("E_WELCOME_KEYPACKAGE"))}
            use openmls::ciphersuite::{signable::Verifiable,signature::OpenMlsSignaturePublicKey};
            // Same GroupInfo binding as `join_welcome_bound`: context, then the
            // signed confirmation tag and signer after the extensions.
            let encrypted=processed.unverified_group_info();
            let encrypted_context=encrypted.group_context().tls_serialize_detached().map_err(err("E_TLS"))?;
            let supplied_context=supplied.group_context().tls_serialize_detached().map_err(err("E_TLS"))?;
            let encrypted_payload=encrypted.unsigned_payload().map_err(err("E_TLS"))?;
            let supplied_payload=supplied.unsigned_payload().map_err(err("E_TLS"))?;
            let encrypted_offset=encrypted_context.len()+encrypted.extensions().tls_serialize_detached().map_err(err("E_TLS"))?.len();
            let supplied_offset=supplied_context.len()+supplied.extensions().tls_serialize_detached().map_err(err("E_TLS"))?.len();
            if encrypted_context!=supplied_context||encrypted_payload.get(encrypted_offset..)!=supplied_payload.get(supplied_offset..)||encrypted_offset>=encrypted_payload.len(){return Err(CoreError::code("E_WELCOME_GROUPINFO"))}
            let staged=processed.into_staged_welcome(&self.provider,None).map_err(err("E_WELCOME"))?;
            let context=staged.group_context();
            if context.ciphersuite()!=CIPHERSUITE||context.group_id().as_slice()!=gid||context.epoch().as_u64()!=epoch{return Err(CoreError::code("E_WELCOME_CONTEXT"))}
            let actual=KachdRosterV1::from_extensions(context.extensions())?.ok_or_else(fail)?.encode()?;
            if actual!=roster{return Err(CoreError::code("E_WELCOME_ROSTER"))}
            let sender=staged.welcome_sender_index();
            let mut members=std::collections::BTreeMap::new();let mut committer_key=None;
            for m in staged.members(){
                let identity=BasicCredential::try_from(m.credential.clone()).map_err(err("E_CREDENTIAL"))?.identity().to_vec();
                if m.index==sender{if identity!=committer{return Err(CoreError::code("E_WELCOME_SENDER"))}committer_key=Some(m.signature_key.clone());}
                if members.insert(identity,m.signature_key.clone()).is_some(){return Err(fail())}
            }
            // The tree's key for the Welcome's sender signs the GroupInfo.
            let public=OpenMlsSignaturePublicKey::new(committer_key.ok_or_else(fail)?.into(),SignatureScheme::ED25519).map_err(err("E_SIGNATURE_KEY"))?;
            supplied.verify(self.provider.crypto(),&public).map_err(err("E_WELCOME_GROUPINFO_SIGNATURE"))?;
            check(&members)?;
            let group=staged.into_group(&self.provider).map_err(err("E_WELCOME"))?;
            let local=group.members().find(|m|m.index==group.own_leaf_index()).ok_or_else(fail)?;
            let me=self.me()?;
            if local.credential!=me.cred.credential||local.signature_key!=me.signer.to_public_vec(){return Err(CoreError::code("E_WELCOME_LOCAL"))}
            self.index_group(gid,true)?;Ok(gid.to_vec())
        })
    }

    fn process_inner(&self, gid: &[u8], bytes: &[u8], expected_aad: Option<&[u8]>) -> Result<Processed, CoreError> {
        let proto = parse_msg(bytes)?
            .try_into_protocol_message()
            .map_err(err("E_NOT_PROTOCOL_MESSAGE"))?;
        if proto.group_id().as_slice() != gid {
            return Err(CoreError::code("E_WRONG_GROUP"));
        }
        if self.reject_member_public {
            if let ProtocolMessage::PublicMessage(p) = &proto {
                if !matches!(p.sender(), Sender::NewMemberCommit) {
                    return Err(CoreError::code("E_PUBLIC_MESSAGE_REJECTED"));
                }
            }
        }
        let mut g = self.load_group(gid)?;
        let processed = g
            .process_message(&self.provider, proto)
            .map_err(err("E_PROCESS"))?;
        if expected_aad.is_some_and(|expected| processed.aad() != expected) {
            if let ProcessedMessageContent::ApplicationMessage(message) = processed.into_content() {
                let mut plaintext = message.into_bytes();
                plaintext.zeroize();
            }
            return Err(CoreError::code("E_AAD_MISMATCH"));
        }
        let aad = hex::encode(processed.aad());
        let epoch = processed.epoch().as_u64();
        let sender = processed.sender().clone();
        let sender_s = sender_str(&sender);
        Ok(match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => {
                let plaintext=zeroize::Zeroizing::new(m.into_bytes());
                Processed::App { plaintext: hex::encode(plaintext.as_slice()), aad, sender: sender_s, epoch }
            },
            ProcessedMessageContent::ProposalMessage(q) => {
                // Policy (R4): only a member removing ITSELF may be queued.
                let ok = matches!((q.proposal(), &sender),
                    (Proposal::Remove(r), Sender::Member(s)) if r.removed() == *s);
                if !ok {
                    return Err(CoreError::code("E_PROPOSAL_REJECTED"));
                }
                g.store_pending_proposal(self.provider.storage(), *q)
                    .map_err(err("E_STORAGE"))?;
                Processed::Proposal {
                    what: "self_remove".into(),
                    aad,
                    sender: sender_s,
                    epoch,
                }
            }
            ProcessedMessageContent::StagedCommitMessage(sc) => {
                let summary = CommitSummary {
                    sender: sender_s,
                    external: matches!(sender, Sender::NewMemberCommit),
                    adds: sc
                        .add_proposals()
                        .map(|a| {
                            hex::encode(
                                a.add_proposal()
                                    .key_package()
                                    .leaf_node()
                                    .credential()
                                    .serialized_content(),
                            )
                        })
                        .collect(),
                    removes: sc
                        .remove_proposals()
                        .map(|r| r.remove_proposal().removed().u32())
                        .collect(),
                    gce_senders: sc
                        .queued_proposals()
                        .filter(|q| matches!(q.proposal(), Proposal::GroupContextExtensions(_)))
                        .map(|q| sender_str(q.sender()))
                        .collect(),
                    roster_after: KachdRosterV1::from_extensions(sc.group_context().extensions())?
                        .as_ref()
                        .map(RosterJson::from),
                    self_removed: sc.self_removed(),
                    new_epoch: sc.group_context().epoch().as_u64(),
                };
                // Policy R1–R6 would run here, BEFORE the merge.
                g.merge_staged_commit(&self.provider, *sc)
                    .map_err(err("E_MERGE"))?;
                Processed::Commit {
                    summary,
                    aad,
                    epoch,
                }
            }
            ProcessedMessageContent::OwnPrivateMessage => Processed::Own { aad, epoch },
            ProcessedMessageContent::OwnPendingCommit => Processed::OwnPendingCommit { epoch },
            _ => return Err(CoreError::code("E_UNSUPPORTED_CONTENT")),
        })
    }

    // ---------------------------------------------------------------- reads

    pub fn epoch(&self, gid: &[u8]) -> Result<u64, CoreError> {
        Ok(self.load_group(gid)?.epoch().as_u64())
    }

    pub fn is_active(&self, gid: &[u8]) -> Result<bool, CoreError> {
        Ok(self.load_group(gid)?.is_active())
    }

    pub fn export_secret(
        &self,
        gid: &[u8],
        label: &str,
        ctx: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, CoreError> {
        self.load_group(gid)?
            .export_secret(self.provider.crypto(), label, ctx, len)
            .map_err(err("E_EXPORT"))
    }

    pub fn group_info(&self, gid: &[u8]) -> Result<String, CoreError> {
        let me = self.me()?;
        to_hex(
            &self
                .load_group(gid)?
                .export_group_info(self.provider.crypto(), &me.signer, true)
                .map_err(err("E_GROUP_INFO"))?,
        )
    }

    pub fn roster(&self, gid: &[u8]) -> Result<Option<RosterJson>, CoreError> {
        Ok(
            KachdRosterV1::from_extensions(self.load_group(gid)?.extensions())?
                .as_ref()
                .map(RosterJson::from),
        )
    }

    /// (leaf index, identity hex)
    pub fn members(&self, gid: &[u8]) -> Result<Vec<(u32, String)>, CoreError> {
        Ok(self
            .load_group(gid)?
            .members()
            .map(|m| {
                (
                    m.index.u32(),
                    hex::encode(m.credential.serialized_content()),
                )
            })
            .collect())
    }

    pub fn own_leaf(&self, gid: &[u8]) -> Result<u32, CoreError> {
        Ok(self.load_group(gid)?.own_leaf_index().u32())
    }

    /// No storage mutation and no trust-on-first-use. Native policy must bind
    /// these facts to its current authenticated effective device set.
    pub fn key_package_binding(&self, bytes: &[u8]) -> Result<KeyPackageBinding, CoreError> {
        let kp = self.parse_key_package(bytes)?;
        if kp.ciphersuite() != CIPHERSUITE ||
            !kp.leaf_node().capabilities().extensions().contains(&roster_ext_type()) {
            return Err(CoreError::code("E_KEYPACKAGE_POLICY"));
        }
        // OpenMLS validates wall-clock validity. Kachd also bounds the total
        // validity window to its30-day issuance policy plus the library's1h
        // backward clock-skew margin.
        let bounded_lifetime = match kp.leaf_node().leaf_node_source() {
            LeafNodeSource::KeyPackage(lifetime) => lifetime.not_after()
                .checked_sub(lifetime.not_before())
                .is_some_and(|seconds| seconds <= KP_LIFETIME_SECS + 3600),
            _ => false,
        };
        if !bounded_lifetime { return Err(CoreError::code("E_KEYPACKAGE_LIFETIME")); }
        let credential = BasicCredential::try_from(kp.leaf_node().credential().clone())
            .map_err(err("E_KEYPACKAGE_CREDENTIAL"))?;
        Ok(KeyPackageBinding {
            identity: credential.identity().to_vec(),
            signature_key: kp.leaf_node().signature_key().as_slice().to_vec(),
            init_key: kp.hpke_init_key().as_slice().to_vec(),
            reference: kp.hash_ref(self.provider.crypto()).map_err(err("E_KEYPACKAGE_REF"))?.as_slice().to_vec(),
            expires_at: match kp.leaf_node().leaf_node_source() {
                LeafNodeSource::KeyPackage(lifetime) => lifetime.not_after(),
                _ => return Err(CoreError::code("E_KEYPACKAGE_LIFETIME")),
            },
        })
    }

    fn parse_key_package(&self, bytes: &[u8]) -> Result<KeyPackage, CoreError> {
        match parse_msg(bytes)?.extract() {
            MlsMessageBodyIn::KeyPackage(kp) => kp
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(err("E_KEYPACKAGE_INVALID")),
            _ => Err(CoreError::code("E_NOT_KEYPACKAGE")),
        }
    }
}

impl Me {
    fn new(signer: SignatureKeyPair, identity: &[u8]) -> Self {
        let cred = CredentialWithKey {
            credential: BasicCredential::new(identity.to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Me { signer, cred }
    }
}


#[cfg(test)]
mod key_package_binding_policy {
    use super::*;
    fn custom(engine:&Engine,lifetime:Lifetime,capabilities:Capabilities,credential:Credential)->Vec<u8> {
        let me=engine.me().unwrap();
        let bundle=KeyPackage::builder().leaf_node_capabilities(capabilities)
            .key_package_lifetime(lifetime).build(CIPHERSUITE,&engine.provider,&me.signer,
                CredentialWithKey{credential,signature_key:me.signer.to_public_vec().into()}).unwrap();
        hex::decode(&to_hex(&MlsMessageOut::from(bundle.key_package().clone())).unwrap()).unwrap()
    }
    #[test]
    fn validates_real_signatures_identity_reference_and_has_no_storage_effect() {
        let mut engine=Engine::new(WirePolicy::PureCiphertext);
        let identity=b"kachd/v1/00000000-0000-4000-8000-000000000001/00000000-0000-4000-8000-000000000002";
        engine.create_identity(identity).unwrap();
        let package=hex::decode(&engine.key_packages(1,false).unwrap().0[0]).unwrap();
        let before=engine.dump_rows();
        let binding=engine.key_package_binding(&package).unwrap();
        assert!(binding.identity==identity);
        assert!(binding.signature_key==engine.signature_public_key().unwrap());
        assert_eq!(binding.reference.len(),32);assert_eq!(binding.init_key.len(),32);
        assert!(engine.dump_rows()==before);
        let mut altered=package.clone();let last=altered.len()-1;altered[last]^=1;
        assert!(engine.key_package_binding(&altered).is_err());
        let mut trailing=package;trailing.push(0);assert!(engine.key_package_binding(&trailing).is_err());
    }
    #[test]
    fn rejects_signed_expired_future_overlong_nonbasic_and_missing_roster_capability() {
        let mut engine=Engine::new(WirePolicy::PureCiphertext);engine.create_identity(b"public-test").unwrap();
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let credential=engine.me().unwrap().cred.credential.clone();
        let missing=Capabilities::new(None,Some(&[CIPHERSUITE]),Some(&[]),None,Some(&[CredentialType::Basic]));
        for bytes in [
            custom(&engine,Lifetime::init(1,2),caps(),credential.clone()),
            custom(&engine,Lifetime::init(now+86400,now+172800),caps(),credential.clone()),
            custom(&engine,Lifetime::init(now-3600,now+KP_LIFETIME_SECS+1),caps(),credential.clone()),
            custom(&engine,Lifetime::new(3600),missing,credential),
            custom(&engine,Lifetime::new(3600),Capabilities::new(None,Some(&[CIPHERSUITE]),Some(&[roster_ext_type()]),None,Some(&[CredentialType::X509])),Credential::new(CredentialType::X509,vec![1,2,3])),
        ] {assert!(engine.key_package_binding(&bytes).is_err());}
    }
}

#[cfg(test)]
mod bound_welcome_tests {
 use super::*;
 #[test]
 fn bound_welcome_rejects_tree_scope_keys_info_and_refs_without_consuming_private_package(){
  let mut creator=Engine::new(WirePolicy::PureCiphertext);let mut recipient=Engine::new(WirePolicy::PureCiphertext);
  let a=b"kachd/v1/10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001";
  let b=b"kachd/v1/10000000-0000-4000-8000-000000000002/20000000-0000-4000-8000-000000000002";
  creator.create_identity(a).unwrap();recipient.create_identity(b).unwrap();
  let kp=hex::decode(&recipient.key_packages(1,false).unwrap().0[0]).unwrap();let reference=creator.key_package_binding(&kp).unwrap().reference;
  let gid=[5u8;16];let roster=KachdRosterV1::try_from(&RosterJson{kind:1,conversation_id:hex::encode(&[3u8;16]),owner:hex::encode(&[0u8;16]),members:vec![hex::encode(&[1u8;16]),hex::encode(&[2u8;16])],meta_commitment:hex::encode(&[0u8;32]),version:1}).unwrap().encode().unwrap();
  creator.create_group(&gid,&roster).unwrap();let old_info=hex::decode(&creator.group_info(&gid).unwrap()).unwrap();
  let(out,_)=creator.commit(&gid,&[kp],&[],None,&[],false).unwrap();let welcome=hex::decode(&out.welcome.unwrap()).unwrap();let info=hex::decode(&out.group_info.unwrap()).unwrap();
  let members=vec![(a.to_vec(),creator.signature_public_key().unwrap()),(b.to_vec(),recipient.signature_public_key().unwrap())];let before=recipient.dump_rows().puts;
  for change in 0..5{
   let mut expected_gid=gid;let mut expected_roster=roster.clone();let mut expected_members=members.clone();let mut expected_creator=a.to_vec();let mut expected_refs=vec![reference.clone()];
   match change{0=>expected_gid[0]^=1,1=>expected_roster[2]^=1,2=>expected_members[1].1[0]^=1,3=>expected_creator=b.to_vec(),4=>expected_refs[0][0]^=1,_=>unreachable!()}
   assert!(recipient.join_welcome_bound(&welcome,&info,&expected_gid,&expected_roster,&expected_creator,&expected_members,&expected_refs,&reference).is_err());assert_eq!(recipient.dump_rows().puts,before);
  }
  assert!(recipient.join_welcome_bound(&welcome,&old_info,&gid,&roster,a,&members,&[reference.clone()],&reference).is_err());assert_eq!(recipient.dump_rows().puts,before);
  let mut forged=info.clone();*forged.last_mut().unwrap()^=1;
  assert!(recipient.join_welcome_bound(&welcome,&forged,&gid,&roster,a,&members,&[reference.clone()],&reference).is_err());assert_eq!(recipient.dump_rows().puts,before);
  assert_eq!(recipient.join_welcome_bound(&welcome,&info,&gid,&roster,a,&members,&[reference.clone()],&reference).unwrap().0,gid);
  assert_eq!(recipient.epoch(&gid).unwrap(),1);
 }
}
