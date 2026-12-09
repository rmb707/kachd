//! `kachd_roster_v1` (design §6.1): a GroupContext extension in the RFC 9420
//! private-use range, TLS-encoded in Rust only.

use openmls::prelude::{Extension, ExtensionType, Extensions, GroupContext, UnknownExtension};
use serde::{Deserialize, Serialize};
use tls_codec::{Deserialize as _, Serialize as _, TlsDeserialize, TlsSerialize, TlsSize, VLBytes};

use crate::{hex, CoreError};

pub const ROSTER_EXT_TYPE: u16 = 0xF0A1;

#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct KachdRosterV1 {
    pub version: u8,
    /// 1 = dm, 2 = group_dm
    pub kind: u8,
    pub conversation_id: [u8; 16],
    /// zeros for a dm
    pub owner_user_id: [u8; 16],
    /// sorted, concatenated 16-byte user ids
    pub members: VLBytes,
    pub meta_commitment: [u8; 32],
    pub roster_version: u32,
}

impl KachdRosterV1 {
    pub fn encode(&self) -> Result<Vec<u8>, CoreError> {
        self.tls_serialize_detached()
            .map_err(|_| CoreError::code("E_ROSTER_ENCODE"))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let r =
            Self::tls_deserialize_exact(bytes).map_err(|_| CoreError::code("E_ROSTER_DECODE"))?;
        if r.version != 1 || r.members.as_slice().len() % 16 != 0 {
            return Err(CoreError::code("E_ROSTER_INVALID"));
        }
        Ok(r)
    }

    pub fn member_ids(&self) -> Vec<[u8; 16]> {
        self.members
            .as_slice()
            .chunks_exact(16)
            .map(|c| c.try_into().expect("16"))
            .collect()
    }

    /// The GroupContext extension carrying this roster.
    pub fn extension(&self) -> Result<Extension, CoreError> {
        Ok(Extension::Unknown(
            ROSTER_EXT_TYPE,
            UnknownExtension(self.encode()?),
        ))
    }

    /// Read the roster out of a GroupContext extension list.
    pub fn from_extensions(ext: &Extensions<GroupContext>) -> Result<Option<Self>, CoreError> {
        match ext.unknown(ROSTER_EXT_TYPE) {
            Some(UnknownExtension(bytes)) => Ok(Some(Self::decode(bytes)?)),
            None => Ok(None),
        }
    }
}

pub fn roster_ext_type() -> ExtensionType {
    ExtensionType::Unknown(ROSTER_EXT_TYPE)
}

/// JSON view used by the JS harness (ids are hex).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RosterJson {
    pub kind: u8,
    pub conversation_id: String,
    pub owner: String,
    pub members: Vec<String>,
    pub meta_commitment: String,
    pub version: u32,
}

fn fixed<const N: usize>(s: &str) -> Result<[u8; N], CoreError> {
    hex::decode(s)?
        .try_into()
        .map_err(|_| CoreError::code("E_ROSTER_ID_LEN"))
}

impl TryFrom<&RosterJson> for KachdRosterV1 {
    type Error = CoreError;
    fn try_from(j: &RosterJson) -> Result<Self, CoreError> {
        let mut ids = j
            .members
            .iter()
            .map(|m| fixed::<16>(m))
            .collect::<Result<Vec<_>, _>>()?;
        ids.sort();
        ids.dedup();
        Ok(KachdRosterV1 {
            version: 1,
            kind: j.kind,
            conversation_id: fixed(&j.conversation_id)?,
            owner_user_id: fixed(&j.owner)?,
            members: ids.concat().into(),
            meta_commitment: fixed(&j.meta_commitment)?,
            roster_version: j.version,
        })
    }
}

impl From<&KachdRosterV1> for RosterJson {
    fn from(r: &KachdRosterV1) -> Self {
        RosterJson {
            kind: r.kind,
            conversation_id: hex::encode(&r.conversation_id),
            owner: hex::encode(&r.owner_user_id),
            members: r.member_ids().iter().map(|m| hex::encode(m)).collect(),
            meta_commitment: hex::encode(&r.meta_commitment),
            version: r.roster_version,
        }
    }
}
