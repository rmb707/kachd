//! wasm-bindgen surface (design §5.2). Byte/JSON oriented; every mutating
//! call folds its storage diff into `pending`, which the host drains with
//! `take_diff()` and writes in ONE IndexedDB transaction before any network
//! effect.

use wasm_bindgen::prelude::*;

use crate::roster::{KachdRosterV1, RosterJson};
use crate::store::Diff;
use crate::{hex, CoreError, Engine, WirePolicy};

fn js(e: CoreError) -> JsError {
    JsError::new(&e.to_string())
}

fn json<T: serde::Serialize>(v: &T) -> Result<String, JsError> {
    serde_json::to_string(v).map_err(|_| JsError::new("E_JSON"))
}

#[wasm_bindgen]
pub struct Core {
    engine: Engine,
    pending: Diff,
}

#[wasm_bindgen]
impl Core {
    /// `pure_ciphertext = false` is the design default (MIXED_CIPHERTEXT + wrapper).
    #[wasm_bindgen(constructor)]
    pub fn new(pure_ciphertext: bool) -> Core {
        let w = if pure_ciphertext {
            WirePolicy::PureCiphertext
        } else {
            WirePolicy::MixedCiphertext
        };
        Core {
            engine: Engine::new(w),
            pending: Diff::default(),
        }
    }

    fn keep<T>(&mut self, r: Result<(T, Diff), CoreError>) -> Result<T, JsError> {
        let (v, d) = r.map_err(js)?;
        self.pending.merge(d);
        Ok(v)
    }

    /// Load rows read from IndexedDB (same encoding as `take_diff`).
    pub fn load_rows(&mut self, rows: &[u8]) -> Result<(), JsError> {
        let d = Diff::decode(rows).map_err(js)?;
        self.engine.load_rows(&d).map_err(js)
    }

    pub fn dump_rows(&self) -> Vec<u8> {
        self.engine.dump_rows().encode()
    }

    pub fn take_diff(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending).encode()
    }

    /// Throw away un-persisted changes (the host's IDB transaction failed):
    /// the host must reload from IndexedDB, as design §5.3 step 5 says.
    pub fn drop_diff(&mut self) {
        self.pending = Diff::default();
    }

    pub fn group_ids(&self) -> Result<String, JsError> {
        json(&self.engine.group_ids().map_err(js)?)
    }

    pub fn create_identity(&mut self, identity: &[u8]) -> Result<(), JsError> {
        let r = self.engine.create_identity(identity).map(|d| ((), d));
        self.keep(r)
    }

    /// JSON array of hex KeyPackages (MLSMessage framing).
    pub fn key_packages(&mut self, n: usize, last_resort: bool) -> Result<String, JsError> {
        let r = self.engine.key_packages(n, last_resort);
        let v = self.keep(r)?;
        json(&v)
    }

    pub fn create_group(&mut self, gid: &[u8], roster: &[u8]) -> Result<(), JsError> {
        let r = self.engine.create_group(gid, roster).map(|d| ((), d));
        self.keep(r)
    }

    /// `adds_json`: JSON array of hex KeyPackages; `removes_json`: JSON array of leaf indices.
    pub fn commit(
        &mut self,
        gid: &[u8],
        adds_json: &str,
        removes_json: &str,
        roster: Option<Vec<u8>>,
        aad: &[u8],
        force_path: bool,
    ) -> Result<String, JsError> {
        let adds: Vec<String> =
            serde_json::from_str(adds_json).map_err(|_| JsError::new("E_JSON"))?;
        let adds = adds
            .iter()
            .map(|h| hex::decode(h))
            .collect::<Result<Vec<_>, _>>()
            .map_err(js)?;
        let removes: Vec<u32> =
            serde_json::from_str(removes_json).map_err(|_| JsError::new("E_JSON"))?;
        let r = self
            .engine
            .commit(gid, &adds, &removes, roster.as_deref(), aad, force_path);
        let v = self.keep(r)?;
        json(&v)
    }

    pub fn merge_pending(&mut self, gid: &[u8]) -> Result<(), JsError> {
        let r = self.engine.merge_pending(gid).map(|d| ((), d));
        self.keep(r)
    }

    pub fn clear_pending(&mut self, gid: &[u8]) -> Result<(), JsError> {
        let r = self.engine.clear_pending(gid).map(|d| ((), d));
        self.keep(r)
    }

    pub fn has_pending_commit(&self, gid: &[u8]) -> Result<bool, JsError> {
        self.engine.has_pending_commit(gid).map_err(js)
    }

    pub fn join_welcome(&mut self, welcome: &[u8]) -> Result<Vec<u8>, JsError> {
        let r = self.engine.join_welcome(welcome);
        self.keep(r)
    }

    /// Returns JSON `{gid, commit: CommitOut}`.
    pub fn external_join(&mut self, group_info: &[u8], aad: &[u8]) -> Result<String, JsError> {
        let r = self.engine.external_join(group_info, aad);
        let (gid, out) = self.keep(r)?;
        json(&serde_json::json!({ "gid": hex::encode(&gid), "commit": out }))
    }

    pub fn delete_group(&mut self, gid: &[u8]) -> Result<(), JsError> {
        let r = self.engine.delete_group(gid).map(|d| ((), d));
        self.keep(r)
    }

    /// Hex MLSMessage (PrivateMessage).
    pub fn encrypt(&mut self, gid: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<String, JsError> {
        let r = self.engine.encrypt(gid, plaintext, aad);
        self.keep(r)
    }

    pub fn leave(&mut self, gid: &[u8], aad: &[u8]) -> Result<String, JsError> {
        let r = self.engine.leave(gid, aad);
        self.keep(r)
    }

    /// JSON `Processed`. The diff is kept even on error (see store::run_keep).
    pub fn process(&mut self, gid: &[u8], msg: &[u8]) -> Result<String, JsError> {
        let (r, d) = self.engine.process(gid, msg);
        self.pending.merge(d);
        json(&r.map_err(js)?)
    }

    pub fn epoch(&self, gid: &[u8]) -> Result<u64, JsError> {
        self.engine.epoch(gid).map_err(js)
    }

    pub fn export_secret(
        &self,
        gid: &[u8],
        label: &str,
        ctx: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, JsError> {
        self.engine.export_secret(gid, label, ctx, len).map_err(js)
    }

    pub fn group_info(&self, gid: &[u8]) -> Result<String, JsError> {
        self.engine.group_info(gid).map_err(js)
    }

    pub fn roster(&self, gid: &[u8]) -> Result<String, JsError> {
        json(&self.engine.roster(gid).map_err(js)?)
    }

    pub fn members(&self, gid: &[u8]) -> Result<String, JsError> {
        json(&self.engine.members(gid).map_err(js)?)
    }
}

/// Roster JSON -> TLS bytes (the harness builds rosters with this).
#[wasm_bindgen]
pub fn roster_encode(json: &str) -> Result<Vec<u8>, JsError> {
    let j: RosterJson = serde_json::from_str(json).map_err(|_| JsError::new("E_JSON"))?;
    KachdRosterV1::try_from(&j)
        .and_then(|r| r.encode())
        .map_err(js)
}
