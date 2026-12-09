//! Request dispatch and the prepare / persist / confirm protocol. Every
//! failure maps to one generic [`Code`].

use crate::codec::{self, fixed_hex, operation_id, scope_id, to_b64, to_hex, TOKEN_BYTES};
use crate::command::{self, Command, OpResult};
use crate::partition::{self, Change, NextRows, Overlay, Plan};
use crate::registry::{self, RecordSession, Session, Staged};
use crate::request::{AbortReq, ConfirmReq, Envelope, OpenReq, PrepareReq, SessionReq, VersionReq};
use crate::response;
use crate::snapshot::{self, JournalEntry, State, MAX_JOURNAL_BYTES, MAX_JOURNAL_ENTRIES, MAX_JOURNAL_TOTAL_ENTRIES, MAX_ROWS};
use std::collections::BTreeSet;
use kachd_secure_core_spike::{Diff, Engine, WirePolicy};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const ABI_VERSION: u32 = 1;
/// Additive capability: `create_enrollment_draft` / `confirm_enrollment` are
/// supported. Clients refuse a binary without it before writing any key.
pub const ENROLLMENT_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Code {
    InvalidInput,
    NotOpen,
    Busy,
    Capacity,
    SnapshotRejected,
    OperationConflict,
    JournalFull,
    StaleTransaction,
    StateTooLarge,
    CommandFailed,
    Internal,
}

impl Code {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Code::InvalidInput => "invalid_input",
            Code::NotOpen => "not_open",
            Code::Busy => "busy",
            Code::Capacity => "capacity",
            Code::SnapshotRejected => "snapshot_rejected",
            Code::OperationConflict => "operation_conflict",
            Code::JournalFull => "journal_full",
            Code::StaleTransaction => "stale_transaction",
            Code::StateTooLarge => "state_too_large",
            Code::CommandFailed => "command_failed",
            Code::Internal => "internal_error",
        }
    }
}

// ------------------------------------------------------------------ JSON out

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VersionData {
    independent_realm_version: u32,
    recovery_continuity_version: u32,
    recovery_admission_version: u32,
    abi_version: u32,
    snapshot_version: u16,
    enrollment_version: u32,
    device_lists_version: u32,
    own_device_lists_version: u32,
    own_membership_version: u32,
    authority_history_version: u32,
    own_history_membership_version: u32,
    history_archive_version: u32,
    revocation_intent_inspection_version: u32,
    own_auth_policy_version: u32,
    ordered_admission_version: u32,
    revocation_intent_creation_version: u32,
    ordered_proposal_version: u32,
    journal_control_capacity_version: u32,
    device_management_version: u32,
    /// Stage 5: membership commits in existing DMs (`prepare_dm_members`,
    /// `join_dm_members`, `dm_members`; commits in `receive_dm_text`).
    dm_members_version: u32,
    /// Stage 6: edit, delete and reaction messages in DM texts, purged and
    /// deleted log entries, and the 5b creation catch-up join.
    dm_message_actions_version: u32,
    /// Stage 7: files in DM texts (`att`). Hosts encrypt the files themselves
    /// (the app with `attachment_seal`/`attachment_open`, not in wasm32).
    dm_attachments_version: u32,
    /// Group DMs: `prepare_group_dm` (a roster of 3 to 10 users, the creator
    /// the owner), owner roster changes in `prepare_dm_members` (`roster`),
    /// and the roster checks in every join and receive.
    group_dm_version: u32,
    recipient_key_packages_version: u32,
    dm_group_preparation_version:u32,
    dm_group_admission_version:u32,
    dm_group_closure_version:u32,
    dm_candidate_proof_version:u32,
    dm_inbound_join_version:u32,
    dm_text_preparation_version:u32,
    dm_text_reception_version:u32,
    outbound_key_packages_version:u32,
    record_storage_version: u32,
    /// 1: `platform: "web"` joins by recovery admission; first enrollment
    /// refuses `web`, and the wasm32 engine refuses first enrollment.
    web_device_version: u32,
    /// 1: each operation loads only the groups it touches; the total state
    /// cap is `maxStateBytes` and one request may be `maxRequestBytes`.
    group_loading_version: u32,
    max_state_bytes: usize,
    max_request_bytes: usize,
}

#[derive(Serialize)]
struct OpenData<'a> {
    #[serde(rename = "realmId", skip_serializing_if = "Option::is_none")]
    realm_id: Option<String>,
    handle: &'a str,
    version: u16,
    revision: u64,
    /// Records the root does not reference; the host deletes them.
    stale: Vec<String>,
    /// Opened from v1 (or empty): the next transaction writes every record.
    #[serde(rename = "migrationPending")]
    migration_pending: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PreparedData<'a> {
    transaction_id: &'a str,
    snapshot: &'a str,
    snapshot_sha256: &'a str,
    revision: u64,
    records: Vec<RecordOut>,
    obsolete: Vec<String>,
}

#[derive(Serialize)]
struct RecordOut {
    name: String,
    record: String,
}

#[derive(Serialize)]
struct ReplayedData {
    replayed: bool,
    revision: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmedData<'a> {
    revision: u64,
    operation_id: &'a str,
    result: &'a RawValue,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PendingItem<'a> {
    operation_id: &'a str,
    result: &'a RawValue,
}

#[derive(Serialize)]
struct PendingData<'a> {
    revision: u64,
    results: Vec<PendingItem<'a>>,
}

#[derive(Serialize)]
struct AbortedData {
    aborted: bool,
}

#[derive(Serialize)]
struct ClosedData {
    closed: bool,
}

// ------------------------------------------------------------------ dispatch

pub(crate) fn handle(input: &[u8]) -> Box<[u8]> {
    match dispatch(input) {
        Ok(out) => out,
        Err(code) => response::error(code),
    }
}

fn parse<'a, T: Deserialize<'a>>(input: &'a [u8]) -> Result<T, Code> {
    serde_json::from_slice(input).map_err(|_| Code::InvalidInput)
}

fn dispatch(input: &[u8]) -> Result<Box<[u8]>, Code> {
    let envelope: Envelope<'_> = parse(input)?;
    match &*envelope.op {
        "version" => {
            let _: VersionReq = parse(input)?;
            Ok(response::ok(VersionData {
                abi_version: ABI_VERSION,
                snapshot_version: snapshot::SNAPSHOT_VERSION,
                independent_realm_version: 1,
                recovery_continuity_version: 1,
                recovery_admission_version: 1,
                enrollment_version: ENROLLMENT_VERSION,
                device_lists_version: crate::device_lists::VERSION,
                own_device_lists_version: 1,
                own_membership_version: 1,
                authority_history_version: crate::authority_history::VERSION,
                own_history_membership_version: 1,
                history_archive_version: 1,
                revocation_intent_inspection_version: 1,
                own_auth_policy_version: 1,
                ordered_admission_version: 1,
                revocation_intent_creation_version: 1,
                ordered_proposal_version: 3,
                journal_control_capacity_version: 1,
                // 2: each device also carries its verified `platform`.
                device_management_version: 2,
                dm_members_version: 1,
                dm_message_actions_version: 1,
                dm_attachments_version: 1,
                group_dm_version: 1,
                recipient_key_packages_version: 1,
                dm_group_preparation_version:1,
                dm_group_admission_version:1,
                dm_group_closure_version:1,
                dm_candidate_proof_version:1,
                dm_inbound_join_version:1,
                dm_text_preparation_version:1,
                dm_text_reception_version:2,
                outbound_key_packages_version:1,
                record_storage_version: crate::records::RECORD_STORAGE_VERSION,
                web_device_version: 1,
                group_loading_version: 1,
                max_state_bytes: crate::records::MAX_TOTAL_BYTES,
                max_request_bytes: crate::MAX_REQUEST_BYTES,
            }))
        }
        #[cfg(any(debug_assertions, feature = "load-stats"))]
        "load_stats" => load_stats(),
        "open" => open(parse(input)?),
        "prepare" => prepare(parse(input)?),
        "confirm" => confirm(parse(input)?),
        "abort" => abort(parse(input)?),
        "pending" => pending(parse(input)?),
        "close" => close(parse(input)?),
        #[cfg(not(target_arch = "wasm32"))]
        "attachment_seal" => crate::dm_attachment::seal(parse(input)?).map(response::ok),
        #[cfg(not(target_arch = "wasm32"))]
        "attachment_open" => crate::dm_attachment::open(parse(input)?).map(response::ok),
        _ => Err(Code::InvalidInput),
    }
}

fn token(s: &str) -> Result<[u8; TOKEN_BYTES], Code> {
    fixed_hex::<TOKEN_BYTES>(s)
}

fn raw(bytes: &[u8]) -> Result<&RawValue, Code> {
    serde_json::from_slice(bytes).map_err(|_| Code::Internal)
}

// ------------------------------------------------------------------ engine

/// Rebuilds a spike engine from committed rows (never the live state).
fn rebuild(rows: &std::collections::BTreeMap<Vec<u8>, Vec<u8>>) -> Result<Engine, Code> {
    // One copy of each row, straight into the engine's storage.
    let mut e = Engine::from_row_refs(rows.iter(), WirePolicy::PureCiphertext).map_err(|_| Code::SnapshotRejected)?;
    // Design §5.1: reject every PublicMessage that is not an external commit.
    e.reject_member_public = true;
    Ok(e)
}

/// Best-effort: zeroize the engine's in-memory rows before it drops.
fn wipe_engine(e: &Engine) {
    if let Ok(mut values) = e.storage().values.write() {
        for v in values.values_mut() {
            v.zeroize();
        }
    }
}


fn wipe_diff(mut diff: Diff) {
    for (_, v) in diff.puts.iter_mut() {
        v.zeroize();
    }
}

/// Runs `cmd` on an engine holding only `rows`. `scope` names the loaded
/// groups (`None`: every row is loaded).
fn run(s: &Session, cmd: &Command, rows: Vec<(&Vec<u8>, &Vec<u8>)>, scope: Option<&BTreeSet<Vec<u8>>>) -> Result<command::Outcome, Code> {
    let mut e = Engine::from_row_refs(rows.into_iter(), WirePolicy::PureCiphertext).map_err(|_| Code::SnapshotRejected)?;
    e.reject_member_public = true;
    let out = partition::scoped(scope, || command::execute(&mut e, cmd, s.committed.identity, &s.account_id, &s.device_id));
    wipe_engine(&e);
    out
}

fn run_full(s: &Session, cmd: &Command, fallback: bool) -> Result<command::Outcome, Code> {
    let plan = Plan::full();
    let rows = partition::rows_for(&plan, &s.index, &s.committed.rows)?;
    partition::record(&rows, &plan, fallback);
    run(s, cmd, rows, None)
}

/// Executes `cmd` against the committed state, loading only what its plan
/// names. A partial run that fails, or writes outside what it loaded, is
/// discarded and repeated on every row, so its result is the full result.
fn execute(s: &Session, cmd: &Command) -> Result<command::Outcome, Code> {
    let plan = partition::plan(cmd, &s.index, &s.committed.rows);
    if plan.full {
        return run_full(s, cmd, false);
    }
    let rows = partition::rows_for(&plan, &s.index, &s.committed.rows)?;
    partition::record(&rows, &plan, false);
    match run(s, cmd, rows, Some(&plan.groups)) {
        Ok(o) if partition::confined(&o.diff, &plan, &s.index) => {
            shadow(s, cmd, &o);
            return Ok(o);
        }
        Ok(mut o) => {
            command::wipe(&mut o.result);
            wipe_diff(std::mem::take(&mut o.diff));
        }
        Err(_) => {}
    }
    run_full(s, cmd, true)
}

/// Debug builds with `KACHD_SECURE_SHADOW_LOAD=1` (tests only): every
/// partial run is repeated on every row and must match it.
#[cfg(all(debug_assertions, not(target_arch = "wasm32")))]
fn shadow(s: &Session, cmd: &Command, partial: &command::Outcome) {
    if std::env::var_os("KACHD_SECURE_SHADOW_LOAD").is_none_or(|v| v != "1") {
        return;
    }
    let rows: Vec<_> = s.committed.rows.iter().collect();
    let mut full = match run(s, cmd, rows, None) {
        Ok(f) => f,
        Err(code) => panic!("shadow load: partial run succeeded, full run failed with {}", code.as_str()),
    };
    let (a, b) = (fingerprint(partial), fingerprint(&full));
    command::wipe(&mut full.result);
    wipe_diff(std::mem::take(&mut full.diff));
    assert!(a == b, "shadow load mismatch:\n partial {a:?}\n full    {b:?}");
    if let Ok(mut st) = partition::STATS.lock() {
        st.shadow += 1;
    }
}

#[cfg(not(all(debug_assertions, not(target_arch = "wasm32"))))]
fn shadow(_: &Session, _: &Command, _: &command::Outcome) {}

/// What must match between a partial and a full run: the identity flag,
/// the result's shape (strings by length: ciphertexts and fresh ids are
/// random) and how many rows of each part the diff puts and deletes.
#[cfg(all(debug_assertions, not(target_arch = "wasm32")))]
fn fingerprint(o: &command::Outcome) -> (bool, String, std::collections::BTreeMap<String, (usize, usize)>) {
    // Exact where a value is a decision, not randomness: result kinds,
    // statuses, reasons, epochs and sequences. Other strings and numbers
    // (ciphertexts, fresh ids, phrases, challenge indices) by kind only.
    fn shape(key: &str, v: &serde_json::Value) -> serde_json::Value {
        use serde_json::Value as V;
        const EXACT: [&str; 7] = ["kind", "status", "reason", "epoch", "sequence", "through", "replayed"];
        match v {
            V::String(_) | V::Number(_) if EXACT.contains(&key) => v.clone(),
            V::String(_) => V::from("s"),
            V::Number(_) => V::from("n"),
            V::Array(a) => V::Array(a.iter().map(|x| shape(key, x)).collect()),
            V::Object(m) => V::Object(m.iter().map(|(k, v)| (k.clone(), shape(k, v))).collect()),
            other => other.clone(),
        }
    }
    let result = command::encode_result(&o.result).ok().and_then(|r| serde_json::from_slice::<serde_json::Value>(&r).ok());
    let mut parts = std::collections::BTreeMap::<String, (usize, usize)>::new();
    let name = |k: &[u8]| match partition::part(k) {
        partition::Part::Device => "device".to_owned(),
        partition::Part::Messages => "messages".to_owned(),
        partition::Part::Group(g) => to_hex(&g),
    };
    for (k, _) in &o.diff.puts {
        parts.entry(name(k)).or_default().0 += 1;
    }
    for k in &o.diff.deletes {
        parts.entry(name(k)).or_default().1 += 1;
    }
    (o.identity, result.map(|r| shape("", &r).to_string()).unwrap_or_default(), parts)
}

#[cfg(any(debug_assertions, feature = "load-stats"))]
fn load_stats() -> Result<Box<[u8]>, Code> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Out {
        partial: u64,
        full: u64,
        fallback: u64,
        shadow: u64,
        last_full: bool,
        last_groups: usize,
        last_rows: usize,
        last_bytes: usize,
    }
    let s = *partition::STATS.lock().map_err(|_| Code::Internal)?;
    Ok(response::ok(Out {
        partial: s.partial,
        full: s.full,
        fallback: s.fallback,
        shadow: s.shadow,
        last_full: s.last_full,
        last_groups: s.last_groups,
        last_rows: s.last_rows,
        last_bytes: s.last_bytes,
    }))
}

// ------------------------------------------------------------------ ops

fn open(req: OpenReq<'_>) -> Result<Box<[u8]>, Code> {
    let account = scope_id(req.account_id)?;
    let device = scope_id(req.device_id)?;
    let mut key = Zeroizing::new([0u8; 32]);
    codec::b64_key(req.storage_key, &mut key)?;
    let realm_id = req.realm_id.map(crate::realm::parse).transpose()?;
    if let Some(id) = &realm_id {
        // Separate effective sealing keys even if a host accidentally supplies
        // the same wrapping key to two independently confirmed realms.
        let mut derived = Zeroizing::new([0u8;32]);
        hkdf::Hkdf::<Sha256>::new(Some(id),&key[..])
            .expand(b"kachd/native/realm-storage/v1",&mut derived[..]).map_err(|_|Code::Internal)?;
        key=derived;
    }
    // Record storage (format v2) is the only host mode. A v1 snapshot is
    // still read, once, so old state opens and migrates on the next write.
    if req.snapshot.is_none() && !req.records.is_empty() {
        // Records without a root: never open "fresh" over leftover state.
        return Err(Code::SnapshotRejected);
    }
    let keys = crate::records::Keys::derive(&key)?;
    let mut sealed_records = Vec::with_capacity(req.records.len());
    let mut total = 0usize;
    for r in &req.records {
        let b = codec::b64(r, snapshot::MAX_SNAPSHOT_BYTES)?;
        total += b.len();
        if total > crate::records::MAX_TOTAL_BYTES {
            return Err(Code::InvalidInput);
        }
        sealed_records.push(b);
    }
    let root = req.snapshot.map(|s| codec::b64(s, snapshot::MAX_SNAPSHOT_BYTES)).transpose()?;
    let (mut state, stale, records) = match root {
        Some(root) if crate::records::is_root(&root) => {
            let o = crate::records::open(&root, &sealed_records, &keys, account, device, realm_id.as_ref())?;
            (o.state, o.stale, RecordSession { keys, manifest: o.manifest, migrate: false })
        }
        root => {
            // A v1 snapshot (or none) is read once; any record the host
            // already holds is from an unfinished migration.
            let st = match root {
                Some(root) => snapshot::open_v1(&root, &key, account, device, realm_id.as_ref())?,
                None => State::default(),
            };
            let mut names = Vec::with_capacity(sealed_records.len());
            for r in &sealed_records {
                names.push(crate::records::stale_name(r)?);
            }
            (st, names, RecordSession { keys, manifest: Default::default(), migrate: true })
        }
    };
    match (realm_id.as_ref(), state.rows.get(crate::realm::ROW)) {
        (Some(id), None) if req.snapshot.is_none() => { state.rows.insert(crate::realm::ROW.to_vec(), id.to_vec()); }
        (Some(id), Some(stored)) if stored.as_slice() == id.as_slice() => {}
        (None, None) => {}
        _ => return Err(Code::SnapshotRejected),
    }
    // The rows must load into the engine now, not at the first prepare.
    let e = rebuild(&state.rows)?;
    let validated=(|| {
        crate::recovery::validate_state(&e,account)?;
        crate::recovery_admission::validate_state(&e,account,device)?;
        crate::dm_inbound::validate_state(&e,account,device)?;
        crate::dm_members::validate_state(&e,account,device)?;
        crate::dm_text::validate_state(&e,account,device)?;
        crate::dm_receive::validate_state(&e,account,device)
    })();
    wipe_engine(&e);
    drop(e);
    validated?;
    let migration_pending = records.migrate;
    let index = partition::Index::build(&state.rows);
    let (handle, revision) = registry::insert(account, device, state, realm_id, records, index)?;
    // Only the derived record keys stay in the session.
    drop(key);
    Ok(response::ok(OpenData {
        realm_id: realm_id.as_ref().map(|v| to_hex(v)),
        handle: &to_hex(&handle),
        version: crate::records::RECORD_FORMAT,
        revision,
        stale,
        migration_pending,
    }))
}

fn session<R>(
    account: &str,
    device: &str,
    handle: &str,
    f: impl FnOnce(&mut Session) -> Result<R, Code>,
) -> Result<R, Code> {
    let account = scope_id(account)?;
    let device = scope_id(device)?;
    let handle = token(handle)?;
    registry::with_session(account, device, &handle, f)
}

enum Prepared {
    Staged {
        transaction: [u8; TOKEN_BYTES],
        sealed: Vec<u8>,
        sha256: [u8; 32],
        revision: u64,
        records: Vec<(String, Vec<u8>)>,
        obsolete: Vec<String>,
    },
    Replayed {
        revision: u64,
    },
}

fn prepare(req: PrepareReq<'_>) -> Result<Box<[u8]>, Code> {
    let op_id = operation_id(req.operation_id)?;
    let cmd = Command::parse(&req.command)?;
    if let Command::PrepareRecoveredDevice(input)=&cmd { if input.challenge.operation_id!=op_id {return Err(Code::InvalidInput)} }
    if cmd.needs_uuid_scope() {
        crate::enrollment::uuid(req.account_id)?;
        crate::enrollment::uuid(req.device_id)?;
    }
    let digest = cmd.digest();
    let out = session(req.account_id, req.device_id, req.handle, |s| {
        stage(s, op_id, &cmd, digest)
    })?;
    match out {
        Prepared::Replayed { revision } => Ok(response::ok(ReplayedData {
            replayed: true,
            revision,
        })),
        Prepared::Staged {
            transaction,
            sealed,
            sha256,
            revision,
            records,
            obsolete,
        } => {
            let records = records.into_iter().map(|(name, r)| RecordOut { name, record: to_b64(&r) }).collect();
            Ok(response::ok(PreparedData {
                transaction_id: &to_hex(&transaction),
                snapshot: &to_b64(&sealed),
                snapshot_sha256: &to_hex(&sha256),
                revision,
                records,
                obsolete,
            }))
        }
    }
}

/// Builds the next state from a copy of the committed one and stages it.
/// The committed state is never touched here.
fn stage(s: &mut Session, op_id: &str, cmd: &Command, digest: [u8; 32]) -> Result<Prepared, Code> {
    if s.staged.is_some() {
        return Err(Code::Busy);
    }
    if let Some(e) = s.committed.find(op_id) {
        return if bool::from(e.digest.ct_eq(&digest)) {
            // Old receipts cannot authorize authentication after a later
            // committed retirement/conflict, including after reopen.
            if command::requires_current_auth_result(&e.result) && !local_auth_allowed(s)? {
                return Err(Code::CommandFailed);
            }
            Ok(Prepared::Replayed {
                revision: s.committed.revision,
            })
        } else {
            Err(Code::OperationConflict)
        };
    }
    let full = s.committed.journal.len() >= MAX_JOURNAL_TOTAL_ENTRIES
        || (s.committed.journal.len() >= MAX_JOURNAL_ENTRIES && !cmd.uses_control_slot())
        || s.committed.journal_bytes() >= MAX_JOURNAL_BYTES;
    if full && !cmd.is_ack() {
        return Err(Code::JournalFull);
    }
    // Only the revision, fences and journal are copied; the rows a command
    // changes are staged as a change over the committed rows.
    let mut next = s.committed.duplicate_meta();
    next.revision = next.revision.checked_add(1).ok_or(Code::Internal)?;
    let mut change = Change::default();

    let result = if let Command::AcknowledgeResult { target } = cmd {
        let before = next.journal.len();
        next.journal.retain(|e| &e.operation_id != target);
        command::encode_result(&OpResult::Acknowledged {
            target_operation_id: target.clone(),
            removed: next.journal.len() != before,
        })?
    } else {
        let mut outcome = execute(s, cmd)?;
        let encoded = command::encode_result(&outcome.result);
        command::wipe(&mut outcome.result);
        let encoded = encoded?;
        change = Change::from_diff(std::mem::take(&mut outcome.diff), &s.committed.rows);
        next.raise_fences(&Overlay { base: &s.committed.rows, change: &change });
        next.identity = outcome.identity;
        if matches!(cmd, Command::ConfirmEnrollment { .. }) {
            // The phrase must not survive confirmation anywhere in state.
            next.journal.retain(|e| !e.result.starts_with(command::DRAFT_RESULT_PREFIX));
        }
        next.journal.push(JournalEntry {
            operation_id: op_id.to_owned(),
            digest,
            result: encoded.clone(),
        });
        if cmd.uses_control_slot() && !command::is_control_result(&encoded) {
            return Err(Code::Internal);
        }
        if !next.journal_fits() {
            return Err(Code::JournalFull);
        }
        encoded
    };
    let out = {
        let view = Overlay { base: &s.committed.rows, change: &change };
        if view.len() > MAX_ROWS {
            return Err(Code::StateTooLarge);
        }
        let rs = &s.records;
        let touched = if rs.migrate { view.all_shards() } else { view.touched() };
        let tag = next.encode_tag_in(&view)?;
        let rows = NextRows { overlay: view, index: &s.index };
        crate::records::seal_with(&next, tag, &rs.manifest, &touched, &rows, &rs.keys, &s.account_id, &s.device_id, s.realm_id.as_ref())?
    };
    let (sealed, manifest, records, obsolete) = (out.root, out.manifest, out.puts, out.obsolete);
    let sha256: [u8; 32] = Sha256::digest(&sealed).into();
    let transaction = codec::random()?;
    let revision = next.revision;
    s.staged = Some(Staged {
        transaction,
        sha256,
        operation_id: op_id.to_owned(),
        meta: next,
        change,
        result,
        manifest,
    });
    Ok(Prepared::Staged {
        transaction,
        sealed,
        sha256,
        revision,
        records,
        obsolete,
    })
}

fn confirm(req: ConfirmReq<'_>) -> Result<Box<[u8]>, Code> {
    let tx = token(req.transaction_id)?;
    let sha = fixed_hex::<32>(req.snapshot_sha256)?;
    session(req.account_id, req.device_id, req.handle, |s| {
        let matches = s
            .staged
            .as_ref()
            .is_some_and(|st| bool::from(st.transaction.ct_eq(&tx) & st.sha256.ct_eq(&sha)));
        if !matches {
            // A stale or forged confirm leaves any staged work in place.
            return Err(Code::StaleTransaction);
        }
        let mut staged = s.staged.take().ok_or(Code::Internal)?;
        let mut next = std::mem::take(&mut staged.meta);
        next.rows = std::mem::take(&mut s.committed.rows);
        let keys: Vec<Vec<u8>> = staged.change.keys().cloned().collect();
        staged.change.apply(&mut next.rows);
        s.index.update(&next.rows, keys.iter());
        s.committed = next;
        s.records.manifest = std::mem::take(&mut staged.manifest);
        s.records.migrate = false;
        Ok(response::ok(ConfirmedData {
            revision: s.committed.revision,
            operation_id: &staged.operation_id,
            result: raw(&staged.result)?,
        }))
    })
}

fn abort(req: AbortReq<'_>) -> Result<Box<[u8]>, Code> {
    let tx = token(req.transaction_id)?;
    session(req.account_id, req.device_id, req.handle, |s| {
        match &s.staged {
            Some(st) if bool::from(st.transaction.ct_eq(&tx)) => {
                s.staged = None;
                Ok(response::ok(AbortedData { aborted: true }))
            }
            _ => Err(Code::StaleTransaction),
        }
    })
}

/// Device rows only (own list and authority history); on any failure the
/// check is repeated on every row.
fn local_auth_allowed(s: &Session) -> Result<bool, Code> {
    let check = |rows: Vec<(&Vec<u8>, &Vec<u8>)>, scope: Option<&BTreeSet<Vec<u8>>>| -> Result<bool, Code> {
        let mut e = Engine::from_row_refs(rows.into_iter(), WirePolicy::PureCiphertext).map_err(|_| Code::SnapshotRejected)?;
        e.reject_member_public = true;
        let allowed = partition::scoped(scope, || crate::device_lists::local_auth_allowed(&e, &s.account_id, &s.device_id));
        wipe_engine(&e);
        allowed
    };
    let device = Plan { full: false, messages: false, groups: BTreeSet::new() };
    if let Ok(allowed) = check(partition::rows_for(&device, &s.index, &s.committed.rows)?, Some(&device.groups)) {
        return Ok(allowed);
    }
    check(s.committed.rows.iter().collect(), None)
}

fn pending(req: SessionReq<'_>) -> Result<Box<[u8]>, Code> {
    session(req.account_id, req.device_id, req.handle, |s| {
        let has_proof = s.committed.journal.iter()
            .any(|e| command::requires_current_auth_result(&e.result));
        let release_proofs = !has_proof || local_auth_allowed(s)?;
        let results = s
            .committed
            .journal
            .iter()
            .filter(|e| release_proofs || !command::requires_current_auth_result(&e.result))
            .map(|e| {
                Ok(PendingItem {
                    operation_id: &e.operation_id,
                    result: raw(&e.result)?,
                })
            })
            .collect::<Result<Vec<_>, Code>>()?;
        Ok(response::ok(PendingData {
            revision: s.committed.revision,
            results,
        }))
    })
}

fn close(req: SessionReq<'_>) -> Result<Box<[u8]>, Code> {
    let account = scope_id(req.account_id)?;
    let device = scope_id(req.device_id)?;
    registry::remove(account, device, &token(req.handle)?)?;
    Ok(response::ok(ClosedData { closed: true }))
}
