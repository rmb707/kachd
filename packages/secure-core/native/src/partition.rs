//! Per-group engine loading (`docs/secure/SNAPSHOT-SPLIT.md`, "Per-group
//! loading"). The record format and sealing are unchanged.
//!
//! The session keeps the committed rows in memory, indexed by **part**:
//! - `Group(gid)`: every row of one MLS group, by `records::group_of` (the
//!   OpenMLS group labels and the native `dm-*` rows keyed by the group id);
//! - `Messages`: retained DM texts, received entries and receive cursors;
//! - `Device`: every other row (identity, key packages, device lists, ...).
//!
//! Each command gets a [`Plan`]: device rows, plus the groups it names, plus
//! the message rows if it is a DM text command. Commands that read across
//! groups (creating or closing a DM, joining one) load everything. The
//! engine is built from the plan's rows only, so an operation copies, runs
//! and diffs only those. A partial run that fails, or that writes into a
//! group or part it did not load, is discarded and run again on every row.

use crate::command::Command;
use crate::ops::Code;
use crate::records::{self, Shard, BUCKETS, SOLO_BYTES};
use crate::snapshot::RowView;
use kachd_secure_core_spike::Diff;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use zeroize::Zeroize;

pub(crate) type Rows = BTreeMap<Vec<u8>, Vec<u8>>;

const MESSAGE_PREFIXES: [&[u8]; 3] = [
    crate::dm_text::ROW_PREFIX,
    crate::dm_receive::ENTRY_PREFIX,
    crate::dm_receive::CURSOR_PREFIX,
];

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Part {
    Device,
    Messages,
    Group(Vec<u8>),
}

pub(crate) fn part(key: &[u8]) -> Part {
    if let Some(g) = records::group_of(key) {
        Part::Group(g)
    } else if MESSAGE_PREFIXES.iter().any(|p| key.starts_with(p)) {
        Part::Messages
    } else {
        Part::Device
    }
}

/// The group id of a DM metadata row that names a conversation.
fn dm_group(key: &[u8]) -> Option<&[u8]> {
    [crate::dm_group::CANDIDATE_PREFIX, crate::dm_inbound::RECORD_PREFIX, crate::dm_members::LATE_PREFIX]
        .iter()
        .find_map(|p| key.strip_prefix(*p))
        .filter(|g| g.len() == 16)
}

fn dm_conversation(key: &[u8], value: &[u8]) -> Option<String> {
    if key.starts_with(crate::dm_group::CANDIDATE_PREFIX) {
        crate::dm_group::conversation_of(value)
    } else if key.starts_with(crate::dm_members::LATE_PREFIX) {
        crate::dm_members::conversation_of(value)
    } else {
        crate::dm_inbound::conversation_of(value)
    }
}

// ------------------------------------------------------------------ index

/// Where every committed row lives, plus the DM conversation of each DM
/// group. Derived from the committed rows at open and kept in step at
/// confirm; never persisted.
#[cfg_attr(test, derive(PartialEq, Debug))]
pub(crate) struct Index {
    device: BTreeSet<Vec<u8>>,
    messages: BTreeSet<Vec<u8>>,
    groups: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>,
    /// Every non-group row by its record bucket (for sealing).
    buckets: Vec<BTreeSet<Vec<u8>>>,
    conversations: BTreeMap<String, BTreeSet<Vec<u8>>>,
    dm_groups: BTreeMap<Vec<u8>, BTreeSet<String>>,
    /// DM rows whose conversation could not be read. While any exists,
    /// every DM command loads everything (open would refuse such a row).
    unreadable: BTreeSet<Vec<u8>>,
}

impl Drop for Index {
    fn drop(&mut self) {
        let wipe = |set: &mut BTreeSet<Vec<u8>>| {
            for mut k in std::mem::take(set) {
                k.zeroize();
            }
        };
        wipe(&mut self.device);
        wipe(&mut self.messages);
        for (mut g, mut keys) in std::mem::take(&mut self.groups) {
            g.zeroize();
            wipe(&mut keys);
        }
        for b in &mut self.buckets {
            wipe(b);
        }
    }
}

impl Index {
    pub(crate) fn build(rows: &Rows) -> Index {
        let mut index = Index {
            device: BTreeSet::new(),
            messages: BTreeSet::new(),
            groups: BTreeMap::new(),
            buckets: (0..BUCKETS).map(|_| BTreeSet::new()).collect(),
            conversations: BTreeMap::new(),
            dm_groups: BTreeMap::new(),
            unreadable: BTreeSet::new(),
        };
        let mut dm = BTreeSet::new();
        for k in rows.keys() {
            index.insert(k);
            if let Some(g) = dm_group(k) {
                dm.insert(g.to_vec());
            }
        }
        for g in dm {
            index.refresh_dm(&g, rows);
        }
        index
    }

    fn insert(&mut self, k: &[u8]) {
        match part(k) {
            Part::Group(g) => {
                self.groups.entry(g).or_default().insert(k.to_vec());
                return;
            }
            Part::Messages => self.messages.insert(k.to_vec()),
            Part::Device => self.device.insert(k.to_vec()),
        };
        self.buckets[records::bucket(k) as usize].insert(k.to_vec());
    }

    fn remove(&mut self, k: &[u8]) {
        match part(k) {
            Part::Group(g) => {
                if let Some(set) = self.groups.get_mut(&g) {
                    set.remove(k);
                    if set.is_empty() {
                        self.groups.remove(&g);
                    }
                }
                return;
            }
            Part::Messages => self.messages.remove(k),
            Part::Device => self.device.remove(k),
        };
        self.buckets[records::bucket(k) as usize].remove(k);
    }

    /// Re-reads the conversation(s) named by group `g`'s DM rows.
    fn refresh_dm(&mut self, g: &[u8], rows: &Rows) {
        for c in self.dm_groups.remove(g).unwrap_or_default() {
            if let Some(set) = self.conversations.get_mut(&c) {
                set.remove(g);
                if set.is_empty() {
                    self.conversations.remove(&c);
                }
            }
        }
        let mut named = BTreeSet::new();
        for p in [crate::dm_group::CANDIDATE_PREFIX, crate::dm_inbound::RECORD_PREFIX, crate::dm_members::LATE_PREFIX] {
            let key = [p, g].concat();
            self.unreadable.remove(&key);
            if let Some(v) = rows.get(&key) {
                match dm_conversation(&key, v) {
                    Some(c) => {
                        named.insert(c);
                    }
                    None => {
                        self.unreadable.insert(key);
                    }
                }
            }
        }
        for c in &named {
            self.conversations.entry(c.clone()).or_default().insert(g.to_vec());
        }
        if !named.is_empty() {
            self.dm_groups.insert(g.to_vec(), named);
        }
    }

    /// Applies the keys of a confirmed change; `rows` is the new committed state.
    pub(crate) fn update<'a>(&mut self, rows: &Rows, keys: impl Iterator<Item = &'a Vec<u8>>) {
        let mut dm = BTreeSet::new();
        for k in keys {
            if rows.contains_key(k) {
                self.insert(k);
            } else {
                self.remove(k);
            }
            if let Some(g) = dm_group(k) {
                dm.insert(g.to_vec());
            }
        }
        for g in dm {
            self.refresh_dm(&g, rows);
        }
    }

    fn conversation(&self, c: &str) -> impl Iterator<Item = &Vec<u8>> {
        self.conversations.get(c).into_iter().flatten()
    }
}

// ------------------------------------------------------------------ plans

/// What one command loads into the engine.
pub(crate) struct Plan {
    pub full: bool,
    pub messages: bool,
    pub groups: BTreeSet<Vec<u8>>,
}

impl Plan {
    pub(crate) fn full() -> Plan {
        Plan { full: true, messages: true, groups: BTreeSet::new() }
    }
    fn device() -> Plan {
        Plan { full: false, messages: false, groups: BTreeSet::new() }
    }
    fn group(gid: &[u8]) -> Plan {
        let mut p = Plan::device();
        p.groups.insert(gid.to_vec());
        p
    }
}

fn uuid(s: &str) -> Option<Vec<u8>> {
    crate::enrollment::uuid(s).ok().map(|b| b.to_vec())
}

/// DM reads and text commands: every group of the named conversation(s),
/// the named group, and (for text commands) the message rows. Retained
/// texts named by id add their own conversation.
fn dm(index: &Index, rows: &Rows, conversation: &str, group: Option<&str>, texts: &[&str], messages: bool) -> Plan {
    if !index.unreadable.is_empty() {
        return Plan::full();
    }
    let mut plan = Plan::device();
    plan.messages = messages;
    let mut conversations = vec![conversation.to_owned()];
    for id in texts {
        if let Some(c) = crate::dm_text::row_key(id).and_then(|k| rows.get(&k)).and_then(|v| crate::dm_text::conversation_of(v)) {
            conversations.push(c);
        }
    }
    for c in &conversations {
        plan.groups.extend(index.conversation(c).cloned());
    }
    if let Some(g) = group.and_then(uuid) {
        plan.groups.insert(g);
    }
    plan
}

/// The audit in `docs/secure/SNAPSHOT-SPLIT.md` ("Per-command read sets")
/// is the reason for each arm.
pub(crate) fn plan(cmd: &Command, index: &Index, rows: &Rows) -> Plan {
    use Command as C;
    match cmd {
        // One named generic MLS group.
        C::CreateGroup { gid, .. }
        | C::Commit { gid, .. }
        | C::MergePending { gid }
        | C::ClearPending { gid }
        | C::Encrypt { gid, .. }
        | C::Process { gid, .. } => Plan::group(gid),
        // The group is known only after the Welcome is processed; a write
        // into a group that already has rows is refused by `confined`.
        C::JoinWelcome { .. } => Plan::device(),
        // DM text commands: one conversation and the message rows.
        C::PrepareDmText(input) => {
            let (c, g, id, reply) = input.scope();
            let texts: Vec<&str> = std::iter::once(id).chain(reply).collect();
            dm(index, rows, c, Some(g), &texts, true)
        }
        C::ReceiveDmText(input) => {
            let m = &input.message;
            dm(index, rows, &m.conversation_id, Some(&m.group_id), &[&m.message_id], true)
        }
        C::ReadDmTextCursor(g) => dm(index, rows, &g.conversation_id, Some(&g.group_id), &[], true),
        C::ReadDmReceivedText(r) => dm(index, rows, &r.conversation_id, Some(&r.group_id), &[], true),
        C::ReadDmText { message } => {
            let c = crate::dm_text::row_key(message).and_then(|k| rows.get(&k)).and_then(|v| crate::dm_text::conversation_of(v));
            match c {
                Some(c) => dm(index, rows, &c, None, &[], true),
                // No retained text by that id: the read touches no group.
                None => Plan { messages: true, ..Plan::device() },
            }
        }
        // DM reads of one conversation (no message rows).
        C::DmGroupCandidate { conversation }
        | C::DmGroupAdmission { conversation }
        | C::DmGroupClosure { conversation }
        | C::DmInboundGroup { conversation } => dm(index, rows, conversation, None, &[], false),
        // Cross-group: global pending/record limits, closure order, every
        // group's roster (`reject_existing_conversation`).
        C::PrepareDmGroup { .. }
        | C::PrepareGroupDm { .. }
        | C::JoinDmGroup(..)
        | C::AdmitDmGroup(..)
        | C::CloseDmGroup(..)
        | C::DmCandidateProof(..)
        // Stage 5: rare; a commit reads both policies and the group, and a
        // late join checks every conversation like `join_dm_group`.
        | C::PrepareDmMembers(..)
        | C::JoinDmMembers(..) => Plan::full(),
        C::DmMembers(g) => dm(index, rows, &g.conversation_id, Some(&g.group_id), &[], true),
        C::DmMembersJoined { conversation } => dm(index, rows, conversation, None, &[], false),
        // The journal only; no engine is built.
        C::AcknowledgeResult { .. } => Plan::device(),
        // Identity, enrollment, recovery, key packages, device lists,
        // authority history, ordered admission, revocation and recipient
        // keys: device rows only.
        C::RecoveredDevice
        | C::PrepareRecoveredDevice(..)
        | C::AdmitRecoveredDevice(..)
        | C::VerifyRecoveryContinuity(..)
        | C::CreateIdentity
        | C::OutboundKeyPackages { .. }
        | C::KeyPackages { .. }
        | C::CreateEnrollmentDraft { .. }
        | C::ConfirmEnrollment { .. }
        | C::SignDeviceChallenge { .. }
        | C::VerifyDeviceChain { .. }
        | C::PeerIdentity { .. }
        | C::OwnIdentity
        | C::VerifyOwnDeviceChain { .. }
        | C::VerifyDeviceHistory { .. }
        | C::AuthorityHistory { .. }
        | C::InspectRevocationIntent { .. }
        | C::VerifyOrderedAdmission { .. }
        | C::OrderedAuthority { .. }
        | C::CreateRevocationIntent { .. }
        | C::CreateOrderedProposal { .. }
        | C::OwnOrderedProposal
        | C::OwnDeviceManagement
        | C::InspectDmRecipients { .. } => Plan::device(),
    }
}

/// The committed rows a plan loads, in no particular order.
pub(crate) fn rows_for<'a>(plan: &Plan, index: &'a Index, rows: &'a Rows) -> Result<Vec<(&'a Vec<u8>, &'a Vec<u8>)>, Code> {
    if plan.full {
        return Ok(rows.iter().collect());
    }
    let mut out = Vec::new();
    let mut take = |keys: &'a BTreeSet<Vec<u8>>| -> Result<(), Code> {
        for k in keys {
            out.push(rows.get_key_value(k).ok_or(Code::Internal)?);
        }
        Ok(())
    };
    take(&index.device)?;
    if plan.messages {
        take(&index.messages)?;
    }
    for g in &plan.groups {
        if let Some(keys) = index.groups.get(g) {
            take(keys)?;
        }
    }
    Ok(out)
}

/// A partial run may write only into what it loaded, or into a group that
/// has no committed rows (a new group). Anything else means it acted on
/// state it could not see, so it must run again on every row.
pub(crate) fn confined(diff: &Diff, plan: &Plan, index: &Index) -> bool {
    plan.full
        || diff.puts.iter().map(|(k, _)| k).chain(diff.deletes.iter()).all(|k| match part(k) {
            Part::Device => true,
            Part::Messages => plan.messages || index.messages.is_empty(),
            Part::Group(g) => plan.groups.contains(&g) || !index.groups.contains_key(&g),
        })
}

// ------------------------------------------------------------------ scope

thread_local! {
    static SCOPE: RefCell<Option<BTreeSet<Vec<u8>>>> = const { RefCell::new(None) };
}

/// True when group `gid`'s rows are in the engine running now. Always true
/// outside a partial run (open, full plans).
pub(crate) fn loaded(gid: &[u8]) -> bool {
    SCOPE.with(|s| s.borrow().as_ref().is_none_or(|set| set.contains(gid)))
}

/// Runs `f` with `groups` as the loaded set (`None`: everything).
pub(crate) fn scoped<R>(groups: Option<&BTreeSet<Vec<u8>>>, f: impl FnOnce() -> R) -> R {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            SCOPE.with(|s| *s.borrow_mut() = None);
        }
    }
    SCOPE.with(|s| *s.borrow_mut() = groups.cloned());
    let _reset = Reset;
    f()
}

// ------------------------------------------------------------------ staged change

/// The rows one transaction puts and deletes, against the committed rows.
#[derive(Default)]
pub(crate) struct Change {
    pub puts: Rows,
    /// Only keys present in the committed rows and not put.
    pub deletes: BTreeSet<Vec<u8>>,
}

impl Drop for Change {
    fn drop(&mut self) {
        for (mut k, mut v) in std::mem::take(&mut self.puts) {
            k.zeroize();
            v.zeroize();
        }
    }
}

impl Change {
    /// Same result as applying `diff` in order (puts, later wins, then deletes).
    pub(crate) fn from_diff(mut diff: Diff, base: &Rows) -> Change {
        let mut c = Change::default();
        for (k, v) in diff.puts.drain(..) {
            if let Some(mut old) = c.puts.insert(k, v) {
                old.zeroize();
            }
        }
        for mut k in diff.deletes.drain(..) {
            if let Some(mut v) = c.puts.remove(&k) {
                v.zeroize();
            }
            if base.contains_key(&k) {
                c.deletes.insert(k);
            } else {
                k.zeroize();
            }
        }
        c
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.puts.keys().chain(self.deletes.iter())
    }

    /// Moves the change into `rows`, zeroizing replaced values.
    pub(crate) fn apply(&mut self, rows: &mut Rows) {
        for (k, v) in std::mem::take(&mut self.puts) {
            if let Some(mut old) = rows.insert(k, v) {
                old.zeroize();
            }
        }
        for k in &self.deletes {
            if let Some(mut old) = rows.remove(k) {
                old.zeroize();
            }
        }
    }
}

/// The committed rows with a staged change applied, without copying them.
pub(crate) struct Overlay<'a> {
    pub base: &'a Rows,
    pub change: &'a Change,
}

impl<'a> Overlay<'a> {
    pub(crate) fn get(&self, k: &[u8]) -> Option<&'a Vec<u8>> {
        if let Some(v) = self.change.puts.get(k) {
            return Some(v);
        }
        if self.change.deletes.contains(k) {
            return None;
        }
        self.base.get(k)
    }

    pub(crate) fn get_key_value(&self, k: &[u8]) -> Option<(&'a Vec<u8>, &'a Vec<u8>)> {
        if let Some(kv) = self.change.puts.get_key_value(k) {
            return Some(kv);
        }
        if self.change.deletes.contains(k) {
            return None;
        }
        self.base.get_key_value(k)
    }

    pub(crate) fn len(&self) -> usize {
        let added = self.change.puts.keys().filter(|k| !self.base.contains_key(*k)).count();
        self.base.len() + added - self.change.deletes.len()
    }

    /// The record shards whose rows this change touches (a row may move
    /// shard when its size crosses [`SOLO_BYTES`]).
    pub(crate) fn touched(&self) -> BTreeSet<Shard> {
        let mut t = BTreeSet::new();
        for k in self.change.keys() {
            if let Some(v) = self.base.get(k) {
                t.insert(records::shard(k, v));
            }
            if let Some(v) = self.get(k) {
                t.insert(records::shard(k, v));
            }
        }
        t
    }

    /// Every shard of the next state (the one-time migration).
    pub(crate) fn all_shards(&self) -> BTreeSet<Shard> {
        let mut t = BTreeSet::new();
        for k in self.base.keys().chain(self.change.puts.keys()) {
            if let Some(v) = self.get(k) {
                t.insert(records::shard(k, v));
            }
        }
        t
    }
}

impl RowView for Overlay<'_> {
    fn any_prefix(&self, prefix: &[u8]) -> bool {
        self.change.puts.any_prefix(prefix)
            || self
                .base
                .range::<[u8], _>((std::ops::Bound::Included(prefix), std::ops::Bound::Unbounded))
                .take_while(|(k, _)| k.starts_with(prefix))
                .any(|(k, _)| !self.change.deletes.contains(k))
    }
    fn contains(&self, key: &[u8]) -> bool {
        self.get(key).is_some()
    }
}

/// The rows of one record shard in the next state, from the index.
pub(crate) struct NextRows<'a> {
    pub overlay: Overlay<'a>,
    pub index: &'a Index,
}

impl records::ShardRows for NextRows<'_> {
    fn rows(&self, s: &Shard) -> Vec<(&[u8], &[u8])> {
        let o = &self.overlay;
        let mut keys: BTreeSet<&[u8]> = BTreeSet::new();
        match s {
            Shard::Group(g) => {
                keys.extend(self.index.groups.get(g).into_iter().flatten().map(Vec::as_slice));
                keys.extend(o.change.puts.keys().filter(|k| records::group_of(k).as_ref() == Some(g)).map(Vec::as_slice));
            }
            Shard::Bucket(b) => {
                keys.extend(self.index.buckets[*b as usize].iter().map(Vec::as_slice));
                keys.extend(
                    o.change.puts.keys().filter(|k| records::group_of(k).is_none() && records::bucket(k) == *b).map(Vec::as_slice),
                );
            }
            Shard::Solo(k) => {
                if let Some((k, _)) = o.get_key_value(k) {
                    keys.insert(k);
                }
            }
        }
        keys.into_iter()
            .filter_map(|k| o.get(k).map(|v| (k, v.as_slice())))
            .filter(|(k, v)| match s {
                Shard::Solo(_) => v.len() >= SOLO_BYTES,
                _ => v.len() < SOLO_BYTES && records::shard(k, v) == *s,
            })
            .collect()
    }
}

// ------------------------------------------------------------------ stats

/// Counters for tests and benchmarks (`load_stats` op, debug or the
/// `load-stats` feature only). Never in a release ABI.
#[derive(Default, Clone, Copy)]
pub(crate) struct Stats {
    pub partial: u64,
    pub full: u64,
    pub fallback: u64,
    pub shadow: u64,
    pub last_groups: usize,
    pub last_rows: usize,
    pub last_bytes: usize,
    pub last_full: bool,
}

pub(crate) static STATS: Mutex<Stats> = Mutex::new(Stats {
    partial: 0,
    full: 0,
    fallback: 0,
    shadow: 0,
    last_groups: 0,
    last_rows: 0,
    last_bytes: 0,
    last_full: false,
});

pub(crate) fn record(rows: &[(&Vec<u8>, &Vec<u8>)], plan: &Plan, fallback: bool) {
    if let Ok(mut s) = STATS.lock() {
        if plan.full {
            s.full += 1;
        } else {
            s.partial += 1;
        }
        if fallback {
            s.fallback += 1;
        }
        s.last_full = plan.full;
        s.last_groups = plan.groups.len();
        s.last_rows = rows.len();
        s.last_bytes = rows.iter().map(|(k, v)| k.len() + v.len()).sum();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::ShardRows;

    fn gjson(g: &[u8]) -> String {
        format!("{{\"value\":{{\"vec\":[{}]}}}}", g.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(","))
    }

    /// A state with group rows (small and large), DM rows, message rows and
    /// device rows, from a fixed xorshift seed.
    fn state(seed: u64) -> Rows {
        let mut x = seed;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut rows = Rows::new();
        for g in 0..6u8 {
            let gid = [g; 16];
            for label in ["Tree", "GroupContext", "MessageSecrets", "EpochKeyPairs"] {
                let len = if next() % 5 == 0 { SOLO_BYTES + 3 } else { 40 + (next() % 200) as usize };
                rows.insert([label.as_bytes(), gjson(&gid).as_bytes(), &[0]].concat(), vec![g; len]);
            }
            if g % 2 == 0 {
                let body = format!("{{\"v\":1,\"candidate\":{{\"body\":{{\"conversationId\":\"c-{}\"}}}}}}", g / 2);
                rows.insert([crate::dm_group::CANDIDATE_PREFIX, &gid].concat(), body.into_bytes());
            }
        }
        for i in 0..40u32 {
            let len = if i % 13 == 0 { SOLO_BYTES } else { 30 };
            rows.insert(format!("KeyPackage-{i}").into_bytes(), vec![1; len]);
            rows.insert([crate::dm_text::ROW_PREFIX, &i.to_be_bytes()].concat(), vec![2; 50]);
        }
        rows
    }

    fn change(base: &Rows, seed: u64) -> Change {
        let mut d = Diff::default();
        for (i, (k, v)) in base.iter().enumerate() {
            match (i as u64 + seed) % 7 {
                0 => d.puts.push((k.clone(), vec![9; if v.len() >= SOLO_BYTES { 12 } else { SOLO_BYTES + 1 }])),
                1 => d.deletes.push(k.clone()),
                2 => {
                    d.puts.push((k.clone(), vec![8; 7]));
                    d.deletes.push(k.clone());
                }
                _ => {}
            }
        }
        d.puts.push((b"KeyPackage-new".to_vec(), vec![3; 20]));
        d.puts.push(([b"Tree".as_slice(), gjson(&[0x77; 16]).as_bytes()].concat(), vec![4; 20]));
        d.deletes.push(b"never-existed".to_vec());
        Change::from_diff(d, base)
    }

    fn applied(base: &Rows, c: &Change) -> Rows {
        let mut next = base.clone();
        for (k, v) in &c.puts {
            next.insert(k.clone(), v.clone());
        }
        for k in &c.deletes {
            next.remove(k);
        }
        next
    }

    #[test]
    fn next_rows_from_the_index_match_a_full_scan_of_the_next_state() {
        for seed in 1..20 {
            let base = state(seed);
            let index = Index::build(&base);
            let c = change(&base, seed);
            let full = applied(&base, &c);
            let o = Overlay { base: &base, change: &c };
            assert_eq!(o.len(), full.len());
            let all: BTreeSet<Shard> = full.iter().map(|(k, v)| records::shard(k, v)).collect();
            let touched = o.touched();
            assert!(!touched.is_empty());
            let next = NextRows { overlay: Overlay { base: &base, change: &c }, index: &index };
            for s in all.iter().chain(touched.iter()) {
                let expected: Vec<(&[u8], &[u8])> =
                    full.iter().filter(|(k, v)| records::shard(k, v) == *s).map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                assert_eq!(next.rows(s), expected, "seed {seed}");
            }
            assert_eq!(Overlay { base: &base, change: &c }.all_shards(), all);
            // Every shard whose rows differ between base and next is touched.
            let before: BTreeSet<Shard> = base.iter().map(|(k, v)| records::shard(k, v)).collect();
            for s in before.union(&all) {
                let rows = |r: &Rows| r.iter().filter(|(k, v)| records::shard(k, v) == *s).map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>();
                if rows(&base) != rows(&full) {
                    assert!(touched.contains(s), "seed {seed}");
                }
            }
        }
    }

    #[test]
    fn the_index_kept_in_step_equals_a_fresh_index() {
        for seed in 1..20 {
            let base = state(seed);
            let mut index = Index::build(&base);
            let mut c = change(&base, seed);
            let keys: Vec<Vec<u8>> = c.keys().cloned().collect();
            let mut next = base.clone();
            c.apply(&mut next);
            index.update(&next, keys.iter());
            assert_eq!(index, Index::build(&next), "seed {seed}");
        }
    }

    #[test]
    fn a_change_applies_like_the_diff_and_the_overlay_sees_it() {
        let mut base = Rows::new();
        base.insert(b"kachd-native/v1/dm-text/a".to_vec(), vec![1]);
        base.insert(b"b".to_vec(), vec![2]);
        let d = Diff {
            puts: vec![(b"b".to_vec(), vec![3]), (b"b".to_vec(), vec![4]), (b"c".to_vec(), vec![5])],
            deletes: vec![b"c".to_vec(), b"kachd-native/v1/dm-text/a".to_vec(), b"zz".to_vec()],
        };
        let c = Change::from_diff(d, &base);
        assert_eq!(c.puts, Rows::from([(b"b".to_vec(), vec![4])]));
        assert_eq!(c.deletes, BTreeSet::from([b"kachd-native/v1/dm-text/a".to_vec()]));
        let o = Overlay { base: &base, change: &c };
        assert!(!o.any_prefix(crate::dm_text::ROW_PREFIX));
        assert!(RowView::any_prefix(&base, crate::dm_text::ROW_PREFIX));
        assert_eq!(o.get(b"b"), Some(&vec![4]));
        assert_eq!(o.len(), 1);
    }

    #[test]
    fn a_partial_run_may_write_only_what_it_loaded_or_new_groups() {
        let base = state(3);
        let index = Index::build(&base);
        let g = |n: u8| [b"Tree".as_slice(), gjson(&[n; 16]).as_bytes()].concat();
        let plan = Plan::group(&[1; 16]);
        let diff = |k: Vec<u8>| Diff { puts: vec![(k, vec![1])], deletes: vec![] };
        assert!(confined(&diff(g(1)), &plan, &index));
        assert!(confined(&diff(b"KeyPackage-x".to_vec()), &plan, &index));
        // A group with committed rows that the plan did not load.
        assert!(!confined(&diff(g(2)), &plan, &index));
        assert!(!confined(&Diff { puts: vec![], deletes: vec![g(2)] }, &plan, &index));
        // A brand-new group (a Welcome join).
        assert!(confined(&diff(g(0x55)), &plan, &index));
        // Message rows exist but were not loaded.
        assert!(!confined(&diff([crate::dm_text::ROW_PREFIX, b"x"].concat()), &plan, &index));
        assert!(confined(&diff(g(2)), &Plan::full(), &index));
    }

    #[test]
    fn dm_reads_load_every_group_of_their_conversation_only() {
        let base = state(5);
        let index = Index::build(&base);
        // Conversation c-1 is group 2 (candidates at even groups).
        let p = dm(&index, &base, "c-1", None, &[], false);
        assert!(!p.full);
        assert_eq!(p.groups, BTreeSet::from([vec![2u8; 16]]));
        assert!(rows_for(&p, &index, &base).unwrap().iter().all(|(k, _)| match part(k) {
            Part::Group(g) => g == vec![2u8; 16],
            Part::Messages => false,
            Part::Device => true,
        }));
        // An unreadable DM row sends every DM command to a full load.
        let mut bad = base.clone();
        bad.insert([crate::dm_group::CANDIDATE_PREFIX, &[9u8; 16]].concat(), b"not json".to_vec());
        let index = Index::build(&bad);
        assert!(dm(&index, &bad, "c-1", None, &[], false).full);
    }

    #[test]
    fn the_scope_is_reset_after_a_partial_run() {
        let set = BTreeSet::from([vec![1u8]]);
        scoped(Some(&set), || {
            assert!(loaded(&[1]));
            assert!(!loaded(&[2]));
        });
        assert!(loaded(&[2]));
        let caught = std::panic::catch_unwind(|| scoped(Some(&set), || panic!("inside")));
        assert!(caught.is_err());
        assert!(loaded(&[2]));
    }
}
