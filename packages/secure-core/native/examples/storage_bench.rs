//! Per-operation storage cost of record storage (v2). The whole-device v1
//! host mode it was compared against is removed (the November 7 numbers are
//! in `artifacts/snapshot-split-20261107/RESULT.md`). Test-only; synthetic
//! data, local files only.
//!
//! The measured device `A` belongs to N realistic DM-shaped groups: 4 leaves
//! (A, A's second device, the peer's two devices), joined by Welcome on one
//! peer device, with one message each way. Then it times `encrypt` and
//! `process` operations: prepare + host write (file write + fsync, the
//! durable write a host must finish before confirm) + confirm.
//!
//! With `--features load-stats` it also reports the rows each operation
//! loaded into the engine (per-group loading).
//!
//!   cargo run --release --locked [--features load-stats] --example storage_bench -- --groups 100 [--ops 30] [--out f.json] [--dir d]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::time::Instant;

fn call(req: &Value) -> Value {
    let input = req.to_string();
    let mut n = 0usize;
    // SAFETY: `input` is live for the call and `n` is a live usize.
    let p = unsafe { kachd_secure::kachd_secure_call(input.as_ptr(), input.len(), &mut n) };
    // SAFETY: `p`/`n` were just returned and are freed once below.
    let out = unsafe { std::slice::from_raw_parts(p, n) }.to_vec();
    // SAFETY: exact pointer/length from `kachd_secure_call`.
    unsafe { kachd_secure::kachd_secure_free(p, n) };
    serde_json::from_slice(&out).unwrap()
}

fn data(r: Value) -> Value {
    assert_eq!(r["ok"], true, "{r}");
    r["data"].clone()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

static mut OP: u64 = 0;
fn oid(t: &str) -> String {
    // SAFETY: single-threaded example.
    unsafe { OP += 1; format!("{t}-{:010}", OP) }
}

struct Host {
    account: String,
    device: String,
    key: [u8; 32],
    root: Option<String>,
    records: Option<BTreeMap<String, String>>,
    handle: String,
    file: std::path::PathBuf,
}

#[derive(Default, Clone, Copy)]
struct Cost {
    engine_ms: f64,
    write_ms: f64,
    bytes: usize,
    records: usize,
    /// Bytes of rows loaded into the engine (`load_stats`), if available.
    loaded: Option<usize>,
}

fn loaded_bytes() -> Option<usize> {
    let r = call(&json!({"op": "load_stats"}));
    (r["ok"] == true).then(|| r["data"]["lastBytes"].as_u64().unwrap() as usize)
}

impl Host {
    fn new(account: &str, device: &str, seed: u8, records: bool, dir: &std::path::Path) -> Host {
        let mut h = Host { account: account.into(), device: device.into(), key: [seed; 32], root: None,
                           records: records.then(BTreeMap::new), handle: String::new(), file: dir.join(format!("{device}.store")) };
        h.open();
        h
    }
    fn open(&mut self) -> f64 {
        let mut r = json!({"op": "open", "accountId": self.account, "deviceId": self.device, "storageKey": URL_SAFE_NO_PAD.encode(self.key)});
        if let Some(s) = &self.root { r["snapshot"] = json!(s); }
        if let Some(m) = &self.records { r["records"] = json!(m.values().collect::<Vec<_>>()); }
        let t = Instant::now();
        let d = data(call(&r));
        let ms = t.elapsed().as_secs_f64() * 1e3;
        self.handle = d["handle"].as_str().unwrap().into();
        ms
    }
    fn close(&mut self) {
        call(&json!({"op": "close", "accountId": self.account, "deviceId": self.device, "handle": self.handle}));
    }
    fn req(&self, op: &str, extra: Value) -> Value {
        let mut r = json!({"op": op, "accountId": self.account, "deviceId": self.device, "handle": self.handle});
        for (k, v) in extra.as_object().unwrap() { r[k] = v.clone(); }
        r
    }
    /// The durable write: everything the host stores for this transaction,
    /// in one file write + fsync (stand-in for one SQLite/IndexedDB commit).
    fn write(&mut self, p: &Value) -> (f64, usize, usize) {
        let t = Instant::now();
        let mut f = std::fs::File::create(&self.file).unwrap();
        let mut bytes = 0;
        let root = p["snapshot"].as_str().unwrap();
        f.write_all(root.as_bytes()).unwrap();
        bytes += root.len();
        let mut n = 0;
        if let Some(m) = &mut self.records {
            for r in p["records"].as_array().unwrap() {
                let rec = r["record"].as_str().unwrap();
                f.write_all(rec.as_bytes()).unwrap();
                bytes += rec.len();
                n += 1;
                m.insert(r["name"].as_str().unwrap().into(), rec.into());
            }
            for o in p["obsolete"].as_array().unwrap() { m.remove(o.as_str().unwrap()); }
        }
        f.sync_all().unwrap();
        self.root = Some(root.into());
        (t.elapsed().as_secs_f64() * 1e3, bytes, n)
    }
    fn run_cost(&mut self, op: &str, cmd: Value) -> (Value, Cost) {
        let t = Instant::now();
        let p = data(call(&self.req("prepare", json!({"operationId": op, "command": cmd}))));
        let prep = t.elapsed().as_secs_f64() * 1e3;
        let loaded = loaded_bytes();
        let (write_ms, bytes, records) = self.write(&p);
        let t = Instant::now();
        let c = data(call(&self.req("confirm", json!({"transactionId": p["transactionId"], "snapshotSha256": p["snapshotSha256"]}))));
        let conf = t.elapsed().as_secs_f64() * 1e3;
        (c["result"].clone(), Cost { engine_ms: prep + conf, write_ms, bytes, records, loaded })
    }
    fn run(&mut self, tag: &str, cmd: Value) -> Value {
        let id = oid(tag);
        let r = self.run_cost(&id, cmd).0;
        self.run_cost(&oid("ack"), json!({"acknowledge_result": {"targetOperationId": id}}));
        r
    }
    fn stored(&self) -> (usize, usize) {
        let dec = |s: &String| URL_SAFE_NO_PAD.decode(s).unwrap().len();
        let root = self.root.as_ref().map_or(0, dec);
        let recs: usize = self.records.as_ref().map_or(0, |m| m.values().map(dec).sum());
        (root + recs, self.records.as_ref().map_or(0, |m| m.len()))
    }
}

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned())
}

fn roster() -> Value {
    json!({"kind": 2, "conversation_id": hex(&[0xC0; 16]), "owner": hex(&[1; 16]),
           "members": [hex(&[1; 16]), hex(&[2; 16])], "meta_commitment": hex(&[0; 32]), "version": 1})
}

fn stats(v: &[f64]) -> Value {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    json!({"median": (s[s.len() / 2] * 100.0).round() / 100.0, "p90": (s[s.len() * 9 / 10] * 100.0).round() / 100.0, "max": (s[s.len() - 1] * 100.0).round() / 100.0})
}

fn bench(groups: usize, mode: &str, ops: usize, dir: &std::path::Path) -> Value {
    let v2 = mode == "v2";
    let tag = format!("{mode}-{groups}");
    let mut a = Host::new(&format!("acct-a-{tag}"), &format!("dev-a-{tag}"), 0xA1, v2, dir);
    // Peers always use record storage so setup stays fast; only A is measured.
    let mut peers: Vec<Host> = (0..3).map(|i| Host::new(&format!("acct-p{i}-{tag}"), &format!("dev-p{i}-{tag}"), 0xB0 + i as u8, true, dir)).collect();
    a.run("id", json!({"create_identity": {}}));
    for p in &mut peers { p.run("id", json!({"create_identity": {}})); }
    let mut kps: Vec<Vec<Value>> = vec![vec![]; 3];
    let t0 = Instant::now();
    let mut gids = Vec::new();
    for g in 0..groups {
        let gid = hex(&{ let mut b = [0u8; 16]; b[..8].copy_from_slice(&(g as u64 + 1).to_be_bytes()); b[8] = 0xD3; b });
        let mut adds = Vec::new();
        for (i, p) in peers.iter_mut().enumerate() {
            if kps[i].is_empty() {
                kps[i] = p.run("kp", json!({"key_packages": {"count": 10}}))["keyPackages"].as_array().unwrap().clone();
            }
            adds.push(kps[i].pop().unwrap());
        }
        a.run("grp", json!({"create_group": {"groupId": gid, "roster": roster()}}));
        let c = a.run("commit", json!({"commit": {"groupId": gid, "adds": adds}}));
        a.run("merge", json!({"merge_pending": {"groupId": gid}}));
        peers[0].run("join", json!({"join_welcome": {"wire": c["welcome"]}}));
        let w = peers[0].run("out", json!({"encrypt": {"groupId": gid, "plaintext": hex(b"hello from the peer device"), "aad": ""}}))["wire"].clone();
        a.run("in", json!({"process": {"groupId": gid, "wire": w, "expectedAad": ""}}));
        let w = a.run("out", json!({"encrypt": {"groupId": gid, "plaintext": hex(b"hello back"), "aad": ""}}))["wire"].clone();
        peers[0].run("in", json!({"process": {"groupId": gid, "wire": w, "expectedAad": ""}}));
        gids.push(gid);
    }
    let setup_s = t0.elapsed().as_secs_f64();
    let (stored, records) = a.stored();

    let mut enc = Vec::new();
    let mut prc = Vec::new();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for i in 0..ops {
        seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
        let gid = gids[(seed % groups as u64) as usize].clone();
        let id = oid("out");
        let (r, c) = a.run_cost(&id, json!({"encrypt": {"groupId": gid, "plaintext": hex(format!("bench message {i}").as_bytes()), "aad": ""}}));
        a.run_cost(&oid("ack"), json!({"acknowledge_result": {"targetOperationId": id}}));
        enc.push(c);
        peers[0].run("in", json!({"process": {"groupId": gid, "wire": r["wire"], "expectedAad": ""}}));
        let w = peers[0].run("out", json!({"encrypt": {"groupId": gid, "plaintext": hex(format!("peer {i}").as_bytes()), "aad": ""}}))["wire"].clone();
        let id = oid("in");
        let (_, c) = a.run_cost(&id, json!({"process": {"groupId": gid, "wire": w, "expectedAad": ""}}));
        a.run_cost(&oid("ack"), json!({"acknowledge_result": {"targetOperationId": id}}));
        prc.push(c);
    }
    a.close();
    let open_ms = a.open();
    a.close();
    for p in &mut peers { p.close(); }
    let col = |v: &[Cost], f: fn(&Cost) -> f64| stats(&v.iter().map(f).collect::<Vec<_>>());
    let loaded = |v: &[Cost]| if v.iter().all(|c| c.loaded.is_some()) { col(v, |c| c.loaded.unwrap() as f64) } else { Value::Null };
    let row = json!({
        "mode": mode, "groups": groups, "membersPerGroup": 4, "opsTimed": ops, "setupSeconds": (setup_s * 10.0).round() / 10.0,
        "storedBytes": stored, "storedRecords": records, "coldOpenMs": (open_ms * 100.0).round() / 100.0,
        "encrypt": {"engineMs": col(&enc, |c| c.engine_ms), "writeMs": col(&enc, |c| c.write_ms), "totalMs": col(&enc, |c| c.engine_ms + c.write_ms),
                    "bytesWritten": col(&enc, |c| c.bytes as f64), "recordsWritten": col(&enc, |c| c.records as f64), "bytesLoaded": loaded(&enc)},
        "process": {"engineMs": col(&prc, |c| c.engine_ms), "writeMs": col(&prc, |c| c.write_ms), "totalMs": col(&prc, |c| c.engine_ms + c.write_ms),
                    "bytesWritten": col(&prc, |c| c.bytes as f64), "recordsWritten": col(&prc, |c| c.records as f64), "bytesLoaded": loaded(&prc)},
    });
    eprintln!("{row}");
    row
}

fn main() {
    let groups: Vec<usize> = arg("--groups").unwrap_or("100".into()).split(',').map(|s| s.parse().unwrap()).collect();
    let ops: usize = arg("--ops").unwrap_or("30".into()).parse().unwrap();
    let mode = arg("--mode").unwrap_or("v2".into());
    assert_eq!(mode, "v2", "the v1 whole-snapshot host mode is removed");
    let dir = std::path::PathBuf::from(arg("--dir").unwrap_or_else(|| std::env::temp_dir().to_string_lossy().into_owned()));
    std::fs::create_dir_all(&dir).unwrap();
    let modes = [mode.as_str()];
    let mut rows = Vec::new();
    for g in &groups {
        for m in &modes {
            rows.push(bench(*g, m, ops, &dir));
        }
    }
    let out = json!({"host": std::env::var("COMPUTERNAME").unwrap_or_default(), "build": if cfg!(debug_assertions) {"debug"} else {"release"}, "rows": rows});
    if let Some(p) = arg("--out") { std::fs::write(p, serde_json::to_string_pretty(&out).unwrap()).unwrap(); }
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
