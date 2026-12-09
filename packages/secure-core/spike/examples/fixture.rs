//! G0 gate 5 fixture: device X with 100 groups, written as persisted rows.
//!
//! Mix (design §5.1 limits: 10 users x 5 devices = 50 leaves max):
//!   70 1:1 DMs with 4 leaves, 25 group DMs with 12 leaves, 5 group DMs with 50 leaves.
//! Each group sees a few commits and messages so secret trees are realistic.
//! X also holds 50 KeyPackages + 1 last-resort (design §5.1).
//!
//!   cargo run --release --example fixture -- web/fixtures/state-100.bin

use std::time::Instant;

use kachd_secure_core_spike::roster::{KachdRosterV1, RosterJson};
use kachd_secure_core_spike::store::{self, Diff};
use kachd_secure_core_spike::{hex, Engine, WirePolicy};

fn roster(members: &[u8]) -> Vec<u8> {
    let j = RosterJson {
        kind: 2,
        conversation_id: hex::encode(&[0xC0; 16]),
        owner: hex::encode(&[1; 16]),
        members: members.iter().map(|m| hex::encode(&[*m; 16])).collect(),
        meta_commitment: hex::encode(&[0u8; 32]),
        version: 1,
    };
    KachdRosterV1::try_from(&j).unwrap().encode().unwrap()
}

fn main() {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "web/fixtures/state-100.bin".into());
    let t = Instant::now();
    let wire = WirePolicy::MixedCiphertext;
    let mut x = Engine::new(wire);
    x.create_identity(&[1; 16]).unwrap();
    x.key_packages(51, true).unwrap();
    let others: Vec<Engine> = (0..60u8)
        .map(|i| {
            let mut e = Engine::new(wire);
            e.create_identity(&[i + 2; 16]).unwrap();
            e
        })
        .collect();
    let plan: Vec<usize> = std::iter::repeat_n(4, 70)
        .chain(std::iter::repeat_n(12, 25))
        .chain(std::iter::repeat_n(50, 5))
        .collect();
    let mut gids = vec![];
    for (gi, leaves) in plan.iter().enumerate() {
        let gid = format!("g0-bench-{gi:07}").into_bytes();
        let peers: Vec<usize> = (0..leaves - 1)
            .map(|k| (gi * 7 + k) % others.len())
            .collect();
        x.create_group(&gid, &roster(&[1, 2, 3])).unwrap();
        let kps: Vec<Vec<u8>> = peers
            .iter()
            .map(|&p| hex::decode(&others[p].key_packages(1, false).unwrap().0[0]).unwrap())
            .collect();
        let (add, _) = x.commit(&gid, &kps, &[], None, b"", false).unwrap();
        x.merge_pending(&gid).unwrap();
        let w = hex::decode(add.welcome.as_ref().unwrap()).unwrap();
        // Two peers join and talk, so X's secret tree has consumed generations.
        for &p in peers.iter().take(2) {
            others[p].join_welcome(&w).unwrap();
        }
        let p0 = peers[0];
        for i in 0..5 {
            let m = x.encrypt(&gid, format!("x{i}").as_bytes(), b"").unwrap().0;
            let _ = m;
            let m = others[p0]
                .encrypt(&gid, format!("p{i}").as_bytes(), b"")
                .unwrap()
                .0;
            x.process(&gid, &hex::decode(&m).unwrap()).0.unwrap();
        }
        let (c, _) = others[p0].commit(&gid, &[], &[], None, b"", true).unwrap();
        others[p0].merge_pending(&gid).unwrap();
        x.process(&gid, &hex::decode(&c.commit).unwrap()).0.unwrap();
        let (c, _) = x.commit(&gid, &[], &[], None, b"", true).unwrap();
        x.merge_pending(&gid).unwrap();
        let _ = c;
        // Peers drop their copy (only X's state matters); keeps memory bounded.
        for &p in peers.iter().take(2) {
            others[p].delete_group(&gid).unwrap();
        }
        gids.push(gid);
    }
    let gen_ms = t.elapsed().as_millis();
    let rows = x.dump_rows();
    let bytes = rows.encode();
    std::fs::create_dir_all(std::path::Path::new(&out).parent().unwrap()).unwrap();
    std::fs::write(&out, &bytes).unwrap();
    let values: usize = rows.puts.iter().map(|(_, v)| v.len()).sum();
    println!(
        "fixture: {} rows, {} bytes encoded ({} value bytes), {} groups, generated in {} ms",
        rows.puts.len(),
        bytes.len(),
        values,
        gids.len(),
        gen_ms
    );

    // Native reference timings (same code as the WASM build, x86-64).
    let t = Instant::now();
    let decoded = Diff::decode(&bytes).unwrap();
    let y = Engine::from_rows(&decoded, wire).unwrap();
    let load_rows_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    for g in &gids {
        y.epoch(g).unwrap();
    }
    let load_groups_ms = t.elapsed().as_secs_f64() * 1e3;
    // store::run snapshot cost with 100 groups resident vs the bare op.
    let g = &gids[0];
    let t = Instant::now();
    for _ in 0..50 {
        y.encrypt(g, b"bench", b"").unwrap();
    }
    let enc_with_snapshot = t.elapsed().as_secs_f64() * 1e3 / 50.0;
    let t = Instant::now();
    for _ in 0..50 {
        let _ = store::run(y.storage(), || Ok(()));
    }
    let snapshot_only = t.elapsed().as_secs_f64() * 1e3 / 50.0;
    println!(
        "native: load_rows {load_rows_ms:.2} ms, MlsGroup::load x{} {load_groups_ms:.2} ms, encrypt incl. snapshot {enc_with_snapshot:.3} ms, snapshot+diff alone {snapshot_only:.3} ms",
        gids.len()
    );
    let sizes: Vec<usize> = gids
        .iter()
        .map(|g| {
            let key = serde_json_key(g);
            rows.puts
                .iter()
                .filter(|(k, _)| contains(k, &key))
                .map(|(_, v)| v.len())
                .sum()
        })
        .collect();
    println!(
        "per-group value bytes: 4-leaf {} B, 12-leaf {} B, 50-leaf {} B",
        sizes[0], sizes[70], sizes[95]
    );
}

fn serde_json_key(gid: &[u8]) -> Vec<u8> {
    // MemoryStorage keys embed the serde_json form of the GroupId: {"value":{"vec":[..]}}
    let inner: Vec<String> = gid.iter().map(|b| b.to_string()).collect();
    format!("[{}]", inner.join(",")).into_bytes()
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}
