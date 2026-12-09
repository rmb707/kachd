//! G0 gates 4 and 6, plus the store atomicity facts §5.3 relies on.
//! Run: scripts/check.sh test   (native, --features verbose-errors)

use kachd_secure_core_spike::roster::{KachdRosterV1, RosterJson};
use kachd_secure_core_spike::store::{self, Diff};
use kachd_secure_core_spike::{hex, CoreError, Engine, Processed, WirePolicy};

const GID: &[u8] = b"g0-spike-group-1";

fn uid(n: u8) -> String {
    hex::encode(&[n; 16])
}

fn dev(n: u8, wire: WirePolicy) -> Engine {
    let mut e = Engine::new(wire);
    // identity bytes = the 16-byte user id (real format: kachd/v1/<user>/<device>)
    e.create_identity(&[n; 16]).unwrap();
    e
}

fn kp(e: &Engine) -> Vec<u8> {
    hex::decode(&e.key_packages(1, false).unwrap().0[0]).unwrap()
}

fn roster(owner: u8, members: &[u8], version: u32) -> Vec<u8> {
    let j = RosterJson {
        kind: 2,
        conversation_id: hex::encode(&[0xC0; 16]),
        owner: uid(owner),
        members: members.iter().map(|m| uid(*m)).collect(),
        meta_commitment: hex::encode(&[0u8; 32]),
        version,
    };
    KachdRosterV1::try_from(&j).unwrap().encode().unwrap()
}

/// `"kachd/dh/v1" ‖ SHA-256(header)`; the spike uses a fixed stand-in digest.
fn aad(tag: &str) -> Vec<u8> {
    let mut a = b"kachd/dh/v1".to_vec();
    a.extend_from_slice(&[tag.len() as u8; 32]);
    a.extend_from_slice(tag.as_bytes());
    a
}

fn b(h: &str) -> Vec<u8> {
    hex::decode(h).unwrap()
}

fn process(e: &Engine, msg: &str) -> Processed {
    match e.process(GID, &b(msg)).0 {
        Ok(p) => p,
        Err(err) => panic!("process failed: {err}"),
    }
}

fn process_err(e: &Engine, msg: &str) -> (CoreError, Diff) {
    let (r, d) = e.process(GID, &b(msg));
    (r.expect_err("expected rejection"), d)
}

fn export(e: &Engine) -> Vec<u8> {
    e.export_secret(GID, "kachd/call/v1", &[7u8; 16], 32)
        .unwrap()
}

/// A (owner) creates the group and adds `others`; each joins via the Welcome.
fn group_of(wire: WirePolicy, n: u8) -> Vec<Engine> {
    let a = dev(1, wire);
    let others: Vec<Engine> = (2..=n).map(|i| dev(i, wire)).collect();
    a.create_group(GID, &roster(1, &(1..=n).collect::<Vec<_>>(), 1))
        .unwrap();
    let kps: Vec<Vec<u8>> = others.iter().map(kp).collect();
    let (out, _) = a.commit(GID, &kps, &[], None, &aad("add"), false).unwrap();
    a.merge_pending(GID).unwrap();
    for o in &others {
        o.join_welcome(&b(out.welcome.as_ref().unwrap())).unwrap();
    }
    let mut all = vec![a];
    all.extend(others);
    all
}

// ------------------------------------------------------------------ gate 6

#[test]
fn g6_aad_roundtrips_on_app_messages_and_commits() {
    let g = group_of(WirePolicy::MixedCiphertext, 2);
    let (a, bob) = (&g[0], &g[1]);

    let m = a.encrypt(GID, b"hi", &aad("app")).unwrap().0;
    match process(bob, &m) {
        Processed::App {
            plaintext,
            aad: got,
            ..
        } => {
            assert_eq!(b(&plaintext), b"hi");
            assert_eq!(b(&got), aad("app"));
        }
        p => panic!("{p:?}"),
    }

    // Commit (PrivateMessage) carries set_aad; receiver reads ProcessedMessage::aad().
    let (c, _) = bob
        .commit(GID, &[], &[], None, &aad("commit"), true)
        .unwrap();
    bob.merge_pending(GID).unwrap();
    match process(a, &c.commit) {
        Processed::Commit {
            aad: got, summary, ..
        } => {
            assert_eq!(b(&got), aad("commit"));
            assert!(!summary.external);
        }
        p => panic!("{p:?}"),
    }
    assert_eq!(export(a), export(bob));
}

#[test]
fn g4_g6_external_join_aad_and_exporter_equal_mixed_ciphertext() {
    external_join_case(WirePolicy::MixedCiphertext);
}

#[test]
fn g4_g6_external_join_aad_and_exporter_equal_pure_ciphertext() {
    // OpenMLS exempts external senders (NewMemberCommit) from the incoming
    // wire-format check, so PURE_CIPHERTEXT still accepts external commits.
    external_join_case(WirePolicy::PureCiphertext);
}

fn external_join_case(wire: WirePolicy) {
    let g = group_of(wire, 3);
    // A commits once so the GroupInfo comes from a commit bundle (what the DS stores).
    let (c, _) = g[0].commit(GID, &[], &[], None, &aad("c1"), true).unwrap();
    g[0].merge_pending(GID).unwrap();
    for m in &g[1..] {
        process(m, &c.commit);
    }
    let gi = c
        .group_info
        .expect("commit bundle carries a GroupInfo (ratchet tree + external_pub)");

    // D is a new device of user 2 (in the roster), joining externally.
    let d = dev(2, wire);
    let ((gid, ext), _) = d.external_join(&b(&gi), &aad("ext")).unwrap();
    assert_eq!(gid, GID);
    for m in &g {
        match process(m, &ext.commit) {
            Processed::Commit {
                aad: got, summary, ..
            } => {
                assert_eq!(b(&got), aad("ext"), "aad on external commit");
                assert!(summary.external);
                assert_eq!(summary.sender, "new_member_commit");
            }
            p => panic!("{p:?}"),
        }
    }
    let e0 = export(&g[0]);
    for m in g.iter().skip(1).chain([&d]) {
        assert_eq!(export(m), e0, "exporter equal across all members");
    }
    // The joiner can talk immediately.
    let m = d.encrypt(GID, b"from d", &aad("d")).unwrap().0;
    for x in &g {
        assert!(matches!(process(x, &m), Processed::App { .. }));
    }
    // GroupInfo exported directly (not from a bundle) also works.
    let gi2 = g[1].group_info(GID).unwrap();
    let e = dev(3, wire);
    let ((_, ext2), _) = e.external_join(&b(&gi2), &aad("ext2")).unwrap();
    for m in g.iter().chain([&d]) {
        assert!(matches!(process(m, &ext2.commit), Processed::Commit { .. }));
    }
    assert_eq!(export(&e), export(&g[0]));
}

#[test]
fn g6_external_join_same_signature_key_is_a_resync() {
    // OpenMLS auto-adds ONE Remove for a leaf with the same signature key.
    let g = group_of(WirePolicy::MixedCiphertext, 2);
    let bob_rows = g[1].dump_rows();
    let bob2 = Engine::from_rows(&bob_rows, WirePolicy::MixedCiphertext).unwrap();
    bob2.delete_group(GID).unwrap(); // lost local group state, kept the key
    let gi = g[0].group_info(GID).unwrap();
    let ((_, ext), _) = bob2.external_join(&b(&gi), &aad("resync")).unwrap();
    match process(&g[0], &ext.commit) {
        Processed::Commit { summary, .. } => {
            assert_eq!(
                summary.removes,
                vec![1],
                "old leaf removed in the same external commit"
            );
        }
        p => panic!("{p:?}"),
    }
    assert_eq!(g[0].members(GID).unwrap().len(), 2);
}

#[test]
fn g6_mixed_incoming_policy_needs_the_wrapper() {
    // M is a member whose LOCAL config sends PublicMessage handshakes.
    for (wire, wrapper, expect) in [
        (WirePolicy::MixedCiphertext, false, "accepted"),
        (
            WirePolicy::MixedCiphertext,
            true,
            "E_PUBLIC_MESSAGE_REJECTED",
        ),
        (WirePolicy::PureCiphertext, false, "E_PROCESS"),
    ] {
        let mut a = dev(1, wire);
        a.reject_member_public = wrapper;
        let m = dev(9, WirePolicy::MixedPlaintext);
        a.create_group(GID, &roster(1, &[1, 9], 1)).unwrap();
        let (out, _) = a
            .commit(GID, &[kp(&m)], &[], None, &aad("add"), false)
            .unwrap();
        a.merge_pending(GID).unwrap();
        m.join_welcome(&b(out.welcome.as_ref().unwrap())).unwrap();
        let (c, _) = m.commit(GID, &[], &[], None, &aad("pub"), true).unwrap();
        let (r, _) = a.process(GID, &b(&c.commit));
        let got = match r {
            Ok(Processed::Commit { .. }) => "accepted".to_string(),
            Ok(p) => format!("{p:?}"),
            Err(e) => {
                if e.code == "E_PROCESS" {
                    assert!(e.detail.contains("IncompatibleWireFormat"), "{e}");
                }
                e.code.to_string()
            }
        };
        assert_eq!(got, expect, "wire={wire:?} wrapper={wrapper}");
    }
}

#[test]
fn g6_gce_proposal_with_private_use_roster_extension() {
    let g = group_of(WirePolicy::MixedCiphertext, 2);
    let (a, bob) = (&g[0], &g[1]);
    let c = dev(3, WirePolicy::MixedCiphertext);
    // Owner commits Add(C) + GroupContextExtensions(new roster) in ONE commit.
    let (out, _) = a
        .commit(
            GID,
            &[kp(&c)],
            &[],
            Some(&roster(1, &[1, 2, 3], 2)),
            &aad("acl.add"),
            false,
        )
        .unwrap();
    a.merge_pending(GID).unwrap();
    match process(bob, &out.commit) {
        Processed::Commit { summary, .. } => {
            assert_eq!(summary.adds, vec![uid(3)]);
            assert_eq!(summary.gce_senders, vec!["member:0".to_string()]);
            let r = summary.roster_after.unwrap();
            assert_eq!(r.members, vec![uid(1), uid(2), uid(3)]);
            assert_eq!(r.version, 2);
        }
        p => panic!("{p:?}"),
    }
    c.join_welcome(&b(out.welcome.as_ref().unwrap())).unwrap();
    assert_eq!(c.roster(GID).unwrap().unwrap().version, 2);

    // A non-owner roster change is visible to the policy (R3 would reject it).
    let (bad, _) = bob
        .commit(
            GID,
            &[],
            &[],
            Some(&roster(2, &[1, 2, 3], 3)),
            &aad("x"),
            false,
        )
        .unwrap();
    match process(a, &bad.commit) {
        Processed::Commit { summary, .. } => {
            assert_eq!(summary.gce_senders, vec!["member:1".to_string()])
        }
        p => panic!("{p:?}"),
    }
}

#[test]
fn g6_self_remove_by_reference() {
    let g = group_of(WirePolicy::MixedCiphertext, 3);
    let (a, bob, c) = (&g[0], &g[1], &g[2]);

    // The draft SelfRemove proposal is PublicMessage-only: unusable with *_CIPHERTEXT policies.
    let e = bob
        .leave_via_self_remove(GID)
        .expect_err("SelfRemove needs a plaintext outgoing policy");
    assert!(
        e.detail.contains("CannotSelfRemoveWithPureCiphertext"),
        "{e}"
    );

    // Leave = Remove(own leaf) proposal, by reference, as a PrivateMessage.
    let p = bob.leave(GID, &aad("leave")).unwrap().0;
    for m in [a, c] {
        match process(m, &p) {
            Processed::Proposal {
                what,
                aad: got,
                sender,
                ..
            } => {
                assert_eq!(what, "self_remove");
                assert_eq!(b(&got), aad("leave"));
                assert_eq!(sender, "member:1");
            }
            x => panic!("{x:?}"),
        }
    }
    // With a queued proposal, OpenMLS refuses to encrypt: the next sender MUST commit first.
    let e = a
        .encrypt(GID, b"x", &aad("x"))
        .expect_err("pending proposal blocks app messages");
    assert!(e.detail.contains("PendingProposal"), "{e}");
    let (out, _) = a
        .commit_pending_proposals(GID, &aad("commit-leave"))
        .unwrap();
    a.merge_pending(GID).unwrap();
    match process(c, &out.commit) {
        Processed::Commit { summary, .. } => assert_eq!(summary.removes, vec![1]),
        x => panic!("{x:?}"),
    }
    match process(bob, &out.commit) {
        Processed::Commit { summary, .. } => assert!(summary.self_removed),
        x => panic!("{x:?}"),
    }
    assert!(!bob.is_active(GID).unwrap());
    assert_eq!(export(a), export(c));
}

#[test]
fn g6_own_commit_fanned_back_is_own_private_message() {
    // Crash recovery (§6.5 1.4) cannot rely on OwnPendingCommit for PrivateMessage
    // commits: the author cannot decrypt its own commit, so match by bytes/hash.
    let g = group_of(WirePolicy::MixedCiphertext, 2);
    let (c, _) = g[0]
        .commit(GID, &[], &[], None, &aad("mine"), true)
        .unwrap();
    match process(&g[0], &c.commit) {
        Processed::Own { aad: got, epoch } => {
            assert_eq!(
                b(&got),
                aad("mine"),
                "aad is readable (unauthenticated) on own messages"
            );
            assert_eq!(epoch, 1);
        }
        p => panic!("{p:?}"),
    }
    assert!(
        g[0].has_pending_commit(GID).unwrap(),
        "processing own commit leaves it pending"
    );
    g[0].merge_pending(GID).unwrap();
    process(&g[1], &c.commit);
    assert_eq!(export(&g[0]), export(&g[1]));
}

#[test]
fn g6_other_commit_clears_own_pending_commit() {
    let g = group_of(WirePolicy::MixedCiphertext, 2);
    let (_mine, _) = g[0]
        .commit(GID, &[], &[], None, &aad("lost"), true)
        .unwrap();
    let (theirs, _) = g[1].commit(GID, &[], &[], None, &aad("won"), true).unwrap();
    g[1].merge_pending(GID).unwrap();
    assert!(matches!(
        process(&g[0], &theirs.commit),
        Processed::Commit { .. }
    ));
    assert!(!g[0].has_pending_commit(GID).unwrap());
    assert_eq!(export(&g[0]), export(&g[1]));
}

// ------------------------------------------------------------------ store (§5.3)

#[test]
fn store_every_failing_op_restores_snapshot() {
    let g = group_of(WirePolicy::MixedCiphertext, 2);
    let a = &g[0];
    let before = a.dump_rows();
    assert!(a
        .commit(GID, &[b"garbage".to_vec()], &[], None, b"", false)
        .is_err());
    assert!(a.join_welcome(b"garbage").is_err());
    assert!(a.external_join(b"garbage", b"").is_err());
    assert!(a.encrypt(b"no-such-group", b"x", b"").is_err());
    assert!(
        a.create_group(GID, &roster(1, &[1], 1)).is_err(),
        "duplicate group id"
    );
    let (r, d) = a.process(GID, b"garbage");
    assert!(r.is_err() && d.is_empty());
    assert_eq!(a.dump_rows(), before);
}

#[test]
fn store_diff_roundtrip_and_reload_continues_protocol() {
    let g = group_of(WirePolicy::MixedCiphertext, 2);
    let (a, bob) = (&g[0], &g[1]);
    // Persist A as a sequence of encoded diffs, the way the host would.
    let mut persisted = store::Rows::new();
    Diff::decode(&a.dump_rows().encode())
        .unwrap()
        .apply(&mut persisted);
    for i in 0..20 {
        let (m, d) = a.encrypt(GID, format!("m{i}").as_bytes(), b"").unwrap();
        Diff::decode(&d.encode()).unwrap().apply(&mut persisted);
        assert!(matches!(process(bob, &m), Processed::App { .. }));
    }
    let (c, d1) = a.commit(GID, &[], &[], None, b"", true).unwrap();
    let d2 = a.merge_pending(GID).unwrap();
    let mut both = d1.clone();
    both.merge(d2);
    both.apply(&mut persisted);
    process(bob, &c.commit);

    let rows = Diff {
        puts: persisted.into_iter().collect(),
        deletes: vec![],
    };
    let a2 = Engine::from_rows(&rows, WirePolicy::MixedCiphertext).unwrap();
    assert_eq!(a2.epoch(GID).unwrap(), a.epoch(GID).unwrap());
    assert_eq!(export(&a2), export(bob));
    let m = a2.encrypt(GID, b"after reload", b"").unwrap().0;
    assert!(matches!(process(bob, &m), Processed::App { .. }));
}

#[test]
fn store_rejected_but_decrypted_message_burns_its_key() {
    // Bob sends a Remove proposal for someone else: OpenMLS decrypts and
    // validates it, then our policy rejects it. OpenMLS already wrote the
    // advanced secret tree; run_keep persists that so a replay cannot decrypt.
    let g = group_of(WirePolicy::MixedCiphertext, 3);
    let (a, bob) = (&g[0], &g[1]);
    let p = bob.propose_remove(GID, 2, b"").unwrap().0;
    let (e, d) = process_err(a, &p);
    assert_eq!(e.code, "E_PROPOSAL_REJECTED");
    assert!(
        !d.is_empty(),
        "secret-tree write is reported even though the op failed"
    );
    let (e2, _) = process_err(a, &p);
    assert_eq!(
        e2.code, "E_PROCESS",
        "replay of a consumed generation fails: {e2}"
    );

    // With plain run() semantics (rollback), the same replay would decrypt again.
    let before = a.dump_rows();
    let c = &g[2];
    let p2 = bob.propose_remove(GID, 0, b"").unwrap().0;
    let snap = c.storage().values.read().unwrap().clone();
    let _ = c.process(GID, &b(&p2));
    *c.storage().values.write().unwrap() = snap; // what run() would do on Err
    let (again, _) = c.process(GID, &b(&p2));
    assert_eq!(
        again.unwrap_err().code,
        "E_PROPOSAL_REJECTED",
        "rolled-back key decrypts the replay"
    );
    let _ = before;
}

#[test]
fn store_welcome_roster_is_mandatory() {
    let a = dev(1, WirePolicy::MixedCiphertext);
    let bob = dev(2, WirePolicy::MixedCiphertext);
    a.create_group(GID, &roster(1, &[1, 2], 1)).unwrap();
    let (out, _) = a.commit(GID, &[kp(&bob)], &[], None, b"", false).unwrap();
    a.merge_pending(GID).unwrap();
    let gid = bob
        .join_welcome(&b(out.welcome.as_ref().unwrap()))
        .unwrap()
        .0;
    assert_eq!(gid, GID);
    assert_eq!(
        bob.roster(GID).unwrap().unwrap().members,
        vec![uid(1), uid(2)]
    );
    assert_eq!(bob.group_ids().unwrap(), vec![hex::encode(GID)]);
}
