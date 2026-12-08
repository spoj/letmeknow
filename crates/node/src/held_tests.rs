use super::*;
use crate::test_support::{TestNet, eventually, stop_node_tasks};
use crate::{INVITE_VALID, Node};
use lmk_core::provider::SqliteProvider;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

async fn members() -> (Node, Node, Bytes, UnboundedReceiver<Event>) {
    let net = TestNet::new();
    let alice = net.start_mem(9).await.0;
    let (bob, mut events) = net.start_mem(9).await;
    let gid = net.join_pair(&bob, &alice).await;
    stop_node_tasks(&alice).await;
    stop_node_tasks(&bob).await;
    while events.try_recv().is_ok() {}
    (alice, bob, gid, events)
}

async fn three() -> (Node, Node, Node, Bytes) {
    let net = TestNet::new();
    let bob = net.start_mem(1).await.0;
    let alice = net.start_mem(2).await.0;
    let carol = net.start_mem(3).await.0;
    let gid = bob.create(net.settings()).unwrap();
    for j in [&alice, &carol] {
        j.join(&bob.invite(&gid.0, INVITE_VALID, Some(&j.key().0)).await.unwrap(), None).await.unwrap();
    }
    for n in [&bob, &alice, &carol] {
        n.caught_up(&gid.0).await.unwrap();
        stop_node_tasks(n).await;
    }
    (bob, alice, carol, gid)
}

#[allow(clippy::too_many_arguments)]
fn seal_with(node: &Node, gid: &Bytes, joined: u64, seq: u64, epoch_seq: u64, prior_epoch: u64, prev: Option<(Bytes, u64)>, text: &str) -> (Bytes, Vec<u8>) {
    seal_payload(node, gid, joined, seq, epoch_seq, prior_epoch, prev, vec![], serde_json::json!({ "type": "message", "content": text }))
}

fn seal(node: &Node, gid: &Bytes, seq: u64, prev: Option<(Bytes, u64)>, text: &str) -> (Bytes, Vec<u8>) {
    seal_with(node, gid, 1, seq, seq, 0, prev, text)
}

#[allow(clippy::too_many_arguments)]
fn seal_payload(
    node: &Node,
    gid: &Bytes,
    joined: u64,
    seq: u64,
    epoch_seq: u64,
    prior_epoch: u64,
    prev: Option<(Bytes, u64)>,
    deps: Vec<lmk_proto::held::Ref>,
    payload: serde_json::Value,
) -> (Bytes, Vec<u8>) {
    let mut st = node.inner.lock();
    let g = st.group(&gid.0).unwrap();
    let header = Header {
        group: gid.clone(),
        author: Bytes(st.session.key().to_vec()),
        joined,
        seq,
        epoch: g.mls.epoch(),
        epoch_seq,
        prior_epoch,
        prev,
        deps,
        reply_to: None,
        payload,
    };
    let pt = header.encode();
    let State { provider, session, groups, .. } = &mut *st;
    let ct = groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &pt).unwrap();
    (Bytes(lmk_proto::held::id(&pt).to_vec()), ct)
}

fn depending(node: &Node, gid: &Bytes, joined: u64, dep: lmk_proto::held::Ref) -> (Bytes, Vec<u8>) {
    seal_payload(node, gid, joined, 1, 1, 0, None, vec![dep], serde_json::json!({ "type": "message", "content": "depending" }))
}

fn mark_swept(st: &mut State, gid: &[u8]) {
    let t = st.mono_ms();
    let g = st.group_mut(gid).unwrap();
    g.carrier_healthy = true;
    let epochs: Vec<u64> = g.epochs.keys().copied().collect();
    for ep in epochs {
        g.last_pull_started_mono.insert(ep, t);
    }
}

/// Equivocation (same seq / bad prev), forged signatures, replay suppression, and `unopened_key` codec round-trip.
#[tokio::test(flavor = "multi_thread")]
async fn equivocation_bad_prev_bad_sig_replay_and_key_codec() {
    let key = unopened_key(b"grp/slash", b"auth/slash", 12, 345);
    assert_eq!(parse_unopened_key(b"grp/slash", &key), Some((Bytes(b"auth/slash".to_vec()), 12, 345)));
    assert_eq!(parse_unopened_key(b"grp/slash", b"node/carrier/unopened/short"), None);
    assert_eq!(parse_unopened_key(b"grp/slash", &unopened_key(b"grp/slash", b"", 12, 345)), None);

    let (alice, bob, gid, mut events) = members().await;
    let (id1, ct1) = seal(&alice, &gid, 1, None, "first");
    let (id1_eq, ct1_eq) = seal(&alice, &gid, 1, None, "other");
    let (bad2, ct_bad2) = seal(&alice, &gid, 2, Some((Bytes(vec![0; 32]), 2)), "wrong prev");
    let (id2, ct2) = seal(&alice, &gid, 2, Some((id1.clone(), 2)), "right prev");
    let forge = |item: &[u8], n: u8| { let mut v = item.to_vec(); let at = v.len() - 100; v[at] ^= n; v };

    {
        let mut st = bob.inner.lock();
        st.advance_mono_ms(60_000);
        // 10 forged sigs do not spend Alice's bucket.
        for n in 1..=10 {
            assert!(bob.inner.take_one(&mut st, &gid.0, forge(&ct1, n)).unwrap().is_none());
        }
        assert!(bob.inner.take_one(&mut st, &gid.0, ct1.clone()).unwrap().is_some());
        bob.inner.deliver_ready(&mut st, &gid.0).unwrap();
        // Equivocation on seq 1 warns & keeps first; replay emits nothing.
        assert!(bob.inner.open_one(&mut st, &gid.0, ct1_eq).unwrap().is_none());
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, 1).unwrap(), Some(id1.clone()));
        assert!(st.record(&gid.0, &id1_eq.0).unwrap().is_none());
        assert!(st.events.iter().any(|e| matches!(e, Event::Warning { group: Some(g), text } if *g == gid && text.contains("two held messages as its seq 1"))));
        assert!(events.try_recv().is_err(), "step-scoped warning waits for Step::drop");

        // Replay after clearing seen emits zero duplicate events.
        st.events.clear();
        st.group_mut(&gid.0).unwrap().seen.clear();
        bob.inner.take(&mut st, &gid.0, vec![ct1]).unwrap();
        assert!(st.events.is_empty());

        // Bad prev warns & is rejected; valid seq 2 succeeds; forged copy in spent bucket does not replace valid.
        assert!(bob.inner.open_one(&mut st, &gid.0, ct_bad2).unwrap().is_none());
        assert!(st.record(&gid.0, &bad2.0).unwrap().is_none());
        assert!(st.events.iter().any(|e| matches!(e, Event::Warning { group: Some(g), text } if *g == gid && text.contains("prev is not its seq 1"))));

        let at = st.mono_ms();
        st.group_mut(&gid.0).unwrap().buckets.insert((alice.key(), 1), Bucket { messages: 0.0, bytes: 0.0, at });
        for item in [ct2.clone(), forge(&ct2, 1)] {
            let _ = bob.inner.take_one(&mut st, &gid.0, item);
        }
        st.advance_mono_ms(1_000);
        bob.inner.open_unopened(&mut st, &gid.0).unwrap();
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, 2).unwrap(), Some(id2));
    }
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Window buffering, flood-bucket refill, cross-author bucket & unopened-cap isolation, `open_all(ep)`, and drop on eviction.
#[tokio::test(flavor = "multi_thread")]
async fn window_bucket_isolation_per_author_caps_and_open_all() {
    let (bob, alice, carol, gid) = three().await;
    let ep = carol.epoch(&gid.0).unwrap();
    let (a1, ct_a1) = seal(&alice, &gid, 1, None, "a1");
    let (a501, ct_a501) = seal(&alice, &gid, WINDOW + 1, Some((Bytes(vec![0; 32]), ep)), "a501");
    let (a_far, ct_far) = seal_with(&alice, &gid, 1, 1 << 62, 1 << 62, 0, Some((Bytes(vec![0; 32]), ep)), "far");
    let (b1, ct_b1) = depending(&bob, &gid, 0, lmk_proto::held::Ref { key: alice.key(), joined: 1, seq: 1, id: a1.clone(), epoch: ep });

    {
        let mut st = carol.inner.lock();
        st.advance_mono_ms(60_000);
        // 1. Per-author unopened byte cap isolation: Bob's 32 MiB cap does not starve Alice.
        assert_eq!(st.put_unopened(&gid.0, bob.key(), 0, WINDOW + 1, ep, WINDOW + 1, vec![0; MAX_UNOPENED_PER_AUTHOR_BYTES]).unwrap(), PutUnopened::Stored);
        assert_eq!(st.put_unopened(&gid.0, bob.key(), 0, WINDOW + 2, ep, WINDOW + 2, vec![0; 1024]).unwrap(), PutUnopened::CapFull);
        assert_eq!(st.put_unopened(&gid.0, alice.key(), 1, WINDOW + 1, ep, WINDOW + 1, ct_a501.clone()).unwrap(), PutUnopened::Stored);
        st.drop_unopened(&gid.0, &(bob.key(), 0, WINDOW + 1)).unwrap();

        // 2. Spent bucket for Bob does not block Alice; bucket refill + `open_all(ep)` opens within-window while keeping far past-window buffered.
        let at = st.mono_ms();
        st.group_mut(&gid.0).unwrap().buckets.insert((bob.key(), 0), Bucket { messages: 0.0, bytes: 0.0, at });
        st.group_mut(&gid.0).unwrap().buckets.insert((alice.key(), 1), Bucket { messages: 0.0, bytes: 0.0, at });
        assert!(carol.inner.take_one(&mut st, &gid.0, ct_b1).unwrap().is_none());
        assert!(carol.inner.take_one(&mut st, &gid.0, ct_a1).unwrap().is_none());
        assert!(carol.inner.take_one(&mut st, &gid.0, ct_far).unwrap().is_none());
        // `open_all` for a prior epoch opens nothing; `open_all(ep)` opens a1 & a501 despite spent bucket, keeps far!
        carol.inner.open_all(&mut st, &gid.0, ep - 1).unwrap();
        assert!(st.record(&gid.0, &a1.0).unwrap().is_none());
        carol.inner.open_all(&mut st, &gid.0, ep).unwrap();
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, 1).unwrap(), Some(a1));
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, WINDOW + 1).unwrap(), Some(a501));
        assert_eq!(st.id_at(&gid.0, &bob.key().0, 0, 1).unwrap(), Some(b1));
        assert!(st.record(&gid.0, &a_far.0).unwrap().is_none(), "far past-window stays buffered");
        st.drop_unopened(&gid.0, &(alice.key(), 1, 1 << 62)).unwrap();
        assert!(st.group(&gid.0).unwrap().unopened_meta.is_empty());
    }
    for n in [bob, alice, carol] {
        n.shutdown().await.unwrap();
    }
}

/// `give_up()` sweep/health gate, causal delivery order, mutual dependency cycle breaking, third-party dep isolation,
/// and per-dep eviction/timeout preserving unrelated live-epoch dependencies (R1 Astra H8 / Neon H3).
#[tokio::test(flavor = "multi_thread")]
async fn give_up_sweep_gate_causal_order_cycles_and_per_dep_isolation() {
    // 1. Health & sweep gate + causal order + third-party dep isolation.
    {
        let (bob, alice, carol, gid) = three().await;
        let (ak, ep) = (alice.key(), carol.epoch(&gid.0).unwrap());
        let (a1, _) = seal(&alice, &gid, 1, None, "withheld");
        let (a2, ct_a2) = seal(&alice, &gid, 2, Some((a1, ep)), "second");
        let (b1, ct_b1) = depending(&bob, &gid, 0, lmk_proto::held::Ref { key: ak.clone(), joined: 1, seq: 2, id: a2.clone(), epoch: ep });
        let (b2, ct_b2) = seal_payload(&bob, &gid, 0, 2, 2, 0, Some((b1.clone(), ep)), vec![lmk_proto::held::Ref {
            key: ak.clone(), joined: 1, seq: 1_000_000_000, id: Bytes(vec![0xAA; 32]), epoch: ep,
        }], serde_json::json!({ "type": "message", "content": "huge-dep" }));

        {
            let mut st = carol.inner.lock();
            st.advance_mono_ms(60_000);
            for ct in [ct_a2, ct_b1, ct_b2] {
                assert!(carol.inner.open_one(&mut st, &gid.0, ct).unwrap().is_some());
            }
            st.advance_mono_ms(HOLD_OFF + 100);
            // Unhealthy carrier or pre-open sweep MUST NOT fire give_up!
            st.group_mut(&gid.0).unwrap().carrier_healthy = false;
            carol.inner.give_up(&mut st, &gid.0).unwrap();
            assert!(st.message(&gid.0, &a2.0).unwrap().is_none());
            st.group_mut(&gid.0).unwrap().carrier_healthy = true;
            let stale = st.mono_ms() - HOLD_OFF - 200;
            for e in st.group(&gid.0).unwrap().epochs.keys().copied().collect::<Vec<_>>() {
                st.group_mut(&gid.0).unwrap().last_pull_started_mono.insert(e, stale);
            }
            carol.inner.give_up(&mut st, &gid.0).unwrap();
            assert!(st.message(&gid.0, &a2.0).unwrap().is_none());

            // Post-open sweep + GIVE_UP: delivers [a2, b1, b2] causally without inflating Alice's `known` to 1e9!
            st.advance_mono_ms(GIVE_UP);
            mark_swept(&mut st, &gid.0);
            carol.inner.give_up(&mut st, &gid.0).unwrap();
            carol.inner.give_up(&mut st, &gid.0).unwrap();
            let a_auth = st.group(&gid.0).unwrap().author(&ak.0, 1).unwrap();
            assert_eq!(a_auth.known, 2, "third-party 1e9 dep must not inflate target known");
            let msgs: Vec<_> = st.messages(&gid.0).unwrap().into_iter().map(|m| (m.id, m.late, m.missing)).collect();
            assert_eq!(msgs, vec![
                (a2, false, vec![Seqs { key: ak, joined: 1, seqs: Ranges::range(1, 1) }]),
                (b1, false, vec![]),
                (b2, false, vec![]),
            ]);
        }
        for n in [bob, alice, carol] { n.shutdown().await.unwrap(); }
    }

    // 2. Mutual cycle breaks as `late: true` on `give_up`.
    {
        let (bob, alice, carol, gid) = three().await;
        let (ak, bk, ep) = (alice.key(), bob.key(), carol.epoch(&gid.0).unwrap());
        let (a1, ct1) = depending(&alice, &gid, 1, lmk_proto::held::Ref { key: bk, joined: 0, seq: 1, id: Bytes(vec![0; 32]), epoch: ep });
        let (b1, ct2) = depending(&bob, &gid, 0, lmk_proto::held::Ref { key: ak, joined: 1, seq: 1, id: a1.clone(), epoch: ep });
        {
            let mut st = carol.inner.lock();
            st.advance_mono_ms(60_000);
            assert!(carol.inner.open_one(&mut st, &gid.0, ct1).unwrap().is_some());
            assert!(carol.inner.open_one(&mut st, &gid.0, ct2).unwrap().is_some());
            st.advance_mono_ms(GIVE_UP);
            mark_swept(&mut st, &gid.0);
            carol.inner.give_up(&mut st, &gid.0).unwrap();
            assert_eq!([a1, b1].map(|id| st.message(&gid.0, &id.0).unwrap().is_some_and(|m| m.late)), [true, true]);
        }
        for n in [bob, alice, carol] { n.shutdown().await.unwrap(); }
    }

    // 3. R1 Astra H8 / Neon H3: Evicting `e_old` dep does NOT release live `e_cur` dep (Carol `known = 0`).
    {
        let net = TestNet::new();
        let (alice, bob, carol, dave) = (net.start_mem(1).await.0, net.start_mem(2).await.0, net.start_mem(3).await.0, net.start_mem(4).await.0);
        let gid = alice.create(net.settings()).unwrap();
        for p in [&bob, &carol, &dave] { p.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap(); }
        for n in [&alice, &bob, &carol, &dave] { n.caught_up(&gid.0).await.unwrap(); }
        let e_old = alice.epoch(&gid.0).unwrap();
        let dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[92; 32]).verifying_key().to_bytes().to_vec());
        alice.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap();
        for n in [&alice, &bob, &carol, &dave] { n.caught_up(&gid.0).await.unwrap(); stop_node_tasks(n).await; }
        let e_cur = alice.epoch(&gid.0).unwrap();
        let (bj, cj, dj) = {
            let st = alice.inner.read_state();
            let g = st.group(&gid.0).unwrap();
            (g.mls.joined(&bob.key().0).unwrap(), g.mls.joined(&carol.key().0).unwrap(), g.mls.joined(&dave.key().0).unwrap())
        };
        let (c1, ct_c1) = seal_with(&carol, &gid, cj, 1, 1, 0, None, "carol-live");
        let (d1, ct_d1) = seal_payload(&dave, &gid, dj, 1, 1, 0, None, vec![
            lmk_proto::held::Ref { key: bob.key(), joined: bj, seq: 1, id: Bytes(vec![0xBB; 32]), epoch: e_old },
            lmk_proto::held::Ref { key: carol.key(), joined: cj, seq: 1, id: c1.clone(), epoch: e_cur },
        ], serde_json::json!({ "type": "message", "content": "dave-two-deps" }));
        {
            let mut st = alice.inner.lock();
            st.advance_mono_ms(60_000);
            assert!(alice.inner.open_one(&mut st, &gid.0, ct_d1).unwrap().is_some());
            st.group_mut(&gid.0).unwrap().rec.evicted_epoch = Some(e_old);
            st.advance_mono_ms(GIVE_UP + 1_000);
            let t = st.mono_ms();
            let g = st.group_mut(&gid.0).unwrap();
            g.carrier_healthy = true;
            g.last_pull_started_mono.insert(e_old, t);
            g.last_pull_started_mono.remove(&e_cur);
            alice.inner.give_up(&mut st, &gid.0).unwrap();
            alice.inner.deliver_ready(&mut st, &gid.0).unwrap();
            assert!(st.message(&gid.0, &d1.0).unwrap().is_none(), "live e_cur dep must still hold d1");
            alice.inner.take(&mut st, &gid.0, vec![ct_c1]).unwrap();
            let (mc, md) = (st.message(&gid.0, &c1.0).unwrap().unwrap(), st.message(&gid.0, &d1.0).unwrap().unwrap());
            assert!(mc.index < md.index && !mc.late);
        }
        for n in [alice, bob, carol, dave] { n.shutdown().await.unwrap(); }
    }
}

/// Joiner exact baseline, >500 prior messages, out-of-order `tag_e` before `tag_{e-1}`, exact-baseline immutability
/// (Neon H2), cross-epoch equivocation (Opus L7), and `given_up -> epoch_skipped` remap (Opus L6).
#[tokio::test(flavor = "multi_thread")]
async fn joiner_baseline_out_of_order_tags_equivocation_and_remap() {
    // 1. Live joiner proves exact baseline without demanding pre-join history, and >500 dropped epoch_seq=1 reports only [501].
    {
        let net = TestNet::new();
        let (alice, bob, carol) = (net.start_mem(1).await.0, net.start_mem(2).await.0, net.start_mem(3).await.0);
        let gid = net.join_pair(&alice, &bob).await;
        let before = bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": "pre-join" }), None).await.unwrap();
        eventually("Alice got pre-join", Duration::from_secs(10), || alice.message(&gid.0, &before.0).unwrap().is_some()).await;
        carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        for n in [&alice, &bob, &carol] { n.caught_up(&gid.0).await.unwrap(); }
        let after = bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": "post-join" }), None).await.unwrap();
        eventually("Carol got post-join", Duration::from_secs(10), || carol.message(&gid.0, &after.0).unwrap().is_some()).await;
        assert!(carol.message(&gid.0, &before.0).unwrap().is_none() && carol.message(&gid.0, &after.0).unwrap().unwrap().missing.is_empty());
        let ba = carol.inner.read_state().group(&gid.0).unwrap().current(&bob.key().0).unwrap().clone();
        assert!(ba.baseline_exact && ba.baseline == 1);
        for n in [alice, bob, carol] { n.shutdown().await.unwrap(); }
    }

    // 2. Out-of-order tag pull (`tag_e` before `tag_{e-1}`), exact-baseline immutability, & Opus L7 equivocation.
    {
        let net = TestNet::new();
        let (bob, alice, carol) = (net.start_mem(1).await.0, net.start_mem(2).await.0, net.start_mem(3).await.0);
        let gid = bob.create(net.settings()).unwrap();
        alice.join(&bob.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        carol.join(&bob.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        for n in [&bob, &alice, &carol] { n.caught_up(&gid.0).await.unwrap(); }
        let own = carol.inner.read_state().group(&gid.0).unwrap().rec.since;
        let ep1 = carol.epoch(&gid.0).unwrap();
        let ak = alice.key();
        let aj = alice.inner.read_state().group(&gid.0).unwrap().mls.joined(&ak.0).unwrap();
        let (id501, ct501) = seal_with(&alice, &gid, aj, 501, 1, own - 1, Some((Bytes(vec![0x22; 32]), own - 1)), "e1-501");

        let dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[88; 32]).verifying_key().to_bytes().to_vec());
        bob.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap();
        for n in [&bob, &alice, &carol] { n.caught_up(&gid.0).await.unwrap(); stop_node_tasks(n).await; }
        let (id502, ct502) = seal_with(&alice, &gid, aj, 502, 1, ep1, Some((id501.clone(), ep1)), "e2-502");
        let (_, ct_bad_base) = seal_with(&alice, &gid, aj, 401, 1, own - 1, Some((Bytes(vec![0x12; 32]), own - 1)), "bad-base");
        let (_, ct_l7) = seal_with(&alice, &gid, aj, 502, 1, own - 1, Some((Bytes(vec![0x13; 32]), own - 1)), "l7-bad");

        let mut st = carol.inner.lock();
        carol.inner.take(&mut st, &gid.0, vec![ct502]).unwrap();
        let a = st.group(&gid.0).unwrap().author(&ak.0, aj).unwrap();
        assert!(!a.baseline_exact && a.baseline == 0 && a.gating_floor(own) == 500);
        assert!(st.message(&gid.0, &id502.0).unwrap().is_none());

        // Live `e-1` seq 501 arrives -> proves baseline 500 & delivers 501 then 502 in order!
        carol.inner.take(&mut st, &gid.0, vec![ct501]).unwrap();
        let a = st.group(&gid.0).unwrap().author(&ak.0, aj).unwrap();
        assert!(a.baseline_exact && a.baseline == 500);
        assert!(st.message(&gid.0, &id501.0).unwrap().is_some_and(|m| !m.late));
        assert!(st.message(&gid.0, &id502.0).unwrap().is_some_and(|m| !m.late));
        // Neon H2 & Opus L7 rejected without mutating exact baseline.
        assert!(carol.inner.open_one(&mut st, &gid.0, ct_bad_base).unwrap().is_none());
        assert!(carol.inner.open_one(&mut st, &gid.0, ct_l7).unwrap().is_none());
        assert_eq!(st.group(&gid.0).unwrap().author(&ak.0, aj).unwrap().baseline, 500);
        drop(st);
        for n in [bob, alice, carol] { n.shutdown().await.unwrap(); }
    }

    // 3. Opus L6: learning `epoch_bases` after `given_up` remaps into `epoch_skipped` and unlocks 501.
    {
        let (alice, bob, gid, _) = members().await;
        let ep = bob.epoch(&gid.0).unwrap();
        let (id2, ct2) = seal(&alice, &gid, 2, Some((Bytes(vec![0x21; 32]), ep)), "seq2");
        let (id501, ct501) = seal(&alice, &gid, WINDOW + 1, Some((Bytes(vec![0x22; 32]), ep)), "seq501");
        {
            let mut st = bob.inner.lock();
            st.group_mut(&gid.0).unwrap().author_mut(&alice.key().0, 1).unwrap().given_up.insert(1);
            assert!(bob.inner.take_one(&mut st, &gid.0, ct501).unwrap().is_none());
            bob.inner.take(&mut st, &gid.0, vec![ct2]).unwrap();
            assert!(st.record(&gid.0, &id2.0).unwrap().is_some() && st.record(&gid.0, &id501.0).unwrap().is_some());
            assert!(st.group(&gid.0).unwrap().author(&alice.key().0, 1).unwrap().epoch_skipped.get(&ep).is_some_and(|s| s.contains(1)));
        }
        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }
}

/// 0.28 Mandatory #6: Losing `epoch_seq = 1` unlocks `501` via `give_up()` AND `501`/`1001` via `drain_evicting_epoch()`.
#[tokio::test(flavor = "multi_thread")]
async fn lost_epoch_seq_1_unlocks_501_via_give_up_and_drain_evicting_epoch() {
    let (alice, bob, gid, _) = members().await;
    let ep = bob.epoch(&gid.0).unwrap();
    let (id1, _) = seal(&alice, &gid, 1, None, "drop-1");
    let (id2, ct2) = seal(&alice, &gid, 2, Some((id1, ep)), "m2");
    let (id501, ct501) = seal(&alice, &gid, WINDOW + 1, Some((Bytes(vec![0x33; 32]), ep)), "m501");
    let (id1001, ct1001) = seal(&alice, &gid, 2 * WINDOW + 1, Some((Bytes(vec![0x55; 32]), ep)), "m1001");
    {
        let mut st = bob.inner.lock();
        st.advance_mono_ms(60_000);
        assert!(bob.inner.take_one(&mut st, &gid.0, ct501).unwrap().is_none());
        assert!(bob.inner.take_one(&mut st, &gid.0, ct2).unwrap().is_some());
        st.advance_mono_ms(HOLD_OFF + 100);
        mark_swept(&mut st, &gid.0);
        bob.inner.give_up(&mut st, &gid.0).unwrap();
        assert!(st.message(&gid.0, &id2.0).unwrap().is_some() && st.record(&gid.0, &id501.0).unwrap().is_some());

        assert!(bob.inner.take_one(&mut st, &gid.0, ct1001).unwrap().is_none());
        bob.inner.drain_evicting_epoch(&mut st, &gid.0, ep, None).unwrap();
        assert!(st.group(&gid.0).unwrap().unopened_meta.is_empty() && st.record(&gid.0, &id1001.0).unwrap().is_some());
    }
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// 0.28 Mandatory #7 + F37 + R1/R2 Astra M5: Forged 1e9 dep cannot mute/OOM; 1e9 jump stays O(1) compact across
/// SQLite reload; `Control::Leave` signature validation & min-seq dedup; `Control::Invite` bounds & 64/author cap;
/// `Control::Lost` coalescing & bounded `list_range` over `node/seq/` without reading `node/message/`.
#[tokio::test(flavor = "multi_thread")]
async fn forged_dep_1e9_compact_jump_and_control_rules() {
    // 1. Control::Leave sig/dedup, Control::Invite caps, and Control::Lost coalescing + `list_range` without `node/message/`.
    {
        let (alice, bob, gid, _) = members().await;
        let (ak, bk, ep) = (alice.key(), bob.key(), bob.epoch(&gid.0).unwrap());
        let leave_sig = { let st = alice.inner.read_state(); st.group(&gid.0).unwrap().mls.leave(&st.session).unwrap() };
        let mk_h = |author: Bytes, joined: u64, seq: u64, payload| Header {
            group: gid.clone(), author, joined, seq, epoch: ep, epoch_seq: seq, prior_epoch: 0, prev: None, deps: vec![], reply_to: None, payload,
        };
        let mut st = bob.inner.lock();
        let me = st.me().to_vec();
        let bj = st.group(&gid.0).unwrap().mls.joined(&me).unwrap();
        let run = |st: &mut State, h: &Header| {
            let State { provider, groups, events, .. } = st;
            control_in_parts(provider, &me, groups.get_mut(&gid.0).unwrap(), events, &gid.0, h).unwrap()
        };

        // Forged/short Leave rejected; valid Leave deduplicates & keeps min seq.
        run(&mut st, &mk_h(ak.clone(), 1, 1, serde_json::to_value(Control::Leave { sig: Bytes(vec![0xFF; 64]) }).unwrap()));
        run(&mut st, &mk_h(ak.clone(), 1, 2, serde_json::to_value(Control::Leave { sig: Bytes(vec![0xFF; 10]) }).unwrap()));
        assert!(st.group(&gid.0).unwrap().left(&ak.0).is_none());
        let good = serde_json::to_value(Control::Leave { sig: leave_sig.clone() }).unwrap();
        run(&mut st, &mk_h(ak.clone(), 1, 3, good.clone()));
        run(&mut st, &mk_h(ak.clone(), 1, 2, good));
        assert_eq!(st.group(&gid.0).unwrap().left(&ak.0), Some((2, &leave_sig)));

        // Invite expires=u64::MAX rejected; per-author cap = MAX_INVITES_PER_AUTHOR.
        run(&mut st, &mk_h(ak.clone(), 1, 5, serde_json::to_value(Control::Invite { hash: Bytes(vec![1; 32]), expires: u64::MAX }).unwrap()));
        assert!(!st.group(&gid.0).unwrap().rec.invites.iter().any(|r| r.expires == u64::MAX));
        let exp = lmk_proto::clock::corrected() + 60_000;
        for i in 0..80u8 {
            let mut h = vec![0u8; 32]; h[0] = i;
            run(&mut st, &mk_h(ak.clone(), 1, 10 + i as u64, serde_json::to_value(Control::Invite { hash: Bytes(h), expires: exp }).unwrap()));
        }
        assert_eq!(st.group(&gid.0).unwrap().rec.invites.iter().filter(|r| r.by == ak).count(), MAX_INVITES_PER_AUTHOR);

        // Control::Lost coalesces 256 dup entries, uses `node/seq/` list_range without reading `node/message/`, skips controls!
        let mut expected_ids = Vec::new();
        for seq in [12u64, 13, 15, 16, 10_000] {
            let is_ctrl = seq == 15;
            let id = Bytes(vec![(seq & 0xFF) as u8; 32]);
            let payload = if is_ctrl { serde_json::json!({ "type": "leave", "sig": Bytes(vec![0; 64]) }) } else { serde_json::json!({ "type": "message", "content": format!("m{seq}") }) };
            let rec = Record { id: id.clone(), header: mk_h(bk.clone(), bj, seq, payload), opened: crate::now(), released_deps: vec![], send_failed: false, delivered: None };
            st.store(&gid.0, &rec).unwrap();
            st.provider.delete(&record_key(&gid.0, &id.0)).unwrap();
            if !is_ctrl { expected_ids.push(id); }
        }
        {
            let a = st.group_mut(&gid.0).unwrap().author_mut(&me, bj).unwrap();
            a.held = Ranges::range(1, 10_000);
            a.known = 10_000;
        }
        st.events.clear();
        let dup: Vec<_> = (0..64).map(|_| Seqs { key: bk.clone(), joined: bj, seqs: Ranges::range(1, 20_000) }).collect();
        run(&mut st, &mk_h(ak.clone(), 1, 1, serde_json::to_value(Control::Lost { lost: dup }).unwrap()));
        let lost = st.events.iter().find_map(|e| match e { Event::Lost(l) => Some(l), _ => None }).unwrap();
        assert_eq!((lost.messages.len(), &lost.messages[0].ids), (1, &expected_ids));
        drop(st);
        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    // 2. Forged 1e9 dep releases on eviction without muting target; 1e9 jump stays O(1) compact across SQLite reload.
    {
        let net = TestNet::new();
        let (bob, alice) = (net.start_mem(1).await.0, net.start_mem(2).await.0);
        let gid = net.join_pair(&bob, &alice).await;
        let e0 = bob.epoch(&gid.0).unwrap();
        let (a1, ct1) = seal(&alice, &gid, 1, None, "seq1");
        let dev1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[71; 32]).verifying_key().to_bytes().to_vec());
        bob.change_settings(&gid.0, |s| s.admitted.push(dev1.clone())).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        let (_, ct_big) = seal_with(&alice, &gid, 1, 1_000_000_000, 1, e0, Some((Bytes(vec![0x77; 32]), e0)), "jump");
        {
            let mut st = bob.inner.lock();
            bob.inner.take(&mut st, &gid.0, vec![ct1, ct_big]).unwrap();
            assert!(st.message(&gid.0, &a1.0).unwrap().is_some());
        }
        let dev2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[72; 32]).verifying_key().to_bytes().to_vec());
        bob.change_settings(&gid.0, |s| s.admitted.push(dev2.clone())).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
        let st = bob.inner.read_state();
        let reloaded: crate::Rec = crate::get(&st.provider, &crate::rec_key(&gid.0)).unwrap().unwrap();
        let a = reloaded.authors.iter().find(|a| a.key == alice.key() && a.joined == 1).unwrap();
        assert_eq!((a.lost.clone(), a.lost.ranges().len()), (Ranges::range(2, 999_999_999), 1));
        drop(st);
        bob.shutdown().await.unwrap();
        alice.shutdown().await.unwrap();
    }
}

/// R1 Astra H4: `deliver_in_parts()` savepoint rolls back on failure at EITHER `node/delivered/` OR `node/message/`
/// and delivers exactly once on retry.
#[tokio::test(flavor = "multi_thread")]
async fn deliver_in_parts_savepoint_rollback_and_once_on_retry() {
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let net = TestNet::new();
    let alice = net.start_mem(1).await.0;
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    let gid = net.join_pair(&bob, &alice).await;
    stop_node_tasks(&alice).await;
    stop_node_tasks(&bob).await;

    let (id1, ct1) = seal(&alice, &gid, 1, None, "atomic");
    let (rec, idx0) = {
        let mut st = bob.inner.lock();
        assert!(bob.inner.open_one(&mut st, &gid.0, ct1).unwrap().is_some());
        (st.record(&gid.0, &id1.0).unwrap().unwrap(), st.group(&gid.0).unwrap().rec.index)
    };
    let trig = rusqlite::Connection::open(&bob_db).unwrap();
    for (name, prefix) in [("f_del", "6e6f64652f64656c6976657265642f"), ("f_msg", "6e6f64652f6d6573736167652f")] {
        let n = prefix.len() / 2;
        trig.execute_batch(&format!("CREATE TRIGGER {name} BEFORE INSERT ON lmk WHEN SUBSTR(NEW.key,1,{n})=X'{prefix}' BEGIN SELECT RAISE(ABORT,'{name}'); END;")).unwrap();
        {
            let mut st = bob.inner.lock();
            assert!(bob.inner.deliver_in(&mut st, &gid.0, rec.clone()).is_err());
            assert!(!st.group(&gid.0).unwrap().author(&alice.key().0, 1).unwrap().delivered.contains(1));
            assert_eq!((st.group(&gid.0).unwrap().rec.index, st.events.len()), (idx0, 0));
            assert!(st.provider.get(&delivered_key(&gid.0, idx0 + 1)).unwrap().is_none());
        }
        trig.execute_batch(&format!("DROP TRIGGER {name};")).unwrap();
    }
    {
        let mut st = bob.inner.lock();
        bob.inner.deliver_ready(&mut st, &gid.0).unwrap();
        assert_eq!(st.events.iter().filter(|e| matches!(e, Event::Message(m) if m.id == id1)).count(), 1);
        assert_eq!(st.message(&gid.0, &id1.0).unwrap().unwrap().index, idx0 + 1);
    }
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// R1 Astra M4/Opus L9 + R2 Astra M4: Persisted `epoch_quotas` survive restart, enforce chat cap while permitting
/// `Control::Leave` in control headroom, and never double-charge total `msgs`/`bytes` when replaying a buffered item.
#[tokio::test(flavor = "multi_thread")]
async fn persisted_epoch_quotas_control_headroom_and_replay_no_double_charge() {
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let net = TestNet::new();
    let alice = net.start_mem(1).await.0;
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    let gid = net.join_pair(&bob, &alice).await;
    stop_node_tasks(&alice).await;
    stop_node_tasks(&bob).await;

    let (ak, ep) = (alice.key(), bob.epoch(&gid.0).unwrap());
    let (id1, ct1) = seal(&alice, &gid, 1, None, "q1");
    let (id_big, ct_big) = seal_with(&alice, &gid, 1, WINDOW + 2, WINDOW + 2, 0, Some((Bytes(vec![1; 32]), ep)), &"x".repeat(1 << 20));
    let (ct1_len, big_len) = (ct1.len(), ct_big.len());
    {
        let mut st = bob.inner.lock();
        bob.inner.take(&mut st, &gid.0, vec![ct1]).unwrap();
        assert!(!bob.inner.take_from_carrier(&mut st, &gid.0, ct_big.clone()).unwrap());
        let qk = (ak.clone(), 1, ep);
        let q = st.group_mut(&gid.0).unwrap().epoch_quotas.get_mut(&qk).unwrap();
        assert_eq!((q.msgs, q.chat_msgs, q.bytes, q.chat_bytes), (2, 1, ct1_len + big_len, ct1_len));
        // Push total bytes right up to ceiling so a double-charge on replay would reject!
        q.bytes = MAX_AUTHOR_EPOCH_BYTES + CONTROL_EPOCH_HEADROOM_BYTES - (16 << 10);
        let q_save = q.clone();
        crate::put(&st.provider, &crate::carrier::quota_key(&gid.0, ep, &ak.0, 1), &q_save).unwrap();
        st.group_mut(&gid.0).unwrap().author_mut(&ak.0, 1).unwrap().epoch_skipped.insert(ep, Ranges::range(2, WINDOW + 1));
        st.save(&gid.0).unwrap();
    }
    bob.shutdown().await.unwrap();

    // Restart Bob: replaying `ct_big` opens without double-charging `msgs`/`bytes`; chat at ceiling rejects while Leave succeeds!
    let bob2 = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    stop_node_tasks(&bob2).await;
    let bytes_before = bob2.inner.read_state().group(&gid.0).unwrap().epoch_quotas[&(ak.clone(), 1, ep)].bytes;
    {
        let mut st = bob2.inner.lock();
        assert!(!bob2.inner.take_from_carrier(&mut st, &gid.0, ct_big).unwrap());
        assert!(st.record(&gid.0, &id_big.0).unwrap().is_some());
        let q = &st.group(&gid.0).unwrap().epoch_quotas[&(ak.clone(), 1, ep)];
        assert_eq!((q.msgs, q.bytes, q.chat_msgs, q.chat_bytes), (2, bytes_before, 2, ct1_len + big_len));

        // At exact chat ceiling: chat rejects, `Control::Leave` succeeds inside control headroom!
        st.group_mut(&gid.0).unwrap().epoch_quotas.insert((ak.clone(), 1, ep), AuthorEpochQuota {
            msgs: MAX_AUTHOR_EPOCH_MSGS, bytes: MAX_AUTHOR_EPOCH_BYTES, chat_msgs: MAX_AUTHOR_EPOCH_MSGS, chat_bytes: MAX_AUTHOR_EPOCH_BYTES,
        });
        let (_, chat_ct) = seal(&alice, &gid, 2, Some((id1.clone(), ep)), "over-cap");
        assert!(bob2.inner.take_one(&mut st, &gid.0, chat_ct).unwrap().is_none());
        let leave_sig = { let sa = alice.inner.read_state(); sa.group(&gid.0).unwrap().mls.leave(&sa.session).unwrap() };
        let (lid, lct) = seal_payload(&alice, &gid, 1, 2, 2, 0, Some((id1, ep)), vec![], serde_json::to_value(Control::Leave { sig: leave_sig }).unwrap());
        assert!(bob2.inner.take_one(&mut st, &gid.0, lct).unwrap().is_some() && st.record(&gid.0, &lid.0).unwrap().is_some());
    }
    alice.shutdown().await.unwrap();
    bob2.shutdown().await.unwrap();
}

/// N1 + Board #28/#29 mandatory guards: Out-of-window `CapFull` drop advances & persists `author.known` + `epoch_dropped`,
/// reports `Event::Lost` & `Message.missing` on eviction; `purge_held_above_final_seqs_in` clamps `known`, `epoch_opened`,
/// and `epoch_dropped` to `final_seq`.
#[tokio::test(flavor = "multi_thread")]
async fn capfull_out_of_window_drop_and_purge_final_seqs_clamp() {
    let net = TestNet::new();
    let bob = net.start_mem(1).await.0;
    let alice = net.start_mem(2).await.0;
    let (carol, mut carol_rx) = net.start_mem(3).await;
    let gid = bob.create(net.settings()).unwrap();
    for j in [&alice, &carol] { j.join(&bob.invite(&gid.0, INVITE_VALID, Some(&j.key().0)).await.unwrap(), None).await.unwrap(); }
    for n in [&bob, &alice, &carol] { n.caught_up(&gid.0).await.unwrap(); }
    let ep = carol.epoch(&gid.0).unwrap();
    let ak = alice.key();
    let aj = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&ak.0).unwrap();

    // 1. >500 items stored under 2000-item per-author cap; 32 MiB CapFull drop advances & persists `known` + `epoch_dropped`.
    let dropped_seq = WINDOW + 2;
    let (_, ct_ovf) = seal(&alice, &gid, dropped_seq, Some((Bytes(vec![0x55; 32]), ep)), "ovf");
    {
        let mut st = carol.inner.lock();
        for i in 1..=600u64 {
            assert_eq!(st.put_unopened(&gid.0, bob.key(), 0, WINDOW + i, ep, WINDOW + i, vec![0; 64]).unwrap(), PutUnopened::Stored);
        }
        assert_eq!(st.put_unopened(&gid.0, ak.clone(), aj, WINDOW + 1, ep, WINDOW + 1, vec![0; MAX_UNOPENED_PER_AUTHOR_BYTES]).unwrap(), PutUnopened::Stored);
        assert!(!carol.inner.take_from_carrier(&mut st, &gid.0, ct_ovf).unwrap());
        let rec: crate::Rec = crate::get(&st.provider, &crate::rec_key(&gid.0)).unwrap().unwrap();
        let pa = rec.authors.iter().find(|a| a.key == ak && a.joined == aj).unwrap();
        assert_eq!((pa.known, pa.epoch_dropped.get(&ep).copied()), (dropped_seq, Some((0, dropped_seq))));
        for k in st.group(&gid.0).unwrap().unopened_meta.keys().cloned().collect::<Vec<_>>() {
            st.drop_unopened(&gid.0, &k).unwrap();
        }
    }
    while carol_rx.try_recv().is_ok() {}

    // 2. Evicting `ep` emits `Event::Lost` + populates `Message.missing` on subsequent message.
    for _ in 0..2 {
        bob.inner.commit(&gid.0, |_, _| Ok(Some(core::Change::default()))).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
        carol.caught_up(&gid.0).await.unwrap();
    }
    let mut saw_lost = false;
    while let Ok(ev) = carol_rx.try_recv() {
        if let Event::Lost(l) = ev && l.messages.iter().any(|m| m.from.key == ak && m.seqs.contains(dropped_seq)) {
            saw_lost = true;
        }
    }
    assert!(saw_lost && carol.inner.read_state().group(&gid.0).unwrap().author(&ak.0, aj).unwrap().lost.contains(dropped_seq));
    alice.caught_up(&gid.0).await.unwrap();
    stop_node_tasks(&carol).await;
    let (_, ct_after) = seal_with(&alice, &gid, aj, dropped_seq + 1, 1, ep, Some((Bytes(vec![0x66; 32]), ep)), "after");
    carol.inner.take(&mut carol.inner.lock(), &gid.0, vec![ct_after]).unwrap();
    assert!(carol.messages(&gid.0).unwrap().iter().find(|m| m.seq == dropped_seq + 1).unwrap().missing.iter().any(|s| s.key == ak && s.seqs.contains(dropped_seq)));

    // 3. Board #28/#29 guard: `purge_held_above_final_seqs` clamps `known`, `epoch_opened`, and `epoch_dropped`.
    {
        let mut st = carol.inner.lock();
        let cur_ep = st.group(&gid.0).unwrap().mls.epoch();
        let bk = bob.key();
        let bj = st.group(&gid.0).unwrap().mls.joined(&bk.0).unwrap();
        {
            let a = st.group_mut(&gid.0).unwrap().author_mut(&bk.0, bj).unwrap();
            a.delivered.insert(1);
            a.held.insert(1);
            a.known = 600;
            a.epoch_bases.insert(cur_ep, (0, cur_ep));
            a.epoch_opened.insert(cur_ep, Ranges::range(1, 1).union(&Ranges::range(7, 7)));
            a.epoch_dropped.insert(cur_ep, (0, 600));
        }
        st.save(&gid.0).unwrap();
        assert!(st.purge_held_above_final_seqs(&gid.0, &[(bk.clone(), 3)]).unwrap());
        let a = st.group(&gid.0).unwrap().author(&bk.0, bj).unwrap();
        assert_eq!((a.known, a.epoch_opened.get(&cur_ep).cloned(), a.epoch_dropped.get(&cur_ep).copied()), (3, Some(Ranges::range(1, 1)), Some((0, 3))));
    }
    for n in [bob, alice, carol] { n.shutdown().await.unwrap(); }
}

thread_local! {
    static TEST_WALL_CLOCK_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
fn test_wall_clock_now() -> u64 {
    let v = TEST_WALL_CLOCK_MS.get();
    if v != 0 { v } else { std::time::SystemTime::now().duration_since(std::time::SystemTime::UNIX_EPOCH).unwrap().as_millis() as u64 }
}
struct WallClockGuard;
impl Drop for WallClockGuard { fn drop(&mut self) { TEST_WALL_CLOCK_MS.set(0); } }
fn install_test_wall_clock(ms: u64) -> WallClockGuard {
    TEST_WALL_CLOCK_MS.set(ms);
    lmk_proto::clock::set(test_wall_clock_now);
    WallClockGuard
}

/// B-M1: Backward wall-clock steps never freeze buckets/Evict; forward wall-clock excursions followed by correction
/// never latch future timestamps into `Delivered.at`/`rec.updated`/`Record.opened` or wedge `give_up` across restart.
#[tokio::test(flavor = "current_thread")]
async fn wall_clock_backward_and_forward_excursion_mono_immunity() {
    let dir = tempfile::tempdir().unwrap();
    let carol_db = dir.path().join("carol.db");
    let net = TestNet::new();
    let bob = net.start_mem(1).await.0;
    let alice = net.start_mem(2).await.0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;
    let gid = bob.create(net.settings()).unwrap();
    for j in [&alice, &carol] { j.join(&bob.invite(&gid.0, INVITE_VALID, Some(&j.key().0)).await.unwrap(), None).await.unwrap(); }
    for n in [&bob, &alice, &carol] { n.caught_up(&gid.0).await.unwrap(); }
    stop_node_tasks(&bob).await;
    stop_node_tasks(&alice).await;

    let t0 = crate::now();
    let far = t0 + 10 * 86_400_000;
    let _guard = install_test_wall_clock(t0);
    let (ak, bk, ep) = (alice.key(), bob.key(), carol.epoch(&gid.0).unwrap());
    let (a1, _) = seal(&alice, &gid, 1, None, "drop-a1");
    let (a2, ct_a2) = seal(&alice, &gid, 2, Some((a1, ep)), "a2-future");
    let (b1, ct_b1) = seal_with(&bob, &gid, 0, 1, 1, 0, None, "b1-t0");
    let (d1, _) = seal_with(&bob, &gid, 0, 2, 2, 0, Some((b1.clone(), ep)), "drop-d1");
    let (d2, ct_d2) = seal_with(&bob, &gid, 0, 3, 3, 0, Some((d1, ep)), "d2-future");

    // 1. Forward excursion F -> open `a2`, then correct back to T0 -> new opens/sends/updates stamp T0, NOT F!
    TEST_WALL_CLOCK_MS.set(far);
    {
        let mut st = carol.inner.lock();
        let _ = st.mono_ms();
        assert!(carol.inner.open_one(&mut st, &gid.0, ct_a2).unwrap().is_some());
        assert_eq!(st.record(&gid.0, &a2.0).unwrap().unwrap().opened, far);
    }
    TEST_WALL_CLOCK_MS.set(t0);
    {
        let mut st = carol.inner.lock();
        carol.inner.take(&mut st, &gid.0, vec![ct_b1]).unwrap();
        let rb = st.record(&gid.0, &b1.0).unwrap().unwrap();
        assert_eq!((rb.opened, rb.delivered.unwrap().at), (t0, t0));
        let c1 = carol.inner.send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "c1" }), None, None).unwrap();
        let rc = st.record(&gid.0, &c1.0).unwrap().unwrap();
        assert_eq!((rc.opened, rc.delivered.unwrap().at), (t0, t0));
        let g = st.group_mut(&gid.0).unwrap();
        g.rec.stirred = true;
        g.rec.updated = 0;
    }
    carol.inner.merge(&gid.0).await.unwrap();
    assert_eq!(carol.inner.read_state().group(&gid.0).unwrap().rec.updated, t0);
    stop_node_tasks(&carol).await;

    // 2. Backward step Δ = -1 h: buckets & Evict still advance monotonically, and same-process `give_up` unblocks `a2`!
    {
        let mut st = carol.inner.lock();
        let m0 = st.mono_ms();
        while st.group_mut(&gid.0).unwrap().sending.take(0, 1.0, m0) {}
        assert!(matches!(carol.inner.send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "blk" }), None, None).unwrap_err().downcast_ref::<crate::SendError>(), Some(crate::SendError::Rate)));
        TEST_WALL_CLOCK_MS.set(t0 - 3_600_000);
        st.advance_mono_ms(HOLD_OFF + 1_000);
        carol.inner.send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "ok-backstep" }), None, None).unwrap();
        mark_swept(&mut st, &gid.0);
        carol.inner.give_up(&mut st, &gid.0).unwrap();
        assert_eq!(st.message(&gid.0, &a2.0).unwrap().unwrap().missing, vec![Seqs { key: ak, joined: 1, seqs: Ranges::range(1, 1) }]);
    }

    // 3. Persisted future `Record.opened == F` across restart still unblocks `give_up` after fresh post-restart sweep!
    TEST_WALL_CLOCK_MS.set(far);
    assert!(carol.inner.open_one(&mut carol.inner.lock(), &gid.0, ct_d2).unwrap().is_some());
    carol.shutdown().await.unwrap();
    TEST_WALL_CLOCK_MS.set(t0);
    let carol2 = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;
    stop_node_tasks(&carol2).await;
    carol2.inner.read_group(&gid.0).await.unwrap();
    {
        let mut st = carol2.inner.lock();
        st.advance_mono_ms(HOLD_OFF + 100);
        carol2.inner.give_up(&mut st, &gid.0).unwrap();
        assert!(st.message(&gid.0, &d2.0).unwrap().is_none(), "post-restart give_up requires fresh sweep");
        mark_swept(&mut st, &gid.0);
        carol2.inner.give_up(&mut st, &gid.0).unwrap();
        assert_eq!(st.message(&gid.0, &d2.0).unwrap().unwrap().missing, vec![Seqs { key: bk, joined: 0, seqs: Ranges::range(2, 2) }]);
    }
    for n in [bob, alice, carol2] { n.shutdown().await.unwrap(); }
}
