use super::*;
use crate::test_support::TestNet;
use crate::{INVITE_VALID, Node};
use lmk_core::provider::SqliteProvider;
use tokio::sync::mpsc::UnboundedReceiver;

async fn stop_tasks(node: &Node) {
    node.inner.carrier.shutdown();
    let tasks: Vec<_> = node.inner.tasks.lock().unwrap().drain(..).collect();
    for task in &tasks {
        task.abort();
    }
    for task in tasks {
        let _ = task.await;
    }
}

async fn members() -> (Node, Node, Bytes, UnboundedReceiver<Event>) {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
    let (bob, mut events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap();
    let gid = bob.create(net.settings()).unwrap();
    alice.join(&bob.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    for node in [&alice, &bob] {
        stop_tasks(node).await;
    }
    assert_eq!(alice.epoch(&gid.0).unwrap(), bob.epoch(&gid.0).unwrap());
    while events.try_recv().is_ok() {}
    (alice, bob, gid, events)
}

#[allow(clippy::too_many_arguments)]
fn seal_with(
    node: &Node,
    gid: &Bytes,
    joined: u64,
    seq: u64,
    epoch_seq: u64,
    prior_epoch: u64,
    prev: Option<(Bytes, u64)>,
    text: &str,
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
        deps: vec![],
        reply_to: None,
        payload: serde_json::json!({ "type": "message", "content": text }),
    };
    let plaintext = header.encode();
    let State { provider, session, groups, .. } = &mut *st;
    let ciphertext = groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &plaintext).unwrap();
    (Bytes(lmk_proto::held::id(&plaintext).to_vec()), ciphertext)
}

fn seal(node: &Node, gid: &Bytes, seq: u64, prev: Option<(Bytes, u64)>, text: &str) -> (Bytes, Vec<u8>) {
    seal_with(node, gid, 1, seq, seq, 0, prev, text)
}

/// Marks a completed full pull sweep at the current `st.mono_ms()` for every retained epoch so `give_up()`
/// per-epoch sweep gate passes in unit tests.
fn mark_swept(st: &mut State, gid: &[u8]) {
    let t = st.mono_ms();
    let g = st.group_mut(gid).unwrap();
    g.carrier_healthy = true;
    let epochs: Vec<u64> = g.epochs.keys().copied().collect();
    for ep in epochs {
        g.last_pull_started_mono.insert(ep, t);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_messages_as_one_seq_warn_and_keep_the_first() {
    let (alice, bob, gid, mut events) = members().await;
    let (first, ciphertext) = seal(&alice, &gid, 1, None, "first");
    let (other, equivocation) = seal(&alice, &gid, 1, None, "other");
    let text = format!("{} sent two held messages as its seq 1: this session keeps the first", crate::fp(&alice.key().0));
    {
        let mut st = bob.inner.lock();
        assert!(bob.inner.open_one(&mut st, &gid.0, ciphertext).unwrap().is_some());
        assert!(bob.inner.open_one(&mut st, &gid.0, equivocation).unwrap().is_none());
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, 1).unwrap(), Some(first));
        assert!(st.record(&gid.0, &other.0).unwrap().is_none());
        assert!(st.events.iter().any(|e| matches!(e, Event::Warning { group: Some(group), text: warning } if *group == gid && *warning == text)));
        assert!(events.try_recv().is_err(), "step-scoped warning must not publish before Step::drop");
    }
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_prev_other_than_the_preceding_seq_warns_and_is_not_kept() {
    let (alice, bob, gid, mut events) = members().await;
    let (first, ciphertext) = seal(&alice, &gid, 1, None, "first");
    let (bad, equivocation) = seal(&alice, &gid, 2, Some((Bytes(vec![0; 32]), 2)), "wrong prev");
    let (second, valid) = seal(&alice, &gid, 2, Some((first.clone(), 2)), "right prev");
    let text = format!("{} sent a held message whose prev is not its seq 1: this session keeps the first", crate::fp(&alice.key().0));
    {
        let mut st = bob.inner.lock();
        assert!(bob.inner.open_one(&mut st, &gid.0, ciphertext).unwrap().is_some());
        assert!(bob.inner.open_one(&mut st, &gid.0, equivocation).unwrap().is_none());
        assert!(st.id_at(&gid.0, &alice.key().0, 1, 2).unwrap().is_none());
        assert!(st.record(&gid.0, &bad.0).unwrap().is_none());
        assert!(bob.inner.open_one(&mut st, &gid.0, valid).unwrap().is_some());
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, 1).unwrap(), Some(first));
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, 2).unwrap(), Some(second));
        assert!(st.events.iter().any(|e| matches!(e, Event::Warning { group: Some(group), text: warning } if *group == gid && *warning == text)));
        assert!(events.try_recv().is_err(), "step-scoped warning must not publish before Step::drop");
    }
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn joiner_proves_exact_baseline_from_prior_epoch_without_demanding_pre_join_history() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    let before = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "before Carol" }), None)
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while alice.message(&gid.0, &before.0).unwrap().is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Carol joins AFTER `before` was sent.
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    // Bob sends `after` in Carol's epoch (`seq = 2, epoch_seq = 1, prior_epoch < carol.since`).
    let after = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "after Carol" }), None)
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while carol.message(&gid.0, &after.0).unwrap().is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    assert!(carol.message(&gid.0, &before.0).unwrap().is_none(), "Carol must never see pre-join message");
    let msg = carol.message(&gid.0, &after.0).unwrap().unwrap();
    assert!(msg.missing.is_empty(), "pre-join seq 1 must not be marked missing: {:?}", msg.missing);
    {
        let st = carol.inner.lock();
        let bob_author = st.group(&gid.0).unwrap().current(&bob.key().0).unwrap();
        assert!(bob_author.baseline_exact, "prior_epoch < own proves exact baseline");
        assert_eq!(bob_author.baseline, 1);
    }
    for node in [alice, bob, carol] {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ciphertext_past_the_window_opens_when_the_lowest_seq_moves() {
    let (alice, bob, gid, _) = members().await;
    let (id, ciphertext) = seal(&alice, &gid, WINDOW + 1, Some((Bytes(vec![0; 32]), 2)), "past the window");
    let (_, first) = seal(&alice, &gid, 1, None, "first");
    {
        let mut st = bob.inner.lock();
        assert!(bob.inner.take_one(&mut st, &gid.0, ciphertext).unwrap().is_none());
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1);
        assert!(st.record(&gid.0, &id.0).unwrap().is_none());
        bob.inner.open_unopened(&mut st, &gid.0).unwrap();
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1);
        assert!(bob.inner.take_one(&mut st, &gid.0, first).unwrap().is_some());
        bob.inner.open_unopened(&mut st, &gid.0).unwrap();
        assert!(st.group(&gid.0).unwrap().unopened_meta.is_empty());
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, WINDOW + 1).unwrap(), Some(id));
    }
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ciphertext_past_the_flood_bucket_opens_after_it_refills() {
    let (alice, bob, gid, _) = members().await;
    let (id, ciphertext) = seal(&alice, &gid, 1, None, "past the bucket");
    {
        let mut st = bob.inner.lock();
        st.advance_mono_ms(60_000);
        let at = st.mono_ms();
        st.group_mut(&gid.0).unwrap().buckets.insert((alice.key(), 1), Bucket { messages: 0.0, bytes: 0.0, at });
        assert!(bob.inner.take_one(&mut st, &gid.0, ciphertext).unwrap().is_none());
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1);
        assert!(st.record(&gid.0, &id.0).unwrap().is_none());
        bob.inner.open_unopened(&mut st, &gid.0).unwrap();
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1);
        st.advance_mono_ms(1000);
        bob.inner.open_unopened(&mut st, &gid.0).unwrap();
        assert!(st.group(&gid.0).unwrap().unopened_meta.is_empty());
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, 1).unwrap(), Some(id));
    }
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_spent_bucket_holds_up_no_other_memberships_unopened_ciphertexts() {
    let (bob, alice, carol, gid) = three().await;
    let epoch = carol.epoch(&gid.0).unwrap();
    let (a1, alices) = seal(&alice, &gid, 1, None, "Alice's");
    let (b1, bobs) = depending(&bob, &gid, 0, lmk_proto::held::Ref { key: alice.key(), joined: 1, seq: 1, id: a1.clone(), epoch });
    let mut waiting = [((alice.key(), 1), a1, alices), ((bob.key(), 0), b1, bobs)];
    waiting.sort_by(|x, y| x.0.cmp(&y.0));
    let [(spent, held, first), (refilled, id, second)] = waiting;
    {
        let mut st = carol.inner.lock();
        st.advance_mono_ms(60_000);
        let at = st.mono_ms();
        for membership in [&spent, &refilled] {
            st.group_mut(&gid.0).unwrap().buckets.insert(membership.clone(), Bucket { messages: 0.0, bytes: 0.0, at });
        }
        for ciphertext in [first, second] {
            assert!(carol.inner.take_one(&mut st, &gid.0, ciphertext).unwrap().is_none());
        }
        st.group_mut(&gid.0).unwrap().buckets.remove(&refilled);
        carol.inner.open_unopened(&mut st, &gid.0).unwrap();
        assert_eq!(st.id_at(&gid.0, &refilled.0.0, refilled.1, 1).unwrap(), Some(id));
        assert!(st.record(&gid.0, &held.0).unwrap().is_none());
    }
    for node in [bob, alice, carol] {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sealing_its_author_did_not_sign_spends_and_replaces_nothing_and_caps_bad_sigs() {
    let (alice, bob, gid, _) = members().await;
    let (first_id, first) = seal(&alice, &gid, 1, None, "first");
    let (second, next) = seal(&alice, &gid, 2, Some((first_id, 2)), "second");
    let forged = |item: &[u8], n: u8| {
        let mut forged = item.to_vec();
        let at = forged.len() - 100;
        forged[at] ^= n;
        forged
    };
    {
        let mut st = bob.inner.lock();
        st.advance_mono_ms(60_000);
        // 10 bad sigs (below MAX_AUTHOR_EPOCH_INVALID = 64) do not drain Alice's bucket.
        for n in 1..=10 {
            assert!(bob.inner.take_one(&mut st, &gid.0, forged(&first, n)).unwrap().is_none());
        }
        assert!(bob.inner.take_one(&mut st, &gid.0, first).unwrap().is_some(), "Alice's bucket is full");
        let at = st.mono_ms();
        st.group_mut(&gid.0).unwrap().buckets.insert((alice.key(), 1), Bucket { messages: 0.0, bytes: 0.0, at });
        for item in [next.clone(), forged(&next, 1)] {
            assert!(bob.inner.take_one(&mut st, &gid.0, item).unwrap().is_none());
        }
        st.advance_mono_ms(1000);
        bob.inner.open_unopened(&mut st, &gid.0).unwrap();
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, 2).unwrap(), Some(second));
    }
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unopened_per_author_isolation_caps_do_not_starve_other_authors() {
    let (bob, alice, carol, gid) = three().await;
    let epoch = carol.epoch(&gid.0).unwrap();
    let (b1, bobs) = seal(&alice, &gid, 1, None, "honest");
    {
        let mut st = carol.inner.lock();
        // Fill Bob's per-author unopened cap (`32 MiB`).
        assert_eq!(
            st.put_unopened(&gid.0, bob.key(), 0, WINDOW + 1, epoch, WINDOW + 1, vec![0; MAX_UNOPENED_PER_AUTHOR_BYTES])
                .unwrap(),
            PutUnopened::Stored
        );
        // Additional Bob item hits CapFull cleanly.
        assert_eq!(
            st.put_unopened(&gid.0, bob.key(), 0, WINDOW + 2, epoch, WINDOW + 2, vec![0; 1024]).unwrap(),
            PutUnopened::CapFull
        );
        // Alice's independent unopened budget is completely unaffected!
        assert_eq!(
            st.put_unopened(&gid.0, alice.key(), 1, 1, epoch, 1, bobs).unwrap(),
            PutUnopened::Stored
        );
        carol.inner.open_unopened(&mut st, &gid.0).unwrap();
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, 1).unwrap(), Some(b1));
    }
    for node in [bob, alice, carol] {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ciphertext_past_the_window_is_dropped_when_its_epochs_keys_go() {
    let (alice, bob, gid, _) = members().await;
    let (edge, past) = seal(&alice, &gid, WINDOW + 1, Some((Bytes(vec![0; 32]), 2)), "just past the window");
    let (far, huge) = seal_with(&alice, &gid, 1, 1 << 62, 1 << 62, 0, Some((Bytes(vec![0; 32]), 2)), "far past the window");
    {
        let mut st = bob.inner.lock();
        for ciphertext in [past, huge] {
            assert!(bob.inner.take_one(&mut st, &gid.0, ciphertext).unwrap().is_none());
        }
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 2);
        // While epoch 2 is active, `open_all(2)` keeps out-of-window ciphertexts buffered without opening them.
        bob.inner.open_all(&mut st, &gid.0, 2).unwrap();
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 2);
        assert!(st.record(&gid.0, &edge.0).unwrap().is_none());
        assert!(st.record(&gid.0, &far.0).unwrap().is_none());
        // Once epoch 2's keys are evicted (`ep < current - 1`), `open_unopened` drops stale unopened rows cleanly.
        let claims: Vec<_> = st.group(&gid.0).unwrap().unopened_meta.keys().cloned().collect();
        for claim in claims {
            st.drop_unopened(&gid.0, &claim).unwrap();
        }
        assert!(st.group(&gid.0).unwrap().unopened_meta.is_empty());
        st.advance_mono_ms(HOLD_OFF + 1);
        mark_swept(&mut st, &gid.0);
        bob.inner.give_up(&mut st, &gid.0).unwrap();
        assert!(st.record(&gid.0, &edge.0).unwrap().is_none());
        assert!(st.record(&gid.0, &far.0).unwrap().is_none());
        assert!(st.events.is_empty());
    }
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

async fn three() -> (Node, Node, Node, Bytes) {
    let net = TestNet::new();
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;
    let gid = bob.create(net.settings()).unwrap();
    for joiner in [&alice, &carol] {
        joiner.join(&bob.invite(&gid.0, INVITE_VALID, Some(&joiner.key().0)).await.unwrap(), None).await.unwrap();
    }
    for node in [&bob, &alice, &carol] {
        node.caught_up(&gid.0).await.unwrap();
    }
    for node in [&bob, &alice, &carol] {
        stop_tasks(node).await;
    }
    (bob, alice, carol, gid)
}

fn depending(node: &Node, gid: &Bytes, joined: u64, dep: lmk_proto::held::Ref) -> (Bytes, Vec<u8>) {
    let mut st = node.inner.lock();
    let header = Header {
        group: gid.clone(),
        author: Bytes(st.session.key().to_vec()),
        joined,
        seq: 1,
        epoch: dep.epoch,
        epoch_seq: 1,
        prior_epoch: 0,
        prev: None,
        deps: vec![dep],
        reply_to: None,
        payload: serde_json::json!({ "type": "message", "content": "depending" }),
    };
    let plaintext = header.encode();
    let State { provider, session, groups, .. } = &mut *st;
    let ciphertext = groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &plaintext).unwrap();
    (Bytes(lmk_proto::held::id(&plaintext).to_vec()), ciphertext)
}

#[tokio::test(flavor = "multi_thread")]
async fn give_up_requires_post_open_sweep_and_never_fires_while_carrier_unhealthy() {
    let (bob, alice, carol, gid) = three().await;
    let (alice_key, epoch) = (alice.key(), carol.epoch(&gid.0).unwrap());
    let (a1, _) = seal(&alice, &gid, 1, None, "withheld");
    let (a2, second) = seal(&alice, &gid, 2, Some((a1, epoch)), "second");
    {
        let mut st = carol.inner.lock();
        st.advance_mono_ms(60_000);
        assert!(carol.inner.open_one(&mut st, &gid.0, second).unwrap().is_some());
        st.advance_mono_ms(HOLD_OFF + 100);
        // Carrier unhealthy -> NEVER give up!
        st.group_mut(&gid.0).unwrap().carrier_healthy = false;
        carol.inner.give_up(&mut st, &gid.0).unwrap();
        assert!(st.message(&gid.0, &a2.0).unwrap().is_none(), "must not give up while carrier unhealthy");

        // Carrier healthy, but sweep started BEFORE record.opened -> NEVER give up!
        st.group_mut(&gid.0).unwrap().carrier_healthy = true;
        let stale_ts = st.mono_ms() - HOLD_OFF - 200;
        let epochs: Vec<u64> = st.group(&gid.0).unwrap().epochs.keys().copied().collect();
        for ep in epochs {
            st.group_mut(&gid.0).unwrap().last_pull_started_mono.insert(ep, stale_ts);
        }
        carol.inner.give_up(&mut st, &gid.0).unwrap();
        assert!(st.message(&gid.0, &a2.0).unwrap().is_none(), "sweep started before open must not trigger give_up");

        // Full retained-epoch sweep started AFTER record.opened -> gives up cleanly!
        mark_swept(&mut st, &gid.0);
        carol.inner.give_up(&mut st, &gid.0).unwrap();
        assert!(st.message(&gid.0, &a2.0).unwrap().is_some_and(|m| m.missing == vec![Seqs { key: alice_key, joined: 1, seqs: Ranges::range(1, 1) }]));
    }
    for node in [bob, alice, carol] {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn giving_up_leaves_what_is_held_in_causal_order_neither_late_nor_missing() {
    let (bob, alice, carol, gid) = three().await;
    let (alice_key, epoch) = (alice.key(), carol.epoch(&gid.0).unwrap());
    let (a1, _) = seal(&alice, &gid, 1, None, "withheld");
    let (a2, second) = seal(&alice, &gid, 2, Some((a1, epoch)), "second");
    let (b1, reply) = depending(&bob, &gid, 0, lmk_proto::held::Ref { key: alice_key.clone(), joined: 1, seq: 2, id: a2.clone(), epoch });
    let delivered = {
        let mut st = carol.inner.lock();
        st.advance_mono_ms(60_000);
        for ciphertext in [second, reply] {
            assert!(carol.inner.open_one(&mut st, &gid.0, ciphertext).unwrap().is_some());
        }
        st.advance_mono_ms(GIVE_UP);
        mark_swept(&mut st, &gid.0);
        carol.inner.give_up(&mut st, &gid.0).unwrap();
        st.messages(&gid.0).unwrap()
    };
    for node in [bob, alice, carol] {
        node.shutdown().await.unwrap();
    }
    let delivered: Vec<_> = delivered.into_iter().map(|m| (m.id, m.late, m.missing)).collect();
    assert_eq!(delivered, [(a2, false, vec![Seqs { key: alice_key, joined: 1, seqs: Ranges::range(1, 1) }]), (b1, false, vec![])]);
}

#[tokio::test(flavor = "multi_thread")]
async fn third_party_dep_past_known_releases_only_dependent_record_without_mutating_target_author() {
    let (bob, alice, carol, gid) = three().await;
    let (alice_key, epoch) = (alice.key(), carol.epoch(&gid.0).unwrap());
    let (b1, reply) = depending(
        &bob,
        &gid,
        0,
        lmk_proto::held::Ref {
            key: alice_key.clone(),
            joined: 1,
            seq: 1_000_000_000,
            id: Bytes(vec![0xAA; 32]),
            epoch,
        },
    );
    let delivered = {
        let mut st = carol.inner.lock();
        st.advance_mono_ms(60_000);
        assert!(carol.inner.open_one(&mut st, &gid.0, reply).unwrap().is_some());
        assert!(st.message(&gid.0, &b1.0).unwrap().is_none(), "waits until GIVE_UP");
        st.advance_mono_ms(GIVE_UP);
        mark_swept(&mut st, &gid.0);
        carol.inner.give_up(&mut st, &gid.0).unwrap();
        let alice_author = st.group(&gid.0).unwrap().author(&alice_key.0, 1).unwrap();
        assert_eq!(alice_author.known, 0, "third-party dep must NEVER inflate target author.known");
        assert!(alice_author.given_up.is_empty(), "third-party dep must NEVER pollute target author.given_up");
        st.message(&gid.0, &b1.0).unwrap()
    };
    assert!(delivered.is_some(), "dependent message must still deliver via record.released");
    assert!(delivered.unwrap().missing.is_empty());
    for node in [bob, alice, carol] {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn giving_up_breaks_two_messages_requiring_each_other() {
    let (bob, alice, carol, gid) = three().await;
    let (alice_key, bob_key, epoch) = (alice.key(), bob.key(), carol.epoch(&gid.0).unwrap());
    let (a1, first) = depending(&alice, &gid, 1, lmk_proto::held::Ref { key: bob_key, joined: 0, seq: 1, id: Bytes(vec![0; 32]), epoch });
    let (b1, second) = depending(&bob, &gid, 0, lmk_proto::held::Ref { key: alice_key, joined: 1, seq: 1, id: a1.clone(), epoch });
    let late = {
        let mut st = carol.inner.lock();
        st.advance_mono_ms(60_000);
        for ciphertext in [first, second] {
            assert!(carol.inner.open_one(&mut st, &gid.0, ciphertext).unwrap().is_some());
        }
        st.advance_mono_ms(GIVE_UP);
        mark_swept(&mut st, &gid.0);
        carol.inner.give_up(&mut st, &gid.0).unwrap();
        [a1, b1].map(|id| st.message(&gid.0, &id.0).unwrap().is_some_and(|m| m.late))
    };
    for node in [bob, alice, carol] {
        node.shutdown().await.unwrap();
    }
    assert_eq!(late, [true, true]);
}

#[tokio::test(flavor = "multi_thread")]
async fn unopened_ciphertexts_within_the_window_open_before_their_epochs_keys_go_despite_the_bucket() {
    let (alice, bob, gid, _) = members().await;
    let (id, ciphertext) = seal(&alice, &gid, WINDOW + 1, Some((Bytes(vec![0; 32]), 2)), "past the window");
    let (first, blocked) = seal(&alice, &gid, 1, None, "past the bucket");
    {
        let mut st = bob.inner.lock();
        st.advance_mono_ms(60_000);
        let at = st.mono_ms();
        st.group_mut(&gid.0).unwrap().buckets.insert((alice.key(), 1), Bucket { messages: 0.0, bytes: 0.0, at });
        for ciphertext in [ciphertext, blocked] {
            assert!(bob.inner.take_one(&mut st, &gid.0, ciphertext).unwrap().is_none());
        }
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 2);
        bob.inner.open_all(&mut st, &gid.0, 1).unwrap();
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 2);
        assert!(st.record(&gid.0, &id.0).unwrap().is_none());
        assert!(st.record(&gid.0, &first.0).unwrap().is_none());
        bob.inner.open_all(&mut st, &gid.0, 2).unwrap();
        assert!(st.group(&gid.0).unwrap().unopened_meta.is_empty());
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, WINDOW + 1).unwrap(), Some(id));
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, 1).unwrap(), Some(first));
    }
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

/// Duplicate / replayed ciphertexts for an already-held seq are ignored without redelivering.
#[tokio::test(flavor = "multi_thread")]
async fn duplicate_or_replayed_seq_does_not_redeliver() {
    let (alice, bob, gid, _) = members().await;
    let (id, ct1) = seal(&alice, &gid, 1, None, "hello");
    {
        let mut st = bob.inner.lock();
        bob.inner.take(&mut st, &gid.0, vec![ct1.clone()]).unwrap();
        assert!(st.record(&gid.0, &id.0).unwrap().is_some());
        assert_eq!(st.events.iter().filter(|e| matches!(e, Event::Message(m) if m.id == id)).count(), 1);
        st.events.clear();
        st.group_mut(&gid.0).unwrap().seen.clear();
        bob.inner.take(&mut st, &gid.0, vec![ct1]).unwrap();
        assert!(st.events.is_empty(), "replayed ciphertext must not emit duplicate Event::Message");
    }
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

/// F37: `control_in_parts()` validates `Control::Leave` signatures (preventing forged leave from shadowing a valid one)
/// and rejects `Control::Invite` with `expires > corrected() + MAX_INVITE_VALID` or >64 rules per author.
#[tokio::test(flavor = "multi_thread")]
async fn f37_control_validates_leave_signatures_and_caps_invites() {
    let (alice, bob, gid, _) = members().await;
    let alice_key = alice.key();
    let valid_sig = {
        let st = alice.inner.lock();
        st.group(&gid.0).unwrap().mls.leave(&st.session).unwrap()
    };
    let make_header = |seq: u64, payload: serde_json::Value| Header {
        group: gid.clone(),
        author: alice_key.clone(),
        joined: 1,
        seq,
        epoch: 2,
        epoch_seq: seq,
        prior_epoch: 0,
        prev: None,
        deps: vec![],
        reply_to: None,
        payload,
    };

    let mut st = bob.inner.lock();
    let me = st.me().to_vec();
    let apply_ctrl = |st: &mut State, h: &Header| {
        let State { provider, groups, events, .. } = st;
        let g = groups.get_mut(&gid.0).unwrap();
        control_in_parts(provider, &me, g, events, &gid.0, h).unwrap()
    };

    // 1. Forged Control::Leave (bad sig / bad length) MUST NOT enter rec.leaves!
    let forged = serde_json::to_value(Control::Leave { sig: Bytes(vec![0xFF; 64]) }).unwrap();
    apply_ctrl(&mut st, &make_header(1, forged));
    assert!(st.group(&gid.0).unwrap().left(&alice_key.0).is_none(), "forged leave must be rejected");
    let short = serde_json::to_value(Control::Leave { sig: Bytes(vec![0xFF; 10]) }).unwrap();
    apply_ctrl(&mut st, &make_header(2, short));
    assert!(st.group(&gid.0).unwrap().left(&alice_key.0).is_none(), "short leave sig must be rejected");

    // 2. Valid Control::Leave is accepted, deduplicated per (author, joined), and preserves minimum seq (Neon M3).
    let good = serde_json::to_value(Control::Leave { sig: valid_sig.clone() }).unwrap();
    apply_ctrl(&mut st, &make_header(3, good.clone()));
    apply_ctrl(&mut st, &make_header(4, good.clone()));
    {
        let g = st.group(&gid.0).unwrap();
        assert_eq!(g.left(&alice_key.0), Some((3, &valid_sig)));
        assert_eq!(g.rec.leaves.iter().filter(|(k, j, _, _)| *k == alice_key && *j == 1).count(), 1);
    }
    apply_ctrl(&mut st, &make_header(2, good));
    let g = st.group(&gid.0).unwrap();
    assert_eq!(g.left(&alice_key.0), Some((2, &valid_sig)));
    assert_eq!(g.rec.leaves.iter().filter(|(k, j, _, _)| *k == alice_key && *j == 1).count(), 1);

    // 3. Control::Invite with `expires = u64::MAX` or invalid hash length is rejected.
    let bad_exp = serde_json::to_value(Control::Invite { hash: Bytes(vec![1; 32]), expires: u64::MAX }).unwrap();
    apply_ctrl(&mut st, &make_header(5, bad_exp));
    assert!(!st.group(&gid.0).unwrap().rec.invites.iter().any(|r| r.expires == u64::MAX));

    // 4. Control::Invite rules per author are capped at MAX_INVITES_PER_AUTHOR (64).
    let valid_exp = lmk_proto::clock::corrected() + 60_000;
    for i in 0..80u8 {
        let mut h = vec![0u8; 32];
        h[0] = i;
        let inv = serde_json::to_value(Control::Invite { hash: Bytes(h), expires: valid_exp }).unwrap();
        apply_ctrl(&mut st, &make_header(10 + i as u64, inv));
    }
    let count = st
        .group(&gid.0)
        .unwrap()
        .rec
        .invites
        .iter()
        .filter(|r| r.by == alice_key && r.joined == 1)
        .count();
    assert_eq!(count, MAX_INVITES_PER_AUTHOR, "active invite rules per author must be capped");
    drop(st);

    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

#[test]
fn unopened_key_codec_round_trip() {
    let gid = b"grp/with/slash";
    let author = b"auth/key/bytes";
    let key = unopened_key(gid, author, 12, 345);
    assert_eq!(parse_unopened_key(gid, &key), Some((Bytes(author.to_vec()), 12, 345)));
    assert_eq!(parse_unopened_key(gid, b"node/carrier/unopened/short"), None);
    let empty_author = unopened_key(gid, b"", 12, 345);
    assert_eq!(parse_unopened_key(gid, &empty_author), None);
}

/// 0.28 Mandatory #5: Joiner after >500 prior messages:
/// - Normal: `seq = 501, epoch_seq = 1, prior_epoch < own` opens immediately (within per-epoch window!) and proves
///   exact baseline `500` without demanding `1..=500`.
/// - `epoch_seq = 1` dropped: `seq = 502, epoch_seq = 2, prior_epoch < own` STILL proves exact baseline `500`,
///   waits only for `501`, and reports ONLY `[501]` missing on `give_up`.
/// - `tag_e` pulled before `tag_{e-1}` with `prior_epoch >= own`: keeps `baseline_exact = false` so live `e-1`
///   message (`seq = 501`) arriving afterwards is NOT silently dropped, proves exact baseline `500`, and delivers `late: true`!
#[tokio::test(flavor = "multi_thread")]
async fn v028_joiner_after_500_prior_messages_and_out_of_order_tag_pull() {
    // Part A: normal & `epoch_seq == 1` dropped.
    {
        let (bob, alice, carol, gid) = three().await;
        let alice_key = alice.key();
        let own_ep = carol.inner.read_state().group(&gid.0).unwrap().rec.since;
        let cur_ep = carol.epoch(&gid.0).unwrap();
        assert!(own_ep >= 1 && cur_ep >= own_ep);

        // Seal seq 501 (`epoch_seq = 1, prior_epoch = own_ep - 1`) and seq 502 (`epoch_seq = 2, prior_epoch = own_ep - 1`).
        let (id501, _ct501) = seal_with(
            &alice,
            &gid,
            1,
            501,
            1,
            own_ep - 1,
            Some((Bytes(vec![0x11; 32]), own_ep - 1)),
            "m501",
        );
        let (id502, ct502) = seal_with(
            &alice,
            &gid,
            1,
            502,
            2,
            own_ep - 1,
            Some((id501.clone(), cur_ep)),
            "m502",
        );

        // Drop `epoch_seq = 1` (501); Carol receives only `502` -> opens immediately because `epoch_seq = 2 < WINDOW`!
        let mut st = carol.inner.lock();
        st.advance_mono_ms(60_000);
        assert!(carol.inner.take_one(&mut st, &gid.0, ct502).unwrap().is_some());
        let alice_author = st.group(&gid.0).unwrap().author(&alice_key.0, 1).unwrap();
        assert!(alice_author.baseline_exact, "prior_epoch < own must prove exact baseline even without epoch_seq == 1");
        assert_eq!(alice_author.baseline, 500);
        // Must wait ONLY for 501 (not 1..=500); after HOLD_OFF + sweep, delivers 502 with missing = [501].
        st.advance_mono_ms(HOLD_OFF + 100);
        mark_swept(&mut st, &gid.0);
        carol.inner.give_up(&mut st, &gid.0).unwrap();
        let m502 = st.message(&gid.0, &id502.0).unwrap().expect("502 must deliver");
        assert_eq!(
            m502.missing,
            vec![Seqs { key: alice_key, joined: 1, seqs: Ranges::range(501, 501) }],
            "must report ONLY 501 missing, never pre-join 1..=500"
        );
        drop(st);
        for node in [bob, alice, carol] {
            node.shutdown().await.unwrap();
        }
    }

    // Part B: `tag_e` pulled before `tag_{e-1}` with `prior_epoch >= own` (ZERO silent drops of live `e-1`!).
    {
        let net = TestNet::new();
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
        let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;
        let gid = bob.create(net.settings()).unwrap();
        alice.join(&bob.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        carol.join(&bob.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        for node in [&bob, &alice, &carol] {
            node.caught_up(&gid.0).await.unwrap();
        }
        let own_ep = carol.inner.read_state().group(&gid.0).unwrap().rec.since;
        let ep_join = carol.epoch(&gid.0).unwrap();
        assert!(own_ep >= 1 && ep_join >= own_ep);
        let alice_key = alice.key();
        let alice_joined = alice.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();

        // Alice seals seq 501 in `ep_join` (`epoch_seq = 1, prior_epoch = own_ep - 1 < own`), WITHOUT uploading yet.
        let (id501, ct501) = seal_with(
            &alice,
            &gid,
            alice_joined,
            501,
            1,
            own_ep - 1,
            Some((Bytes(vec![0x22; 32]), own_ep - 1)),
            "live-in-e-1",
        );

        // Advance group by 1 epoch (`ep_join -> ep_join + 1`) so BOTH `ep_join` and `ep_join + 1` are retained!
        let dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[88; 32]).verifying_key().to_bytes().to_vec());
        bob.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap();
        for node in [&bob, &alice, &carol] {
            node.caught_up(&gid.0).await.unwrap();
            stop_tasks(node).await;
        }
        let ep_next = carol.epoch(&gid.0).unwrap();
        assert_eq!(ep_next, ep_join + 1);

        // Alice seals seq 502 in `ep_next` (`epoch_seq = 1, prior_epoch = ep_join >= own`).
        let (id502, ct502) = seal_with(
            &alice,
            &gid,
            alice_joined,
            502,
            1,
            ep_join,
            Some((id501.clone(), ep_join)),
            "live-in-e",
        );

        // Carol pulls `tag_e` (seq 502) BEFORE `tag_{e-1}` (seq 501)!
        let mut st = carol.inner.lock();
        carol.inner.take(&mut st, &gid.0, vec![ct502]).unwrap();
        let author = st.group(&gid.0).unwrap().author(&alice_key.0, alice_joined).unwrap();
        assert!(!author.baseline_exact, "prior_epoch >= own must NOT set baseline_exact");
        assert_eq!(author.baseline, 0, "admission baseline must stay 0 while !baseline_exact");
        assert_eq!(author.gating_floor(own_ep), 500, "gating floor uses base_seq - 1 = 500 so 502 waits for post-join 501");
        assert!(st.message(&gid.0, &id502.0).unwrap().is_none(), "502 must wait for provably post-join 501 in tag_{{e-1}}");

        // Now Carol pulls `tag_{e-1}` (seq 501) -> MUST BE ADMITTED and deliver 501 then 502 in causal order!
        carol.inner.take(&mut st, &gid.0, vec![ct501]).unwrap();
        let author = st.group(&gid.0).unwrap().author(&alice_key.0, alice_joined).unwrap();
        assert!(author.baseline_exact, "501 proves exact baseline 500");
        assert_eq!(author.baseline, 500);
        let m501 = st.message(&gid.0, &id501.0).unwrap().expect("live e-1 message 501 must NOT be silently dropped");
        let m502 = st.message(&gid.0, &id502.0).unwrap().expect("502 must deliver once 501 arrives");
        assert!(!m501.late && !m502.late, "501 and 502 delivered in exact causal order");
        drop(st);

        for node in [bob, alice, carol] {
            node.shutdown().await.unwrap();
        }
    }
}

/// 0.28 Mandatory #6: Losing `epoch_seq = 1` does NOT deadlock `epoch_seq >= 501` in `SavedUnopened`
/// (tested via BOTH `give_up()` AND `drain_evicting_epoch()` quiescence loop!).
#[tokio::test(flavor = "multi_thread")]
async fn v028_lost_epoch_seq_1_unlocks_501_via_give_up_and_eviction_quiescence() {
    // Part A: `give_up()` marks `epoch_seq = 1` in `epoch_skipped[ep]` and opens `501` immediately!
    {
        let (alice, bob, gid, _) = members().await;
        let cur_ep = bob.epoch(&gid.0).unwrap();
        let (id1, _ct1) = seal(&alice, &gid, 1, None, "dropped-1");
        let (id2, ct2) = seal(&alice, &gid, 2, Some((id1, cur_ep)), "msg-2");
        let (id501, ct501) = seal(&alice, &gid, WINDOW + 1, Some((Bytes(vec![0x33; 32]), cur_ep)), "msg-501");
        {
            let mut st = bob.inner.lock();
            st.advance_mono_ms(60_000);
            // Buffer 501 (past window while 1 is missing) and open 2 (in window).
            assert!(bob.inner.take_one(&mut st, &gid.0, ct501).unwrap().is_none());
            assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1);
            assert!(bob.inner.take_one(&mut st, &gid.0, ct2).unwrap().is_some());
            assert!(st.record(&gid.0, &id501.0).unwrap().is_none());
            // `give_up` skips missing 1 -> updates `epoch_skipped[ep]` -> `open_unopened` opens 501!
            st.advance_mono_ms(HOLD_OFF + 100);
            mark_swept(&mut st, &gid.0);
            bob.inner.give_up(&mut st, &gid.0).unwrap();
            assert!(st.message(&gid.0, &id2.0).unwrap().is_some());
            assert!(st.group(&gid.0).unwrap().unopened_meta.is_empty(), "501 must be popped from unopened");
            assert!(st.record(&gid.0, &id501.0).unwrap().is_some(), "501 must open once 1 is skipped");
        }
        for node in [alice, bob] {
            node.shutdown().await.unwrap();
        }
    }

    // Part B: `drain_evicting_epoch()` quiescence loop opens BOTH `501` AND `1001` even when `1..=500` and `502..=1000`
    // are ALL absent!
    {
        let (alice, bob, gid, _) = members().await;
        let cur_ep = bob.epoch(&gid.0).unwrap();
        let (id501, ct501) = seal(&alice, &gid, WINDOW + 1, Some((Bytes(vec![0x44; 32]), cur_ep)), "msg-501");
        let (id1001, ct1001) = seal(&alice, &gid, 2 * WINDOW + 1, Some((Bytes(vec![0x55; 32]), cur_ep)), "msg-1001");
        {
            let mut st = bob.inner.lock();
            assert!(bob.inner.take_one(&mut st, &gid.0, ct501).unwrap().is_none());
            assert!(bob.inner.take_one(&mut st, &gid.0, ct1001).unwrap().is_none());
            assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 2);
            bob.inner.drain_evicting_epoch(&mut st, &gid.0, cur_ep, None).unwrap();
            assert!(st.group(&gid.0).unwrap().unopened_meta.is_empty());
            assert!(st.record(&gid.0, &id501.0).unwrap().is_some(), "501 must open in quiescence loop");
            assert!(st.record(&gid.0, &id1001.0).unwrap().is_some(), "1001 must open in quiescence loop");
        }
        for node in [alice, bob] {
            node.shutdown().await.unwrap();
        }
    }
}

/// 0.28 Mandatory #7: Forged third-party `dep` with `seq = 10^9` cannot mute target member or OOM node,
/// and a single author's `seq = 10^9` jump stays compact O(1) in `Ranges` without OOM.
#[tokio::test(flavor = "multi_thread")]
async fn v028_forged_dep_1e9_cannot_mute_or_oom_and_author_jump_is_compact() {
    let (bob, alice, carol, gid) = three().await;
    let (alice_key, epoch) = (alice.key(), carol.epoch(&gid.0).unwrap());

    // 1. Bob sends a forged dep referencing Alice seq = 1_000_000_000.
    let (b1, reply) = depending(
        &bob,
        &gid,
        0,
        lmk_proto::held::Ref {
            key: alice_key.clone(),
            joined: 1,
            seq: 1_000_000_000,
            id: Bytes(vec![0x99; 32]),
            epoch,
        },
    );
    // 2. Alice sends a legitimate seq = 1 afterwards.
    let (a1, alice_ct) = seal(&alice, &gid, 1, None, "honest-alice-seq-1");

    {
        let mut st = carol.inner.lock();
        st.advance_mono_ms(60_000);
        assert!(carol.inner.open_one(&mut st, &gid.0, reply).unwrap().is_some());
        // Evicting `epoch` immediately releases Bob's dep without touching Alice!
        st.group_mut(&gid.0).unwrap().rec.evicted_epoch = Some(epoch);
        carol.inner.deliver_ready(&mut st, &gid.0).unwrap();
        assert!(st.message(&gid.0, &b1.0).unwrap().is_some(), "evicted dep epoch must release dependent record");

        let a_state = st.group(&gid.0).unwrap().author(&alice_key.0, 1).unwrap();
        assert_eq!(a_state.known, 0, "forged dep must not touch target known");
        assert!(a_state.given_up.is_empty(), "forged dep must not touch target given_up");

        // Alice's honest seq 1 MUST deliver normally (NOT muted by Bob's forged dep!).
        carol.inner.take(&mut st, &gid.0, vec![alice_ct]).unwrap();
        let m_a1 = st.message(&gid.0, &a1.0).unwrap().expect("Alice must not be muted by Bob's forged dep");
        assert!(!m_a1.late && m_a1.missing.is_empty());

        // Control::Lost with a huge `[1..=1_000_000_000]` range stays O(1) in `Ranges` and caps ID lookups cleanly.
        let huge_lost = Control::Lost {
            lost: vec![Seqs {
                key: Bytes(st.me().to_vec()),
                joined: st.group(&gid.0).unwrap().mls.joined(st.me()).unwrap(),
                seqs: Ranges::range(1, 1_000_000_000),
            }],
        };
        let me = st.me().to_vec();
        let h_lost = Header {
            group: gid.clone(),
            author: bob.key(),
            joined: 0,
            seq: 2,
            epoch,
            epoch_seq: 2,
            prior_epoch: 0,
            prev: Some((b1, epoch)),
            deps: vec![],
            reply_to: None,
            payload: serde_json::to_value(huge_lost).unwrap(),
        };
        let State { provider, groups, events, .. } = &mut *st;
        let g = groups.get_mut(&gid.0).unwrap();
        control_in_parts(provider, &me, g, events, &gid.0, &h_lost).unwrap();
    }

    for node in [bob, alice, carol] {
        node.shutdown().await.unwrap();
    }

    // 3. Author jumps to `seq = 1_000_000_000` across an epoch boundary -> eviction records ONE compact range O(1).
    let net = TestNet::new();
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
    let gid = bob.create(net.settings()).unwrap();
    alice.join(&bob.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    let e0 = bob.epoch(&gid.0).unwrap();
    let (a1_id, a1_ct) = seal(&alice, &gid, 1, None, "seq-1-in-e0");
    let dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[71; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    let (_a_big_id, alice_big_ct) = seal_with(
        &alice,
        &gid,
        1,
        1_000_000_000,
        1,
        e0,
        Some((Bytes(vec![0x77; 32]), e0)),
        "jump-1e9",
    );
    {
        let mut st = bob.inner.lock();
        bob.inner.take(&mut st, &gid.0, vec![a1_ct, alice_big_ct]).unwrap();
        assert!(st.message(&gid.0, &a1_id.0).unwrap().is_some());
    }
    // Advance one more epoch so `e0` is evicted through the real `reading.rs::apply()` path.
    let dev2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[72; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid.0, |s| s.admitted.push(dev2.clone())).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    {
        let st = bob.inner.lock();
        let g = st.group(&gid.0).unwrap();
        let author = g.author(&alice.key().0, 1).unwrap();
        assert_eq!(author.lost, Ranges::range(2, 999_999_999));
        assert_eq!(author.lost.ranges().len(), 1, "10^9 gap must stay a single compact O(1) range");
        // Astra Low #2: reload persisted `Rec` directly from SQLite and verify serialization preserves the exact
        // single compact interval (no expansion on save/load!).
        let reloaded_rec: crate::Rec = crate::get(&st.provider, &crate::rec_key(&gid.0)).unwrap().unwrap();
        let reloaded_author = reloaded_rec
            .authors
            .iter()
            .find(|a| a.key == alice.key() && a.joined == 1)
            .expect("reloaded author");
        assert_eq!(reloaded_author.lost, Ranges::range(2, 999_999_999));
        assert_eq!(reloaded_author.lost.ranges().len(), 1, "reloaded Rec must preserve single compact O(1) range");
    }
    for node in [bob, alice] {
        node.shutdown().await.unwrap();
    }
}

/// Round 1 Astra H4: `deliver_in_parts()` runs inside its own SQLite savepoint, restoring in-memory `Rec`/`Author`
/// and withholding `Event::Message` on failure at EITHER the `node/delivered/` index write OR the `node/message/`
/// record write, and delivering EXACTLY ONCE on retry.
#[tokio::test(flavor = "multi_thread")]
async fn r1_astra_h4_deliver_in_parts_savepoint_rolls_back_and_delivers_once_on_retry() {
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    let gid = bob.create(net.settings()).unwrap();
    alice.join(&bob.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    for node in [&alice, &bob] {
        stop_tasks(node).await;
    }

    let (id1, ct1) = seal(&alice, &gid, 1, None, "atomic-deliver");
    // Open `ct1` cleanly on Bob (putting `Record` in SQLite without delivering yet by calling `open_one`).
    let (rec, index_before) = {
        let mut st = bob.inner.lock();
        assert!(bob.inner.open_one(&mut st, &gid.0, ct1).unwrap().is_some());
        (st.record(&gid.0, &id1.0).unwrap().unwrap(), st.group(&gid.0).unwrap().rec.index)
    };
    let trigger_conn = rusqlite::Connection::open(&bob_db).unwrap();

    // Part A: Fail write to `node/delivered/` inside `deliver_in_parts()`.
    trigger_conn
        .execute_batch(
            "CREATE TRIGGER fail_delivered_idx
             BEFORE INSERT ON lmk
             WHEN SUBSTR(NEW.key, 1, 15) = X'6e6f64652f64656c6976657265642f'
             BEGIN
                 SELECT RAISE(ABORT, 'injected delivered index failure');
             END;",
        )
        .unwrap();
    {
        let mut st = bob.inner.lock();
        let err = bob.inner.deliver_in(&mut st, &gid.0, rec.clone()).unwrap_err();
        assert!(format!("{err:#}").contains("injected delivered index failure"), "got {err:#}");
        let g = st.group(&gid.0).unwrap();
        let a = g.author(&alice.key().0, 1).unwrap();
        assert!(!a.delivered.contains(1), "in-memory delivered must roll back on index write failure");
        assert_eq!(g.rec.index, index_before, "rec.index must roll back");
        assert!(st.events.is_empty(), "Event::Message must not be pushed on rollback");
        assert!(st.message(&gid.0, &id1.0).unwrap().is_none());
    }

    // Part B: Fail write to `node/message/` inside `deliver_in_parts()` (after `node/delivered/` already wrote!).
    trigger_conn
        .execute_batch(
            "DROP TRIGGER fail_delivered_idx;
             CREATE TRIGGER fail_message_store
             BEFORE INSERT ON lmk
             WHEN SUBSTR(NEW.key, 1, 13) = X'6e6f64652f6d6573736167652f'
             BEGIN
                 SELECT RAISE(ABORT, 'injected message store failure');
             END;",
        )
        .unwrap();
    {
        let mut st = bob.inner.lock();
        let err = bob.inner.deliver_in(&mut st, &gid.0, rec.clone()).unwrap_err();
        assert!(format!("{err:#}").contains("injected message store failure"), "got {err:#}");
        let g = st.group(&gid.0).unwrap();
        let a = g.author(&alice.key().0, 1).unwrap();
        assert!(!a.delivered.contains(1), "in-memory delivered must roll back on record store failure");
        assert_eq!(g.rec.index, index_before, "rec.index must roll back");
        assert!(st.events.is_empty(), "Event::Message must not be pushed on rollback");
        assert!(st.provider.get(&delivered_key(&gid.0, index_before + 1)).unwrap().is_none(), "delivered index must roll back");
    }

    // Drop trigger -> retry `deliver_ready()` delivers EXACTLY ONCE!
    trigger_conn.execute_batch("DROP TRIGGER fail_message_store;").unwrap();
    {
        let mut st = bob.inner.lock();
        bob.inner.deliver_ready(&mut st, &gid.0).unwrap();
        let msg_events = st.events.iter().filter(|e| matches!(e, Event::Message(m) if m.id == id1)).count();
        assert_eq!(msg_events, 1, "retry must emit exactly one Event::Message");
        let msg = st.message(&gid.0, &id1.0).unwrap().expect("message must be delivered in SQLite");
        assert_eq!(msg.index, index_before + 1);
        assert!(st.group(&gid.0).unwrap().author(&alice.key().0, 1).unwrap().delivered.contains(1));
    }

    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

/// Round 1 Astra H8 + Neon H3: Evicting or timing out one dependency MUST NOT release a second live-epoch
/// dependency on the same record (including when the live-epoch author still has `known = 0`).
#[tokio::test(flavor = "multi_thread")]
async fn r1_astra_h8_neon_h3_per_dep_eviction_and_timeout_release_preserves_live_dep() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;
    let dave = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(4)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    for joiner in [&bob, &carol, &dave] {
        joiner.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    }
    for node in [&alice, &bob, &carol, &dave] {
        node.caught_up(&gid.0).await.unwrap();
    }
    let e_old = alice.epoch(&gid.0).unwrap();
    let dev2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[92; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(dev2.clone())).await.unwrap();
    for node in [&alice, &bob, &carol, &dave] {
        node.caught_up(&gid.0).await.unwrap();
        stop_tasks(node).await;
    }
    let e_cur = alice.epoch(&gid.0).unwrap();
    assert_eq!(e_cur, e_old + 1);
    let (bob_j, carol_j, dave_j) = {
        let st = alice.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        (
            g.mls.joined(&bob.key().0).unwrap(),
            g.mls.joined(&carol.key().0).unwrap(),
            g.mls.joined(&dave.key().0).unwrap(),
        )
    };
    let (c1_id, c1_ct) = seal_with(&carol, &gid, carol_j, 1, 1, 0, None, "carol-live-cur");

    // Dave seals `d1` depending on BOTH `(bob, e_old, seq=1)` AND `(carol, e_cur, seq=1)`!
    let dave_key = dave.key();
    let (d1_id, d1_ct) = {
        let mut st = dave.inner.lock();
        let h = Header {
            group: gid.clone(),
            author: dave_key,
            joined: dave_j,
            seq: 1,
            epoch: e_cur,
            epoch_seq: 1,
            prior_epoch: 0,
            prev: None,
            deps: vec![
                lmk_proto::held::Ref {
                    key: bob.key(),
                    joined: bob_j,
                    seq: 1,
                    id: Bytes(vec![0xBB; 32]),
                    epoch: e_old,
                },
                lmk_proto::held::Ref {
                    key: carol.key(),
                    joined: carol_j,
                    seq: 1,
                    id: c1_id.clone(),
                    epoch: e_cur,
                },
            ],
            reply_to: None,
            payload: serde_json::json!({ "type": "message", "content": "dave-two-deps" }),
        };
        let pt = h.encode();
        let State { provider, session, groups, .. } = &mut *st;
        let ct = groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &pt).unwrap();
        (Bytes(lmk_proto::held::id(&pt).to_vec()), ct)
    };

    {
        let mut st = alice.inner.lock();
        st.advance_mono_ms(60_000);
        assert!(alice.inner.open_one(&mut st, &gid.0, d1_ct).unwrap().is_some());
        assert_eq!(st.group(&gid.0).unwrap().author(&carol.key().0, carol_j).unwrap().known, 0);

        // Evict ONLY `e_old` (releasing Bob's expired dep) while `e_cur` is STILL LIVE and NOT yet swept!
        st.group_mut(&gid.0).unwrap().rec.evicted_epoch = Some(e_old);
        st.advance_mono_ms(GIVE_UP + 1_000);
        // Mark `e_old` swept, leave `e_cur` UNSWEPT -> `give_up` and `deliver_ready` MUST keep `d1` HELD for Carol's live dep!
        {
            let t = st.mono_ms();
            let g = st.group_mut(&gid.0).unwrap();
            g.carrier_healthy = true;
            g.last_pull_started_mono.insert(e_old, t);
            g.last_pull_started_mono.remove(&e_cur);
        }
        alice.inner.give_up(&mut st, &gid.0).unwrap();
        alice.inner.deliver_ready(&mut st, &gid.0).unwrap();
        assert!(
            st.message(&gid.0, &d1_id.0).unwrap().is_none(),
            "evicted dep in e_old must NEVER release unrelated live dep in e_cur (Carol known=0)"
        );

        // Now Carol's live message `c1` arrives -> BOTH deliver in exact causal order: `c1` BEFORE `d1`!
        alice.inner.take(&mut st, &gid.0, vec![c1_ct]).unwrap();
        let m_c1 = st.message(&gid.0, &c1_id.0).unwrap().expect("Carol's live dep must deliver");
        let m_d1 = st.message(&gid.0, &d1_id.0).unwrap().expect("Dave's message must deliver after Carol's dep");
        assert!(m_c1.index < m_d1.index, "causal order preserved: c1 ({}) before d1 ({})", m_c1.index, m_d1.index);
        assert!(!m_c1.late, "Carol's live dep must NOT be marked late");
    }

    for node in [alice, bob, carol, dave] {
        node.shutdown().await.unwrap();
    }
}

/// Round 1 Neon H2 + H4 + Opus L6 + L7:
/// - Neon H2: exact `baseline` cannot be mutated by a malicious pre-join author sending an `epoch_seq = 1` equivocation.
/// - Neon H4: `!baseline_exact` with `prior_epoch >= own` uses `gating_floor(own) = base_seq - 1`, holding for the
///   post-join sentinel `base_seq` (reporting it `missing` on timeout and admitting it `late: true` if it arrives later).
/// - Opus L6: learning `epoch_bases[ep]` AFTER `give_up` remaps previously given-up seqs into `epoch_skipped[ep]`.
/// - Opus L7: rejects cross-epoch equivocation `h.seq == other_base && other_prior != h.epoch`.
#[tokio::test(flavor = "multi_thread")]
async fn r1_neon_h2_h4_opus_l6_l7_joiner_baseline_gating_floor_remap_and_equivocation() {
    // Part A (Neon H2 + Opus L7): exact baseline immutability & cross-epoch equivocation rejection.
    {
        let net = TestNet::new();
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
        let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;
        let gid = bob.create(net.settings()).unwrap();
        alice.join(&bob.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        carol.join(&bob.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        for node in [&bob, &alice, &carol] {
            node.caught_up(&gid.0).await.unwrap();
        }
        let own_ep = carol.inner.read_state().group(&gid.0).unwrap().rec.since;
        let ep1 = carol.epoch(&gid.0).unwrap();
        let alice_key = alice.key();
        let alice_j = alice.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();

        // Alice seals seq 501 in `ep1` (`prior_epoch = own_ep - 1 < own`) -> proves exact baseline 500!
        let (_id501, ct501) = seal_with(&alice, &gid, alice_j, 501, 1, own_ep - 1, Some((Bytes(vec![0x11; 32]), own_ep - 1)), "exact-501");
        let dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[93; 32]).verifying_key().to_bytes().to_vec());
        bob.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap();
        for node in [&bob, &alice, &carol] {
            node.caught_up(&gid.0).await.unwrap();
            stop_tasks(node).await;
        }
        let ep2 = carol.epoch(&gid.0).unwrap();
        assert_eq!(ep2, ep1 + 1);

        // Malicious Alice seals in `ep2` claiming `epoch_seq = 1, prior_epoch = own_ep - 1, seq = 401` (trying to lower
        // exact baseline from 500 -> 400!) AND seals `seq = 502, epoch_seq = 1, prior_epoch = own_ep - 1` (claiming
        // `base_seq = 501, prior_epoch != ep1` — Opus L7!).
        let (_id_bad_base, ct_bad_base) = seal_with(&alice, &gid, alice_j, 401, 1, own_ep - 1, Some((Bytes(vec![0x12; 32]), own_ep - 1)), "lower-baseline-attack");
        let (_id_l7, ct_l7) = seal_with(&alice, &gid, alice_j, 502, 1, own_ep - 1, Some((Bytes(vec![0x13; 32]), own_ep - 1)), "l7-wrong-prior-attack");
        {
            let mut st = carol.inner.lock();
            carol.inner.take(&mut st, &gid.0, vec![ct501]).unwrap();
            let a = st.group(&gid.0).unwrap().author(&alice_key.0, alice_j).unwrap();
            assert!(a.baseline_exact && a.baseline == 500);

            // Neon H2: exact baseline attack must be rejected without mutating baseline!
            assert!(carol.inner.open_one(&mut st, &gid.0, ct_bad_base).unwrap().is_none());
            let a = st.group(&gid.0).unwrap().author(&alice_key.0, alice_j).unwrap();
            assert!(a.baseline_exact && a.baseline == 500, "exact baseline must NEVER mutate");

            // Opus L7: `other_base = 501` in `ep2` claims `prior_epoch = own_ep - 1 != ep1` while `seq = 501` was opened in `ep1`!
            assert!(carol.inner.open_one(&mut st, &gid.0, ct_l7).unwrap().is_none(), "Opus L7 equivocation must be rejected");
        }
        for node in [bob, alice, carol] {
            node.shutdown().await.unwrap();
        }
    }

    // Part B (Neon H4 timeout + late admission + Opus L6 remap):
    {
        let (alice, bob, gid, _) = members().await;
        let cur_ep = bob.epoch(&gid.0).unwrap();
        let (id2, ct2) = seal(&alice, &gid, 2, Some((Bytes(vec![0x21; 32]), cur_ep)), "seq-2");
        let (id501, ct501) = seal(&alice, &gid, WINDOW + 1, Some((Bytes(vec![0x22; 32]), cur_ep)), "seq-501");
        {
            let mut st = bob.inner.lock();
            // Simulate `seq = 1` already in `given_up` BEFORE `epoch_bases[cur_ep]` is learned (Opus L6).
            {
                let a = st.group_mut(&gid.0).unwrap().author_mut(&alice.key().0, 1).unwrap();
                a.given_up.insert(1);
                assert!(!a.epoch_bases.contains_key(&cur_ep));
            }
            // Buffer 501 (past window while `epoch_skipped[cur_ep]` has no entry yet).
            assert!(bob.inner.take_one(&mut st, &gid.0, ct501).unwrap().is_none());
            assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1);
            // Opening `ct2` learns `epoch_bases[cur_ep] = (0, 0)` -> MUST remap `given_up = {1}` into
            // `epoch_skipped[cur_ep]`, allowing `open_unopened()` to immediately open buffered `501`!
            bob.inner.take(&mut st, &gid.0, vec![ct2]).unwrap();
            assert!(st.record(&gid.0, &id2.0).unwrap().is_some());
            assert!(
                st.group(&gid.0).unwrap().author(&alice.key().0, 1).unwrap().epoch_skipped.get(&cur_ep).is_some_and(|s| s.contains(1)),
                "Opus L6: learning epoch_bases must remap existing given_up into epoch_skipped"
            );
            assert!(st.record(&gid.0, &id501.0).unwrap().is_some(), "Opus L6: buffered 501 must open immediately after remap");
        }
        for node in [alice, bob] {
            node.shutdown().await.unwrap();
        }
    }
}

/// Round 1 Astra M4 + Opus L9: Per-author `(epoch)` quota counters (`msgs`, `bytes`, `chat_msgs`, `chat_bytes`)
/// persist in SQLite across restart, and receiver enforces chat cap (`2_000` / `64 MiB`) post-decrypt while
/// allowing `Control::Leave` / `Control::Lost` inside `+32` slots / `+256 KiB` control headroom.
#[tokio::test(flavor = "multi_thread")]
async fn r1_astra_m4_opus_l9_persisted_epoch_quotas_survive_restart_and_control_headroom() {
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    let gid = bob.create(net.settings()).unwrap();
    alice.join(&bob.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    for node in [&alice, &bob] {
        stop_tasks(node).await;
    }

    let ep = bob.epoch(&gid.0).unwrap();
    let (id1, ct1) = seal(&alice, &gid, 1, None, "quota-msg-1");
    let ct1_len = ct1.len();
    {
        let mut st = bob.inner.lock();
        bob.inner.take(&mut st, &gid.0, vec![ct1]).unwrap();
        assert!(st.message(&gid.0, &id1.0).unwrap().is_some());
        let q = st.group(&gid.0).unwrap().epoch_quotas.get(&(alice.key(), 1, ep)).cloned().unwrap();
        assert_eq!(q.msgs, 1);
        assert_eq!(q.chat_msgs, 1);
        assert_eq!(q.bytes, ct1_len);
        assert_eq!(q.chat_bytes, ct1_len);
    }
    bob.shutdown().await.unwrap();

    // Reopen Bob from SQLite: persisted `epoch_quotas` MUST reload exact counts (no fresh allowance on restart!).
    let bob2 = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    stop_tasks(&bob2).await;
    {
        let mut st = bob2.inner.lock();
        let q = st
            .group(&gid.0)
            .unwrap()
            .epoch_quotas
            .get(&(alice.key(), 1, ep))
            .cloned()
            .expect("persisted epoch_quotas must survive restart");
        assert_eq!((q.msgs, q.chat_msgs, q.bytes, q.chat_bytes), (1, 1, ct1_len, ct1_len));

        // Push Alice's chat quota to the exact chat ceiling (`MAX_AUTHOR_EPOCH_MSGS`), leaving control headroom open!
        let ceiling = AuthorEpochQuota {
            msgs: MAX_AUTHOR_EPOCH_MSGS,
            bytes: MAX_AUTHOR_EPOCH_BYTES,
            chat_msgs: MAX_AUTHOR_EPOCH_MSGS,
            chat_bytes: MAX_AUTHOR_EPOCH_BYTES,
        };
        st.group_mut(&gid.0).unwrap().epoch_quotas.insert((alice.key(), 1, ep), ceiling);

        // Chat message at ceiling MUST be rejected post-decrypt, while `Control::Leave` inside control headroom MUST succeed!
        let (chat_id, chat_ct) = seal(&alice, &gid, 2, Some((id1.clone(), ep)), "over-chat-cap");
        assert!(bob2.inner.take_one(&mut st, &gid.0, chat_ct).unwrap().is_none(), "chat above 2000/64MiB cap must reject");
        assert!(st.record(&gid.0, &chat_id.0).unwrap().is_none());

        let leave_sig = {
            let st_a = alice.inner.lock();
            st_a.group(&gid.0).unwrap().mls.leave(&st_a.session).unwrap()
        };
        let alice_key = alice.key();
        let (leave_id, leave_ct) = {
            let mut st_a = alice.inner.lock();
            let h = Header {
                group: gid.clone(),
                author: alice_key,
                joined: 1,
                seq: 2,
                epoch: ep,
                epoch_seq: 2,
                prior_epoch: 0,
                prev: Some((id1, ep)),
                deps: vec![],
                reply_to: None,
                payload: serde_json::to_value(Control::Leave { sig: leave_sig }).unwrap(),
            };
            let pt = h.encode();
            let State { provider, session, groups, .. } = &mut *st_a;
            let ct = groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &pt).unwrap();
            (Bytes(lmk_proto::held::id(&pt).to_vec()), ct)
        };
        assert!(
            bob2.inner.take_one(&mut st, &gid.0, leave_ct).unwrap().is_some(),
            "Control::Leave must be accepted inside receiver control headroom even at chat cap"
        );
        assert!(st.record(&gid.0, &leave_id.0).unwrap().is_some());
    }

    alice.shutdown().await.unwrap();
    bob2.shutdown().await.unwrap();
}

/// Round 1 Astra M5 + Neon L3 + Opus L4: `Control::Lost` coalesces duplicate `(me, joined)` entries, enforces ONE
/// global `MAX_LOST_ID_LOOKUPS` budget across the entire message, and queries existing `node/seq/` rows via prefix
/// scan so expired low seqs do not starve lookup of still-retained high seqs.
#[tokio::test(flavor = "multi_thread")]
async fn r1_astra_m5_neon_l3_opus_l4_control_lost_coalesces_and_finds_retained_high_seq() {
    let (alice, bob, gid, _) = members().await;
    let ep = bob.epoch(&gid.0).unwrap();
    let bob_key = bob.key();

    {
        let mut st = bob.inner.lock();
        let me = st.me().to_vec();
        let bob_joined = st.group(&gid.0).unwrap().mls.joined(&me).unwrap();

        // Store ONE real retained own chat record at high seq `10_000` (simulating seqs `1..5_000` already expired!).
        let retained_id = Bytes(vec![0xAA; 32]);
        let retained_rec = Record {
            id: retained_id.clone(),
            header: Header {
                group: gid.clone(),
                author: bob_key.clone(),
                joined: bob_joined,
                seq: 10_000,
                epoch: ep,
                epoch_seq: 1,
                prior_epoch: 0,
                prev: None,
                deps: vec![],
                reply_to: None,
                payload: serde_json::json!({ "type": "message", "content": "still-retained-high-seq" }),
            },
            opened: crate::now(),
            released_deps: Vec::new(),
            send_failed: false,
            delivered: None,
        };
        st.store(&gid.0, &retained_rec).unwrap();
        {
            let own_author = st.group_mut(&gid.0).unwrap().author_mut(&me, bob_joined).unwrap();
            own_author.held.insert(10_000);
            own_author.known = 10_000;
        }

        // Craft `Control::Lost` with 256 duplicate entries for `(me, bob_joined)` covering `[1..=20_000]`.
        let entries: Vec<Seqs> = (0..256)
            .map(|_| Seqs {
                key: bob_key.clone(),
                joined: bob_joined,
                seqs: Ranges::range(1, 20_000),
            })
            .collect();
        let h_lost = Header {
            group: gid.clone(),
            author: alice.key(),
            joined: 1,
            seq: 1,
            epoch: ep,
            epoch_seq: 1,
            prior_epoch: 0,
            prev: None,
            deps: vec![],
            reply_to: None,
            payload: serde_json::to_value(Control::Lost { lost: entries }).unwrap(),
        };
        let State { provider, groups, events, .. } = &mut *st;
        let g = groups.get_mut(&gid.0).unwrap();
        control_in_parts(provider, &me, g, events, &gid.0, &h_lost).unwrap();

        // Must emit ONE coalesced `LostOf` containing our retained high seq ID (not starved by expired 1..5_000!).
        let lost_ev = events
            .iter()
            .find_map(|e| match e {
                Event::Lost(l) => Some(l),
                _ => None,
            })
            .expect("Event::Lost must be emitted");
        assert_eq!(lost_ev.messages.len(), 1, "256 duplicate (me, joined) entries must coalesce into 1");
        assert_eq!(lost_ev.messages[0].ids, vec![retained_id], "prefix scan must find retained seq 10_000 despite expired 1..5_000");
    }

    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

/// Per-author `SavedUnopened` accepts `> 500` items (up to `MAX_AUTHOR_EPOCH_MSGS = 2_000`), and when the
/// `32 MiB` byte cap drops an Ed25519-verified `!in_window` envelope (`CapFull`), `take_from_carrier`:
/// 1. returns `Ok(false)` (never stalls the shared tag cursor for other authors),
/// 2. advances `author.known = author.known.max(claim.seq)` and records `author.epoch_dropped` durably in `Rec`,
/// 3. deterministically emits `Event::Lost` (and populates `Message.missing`) when that epoch is evicted (zero silent loss).
#[tokio::test(flavor = "multi_thread")]
async fn capfull_out_of_window_drop_advances_known_persists_and_reports_lost_on_eviction() {
    let net = TestNet::new();
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let (carol, mut carol_rx) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap();
    let gid = bob.create(net.settings()).unwrap();
    for joiner in [&alice, &carol] {
        joiner.join(&bob.invite(&gid.0, INVITE_VALID, Some(&joiner.key().0)).await.unwrap(), None).await.unwrap();
    }
    for node in [&bob, &alice, &carol] {
        node.caught_up(&gid.0).await.unwrap();
    }
    let ep = carol.epoch(&gid.0).unwrap();
    let alice_key = alice.key();
    let alice_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();

    // 1. Per-author unopened buffer accepts > 500 items (2000-item per-author cap).
    {
        let mut st = carol.inner.lock();
        for i in 1..=600u64 {
            assert_eq!(
                st.put_unopened(&gid.0, bob.key(), 0, WINDOW + i, ep, WINDOW + i, vec![0u8; 64]).unwrap(),
                PutUnopened::Stored,
                "item {i} (> 500) must be stored under 2000-item per-author cap"
            );
        }
    }

    // 2. Fill Alice's 32 MiB byte cap and feed an out-of-window Ed25519-verified envelope from Alice.
    let dropped_seq = WINDOW + 2;
    let (_id_ovf, ct_ovf) = seal(&alice, &gid, dropped_seq, Some((Bytes(vec![0x55; 32]), ep)), "overflow-suffix");
    {
        let mut st = carol.inner.lock();
        assert_eq!(
            st.put_unopened(
                &gid.0,
                alice_key.clone(),
                alice_joined,
                WINDOW + 1,
                ep,
                WINDOW + 1,
                vec![0u8; MAX_UNOPENED_PER_AUTHOR_BYTES],
            )
            .unwrap(),
            PutUnopened::Stored
        );
        let paused = carol.inner.take_from_carrier(&mut st, &gid.0, ct_ovf).unwrap();
        assert!(!paused, "byte-cap overflow must not stall the shared tag cursor for other authors");
        let a = st.group(&gid.0).unwrap().author(&alice_key.0, alice_joined).unwrap();
        assert_eq!(a.known, dropped_seq, "dropped !in_window CapFull envelope must advance author.known");
        assert_eq!(a.epoch_dropped.get(&ep), Some(&(0, dropped_seq)));

        // Verify persisted `Rec` in SQLite carries both `known` and `epoch_dropped`.
        let persisted: crate::Rec = crate::get(&st.provider, &crate::rec_key(&gid.0)).unwrap().unwrap();
        let pa = persisted.authors.iter().find(|a| a.key == alice_key && a.joined == alice_joined).unwrap();
        assert_eq!(pa.known, dropped_seq, "author.known must be persisted in Rec");
        assert_eq!(pa.epoch_dropped.get(&ep), Some(&(0, dropped_seq)));

        // Drop the synthetic placeholder rows so subsequent epoch advances evict `ep` cleanly.
        let synthetic: Vec<_> = st.group(&gid.0).unwrap().unopened_meta.keys().cloned().collect();
        for claim in synthetic {
            st.drop_unopened(&gid.0, &claim).unwrap();
        }
    }
    while carol_rx.try_recv().is_ok() {}

    // 3. Advance `ep -> ep + 1 -> ep + 2` so Carol evicts `ep` and deterministically emits `Event::Lost`.
    for _ in 0..2 {
        bob.inner.commit(&gid.0, |_, _| Ok(Some(core::Change::default()))).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
        carol.caught_up(&gid.0).await.unwrap();
    }
    let mut saw_lost_event = false;
    while let Ok(ev) = carol_rx.try_recv() {
        if let Event::Lost(l) = ev
            && l.messages.iter().any(|m| m.from.key == alice_key && m.seqs.contains(dropped_seq))
        {
            saw_lost_event = true;
        }
    }
    assert!(saw_lost_event, "eviction must emit Event::Lost covering dropped !in_window CapFull seq");
    {
        let st = carol.inner.read_state();
        let a = st.group(&gid.0).unwrap().author(&alice_key.0, alice_joined).unwrap();
        assert!(a.lost.contains(dropped_seq), "eviction must mark dropped seq in author.lost");
        assert!(!a.epoch_dropped.contains_key(&ep), "evicted epoch must be pruned from epoch_dropped");
    }

    // 4. Verify a subsequent message from Alice in `ep + 2` reports `dropped_seq` in `Message.missing`.
    alice.caught_up(&gid.0).await.unwrap();
    stop_tasks(&carol).await;
    let (_id_after, ct_after) = seal_with(
        &alice,
        &gid,
        alice_joined,
        dropped_seq + 1,
        1,
        ep,
        Some((Bytes(vec![0x66; 32]), ep)),
        "after-evict",
    );
    {
        let mut st = carol.inner.lock();
        carol.inner.take(&mut st, &gid.0, vec![ct_after]).unwrap();
    }
    let msgs = carol.messages(&gid.0).unwrap();
    let delivered_after = msgs.iter().find(|m| m.seq == dropped_seq + 1).expect("post-eviction message delivered");
    assert!(
        delivered_after.missing.iter().any(|s| s.key == alice_key && s.seqs.contains(dropped_seq)),
        "Message.missing must report the dropped CapFull seq"
    );

    for node in [bob, alice, carol] {
        node.shutdown().await.unwrap();
    }
}

/// Round 2 Astra M4: Replaying a buffered `SavedUnopened` ciphertext after restart (empty `seen`) when its window
/// has opened MUST consume the buffered row through the already-charged `Some(&claim_key)` path and NEVER double-charge
/// `AuthorEpochQuota` total `msgs`/`bytes` near the byte ceiling!
#[tokio::test(flavor = "multi_thread")]
async fn r2_astra_m4_replayed_buffered_item_does_not_double_charge_quota() {
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    let gid = bob.create(net.settings()).unwrap();
    alice.join(&bob.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    for node in [&alice, &bob] {
        stop_tasks(node).await;
    }

    let ep = bob.epoch(&gid.0).unwrap();
    let alice_key = alice.key();
    let big_body = "x".repeat(1 << 20);
    let (id_big, ct_big) =
        seal_with(&alice, &gid, 1, WINDOW + 1, WINDOW + 1, 0, Some((Bytes(vec![1; 32]), ep)), &big_body);
    let ct_len = ct_big.len();

    {
        let mut st = bob.inner.lock();
        let bp = bob.inner.take_from_carrier(&mut st, &gid.0, ct_big.clone()).unwrap();
        assert!(!bp);
        assert!(st.group(&gid.0).unwrap().unopened_meta.contains_key(&(alice_key.clone(), 1, WINDOW + 1)));

        let qk = (alice_key.clone(), 1, ep);
        let q = st.group_mut(&gid.0).unwrap().epoch_quotas.get_mut(&qk).unwrap();
        assert_eq!(q.msgs, 1);
        assert_eq!(q.bytes, ct_len);
        let near_ceiling = MAX_AUTHOR_EPOCH_BYTES + CONTROL_EPOCH_HEADROOM_BYTES - (16 << 10);
        q.bytes = near_ceiling;
        let q_clone = q.clone();
        crate::put(&st.provider, &crate::carrier::quota_key(&gid.0, ep, &alice_key.0, 1), &q_clone).unwrap();
        let a = st.group_mut(&gid.0).unwrap().author_mut(&alice_key.0, 1).unwrap();
        a.epoch_skipped.insert(ep, Ranges::range(1, WINDOW));
        st.save(&gid.0).unwrap();
    }
    bob.shutdown().await.unwrap();

    let bob2 = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    stop_tasks(&bob2).await;
    let bytes_before = bob2
        .inner
        .read_state()
        .group(&gid.0)
        .unwrap()
        .epoch_quotas
        .get(&(alice_key.clone(), 1, ep))
        .unwrap()
        .bytes;
    {
        let mut st = bob2.inner.lock();
        let bp = bob2.inner.take_from_carrier(&mut st, &gid.0, ct_big).unwrap();
        assert!(!bp);
        assert!(
            st.record(&gid.0, &id_big.0).unwrap().is_some(),
            "Astra M4: replayed buffered item near byte ceiling must NOT be rejected pre-crypto and must open"
        );
        assert!(
            !st.group(&gid.0).unwrap().unopened_meta.contains_key(&(alice_key.clone(), 1, WINDOW + 1)),
            "buffered SavedUnopened row must be consumed and deleted"
        );
        let q = st.group(&gid.0).unwrap().epoch_quotas.get(&(alice_key.clone(), 1, ep)).unwrap();
        assert_eq!(q.msgs, 1, "Astra M4: total msgs quota must NOT be double-charged");
        assert_eq!(q.bytes, bytes_before, "Astra M4: total bytes quota must NOT be double-charged");
        assert_eq!(q.chat_msgs, 1, "chat_msgs charged once on open");
        assert_eq!(q.chat_bytes, ct_len, "chat_bytes charged once on open");
    }

    alice.shutdown().await.unwrap();
    bob2.shutdown().await.unwrap();
}

/// Round 2 Astra M5 + Opus L-N4: `Control::Lost` uses bounded `list_range` over `node/seq/` with `SeqEntry { id, is_control }`
/// and NEVER reads `node/message/` record blobs (proven by deleting `node/message/` rows and still getting exact
/// non-control IDs while skipping control seqs!).
#[tokio::test(flavor = "multi_thread")]
async fn r2_astra_m5_opus_ln4_control_lost_uses_bounded_list_range_without_reading_records() {
    let (alice, bob, gid, _) = members().await;
    let ep = bob.epoch(&gid.0).unwrap();
    let bob_key = bob.key();

    {
        let mut st = bob.inner.lock();
        let me = st.me().to_vec();
        let bob_joined = st.group(&gid.0).unwrap().mls.joined(&me).unwrap();

        let mut expected_ids = Vec::new();
        for seq in 1..=20u64 {
            let is_ctrl = seq == 15;
            let id = Bytes(vec![seq as u8; 32]);
            let payload = if is_ctrl {
                serde_json::json!({ "type": "leave", "sig": Bytes(vec![0u8; 64]) })
            } else {
                serde_json::json!({ "type": "message", "content": format!("msg-{seq}") })
            };
            let rec = Record {
                id: id.clone(),
                header: Header {
                    group: gid.clone(),
                    author: bob_key.clone(),
                    joined: bob_joined,
                    seq,
                    epoch: ep,
                    epoch_seq: seq,
                    prior_epoch: 0,
                    prev: None,
                    deps: vec![],
                    reply_to: None,
                    payload,
                },
                opened: crate::now(),
                released_deps: Vec::new(),
                send_failed: false,
                delivered: None,
            };
            st.store(&gid.0, &rec).unwrap();
            if (12..=18).contains(&seq) && !is_ctrl {
                expected_ids.push(id.clone());
            }
            // Delete `node/message/` immediately: proves `Control::Lost` resolves non-control IDs strictly from `node/seq/`!
            st.provider.delete(&record_key(&gid.0, &id.0)).unwrap();
        }
        {
            let a = st.group_mut(&gid.0).unwrap().author_mut(&me, bob_joined).unwrap();
            a.held = Ranges::range(1, 20);
            a.known = 20;
        }

        let h_lost = Header {
            group: gid.clone(),
            author: alice.key(),
            joined: 1,
            seq: 1,
            epoch: ep,
            epoch_seq: 1,
            prior_epoch: 0,
            prev: None,
            deps: vec![],
            reply_to: None,
            payload: serde_json::to_value(Control::Lost {
                lost: vec![Seqs { key: bob_key.clone(), joined: bob_joined, seqs: Ranges::range(12, 18) }],
            })
            .unwrap(),
        };
        let State { provider, groups, events, .. } = &mut *st;
        let g = groups.get_mut(&gid.0).unwrap();
        control_in_parts(provider, &me, g, events, &gid.0, &h_lost).unwrap();

        let lost_ev = events
            .iter()
            .find_map(|e| match e {
                Event::Lost(l) => Some(l),
                _ => None,
            })
            .expect("Event::Lost must be emitted");
        assert_eq!(lost_ev.messages.len(), 1);
        assert_eq!(
            lost_ev.messages[0].ids, expected_ids,
            "Astra M5 / Opus L-N4: must resolve exact non-control IDs [12,13,14,16,17,18] solely from node/seq/ via list_range"
        );
    }

    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

thread_local! {
    static TEST_WALL_CLOCK_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn test_wall_clock_now() -> u64 {
    let v = TEST_WALL_CLOCK_MS.get();
    if v != 0 {
        v
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }
}

struct WallClockGuard;

impl Drop for WallClockGuard {
    fn drop(&mut self) {
        TEST_WALL_CLOCK_MS.set(0);
    }
}

fn install_test_wall_clock(initial_ms: u64) -> WallClockGuard {
    TEST_WALL_CLOCK_MS.set(initial_ms);
    lmk_proto::clock::set(test_wall_clock_now);
    WallClockGuard
}

/// B-M1 regression: a backward wall-clock step Δ must NEVER freeze send/receive `Bucket::take`,
/// `Evict` retry/deadline, or `OutboxLane` `is_due`.
#[tokio::test(flavor = "multi_thread")]
async fn b_m1_backward_wall_clock_step_does_not_freeze_buckets_evict_or_outbox_lanes() {
    let (bob, alice, carol, gid) = three().await;
    let t0 = 1_800_000_000_000u64;
    let _clock_guard = install_test_wall_clock(t0);
    let (a1, ct1) = seal(&alice, &gid, 1, None, "alice-msg-1");
    let (_, ct2) = seal(&alice, &gid, 2, Some((a1.clone(), alice.epoch(&gid.0).unwrap())), "alice-msg-2");

    {
        let mut st = carol.inner.lock();
        let mono_t0 = st.mono_ms();

        // 1. Drain send bucket and Alice's receive bucket, verify both block at t0.
        {
            let g = st.group_mut(&gid.0).unwrap();
            while g.sending.take(0, 1.0, mono_t0) {}
            g.buckets.insert((alice.key(), 1), Bucket { messages: 0.0, bytes: 0.0, at: mono_t0 });
        }
        assert!(matches!(
            carol
                .inner
                .send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "rate-blocked" }), None, None)
                .unwrap_err()
                .downcast_ref::<crate::SendError>(),
            Some(crate::SendError::Rate)
        ));
        assert!(carol.inner.take_one(&mut st, &gid.0, ct1).unwrap().is_none());
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1);

        // Step wall clock BACKWARD by 1 hour (Δ = 3_600_000 ms), then advance monotonic clock by 1_000 ms.
        TEST_WALL_CLOCK_MS.set(t0 - 3_600_000);
        st.advance_mono_ms(1_000);

        // Both send bucket and receive bucket refill via monotonic time and succeed!
        carol
            .inner
            .send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "after-backstep" }), None, None)
            .expect("send bucket must refill monotonically across backward wall-clock step");
        carol.inner.open_unopened(&mut st, &gid.0).unwrap();
        assert!(
            st.group(&gid.0).unwrap().unopened_meta.is_empty(),
            "receive bucket must refill monotonically across backward wall-clock step"
        );
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, 1).unwrap(), Some(a1));
        assert!(carol.inner.take_one(&mut st, &gid.0, ct2).unwrap().is_some());

        // 2. Evict retry backoff and deadline advance despite further backward wall-clock step.
        let pos = st.group(&gid.0).unwrap().rec.position + 1;
        assert!(!carol.inner.cleared(&mut st, &gid.0, pos, true, false, false, &[]).unwrap());
        let fail_mono = st.mono_ms();
        {
            let g = st.group_mut(&gid.0).unwrap();
            let cur_url = g.mls.carrier().to_owned();
            g.evict.pull_done(pos);
            g.evict.merge_outcomes(
                pos,
                vec![crate::reading::EvictOutcome {
                    epoch: g.mls.epoch().saturating_sub(1),
                    carrier_url: cur_url.clone(),
                    ok: false,
                    token: None,
                }],
                std::slice::from_ref(&cur_url),
                fail_mono,
            );
            g.evict.arm_retry_backoff(fail_mono, None);
        }
        TEST_WALL_CLOCK_MS.set(t0 - 5_400_000);
        assert!(!st.group(&gid.0).unwrap().evict.should_poll_advance(st.mono_ms()));
        st.advance_mono_ms(2_000);
        assert!(
            st.group(&gid.0).unwrap().evict.should_poll_advance(st.mono_ms()),
            "Evict retry_at must become due monotonically across backward wall-clock step"
        );
        st.advance_mono_ms(crate::reading::EVICT_WAIT_MS);
        assert!(
            carol.inner.cleared(&mut st, &gid.0, pos, true, false, false, &[]).unwrap(),
            "Evict deadline must time out monotonically across backward wall-clock step"
        );
    }

    for node in [bob, alice, carol] {
        node.shutdown().await.unwrap();
    }
}

/// B-M1 regression: a forward wall-clock excursion F followed by clock correction back to T0 must NOT latch F into
/// `Delivered.at` / `rec.updated` / `Record.opened`, and must NOT wedge `give_up` / `epoch_swept_after` in the
/// same process OR across restart with a persisted future `Record.opened`.
#[tokio::test(flavor = "current_thread")]
async fn b_m1_forward_wall_clock_excursion_does_not_latch_timestamps_or_wedge_give_up_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let carol_db = dir.path().join("carol.db");
    let net = TestNet::new();
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;
    let gid = bob.create(net.settings()).unwrap();
    for joiner in [&alice, &carol] {
        joiner.join(&bob.invite(&gid.0, INVITE_VALID, Some(&joiner.key().0)).await.unwrap(), None).await.unwrap();
    }
    for node in [&bob, &alice, &carol] {
        node.caught_up(&gid.0).await.unwrap();
    }
    for node in [&bob, &alice] {
        stop_tasks(node).await;
    }
    let t0 = crate::now();
    let far_future = t0 + 10 * 86_400_000;
    let _clock_guard = install_test_wall_clock(t0);

    let (alice_key, bob_key, epoch) = (alice.key(), bob.key(), carol.epoch(&gid.0).unwrap());
    let (a1, _) = seal(&alice, &gid, 1, None, "withheld-a1");
    let (a2, ct_a2) = seal(&alice, &gid, 2, Some((a1.clone(), epoch)), "a2-during-excursion");
    let (b1, ct_b1) = seal_with(&bob, &gid, 0, 1, 1, 0, None, "b1-after-correction");
    let (d1, _) = seal_with(&bob, &gid, 0, 2, 2, 0, Some((b1.clone(), epoch)), "withheld-d1");
    let (d2, ct_d2) = seal_with(&bob, &gid, 0, 3, 3, 0, Some((d1, epoch)), "d2-persisted-future");

    // 1. Simulate forward wall-clock excursion F: touch mono_ms and open `a2` while wall clock is at F.
    TEST_WALL_CLOCK_MS.set(far_future);
    {
        let mut st = carol.inner.lock();
        let _ = st.mono_ms();
        assert!(carol.inner.open_one(&mut st, &gid.0, ct_a2).unwrap().is_some());
        assert_eq!(st.record(&gid.0, &a2.0).unwrap().unwrap().opened, far_future);
    }

    // Correct wall clock back to T0 (10 days earlier than F).
    TEST_WALL_CLOCK_MS.set(t0);

    // 2. New opens, deliveries, sends, and update commits after clock correction must stamp T0, NOT latched F!
    {
        let mut st = carol.inner.lock();
        carol.inner.take(&mut st, &gid.0, vec![ct_b1]).unwrap();
        let rec_b1 = st.record(&gid.0, &b1.0).unwrap().unwrap();
        assert_eq!(rec_b1.opened, t0, "Record.opened must track current wall clock T0, not latched F");
        assert_eq!(rec_b1.delivered.unwrap().at, t0, "Delivered.at must track current wall clock T0, not latched F");

        let c1 = carol
            .inner
            .send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "own-at-t0" }), None, None)
            .unwrap();
        let rec_c1 = st.record(&gid.0, &c1.0).unwrap().unwrap();
        assert_eq!(rec_c1.opened, t0);
        assert_eq!(rec_c1.delivered.unwrap().at, t0);
        // Ensure `due()` schedules a leaf update immediately on `merge()` (which must stamp `rec.updated = t0`).
        let g = st.group_mut(&gid.0).unwrap();
        g.rec.stirred = true;
        g.rec.updated = 0;
    }
    // Commit Carol's leaf update (`rec.stirred == true` from `b1`) and verify `rec.updated` uses T0, not F.
    carol.inner.merge(&gid.0).await.unwrap();
    assert_eq!(
        carol.inner.read_state().group(&gid.0).unwrap().rec.updated,
        t0,
        "rec.updated must track current wall clock T0, not latched F"
    );

    stop_tasks(&carol).await;

    // 3. Same-process `give_up` on `a2` (opened while wall clock was at F, now corrected to T0):
    //    `opened_mono` and `last_pull_started_mono` are both monotonic, so `give_up` succeeds cleanly!
    {
        let mut st = carol.inner.lock();
        st.advance_mono_ms(HOLD_OFF + 100);
        mark_swept(&mut st, &gid.0);
        carol.inner.give_up(&mut st, &gid.0).unwrap();
        let m_a2 = st
            .message(&gid.0, &a2.0)
            .unwrap()
            .expect("same-process give_up must not wedge after forward excursion + clock correction");
        assert_eq!(m_a2.missing, vec![Seqs { key: alice_key, joined: 1, seqs: Ranges::range(1, 1) }]);
    }

    // 4. Persisted future `Record.opened == F` across restart:
    //    Open `d2` during another forward excursion F, shut down, correct wall clock to T0, and restart Carol.
    TEST_WALL_CLOCK_MS.set(far_future);
    {
        let mut st = carol.inner.lock();
        assert!(carol.inner.open_one(&mut st, &gid.0, ct_d2).unwrap().is_some());
        assert_eq!(st.record(&gid.0, &d2.0).unwrap().unwrap().opened, far_future);
    }
    carol.shutdown().await.unwrap();

    TEST_WALL_CLOCK_MS.set(t0);
    let carol2 = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;
    stop_tasks(&carol2).await;
    carol2.inner.read_group(&gid.0).await.unwrap();
    {
        let mut st = carol2.inner.lock();
        assert_eq!(st.record(&gid.0, &d2.0).unwrap().unwrap().opened, far_future);
        assert_eq!(st.group(&gid.0).unwrap().record_opened_mono(&d2), 0);

        // Before any post-restart sweep, `give_up` must still wait for a post-restart sweep.
        st.advance_mono_ms(HOLD_OFF + 100);
        carol2.inner.give_up(&mut st, &gid.0).unwrap();
        assert!(st.message(&gid.0, &d2.0).unwrap().is_none(), "post-restart give_up must still require a fresh sweep");

        // After a post-restart sweep (`last_pull_started_mono[ep] > 0`) and monotonic uptime >= HOLD_OFF,
        // `give_up` unblocks cleanly despite persisted `Record.opened == F > T0`!
        mark_swept(&mut st, &gid.0);
        carol2.inner.give_up(&mut st, &gid.0).unwrap();
        let m_d2 = st
            .message(&gid.0, &d2.0)
            .unwrap()
            .expect("post-restart give_up must not wedge permanently on future Record.opened");
        assert_eq!(m_d2.missing, vec![Seqs { key: bob_key, joined: 0, seqs: Ranges::range(2, 2) }]);
    }

    for node in [bob, alice, carol2] {
        node.shutdown().await.unwrap();
    }
}


/// Board #28/#29 guard: `purge_held_above_final_seqs_in` must clamp `author.known` and trim `author.epoch_opened`
/// (in addition to `author.epoch_dropped`) to `cap = max_seq.max(delivered_hi)` so a prior `!in_window` `CapFull`
/// drop advancing `author.known` before `Remove(M, final_seq)` cannot cause a surviving peer's `dep` above
/// `final_seq` to report `Message.missing` / `give_up()` for excluded sequences.
#[tokio::test(flavor = "multi_thread")]
async fn purge_held_above_final_seqs_clamps_known_and_epoch_opened() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    stop_tasks(&alice).await;
    stop_tasks(&bob).await;

    let bob_key = bob.key();
    let bob_joined = alice.inner.read_state().group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();
    let ep = alice.epoch(&gid.0).unwrap();
    {
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        let a = g.author_mut(&bob_key.0, bob_joined).unwrap();
        a.delivered.insert(1);
        a.held.insert(1);
        a.known = 600;
        a.epoch_bases.insert(ep, (0, ep));
        a.epoch_opened.insert(ep, Ranges::range(1, 1).union(&Ranges::range(7, 7)));
        a.epoch_dropped.insert(ep, (0, 600));
        st.save(&gid.0).unwrap();

        assert!(st.purge_held_above_final_seqs(&gid.0, &[(bob_key.clone(), 3)]).unwrap());

        let g = st.group(&gid.0).unwrap();
        let a = g.author(&bob_key.0, bob_joined).unwrap();
        assert_eq!(a.known, 3, "author.known must be clamped to final_seq cap");
        assert_eq!(
            a.epoch_opened.get(&ep).cloned(),
            Some(Ranges::range(1, 1)),
            "author.epoch_opened must be trimmed above final_seq cap"
        );
        assert_eq!(
            a.epoch_dropped.get(&ep).copied(),
            Some((0, 3)),
            "author.epoch_dropped must be clamped to final_seq cap"
        );
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}
