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

/// Marks a completed full pull sweep strictly after the current `st.time` for every retained epoch so `give_up()`
/// per-epoch sweep gate passes in unit tests.
fn mark_swept(st: &mut State, gid: &[u8]) {
    let t = st.time;
    let g = st.group_mut(gid).unwrap();
    g.carrier_healthy = true;
    let epochs: Vec<u64> = g.epochs.keys().copied().collect();
    for ep in epochs {
        g.last_pull_started_at.insert(ep, t);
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
        st.time = crate::now() + 60_000;
        let at = st.time;
        st.group_mut(&gid.0).unwrap().buckets.insert((alice.key(), 1), Bucket { messages: 0.0, bytes: 0.0, at });
        assert!(bob.inner.take_one(&mut st, &gid.0, ciphertext).unwrap().is_none());
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1);
        assert!(st.record(&gid.0, &id.0).unwrap().is_none());
        bob.inner.open_unopened(&mut st, &gid.0).unwrap();
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1);
        st.time += 1000;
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
        st.time = crate::now() + 60_000;
        let at = st.time;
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
        st.time = crate::now() + 60_000;
        // 10 bad sigs (below MAX_AUTHOR_EPOCH_INVALID = 64) do not drain Alice's bucket.
        for n in 1..=10 {
            assert!(bob.inner.take_one(&mut st, &gid.0, forged(&first, n)).unwrap().is_none());
        }
        assert!(bob.inner.take_one(&mut st, &gid.0, first).unwrap().is_some(), "Alice's bucket is full");
        let at = st.time;
        st.group_mut(&gid.0).unwrap().buckets.insert((alice.key(), 1), Bucket { messages: 0.0, bytes: 0.0, at });
        for item in [next.clone(), forged(&next, 1)] {
            assert!(bob.inner.take_one(&mut st, &gid.0, item).unwrap().is_none());
        }
        st.time += 1000;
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
        st.time = crate::now();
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
        st.time += HOLD_OFF + 1;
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
        st.time = crate::now() + 60_000;
        assert!(carol.inner.open_one(&mut st, &gid.0, second).unwrap().is_some());
        st.time += HOLD_OFF + 100;
        // Carrier unhealthy -> NEVER give up!
        st.group_mut(&gid.0).unwrap().carrier_healthy = false;
        carol.inner.give_up(&mut st, &gid.0).unwrap();
        assert!(st.message(&gid.0, &a2.0).unwrap().is_none(), "must not give up while carrier unhealthy");

        // Carrier healthy, but sweep started BEFORE record.opened -> NEVER give up!
        st.group_mut(&gid.0).unwrap().carrier_healthy = true;
        let stale_ts = st.time - HOLD_OFF - 200;
        let epochs: Vec<u64> = st.group(&gid.0).unwrap().epochs.keys().copied().collect();
        for ep in epochs {
            st.group_mut(&gid.0).unwrap().last_pull_started_at.insert(ep, stale_ts);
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
        st.time = crate::now() + 60_000;
        for ciphertext in [second, reply] {
            assert!(carol.inner.open_one(&mut st, &gid.0, ciphertext).unwrap().is_some());
        }
        st.time += GIVE_UP;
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
        st.time = crate::now() + 60_000;
        assert!(carol.inner.open_one(&mut st, &gid.0, reply).unwrap().is_some());
        assert!(st.message(&gid.0, &b1.0).unwrap().is_none(), "waits until GIVE_UP");
        st.time += GIVE_UP;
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
        st.time = crate::now() + 60_000;
        for ciphertext in [first, second] {
            assert!(carol.inner.open_one(&mut st, &gid.0, ciphertext).unwrap().is_some());
        }
        st.time += GIVE_UP;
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
        st.time = crate::now() + 60_000;
        let at = st.time;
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
        st.time = crate::now() + 60_000;
        assert!(carol.inner.take_one(&mut st, &gid.0, ct502).unwrap().is_some());
        let alice_author = st.group(&gid.0).unwrap().author(&alice_key.0, 1).unwrap();
        assert!(alice_author.baseline_exact, "prior_epoch < own must prove exact baseline even without epoch_seq == 1");
        assert_eq!(alice_author.baseline, 500);
        // Must wait ONLY for 501 (not 1..=500); after HOLD_OFF + sweep, delivers 502 with missing = [501].
        st.time += HOLD_OFF + 100;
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
            st.time = crate::now() + 60_000;
            // Buffer 501 (past window while 1 is missing) and open 2 (in window).
            assert!(bob.inner.take_one(&mut st, &gid.0, ct501).unwrap().is_none());
            assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1);
            assert!(bob.inner.take_one(&mut st, &gid.0, ct2).unwrap().is_some());
            assert!(st.record(&gid.0, &id501.0).unwrap().is_none());
            // `give_up` skips missing 1 -> updates `epoch_skipped[ep]` -> `open_unopened` opens 501!
            st.time += HOLD_OFF + 100;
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
        st.time = crate::now() + 60_000;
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
    }
    for node in [bob, alice] {
        node.shutdown().await.unwrap();
    }
}
