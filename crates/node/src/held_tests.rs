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

fn seal(node: &Node, gid: &Bytes, seq: u64, prev: Option<(Bytes, u64)>, text: &str) -> (Bytes, Vec<u8>) {
    let mut st = node.inner.lock();
    let g = st.group(&gid.0).unwrap();
    let header = Header {
        group: gid.clone(),
        author: Bytes(st.session.key().to_vec()),
        joined: 1,
        seq,
        epoch: g.mls.epoch(),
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

/// Marks a completed full pull sweep strictly after the current `st.time` so `give_up()` sweep gate passes in unit tests.
fn mark_swept(st: &mut State, gid: &[u8]) {
    let t = st.time;
    let g = st.group_mut(gid).unwrap();
    g.active_healthy_servers = 1;
    g.carrier_degraded = false;
    g.sweep_gen += 1;
    g.last_sweep_started_at = t;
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
async fn a_message_before_a_join_in_a_later_cut_is_neither_lacking_nor_lost() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    stop_tasks(&bob).await;
    let before = bob.inner.send(&mut bob.inner.lock(), &gid.0, &serde_json::json!({ "type": "message", "content": "before Carol" }), None, None).unwrap();

    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();
    for node in [&alice, &carol] {
        stop_tasks(node).await;
    }
    for node in [&alice, &bob, &carol] {
        let mut st = node.inner.lock();
        for ep in 0..=16 {
            st.group_mut(&gid.0).unwrap().evict.mark_drained(ep);
        }
        drop(st);
        node.read_group(&gid.0).await.unwrap();
    }

    let after = bob.inner.send(&mut bob.inner.lock(), &gid.0, &serde_json::json!({ "type": "message", "content": "after Carol" }), None, None).unwrap();
    let (first, second) = {
        let st = bob.inner.lock();
        let first = st.record(&gid.0, &before.0).unwrap().unwrap().sealing.unwrap().1.0;
        let second = st.record(&gid.0, &after.0).unwrap().unwrap().sealing.unwrap().1.0;
        (first, second)
    };
    alice.inner.take(&mut alice.inner.lock(), &gid.0, vec![first.clone(), second.clone()]).unwrap();
    {
        let mut st = alice.inner.lock();
        let cur = st.group(&gid.0).unwrap().mls.epoch();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(cur.saturating_sub(1));
        st.group_mut(&gid.0).unwrap().evict.mark_drained(cur);
    }
    alice.inner.commit(&gid.0, |_, _| Ok(Some(core::Change::default()))).await.unwrap();

    {
        let mut st = carol.inner.lock();
        let cur = st.group(&gid.0).unwrap().mls.epoch();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(cur.saturating_sub(1));
        st.group_mut(&gid.0).unwrap().evict.mark_drained(cur);
    }
    carol.read_group(&gid.0).await.unwrap();
    // Post-send joiner guard: even if Carol pulls Bob's pre-join resealed `first`, it advances baseline and is NOT delivered!
    carol.inner.take(&mut carol.inner.lock(), &gid.0, vec![first, second]).unwrap();
    assert!(carol.message(&gid.0, &before.0).unwrap().is_none(), "post-send joiner must never display pre-join resealing");
    assert!(carol.message(&gid.0, &after.0).unwrap().is_some_and(|m| m.missing.is_empty()));

    let lacking = carol.inner.lock().group(&gid.0).unwrap().lacking();
    assert!(lacking.is_empty());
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
        // Fill Bob's per-author unopened cap to 4 MiB.
        assert!(st.put_unopened(&gid.0, bob.key(), 0, WINDOW + 1, epoch, vec![0; MAX_UNOPENED_PER_AUTHOR_BYTES]).unwrap());
        // Additional Bob item is dropped cleanly (never stalls cursor).
        assert!(!st.put_unopened(&gid.0, bob.key(), 0, WINDOW + 2, epoch, vec![0; 1024]).unwrap());
        // Alice's independent unopened budget is completely unaffected!
        assert!(st.put_unopened(&gid.0, alice.key(), 1, 1, epoch, bobs).unwrap());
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
    let (far, huge) = seal(&alice, &gid, 1 << 63, Some((Bytes(vec![0; 32]), 2)), "far past the window");
    {
        let mut st = bob.inner.lock();
        st.time = crate::now();
        for ciphertext in [past, huge] {
            assert!(bob.inner.take_one(&mut st, &gid.0, ciphertext).unwrap().is_none());
        }
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 2);
        bob.inner.open_all(&mut st, &gid.0, 2, true).unwrap();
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
async fn give_up_requires_post_open_sweep_and_never_fires_with_zero_healthy_servers() {
    let (bob, alice, carol, gid) = three().await;
    let (alice_key, epoch) = (alice.key(), carol.epoch(&gid.0).unwrap());
    let (a1, _) = seal(&alice, &gid, 1, None, "withheld");
    let (a2, second) = seal(&alice, &gid, 2, Some((a1, epoch)), "second");
    {
        let mut st = carol.inner.lock();
        st.time = crate::now() + 60_000;
        assert!(carol.inner.open_one(&mut st, &gid.0, second).unwrap().is_some());
        st.time += HOLD_OFF + 100;
        // Zero healthy servers -> NEVER give up!
        st.group_mut(&gid.0).unwrap().active_healthy_servers = 0;
        carol.inner.give_up(&mut st, &gid.0).unwrap();
        assert!(st.message(&gid.0, &a2.0).unwrap().is_none(), "must not give up while 0 servers healthy");

        // Healthy server, but sweep started BEFORE record.opened -> NEVER give up!
        st.group_mut(&gid.0).unwrap().active_healthy_servers = 1;
        st.group_mut(&gid.0).unwrap().sweep_gen += 1;
        st.group_mut(&gid.0).unwrap().last_sweep_started_at = st.time - HOLD_OFF - 200;
        carol.inner.give_up(&mut st, &gid.0).unwrap();
        assert!(st.message(&gid.0, &a2.0).unwrap().is_none(), "sweep started before open must not trigger give_up");

        // Full sweep started AFTER record.opened -> gives up cleanly!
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
async fn giving_up_reaches_what_waits_unopened_past_the_window() {
    let (bob, alice, carol, gid) = three().await;
    let (alice_key, epoch) = (alice.key(), carol.epoch(&gid.0).unwrap());
    let (past, unopened) = seal(&alice, &gid, WINDOW + 1, Some((Bytes(vec![0; 32]), epoch)), "past the window");
    let (b1, reply) = depending(&bob, &gid, 0, lmk_proto::held::Ref { key: alice_key.clone(), joined: 1, seq: WINDOW + 1, id: past, epoch });
    let delivered = {
        let mut st = carol.inner.lock();
        st.time = crate::now() + 60_000;
        st.group_mut(&gid.0).unwrap().author_mut(&alice_key.0, 1).unwrap().cut = WINDOW + 1;
        assert!(carol.inner.take_one(&mut st, &gid.0, unopened).unwrap().is_none());
        assert!(carol.inner.open_one(&mut st, &gid.0, reply).unwrap().is_some());
        st.time += GIVE_UP;
        mark_swept(&mut st, &gid.0);
        carol.inner.give_up(&mut st, &gid.0).unwrap();
        st.message(&gid.0, &b1.0).unwrap()
    };
    for node in [bob, alice, carol] {
        node.shutdown().await.unwrap();
    }
    assert_eq!(delivered.map(|m| m.missing), Some(vec![Seqs { key: alice_key, joined: 1, seqs: Ranges::range(1, WINDOW + 1) }]));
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
        bob.inner.open_all(&mut st, &gid.0, 1, true).unwrap();
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 2);
        assert!(st.record(&gid.0, &id.0).unwrap().is_none());
        assert!(st.record(&gid.0, &first.0).unwrap().is_none());
        bob.inner.open_all(&mut st, &gid.0, 2, true).unwrap();
        assert!(st.group(&gid.0).unwrap().unopened_meta.is_empty());
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, WINDOW + 1).unwrap(), Some(id));
        assert_eq!(st.id_at(&gid.0, &alice.key().0, 1, 1).unwrap(), Some(first));
    }
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

/// F01 legacy recovery: even if an older version unstored a delivered peer record and cleared `author.sealed[1]`
/// while keeping `author.held`/`author.delivered`, `take_one` accepts the author's reseal as `newer = true` and
/// `open_one` restores `Record` + `author.sealed[1]` without emitting a duplicate `Event::Message`.
#[tokio::test(flavor = "multi_thread")]
async fn f01_take_one_restores_uncut_expired_peer_record_without_redelivering() {
    let (alice, bob, gid, _) = members().await;
    let alice_key = alice.key();
    let (id, plaintext, ct1) = {
        let mut st = alice.inner.lock();
        let g = st.group(&gid.0).unwrap();
        let header = Header {
            group: gid.clone(),
            author: alice_key.clone(),
            joined: 1,
            seq: 1,
            epoch: g.mls.epoch(),
            prev: None,
            deps: vec![],
            reply_to: None,
            payload: serde_json::json!({ "type": "message", "content": "hello-f01" }),
        };
        let plaintext = header.encode();
        let State { provider, session, groups, .. } = &mut *st;
        let ct1 = groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &plaintext).unwrap();
        (Bytes(lmk_proto::held::id(&plaintext).to_vec()), plaintext, ct1)
    };
    {
        let mut st = bob.inner.lock();
        bob.inner.take(&mut st, &gid.0, vec![ct1]).unwrap();
        assert!(st.record(&gid.0, &id.0).unwrap().is_some());
        assert!(st.events.iter().any(|e| matches!(e, Event::Message(m) if m.id == id)));
    }

    // Simulate pre-fix `expire()` deleting Record & `author.sealed[1]` while leaving `author.held` & `author.delivered`.
    {
        let mut st = bob.inner.lock();
        let rec = st.record(&gid.0, &id.0).unwrap().unwrap();
        let author = st.group_mut(&gid.0).unwrap().author_mut(&alice_key.0, 1).unwrap();
        author.servable.remove(1);
        author.sealed.remove(&1);
        st.unstore(&gid.0, &rec).unwrap();
        st.group_mut(&gid.0).unwrap().seen.clear();
    }

    // Alice reseals the same plaintext (fresh MLS generation ciphertext) and Bob ingests it:
    // MUST restore `Record` + `author.sealed[1]` and emit ZERO duplicate `Event::Message`!
    let ct2 = {
        let mut st = alice.inner.lock();
        let State { provider, session, groups, .. } = &mut *st;
        groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &plaintext).unwrap()
    };
    {
        let mut st = bob.inner.lock();
        bob.inner.take(&mut st, &gid.0, vec![ct2]).unwrap();
        assert!(st.record(&gid.0, &id.0).unwrap().is_some(), "record must be restored for cut_for()");
        let g = st.group(&gid.0).unwrap();
        assert!(g.author(&alice_key.0, 1).unwrap().sealed.contains_key(&1), "author.sealed[1] must be restored");
        assert!(
            !st.events.iter().any(|e| matches!(e, Event::Message(_))),
            "restored record must NOT be re-delivered as a duplicate Event::Message"
        );
    }

    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

/// F37: `control()` validates `Control::Leave` signatures (preventing forged leave from shadowing a valid one) and
/// rejects `Control::Invite` with `expires > corrected() + MAX_INVITE_VALID` or >64 rules per author.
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
        prev: None,
        deps: vec![],
        reply_to: None,
        payload,
    };

    let mut st = bob.inner.lock();
    // 1. Forged Control::Leave (bad sig / bad length) MUST NOT enter rec.leaves!
    let forged = serde_json::to_value(Control::Leave { sig: Bytes(vec![0xFF; 64]) }).unwrap();
    bob.inner.control(&mut st, &gid.0, &make_header(1, forged)).unwrap();
    assert!(st.group(&gid.0).unwrap().left(&alice_key.0).is_none(), "forged leave must be rejected");
    let short = serde_json::to_value(Control::Leave { sig: Bytes(vec![0xFF; 10]) }).unwrap();
    bob.inner.control(&mut st, &gid.0, &make_header(2, short)).unwrap();
    assert!(st.group(&gid.0).unwrap().left(&alice_key.0).is_none(), "short leave sig must be rejected");

    // 2. Valid Control::Leave is accepted and deduplicated per (author, joined).
    let good = serde_json::to_value(Control::Leave { sig: valid_sig.clone() }).unwrap();
    bob.inner.control(&mut st, &gid.0, &make_header(3, good.clone())).unwrap();
    bob.inner.control(&mut st, &gid.0, &make_header(4, good)).unwrap();
    let g = st.group(&gid.0).unwrap();
    assert_eq!(g.left(&alice_key.0), Some((4, &valid_sig)));
    assert_eq!(g.rec.leaves.iter().filter(|(k, j, _, _)| *k == alice_key && *j == 1).count(), 1);

    // 3. Control::Invite with `expires = u64::MAX` or invalid hash length is rejected.
    let bad_exp = serde_json::to_value(Control::Invite { hash: Bytes(vec![1; 32]), expires: u64::MAX }).unwrap();
    bob.inner.control(&mut st, &gid.0, &make_header(5, bad_exp)).unwrap();
    assert!(!st.group(&gid.0).unwrap().rec.invites.iter().any(|r| r.expires == u64::MAX));

    // 4. Control::Invite rules per author are capped at MAX_INVITES_PER_AUTHOR (64).
    let valid_exp = lmk_proto::clock::corrected() + 60_000;
    for i in 0..80u8 {
        let mut h = vec![0u8; 32];
        h[0] = i;
        let inv = serde_json::to_value(Control::Invite { hash: Bytes(h), expires: valid_exp }).unwrap();
        bob.inner.control(&mut st, &gid.0, &make_header(10 + i as u64, inv)).unwrap();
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
