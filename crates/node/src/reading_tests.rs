use super::*;
use crate::test_support::TestNet;
use crate::{INVITE_VALID, Node};
use lmk_core::provider::SqliteProvider;

#[tokio::test(flavor = "multi_thread")]
async fn a_copied_sessions_commit_warns_and_stops_using_the_group() {
    let net = TestNet::new();
    let (node, mut events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap();
    let gid = node.create(net.settings()).unwrap();
    {
        let mut st = node.inner.lock();
        let mut copy = core::Group::load(&st.provider, &gid.0).unwrap();
        let commit = copy.commit(&st.provider, &st.session, core::Change { cut: copy.cut().to_vec(), ..core::Change::default() }).unwrap();
        let position = st.group(&gid.0).unwrap().rec.position;
        let epoch = st.group(&gid.0).unwrap().mls.epoch();
        assert!(!node.inner.judge(&mut st, &gid.0, position + 1, &commit.entry).unwrap());
        let g = st.group(&gid.0).unwrap();
        assert_eq!(g.rec.position, position);
        assert_eq!(g.mls.epoch(), epoch);
    }
    let warning = tokio::time::timeout(std::time::Duration::from_secs(5), events.recv()).await.unwrap().unwrap();
    assert!(matches!(warning, Event::Warning { group: Some(group), text }
        if group == gid && text == "a copy of this session's state committed in the group, so this session stops using it: join it again from a new session"));
    let removed = tokio::time::timeout(std::time::Duration::from_secs(5), events.recv()).await.unwrap().unwrap();
    assert!(matches!(removed, Event::Removed { group, by: None, leave: None, .. } if group == gid), "a copy's membership is not left");
    assert!(!node.groups().contains(&gid));
    node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_commits_membership_events_come_in_the_step_that_applies_it() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;
    let dave = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(4)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    for joiner in [&bob, &carol] {
        joiner.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    }
    for node in [&alice, &bob, &carol] {
        node.caught_up(&gid.0).await.unwrap();
    }
    // Only stop Bob's and Carol's tasks; Alice stays live to commit cleanly.
    for node in [&bob, &carol] {
        node.inner.carrier.shutdown();
        let tasks: Vec<_> = node.inner.tasks.lock().unwrap().drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }
    let first = |log: Bytes| alice.inner.lock().entry(&log.0, 1).unwrap().unwrap();

    let key_package = {
        let st = dave.inner.lock();
        st.session.key_package(&st.provider).unwrap()
    };
    let carol_key = carol.key();
    let log = bob.log(&gid.0).unwrap();
    alice.inner.commit(&gid.0, |_, g| {
        let remove = g.mls.members().into_iter().filter(|m| m.key == carol_key.0).map(|m| m.index).collect();
        Ok(Some(core::Change {
            add: vec![key_package.clone()],
            invite: Some(core::Invited::new(Bytes(vec![1; 32]), 0, &[1; 16])),
            remove,
            ..core::Change::default()
        }))
    }).await.unwrap();
    let commit = first(log);
    {
        let mut st = bob.inner.lock();
        // Mark prior epoch already evict-pulled so judge applies synchronously.
        let prior = st.group(&gid.0).unwrap().mls.epoch().saturating_sub(1);
        st.group_mut(&gid.0).unwrap().evict.mark_drained(prior);
        let position = st.group(&gid.0).unwrap().rec.position;
        assert!(bob.inner.judge(&mut st, &gid.0, position + 1, &commit).unwrap());
        assert!(matches!(
            &st.events[..],
            [Event::Joined { member: joined, by: adder, .. }, Event::Left { member: left, by: remover, .. }]
                if joined.key == dave.key() && left.key == carol_key && adder.key == alice.key() && remover.key == alice.key()
        ), "{:?}", st.events);
    }

    alice.remove(&gid.0, std::slice::from_ref(&bob.key())).await.unwrap();
    let removal = first(bob.log(&gid.0).unwrap());
    {
        let mut st = bob.inner.lock();
        let cur = st.group(&gid.0).unwrap().mls.epoch();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(cur.saturating_sub(1));
        st.group_mut(&gid.0).unwrap().evict.mark_drained(cur);
        let position = st.group(&gid.0).unwrap().rec.position;
        assert!(!bob.inner.judge(&mut st, &gid.0, position + 1, &removal).unwrap());
        assert!(!st.groups.contains_key(&gid.0));
        assert!(matches!(&st.events[..], [Event::Removed { by: Some(by), .. }] if by.key == alice.key()), "{:?}", st.events);
    }
    for node in [alice, bob, carol, dave] {
        node.shutdown().await.unwrap();
    }
}

/// While a commit waits on `EvictPull`, judging it keeps unopened ciphertexts waiting past the window so they open once
/// the lowest seq arrives.
#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_commit_keeps_what_waits_past_the_window() {
    use crate::held::Record;
    use lmk_proto::held::Header;

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
    let gid = bob.create(net.settings()).unwrap();
    alice.join(&bob.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    let alice_key = alice.key();
    let joined = alice.inner.lock().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();
    let seal = |seq: u64, prev: Option<(Bytes, u64)>| {
        let mut st = alice.inner.lock();
        let g = st.group(&gid.0).unwrap();
        let header = Header {
            group: gid.clone(),
            author: alice_key.clone(),
            joined,
            seq,
            epoch: g.mls.epoch(),
            prev,
            deps: vec![],
            reply_to: None,
            payload: serde_json::json!({ "type": "message", "content": format!("{seq}") }),
        };
        let plaintext = header.encode();
        let State { provider, session, groups, .. } = &mut *st;
        let ciphertext = groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &plaintext).unwrap();
        (Bytes(lmk_proto::held::id(&plaintext).to_vec()), ciphertext)
    };
    let far = 501;
    let (id, past) = seal(far, Some((Bytes(vec![0; 32]), 0)));
    let (_, first) = seal(1, None);
    // Bob moves on an epoch while still live so EvictPull runs cleanly, then stop tasks to test manual cleared().
    let device = Bytes(ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid.0, |s| s.admitted.push(device.clone())).await.unwrap();
    for node in [&alice, &bob] {
        node.inner.carrier.shutdown();
        let tasks: Vec<_> = node.inner.tasks.lock().unwrap().drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }
    let mut st = bob.inner.lock();
    bob.inner.take(&mut st, &gid.0, vec![past.clone()]).unwrap();
    assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1, "past the window, it waits unopened in SQLite");
    let position = st.group(&gid.0).unwrap().rec.position;
    st.group_mut(&gid.0).unwrap().rec.keep = vec![Seqs { key: alice_key.clone(), joined, seqs: lmk_proto::ranges::Ranges::range(1, far) }];
    // cleared() emits EvictPull and returns Ok(false) without dropping unopened past-window items.
    assert!(!bob.inner.cleared(&mut st, &gid.0, position + 1, false, false).unwrap(), "the commit waits on EvictPull");
    assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1, "unopened item preserved while waiting");
    bob.inner.take(&mut st, &gid.0, vec![first]).unwrap();
    let record: Option<Record> = st.record(&gid.0, &id.0).unwrap();
    assert!(record.is_some(), "the message past the window opens once the lowest seq came");
    drop(st);
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn evict_pull_bounds_offline_wait_and_skips_stale_epochs() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    for node in [&alice, &bob] {
        node.inner.carrier.shutdown();
        let tasks: Vec<_> = node.inner.tasks.lock().unwrap().drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }
    let mut st = alice.inner.lock();
    st.time = crate::now() + 60_000;
    let pos = st.group(&gid.0).unwrap().rec.position + 1;
    // Normal commit: waits up to 60 s.
    assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false).unwrap());
    st.time += EVICT_WAIT_FAST_MS;
    assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false).unwrap(), "normal commit still waits at 30 s");
    // Carrier failover or removal commit: bounded to 30 s!
    assert!(alice.inner.cleared(&mut st, &gid.0, pos, false, true).unwrap(), "carrier_changed clears at 30 s");
    // Stale (> 8 d) ending epoch skips immediately with 0 HTTP calls.
    st.group_mut(&gid.0).unwrap().rec.prev_epoch_ended_at = corrected().saturating_sub(EVICT_TTL_SKIP_MS + 10_000);
    assert!(alice.inner.cleared(&mut st, &gid.0, pos, false, false).unwrap(), ">8d stale epoch skips immediately");
    drop(st);
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

/// F36: When all target carrier URLs are already `Open`, multi-epoch offline catch-up shares a single bounded
/// `evict_catchup_wait_since` instead of stalling `EVICT_WAIT_NORMAL_MS` on every historical epoch.
#[tokio::test(flavor = "multi_thread")]
async fn f36_multi_epoch_offline_catchup_shares_single_wait_bound_when_carrier_open() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    for node in [&alice, &bob] {
        node.inner.carrier.shutdown();
        let tasks: Vec<_> = node.inner.tasks.lock().unwrap().drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }
    let url = format!("https://{}", net.domain);
    // Trip carrier breaker to Open.
    alice.inner.carrier.set_breaker_open_for_test(&url);

    let mut st = alice.inner.lock();
    st.time = crate::now() + 60_000;
    let pos = st.group(&gid.0).unwrap().rec.position + 1;
    // Epoch 1 catch-up starts the shared catchup wait bound.
    assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false).unwrap());
    st.time += EVICT_WAIT_NORMAL_MS;
    assert!(alice.inner.cleared(&mut st, &gid.0, pos, false, false).unwrap(), "first commit clears at 60 s");
    // Second commit in the same offline catch-up pass (evict_wait_since cleared, evict_catchup_wait_since preserved)
    // MUST clear immediately without waiting another 60 s!
    assert!(
        alice.inner.cleared(&mut st, &gid.0, pos + 1, false, false).unwrap(),
        "subsequent commit in same Open-carrier catch-up pass must not stall another 60 s"
    );
    drop(st);
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}


#[test]
fn evict_state_machine_preserves_since_catchup_and_late_outcomes() {
    let mut evict = Evict::default();
    assert!(!evict.is_waiting());
    assert_eq!(evict.deadline(), None);
    assert_eq!(evict.next_wakeup(1_000), None);

    // First arm sets `since` and emits.
    assert_eq!(evict.arm(1_000, 60_000, 5, false), ArmOutcome::Emit);
    assert!(evict.is_waiting());
    assert_eq!(evict.deadline(), Some(61_000));
    assert_eq!(evict.next_wakeup(1_000), Some(2_000));

    // Re-arming for the same position preserves `since` and does not re-emit, while updating limit.
    assert_eq!(evict.arm(10_000, 30_000, 5, false), ArmOutcome::AlreadyInFlight);
    assert_eq!(evict.deadline(), Some(31_000));

    // Completing pull for position 5 clears in_flight while keeping waiting + deadline intact.
    evict.pull_done(5);
    assert!(evict.is_waiting());
    assert_eq!(evict.arm(15_000, 30_000, 5, false), ArmOutcome::Emit);

    // Late outcome for a different position still merges into drained_urls/drained.
    assert!(evict.merge_outcomes(
        vec![EvictOutcome { epoch: 2, ok_urls: vec!["https://a.example".into()], all_non_open_ok: true }],
        false,
    ));
    assert!(evict.is_drained(2));

    // All-open catch-up timeout persists across on_epoch_applied.
    evict.on_epoch_applied(2);
    assert!(!evict.is_waiting());
    assert!(evict.is_drained(2));
    assert_eq!(evict.arm(65_000, 60_000, 6, true), ArmOutcome::TimedOut);
}
