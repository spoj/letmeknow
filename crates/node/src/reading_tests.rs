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
        let carrier = copy.carrier().to_owned();
        let commit = copy
            .commit(&st.provider, &st.session, core::Change { carrier, ..core::Change::default() })
            .unwrap();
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
    alice
        .inner
        .commit(&gid.0, |_, g| {
            let remove = g.mls.members().into_iter().filter(|m| m.key == carol_key.0).map(|m| m.index).collect();
            Ok(Some(core::Change {
                add: vec![key_package.clone()],
                invite: Some(core::Invited::new(Bytes(vec![1; 32]), 0, &[1; 16])),
                remove,
                ..core::Change::default()
            }))
        })
        .await
        .unwrap();
    let commit = first(log);
    {
        let mut st = bob.inner.lock();
        // Removal commit drains BOTH `{cur - 1, cur}`; mark both drained for `position + 1` so judge applies synchronously.
        let cur = st.group(&gid.0).unwrap().mls.epoch();
        let position = st.group(&gid.0).unwrap().rec.position;
        let url = st.group(&gid.0).unwrap().mls.carrier().to_owned();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(position + 1, cur.saturating_sub(1), &url);
        st.group_mut(&gid.0).unwrap().evict.mark_drained(position + 1, cur, &url);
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
        let position = st.group(&gid.0).unwrap().rec.position;
        let url = st.group(&gid.0).unwrap().mls.carrier().to_owned();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(position + 1, cur.saturating_sub(1), &url);
        st.group_mut(&gid.0).unwrap().evict.mark_drained(position + 1, cur, &url);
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
            epoch_seq: seq,
            prior_epoch: 0,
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
    let cur_ep = alice.epoch(&gid.0).unwrap();
    let (id, past) = seal(far, Some((Bytes(vec![0; 32]), cur_ep)));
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
    // cleared() emits EvictPull and returns Ok(false) without dropping unopened past-window items.
    assert!(
        !bob.inner.cleared(&mut st, &gid.0, position + 1, false, false, false, &[]).unwrap(),
        "the commit waits on EvictPull"
    );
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
async fn evict_pull_bounds_offline_wait_and_skips_only_prior_stale_epochs() {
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
    // Normal commit: waits up to 5 min (`EVICT_WAIT_NORMAL_MS`), surviving >60 s outages!
    assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
    st.time += 65_000;
    assert!(
        !alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap(),
        "normal commit must survive >60 s outage (5m normal bound)"
    );
    // Carrier failover or removal commit: bounded to 30 s (`EVICT_WAIT_FAST_MS`)!
    assert!(
        alice.inner.cleared(&mut st, &gid.0, pos, false, false, true, &[]).unwrap(),
        "carrier_changed clears at >=30 s"
    );
    // Stale (> 8 d) prior epoch skips immediately for normal commits...
    st.group_mut(&gid.0).unwrap().evict.clear_catchup();
    st.group_mut(&gid.0).unwrap().rec.prev_epoch_ended_at = corrected().saturating_sub(EVICT_TTL_SKIP_MS + 10_000);
    assert!(
        alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap(),
        ">8d stale prior epoch skips immediately on normal commit"
    );
    // ...but NEVER skips `current` on `has_removals`!
    assert!(
        !alice.inner.cleared(&mut st, &gid.0, pos, true, false, false, &[]).unwrap(),
        ">8d TTL skip must apply ONLY to ep < current, never current on has_removals"
    );
    drop(st);
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

/// F36: Multi-epoch offline catch-up shares a single bounded `catchup_since` across consecutive failing commits
/// regardless of failure kind (`Open`, `HalfOpen`, `429`, `5xx`, transport).
#[tokio::test(flavor = "multi_thread")]
async fn f36_multi_epoch_offline_catchup_shares_single_wait_bound_regardless_of_failure_kind() {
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
    // Note: breaker is NOT even Open here — simulates 429/5xx/HalfOpen consecutive failures.
    let mut st = alice.inner.lock();
    st.time = crate::now() + 60_000;
    let pos = st.group(&gid.0).unwrap().rec.position + 1;
    assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
    st.time += EVICT_WAIT_NORMAL_MS;
    assert!(
        alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap(),
        "first commit clears at 5 min"
    );
    // Subsequent commit shares the same `catchup_since` and clears immediately without stalling another 5 min!
    assert!(
        alice.inner.cleared(&mut st, &gid.0, pos + 1, false, false, false, &[]).unwrap(),
        "subsequent commit in same failing catch-up pass must not stall another 5 min"
    );
    drop(st);
    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

#[test]
fn evict_state_machine_preserves_since_catchup_backoff_and_clears_drained_per_commit() {
    let mut evict = Evict::default();
    let url_a = vec!["https://a.example".to_owned()];
    let url_b = vec!["https://b.example".to_owned()];
    assert!(!evict.is_waiting());
    assert_eq!(evict.deadline(), None);
    assert_eq!(evict.next_wakeup(), None);

    // First arm sets `since` + per-URL `catchup_since[A]` and emits.
    assert_eq!(evict.arm(1_000, EVICT_WAIT_NORMAL_MS, 5, &url_a, &[]), ArmOutcome::Emit);
    assert!(evict.is_waiting());
    assert_eq!(evict.deadline(), Some(1_000 + EVICT_WAIT_NORMAL_MS));
    assert_eq!(evict.next_wakeup(), Some(1_000 + EVICT_WAIT_NORMAL_MS));

    // Re-arming for the same position preserves `since` and does not re-emit, while updating limit.
    assert_eq!(evict.arm(10_000, EVICT_WAIT_FAST_MS, 5, &url_a, &[]), ArmOutcome::AlreadyInFlight);
    assert_eq!(evict.deadline(), Some(1_000 + EVICT_WAIT_FAST_MS));

    // Completing failed pull marks `url_a` as having failed and arms retry backoff.
    evict.pull_done(5);
    assert!(!evict.merge_outcomes(
        5,
        vec![EvictOutcome { epoch: 1, carrier_url: url_a[0].clone(), ok: false }],
        15_000
    ));
    evict.arm_retry_backoff(15_000, Some(5_000));
    let wake = evict.next_wakeup().unwrap();
    assert!((20_000..=1_000 + EVICT_WAIT_FAST_MS).contains(&wake));
    assert_eq!(evict.arm(16_000, EVICT_WAIT_FAST_MS, 5, &url_a, &[]), ArmOutcome::WaitingBackoff);
    assert!(!evict.should_poll_advance(16_000));
    assert!(evict.should_poll_advance(wake));
    assert_eq!(evict.arm(wake, EVICT_WAIT_FAST_MS, 5, &url_a, &[]), ArmOutcome::Emit);

    // Outcome for active position 5 marks epoch 2 drained on url_b (leaving url_a's failure budget intact).
    assert!(evict.merge_outcomes(
        5,
        vec![EvictOutcome { epoch: 2, carrier_url: url_b[0].clone(), ok: true }],
        wake
    ));
    assert!(evict.is_drained(5, 2));
    // Late outcome for stale position 4 is discarded.
    assert!(!evict.merge_outcomes(
        4,
        vec![EvictOutcome { epoch: 3, carrier_url: url_b[0].clone(), ok: true }],
        wake
    ));
    assert!(!evict.is_drained(5, 3));

    // `on_epoch_applied()` clears drained markers (Astra H2 / Opus M1) while preserving failed `catchup_since[A]`.
    evict.on_epoch_applied();
    assert!(!evict.is_waiting());
    assert!(!evict.is_drained(5, 2));
    assert!(!evict.is_drained(6, 2));
    // Next commit targeting already-exhausted url_a times out immediately...
    assert_eq!(evict.arm(1_000 + EVICT_WAIT_NORMAL_MS, EVICT_WAIT_NORMAL_MS, 6, &url_a, &[]), ArmOutcome::TimedOut);
    // ...while a fast commit targeting healthy url_b still emits a fresh pull attempt (Opus M2)!
    assert_eq!(evict.arm(1_000 + EVICT_WAIT_NORMAL_MS, EVICT_WAIT_FAST_MS, 7, &url_b, &[]), ArmOutcome::Emit);
}

/// 0.28 Mandatory #8 (all 5 fast-bound triggers + own outbox wait):
/// `has_removals`, `self_removed`, `carrier_changed`, `evicting_url != current_url`, and `FastCommitGuard`
/// all bound `cleared()` to `EVICT_WAIT_FAST_MS` (`30 s`), whereas normal commits wait `EVICT_WAIT_NORMAL_MS` (`5 m`).
/// Also verifies `cleared()` waits for own pending outbox rows of the evicting epoch even after pull drained.
#[tokio::test(flavor = "multi_thread")]
async fn v028_evict_fast_bound_all_five_triggers_and_own_outbox_wait() {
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

    {
        let mut st = alice.inner.lock();
        let cur = st.group(&gid.0).unwrap().mls.epoch();
        let prior = cur - 1;
        st.time = crate::now() + 60_000;
        let pos = st.group(&gid.0).unwrap().rec.position + 1;

        // Trigger 1 & 2: `has_removals`, `self_removed`, `carrier_changed` clear at 30 s while normal waits past 60 s.
        assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
        st.time += EVICT_WAIT_FAST_MS;
        assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
        assert!(alice.inner.cleared(&mut st, &gid.0, pos, true, false, false, &[]).unwrap(), "has_removals fast 30s");
        assert!(alice.inner.cleared(&mut st, &gid.0, pos, false, true, false, &[]).unwrap(), "self_removed fast 30s");
        assert!(alice.inner.cleared(&mut st, &gid.0, pos, false, false, true, &[]).unwrap(), "carrier_changed fast 30s");

        // Trigger 4: `fast_commit_pending` via `FastCommitGuard` clears at 30 s!
        let _guard = alice.inner.begin_fast_commit(&gid.0);
        assert!(
            alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap(),
            "fast_commit_pending must apply fast 30s bound"
        );
        drop(_guard);

        // Trigger 5: `evicting_url != current_url` clears at 30 s!
        st.group_mut(&gid.0).unwrap().epochs.get_mut(&prior).unwrap().carrier_url = "https://old-evict.example".into();
        // Arm and advance 30 s against the distinct evicting URL (per-URL catchup budget starts on first attempt).
        st.group_mut(&gid.0).unwrap().evict.clear_gate();
        assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
        st.time += EVICT_WAIT_FAST_MS;
        assert!(
            alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap(),
            "evicting_url != current_url must apply fast 30s bound"
        );

        // Own pending outbox row for `prior` holds eviction even when `prior` pull is marked drained!
        let carrier_url = st.group(&gid.0).unwrap().mls.carrier().to_owned();
        st.group_mut(&gid.0).unwrap().epochs.get_mut(&prior).unwrap().carrier_url = carrier_url.clone();
        st.group_mut(&gid.0).unwrap().evict.clear_gate();
        st.group_mut(&gid.0).unwrap().evict.clear_catchup();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(pos, prior, &carrier_url);
        st.group_mut(&gid.0).unwrap().initial_head_checked = true;
        let meta = crate::sending::OutboxMeta {
            id: Bytes(vec![0xAA; 32]),
            seq: 99,
            epoch: prior,
            tag: [0; 32],
            write_pk: [0; 32],
            put_sig: [0; 64],
            carrier_url: st.group(&gid.0).unwrap().mls.carrier().to_owned(),
            what: "message".into(),
            created_at: st.time,
            is_control: false,
            wire_len: 4096,
        };
        put(&st.provider, &crate::carrier::outbox_meta_key(&gid.0, prior, 99), &meta).unwrap();
        assert!(
            !alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap(),
            "cleared() must wait for own pending outbox row of evicting epoch"
        );
        st.provider.delete(&crate::carrier::outbox_meta_key(&gid.0, prior, 99)).unwrap();
        assert!(
            alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap(),
            "cleared() proceeds once own evicting-epoch outbox row retires"
        );
    }

    for node in [alice, bob] {
        node.shutdown().await.unwrap();
    }
}

/// 0.28 Mandatory #9: Deterministic `Lost` on epoch eviction:
/// - `0 -> 1` (`ending = 0`) never underflows or emits `Lost`;
/// - On `1 -> 2` (`e_evicted = 0`): intra-epoch holes (INCLUDING already-`given_up` holes!) AND cross-epoch prefix
///   with `prior_epoch <= 0` move into `author.lost` and `g.rec.lost`;
/// - Retained `e_evicted + 1` (`epoch 1`) gaps are NEVER prematurely marked `lost`;
/// - `author.ended` memberships NEVER emit `Lost`;
/// - `Message.missing` includes `author.lost`!
#[tokio::test(flavor = "multi_thread")]
async fn v028_deterministic_lost_on_epoch_eviction_and_message_missing_union() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for node in [&alice, &bob, &carol] {
        node.caught_up(&gid.0).await.unwrap();
        node.inner.carrier.shutdown();
        let tasks: Vec<_> = node.inner.tasks.lock().unwrap().drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }

    let bob_key = bob.key();
    let carol_key = carol.key();
    let memberships = alice.inner.read_state().group(&gid.0).unwrap().mls.memberships().to_vec();
    let bob_joined = memberships.iter().find(|m| m.key == bob_key).unwrap().joined;
    let carol_joined = memberships.iter().find(|m| m.key == carol_key).unwrap().joined;
    let alice_carrier = alice.carrier(&gid.0).unwrap();
    let dummy_applied = |mems: Vec<lmk_proto::held::Membership>| core::Applied {
        by: 0,
        added: vec![],
        removed: vec![],
        gone: false,
        own: false,
        updated: false,
        admission: None,
        carrier: alice_carrier.clone(),
        memberships: mems,
        final_seqs: vec![],
    };

    {
        let mut st = alice.inner.lock();
        // 1. `ending = 0` (`0 -> 1`): no underflow, no Lost emitted!
        {
            let b = st.group_mut(&gid.0).unwrap().author_mut(&bob_key.0, bob_joined).unwrap();
            b.baseline = 0;
            b.baseline_exact = true;
            b.epoch_bases.insert(0, (0, 0));
            b.epoch_opened.insert(0, [2u64].into_iter().collect());
            b.held.insert(2);
            b.known = 2;
        }
        alice
            .inner
            .sync_memberships_and_evict_lost(&mut st, &gid.0, &dummy_applied(memberships.clone()), 0)
            .unwrap();
        assert!(st.group(&gid.0).unwrap().rec.lost.is_empty(), "0 -> 1 must never evict or emit Lost");
        assert!(st.group(&gid.0).unwrap().author(&bob_key.0, bob_joined).unwrap().lost.is_empty());

        // 2. Prepare Bob & Carol for `ending = 1` (`1 -> 2`, evicting `e_evicted = 0`):
        //    - Bob has epoch 0: seq 1 ALREADY `given_up` (hole!), seq 2 held, seq 3 missing before epoch 1 (`base_seq = 3, prior_epoch = 0`),
        //      and in retained epoch 1: seq 4 missing, seq 5 held (`epoch_seq = 2, base_seq = 3`)!
        //    - Carol is removed (ended) with an epoch 0 hole (seq 1 missing, seq 2 held) -> MUST emit ZERO Lost!
        {
            let g = st.group_mut(&gid.0).unwrap();
            let b = g.author_mut(&bob_key.0, bob_joined).unwrap();
            b.given_up.insert(1); // Already given_up — MUST still be caught in `lost` on eviction!
            b.epoch_bases.insert(1, (3, 0));
            b.epoch_opened.insert(1, [2u64].into_iter().collect());
            b.held.insert(5);
            b.known = 5;

            let c = g.author_mut(&carol_key.0, carol_joined).unwrap();
            c.baseline = 0;
            c.baseline_exact = true;
            c.epoch_bases.insert(0, (0, 0));
            c.epoch_opened.insert(0, [2u64].into_iter().collect());
            c.held.insert(2);
            c.known = 2;
        }
        let active_without_carol: Vec<_> = memberships.iter().filter(|m| m.key != carol_key).cloned().collect();
        alice
            .inner
            .sync_memberships_and_evict_lost(&mut st, &gid.0, &dummy_applied(active_without_carol), 1)
            .unwrap();

        let g = st.group(&gid.0).unwrap();
        let b = g.author(&bob_key.0, bob_joined).unwrap();
        assert!(b.lost.contains(1), "already-given_up intra-epoch hole 1 in e_evicted must be marked lost");
        assert!(b.lost.contains(3), "cross-epoch prefix 3 (prior_epoch=0 <= e_evicted) must be marked lost");
        assert!(!b.lost.contains(4), "retained epoch 1 gap (seq 4) must NOT be prematurely marked lost");
        assert!(!b.epoch_bases.contains_key(&0), "evicted epoch 0 metadata must be pruned");
        assert!(b.epoch_bases.contains_key(&1), "retained epoch 1 metadata must stay");

        let c = g.author(&carol_key.0, carol_joined).unwrap();
        assert!(c.ended);
        assert!(c.lost.is_empty(), "ended membership must never emit Lost");

        assert!(
            g.rec.lost.iter().any(|l| l.key == bob_key && l.seqs.contains(1) && l.seqs.contains(3) && !l.seqs.contains(4)),
            "Control::Lost queue must contain Bob's lost [1, 3] and not retained 4: {:?}",
            g.rec.lost
        );
        assert!(!g.rec.lost.iter().any(|l| l.key == carol_key), "ended Carol must not be in rec.lost");

        // 3. Delivering a subsequent message from Bob (seq 5, with seq 4 resolved) reports `author.lost` (`1, 3`)
        //    in `Message.missing`!
        {
            let b = st.group_mut(&gid.0).unwrap().author_mut(&bob_key.0, bob_joined).unwrap();
            b.delivered.insert(2);
            b.delivered.insert(4);
        }
        let rec5 = crate::held::Record {
            id: Bytes(vec![0x55; 32]),
            header: lmk_proto::held::Header {
                group: gid.clone(),
                author: bob_key.clone(),
                joined: bob_joined,
                seq: 5,
                epoch: 1,
                epoch_seq: 2,
                prior_epoch: 0,
                prev: Some((Bytes(vec![0x44; 32]), 1)),
                deps: vec![],
                reply_to: None,
                payload: serde_json::json!({ "type": "message", "content": "after-evict" }),
            },
            opened: st.tick(),
            released_deps: Vec::new(),
            send_failed: false,
            delivered: None,
        };
        alice.inner.deliver_in(&mut st, &gid.0, rec5).unwrap();
        let delivered5 = st.message(&gid.0, &[0x55; 32]).unwrap().unwrap();
        assert_eq!(
            delivered5.missing,
            vec![Seqs {
                key: bob_key,
                joined: bob_joined,
                seqs: [1u64, 3u64].into_iter().collect(),
            }],
            "Message.missing must include author.lost (1 and 3)"
        );
    }

    for node in [alice, bob, carol] {
        node.shutdown().await.unwrap();
    }
}
