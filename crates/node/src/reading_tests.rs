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
        let tok = bob.inner.carrier.store_epoch_gen(&url).token().unwrap();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(position + 1, cur.saturating_sub(1), &url, tok);
        st.group_mut(&gid.0).unwrap().evict.mark_drained(position + 1, cur, &url, tok);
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
        let tok = bob.inner.carrier.store_epoch_gen(&url).token().unwrap();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(position + 1, cur.saturating_sub(1), &url, tok);
        st.group_mut(&gid.0).unwrap().evict.mark_drained(position + 1, cur, &url, tok);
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
    st.advance_mono_ms(60_000);
    let pos = st.group(&gid.0).unwrap().rec.position + 1;
    // Normal commit: waits up to 5 min (`EVICT_WAIT_NORMAL_MS`), surviving >60 s outages!
    assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
    st.advance_mono_ms(65_000);
    assert!(
        !alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap(),
        "normal commit must survive >60 s outage (5m normal bound)"
    );
    // Carrier failover or removal commit: bounded to 30 s (`EVICT_WAIT_FAST_MS`)!
    assert!(
        alice.inner.cleared(&mut st, &gid.0, pos, false, false, true, &[]).unwrap(),
        "carrier_changed clears at >=30 s"
    );
    // Astra H9: Never skip prior-epoch `EvictPull` based on local transition age (>8 days), respecting carriers
    // configured up to 30d TTL and late `e - 1` uploads!
    st.group_mut(&gid.0).unwrap().evict.clear_catchup();
    st.group_mut(&gid.0).unwrap().rec.prev_epoch_ended_at =
        crate::now().saturating_sub((lmk_proto::sf::SF_TTL_SECS + 86_400) * 1000 + 10_000);
    assert!(
        !alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap(),
        "Astra H9: >8d local transition age must still attempt bounded EvictPull for prior epoch"
    );
    st.group_mut(&gid.0).unwrap().evict.clear_gate();
    assert!(
        !alice.inner.cleared(&mut st, &gid.0, pos, true, false, false, &[]).unwrap(),
        "removal commit must still attempt bounded EvictPull regardless of transition age"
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
    st.advance_mono_ms(60_000);
    let pos = st.group(&gid.0).unwrap().rec.position + 1;
    assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
    // Carrier tasks are shut down in this unit test; record the dispatched worker's pull attempt explicitly.
    let url = st.group(&gid.0).unwrap().mls.carrier().to_owned();
    let attempt_ts = st.mono_ms();
    st.group_mut(&gid.0).unwrap().evict.record_attempted_url(pos, &url, attempt_ts);
    st.advance_mono_ms(EVICT_WAIT_NORMAL_MS);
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
        vec![EvictOutcome {
            epoch: 1,
            carrier_url: url_a[0].clone(),
            ok: false,
            transport_failed: true,
            token: None,
        }],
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
        vec![EvictOutcome {
            epoch: 2,
            carrier_url: url_b[0].clone(),
            ok: true,
            transport_failed: false,
            token: Some(GenToken::test_dummy()),
        }],
        wake
    ));
    assert!(evict.is_drained(5, 2));
    // Late outcome for stale position 4 is discarded.
    assert!(!evict.merge_outcomes(
        4,
        vec![EvictOutcome {
            epoch: 3,
            carrier_url: url_b[0].clone(),
            ok: true,
            transport_failed: false,
            token: Some(GenToken::test_dummy()),
        }],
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
        st.advance_mono_ms(60_000);
        let pos = st.group(&gid.0).unwrap().rec.position + 1;

        // Triggers 1-3: `has_removals`, `self_removed`, `carrier_changed` each clear at 30 s while normal waits past 30 s.
        for (label, has_removals, self_removed, carrier_changed) in [
            ("has_removals fast 30s", true, false, false),
            ("self_removed fast 30s", false, true, false),
            ("carrier_changed fast 30s", false, false, true),
        ] {
            st.group_mut(&gid.0).unwrap().evict.clear_gate();
            st.group_mut(&gid.0).unwrap().evict.clear_catchup();
            assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
            st.advance_mono_ms(EVICT_WAIT_FAST_MS);
            assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
            assert!(
                alice
                    .inner
                    .cleared(&mut st, &gid.0, pos, has_removals, self_removed, carrier_changed, &[])
                    .unwrap(),
                "{label}"
            );
        }

        // Trigger 4: `fast_commit_pending` via `FastCommitGuard` clears at 30 s!
        st.group_mut(&gid.0).unwrap().evict.clear_gate();
        st.group_mut(&gid.0).unwrap().evict.clear_catchup();
        assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
        st.advance_mono_ms(EVICT_WAIT_FAST_MS);
        assert!(!alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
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
        st.advance_mono_ms(EVICT_WAIT_FAST_MS);
        assert!(
            alice.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap(),
            "evicting_url != current_url must apply fast 30s bound"
        );

        // Own pending outbox row for `prior` holds eviction even when `prior` pull is marked drained!
        let carrier_url = st.group(&gid.0).unwrap().mls.carrier().to_owned();
        let tok = alice.inner.carrier.store_epoch_gen(&carrier_url).token().unwrap();
        st.group_mut(&gid.0).unwrap().epochs.get_mut(&prior).unwrap().carrier_url = carrier_url.clone();
        st.group_mut(&gid.0).unwrap().evict.clear_gate();
        st.group_mut(&gid.0).unwrap().evict.clear_catchup();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(pos, prior, &carrier_url, tok);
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
            created_at: crate::now(),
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
            opened: crate::now(),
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

/// Round 1 Astra C1: `reading.rs::apply()` wraps the entire epoch transition (MLS merge, epoch keys, Welcome write,
/// admission state, membership/author sync, `rec.position`, `next_log`, and `Rec` save) in ONE atomic SQLite
/// savepoint. Injected failures at BOTH the Welcome write (`node/commit/...`) AND `next_log` (`node/log/...`) roll
/// back cleanly across memory and reopened SQLite, and retry cleanly once the failure clears.
#[tokio::test(flavor = "multi_thread")]
async fn r1_astra_c1_apply_savepoint_rolls_back_on_welcome_and_next_log_failure() {
    use lmk_core::group::{Change, Session};
    use lmk_proto::group::Leaf;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("alice.db");
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    // Stop background tasks so we drive `apply()` deterministically.
    alice.inner.carrier.shutdown();
    let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for task in tasks {
        task.abort();
        let _ = task.await;
    }

    // Build a real Add commit on Alice (which produces a `Welcome` -> writes `node/commit/<gid>/<epoch>` during apply!).
    let joiner_prov = SqliteProvider::open(":memory:".as_ref()).unwrap();
    let joiner_sess = Session::create(&joiner_prov, |_| Leaf { device: None }).unwrap();
    let kp = joiner_sess.key_package(&joiner_prov).unwrap();
    let (entry, log_before, pos_before, ep_before) = {
        let mut st = alice.inner.lock();
        let g = st.group(&gid.0).unwrap();
        let log_before = g.rec.log.clone();
        let pos_before = g.rec.position;
        let ep_before = g.mls.epoch();
        let carrier = g.mls.carrier().to_owned();
        let State { provider, session, groups, .. } = &mut *st;
        let me = Bytes(session.key().to_vec());
        let commit = groups
            .get_mut(&gid.0)
            .unwrap()
            .mls
            .commit(
                provider,
                session,
                Change {
                    add: vec![kp],
                    invite: Some(core::Invited { by: me, joined: 0, used: Bytes(vec![7; 32]) }),
                    carrier,
                    ..Change::default()
                },
            )
            .unwrap();
        (commit.entry, log_before, pos_before, ep_before)
    };
    let cap = alice.inner.read_state().capability(&log_before.0).unwrap();
    let svc = alice.settings(&gid.0).unwrap().membership;
    alice.inner.clients.client(&svc).unwrap().append(&cap, std::slice::from_ref(&entry)).await.unwrap();
    let trigger_conn = rusqlite::Connection::open(&db_path).unwrap();

    // Part A: Inject SQLite abort on `node/commit/` (Welcome write) during `apply()`.
    trigger_conn
        .execute_batch(
            "CREATE TRIGGER fail_welcome_write
             BEFORE INSERT ON lmk
             WHEN SUBSTR(NEW.key, 1, 12) = X'6e6f64652f636f6d6d69742f'
             BEGIN
                 SELECT RAISE(ABORT, 'injected welcome write failure');
             END;",
        )
        .unwrap();

    // Read log from service: `read()` stores the entry and calls `advance()` -> `apply()` hits our trigger!
    let err = alice.inner.read(&log_before.0).await.unwrap_err();
    assert!(format!("{err:#}").contains("injected welcome write failure"), "unexpected err: {err:#}");

    {
        let st = alice.inner.lock();
        let g = st.group(&gid.0).unwrap();
        assert_eq!(g.mls.epoch(), ep_before, "MLS epoch must roll back on Welcome write failure");
        assert_eq!(g.rec.log, log_before, "rec.log must roll back on Welcome write failure");
        assert_eq!(g.rec.position, pos_before, "rec.position must roll back on Welcome write failure");
        assert!(st.events.is_empty(), "events must not leak on savepoint rollback");
    }
    // Reopen DB in a fresh SqliteProvider to prove persisted MLS + Rec match rollback!
    {
        let check_prov = SqliteProvider::open(&db_path).unwrap();
        let persisted_mls = core::Group::load(&check_prov, &gid.0).unwrap();
        let persisted_rec: crate::Rec = crate::get(&check_prov, &crate::rec_key(&gid.0)).unwrap().unwrap();
        assert_eq!(persisted_mls.epoch(), ep_before);
        assert_eq!(persisted_rec.log, log_before);
        assert_eq!(persisted_rec.position, pos_before);
        assert!(check_prov.get(&commit_key(&gid.0, ep_before)).unwrap().is_none());
    }

    // Part B: Drop Welcome trigger and inject abort on `node/log/` (`next_log` write) during `apply()`.
    trigger_conn
        .execute_batch(
            "DROP TRIGGER fail_welcome_write;
             CREATE TRIGGER fail_next_log_write
             BEFORE INSERT ON lmk
             WHEN SUBSTR(NEW.key, 1, 9) = X'6e6f64652f6c6f672f'
             BEGIN
                 SELECT RAISE(ABORT, 'injected next_log write failure');
             END;",
        )
        .unwrap();
    {
        let mut st = alice.inner.lock();
        let err = alice.inner.advance(&mut st, &gid.0).unwrap_err();
        assert!(format!("{err:#}").contains("injected next_log write failure"), "unexpected err: {err:#}");
        let g = st.group(&gid.0).unwrap();
        assert_eq!(g.mls.epoch(), ep_before, "MLS epoch must roll back on next_log failure");
        assert_eq!(g.rec.log, log_before, "rec.log must roll back on next_log failure");
        assert_eq!(g.rec.position, pos_before, "rec.position must roll back on next_log failure");
        assert!(st.provider.get(&commit_key(&gid.0, ep_before)).unwrap().is_none(), "Welcome write must roll back too");
    }

    // Drop trigger -> retry `advance()` succeeds atomically and persists BOTH new epoch AND Welcome!
    trigger_conn.execute_batch("DROP TRIGGER fail_next_log_write;").unwrap();
    {
        let mut st = alice.inner.lock();
        alice.inner.advance(&mut st, &gid.0).unwrap();
        let g = st.group(&gid.0).unwrap();
        assert_eq!(g.mls.epoch(), ep_before + 1, "retry after rollback must apply cleanly");
        assert_ne!(g.rec.log, log_before);
        assert!(st.provider.get(&commit_key(&gid.0, ep_before)).unwrap().is_some(), "Welcome must be persisted on retry");
    }

    alice.shutdown().await.unwrap();
}

/// Round 1 Astra H2 + Opus M1: A removal commit `e -> e+1` drains `e`, then `on_epoch_applied()` MUST clear
/// `Evict.drained` so the subsequent commit `e+1 -> e+2` still drains `e` before destroying its key (catching
/// delayed surviving-sender messages in `e`).
#[tokio::test(flavor = "multi_thread")]
async fn r1_astra_h2_opus_m1_removal_drain_cleared_before_next_commit_eviction() {
    let mut evict = Evict::default();
    let url = "https://carrier.example".to_owned();
    let t0 = 10_000u64;

    // Commit at position 1 (removal at e=1 -> e=2) drains both e-1=0 and e=1.
    let tok = Some(GenToken::test_dummy());
    assert_eq!(evict.arm(t0, EVICT_WAIT_FAST_MS, 1, std::slice::from_ref(&url), &[]), ArmOutcome::Emit);
    assert!(evict.merge_outcomes(
        1,
        vec![
            EvictOutcome { epoch: 0, carrier_url: url.clone(), ok: true, transport_failed: false, token: tok },
            EvictOutcome { epoch: 1, carrier_url: url.clone(), ok: true, transport_failed: false, token: tok },
        ],
        t0 + 50,
    ));
    assert!(evict.is_drained(1, 0) && evict.is_drained(1, 1));

    // Late completion for older position 1 MUST be discarded after apply clears drained.
    evict.on_epoch_applied();
    assert!(!evict.is_drained(1, 1), "on_epoch_applied must clear drained for e=1");
    assert!(!evict.is_drained(2, 1), "next commit at e=2 -> e=3 must NOT skip draining e=1");

    // Arm next commit at position 2 (evicting e=1): late completion for position 1 MUST be ignored!
    assert_eq!(evict.arm(t0 + 100, EVICT_WAIT_NORMAL_MS, 2, std::slice::from_ref(&url), &[]), ArmOutcome::Emit);
    assert!(
        !evict.merge_outcomes(
            1,
            vec![EvictOutcome { epoch: 1, carrier_url: url.clone(), ok: true, transport_failed: false, token: tok }],
            t0 + 110
        ),
        "stale EvictPull completion for older position 1 must be discarded"
    );
    assert!(!evict.is_drained(2, 1), "position 2 must still require its own fresh drain of e=1");
    assert!(evict.merge_outcomes(
        2,
        vec![EvictOutcome { epoch: 1, carrier_url: url, ok: true, transport_failed: false, token: tok }],
        t0 + 120
    ));
    assert!(evict.is_drained(2, 1));
}

/// Round 1 Astra M1 + Opus M2: Per-URL `catchup_since` shares ONE budget across consecutive failing log switches
/// under `429` (not cleared when switching to an empty local log while backed off), while a subsequent fast commit
/// targeting healthy Carrier B STILL attempts Carrier B even after dead Carrier A timed out!
#[tokio::test(flavor = "multi_thread")]
async fn r1_astra_m1_opus_m2_per_url_catchup_budget_429_and_healthy_carrier_b() {
    let mut evict = Evict::default();
    let url_a = "https://carrier-a.example".to_owned();
    let url_b = "https://carrier-b.example".to_owned();
    let t0 = 100_000u64;

    // Commit 1 on Carrier A fails (e.g. 429) and waits until fast budget (30s) elapses.
    assert_eq!(evict.arm(t0, EVICT_WAIT_FAST_MS, 1, std::slice::from_ref(&url_a), &[]), ArmOutcome::Emit);
    assert!(!evict.merge_outcomes(
        1,
        vec![EvictOutcome {
            epoch: 1,
            carrier_url: url_a.clone(),
            ok: false,
            transport_failed: true,
            token: None,
        }],
        t0 + 500
    ));
    assert_eq!(
        evict.arm(t0 + EVICT_WAIT_FAST_MS, EVICT_WAIT_FAST_MS, 1, std::slice::from_ref(&url_a), &[]),
        ArmOutcome::TimedOut
    );
    // Log switches (`on_epoch_applied`): `catchup_since[url_a]` MUST survive across commits!
    evict.on_epoch_applied();
    assert!(
        evict.url_budget_exceeded(&url_a, t0 + EVICT_WAIT_FAST_MS + 10, EVICT_WAIT_FAST_MS),
        "consecutive commit on failing Carrier A must share the single budget without resetting"
    );

    // Next fast commit targets healthy Carrier B: Carrier B has NO prior failure, so it MUST NOT time out immediately!
    assert!(
        !evict.url_budget_exceeded(&url_b, t0 + EVICT_WAIT_FAST_MS + 10, EVICT_WAIT_FAST_MS),
        "healthy Carrier B must NOT inherit dead Carrier A's expired budget"
    );
    assert_eq!(
        evict.arm(t0 + EVICT_WAIT_FAST_MS + 10, EVICT_WAIT_FAST_MS, 2, std::slice::from_ref(&url_b), &[]),
        ArmOutcome::Emit,
        "fast commit on healthy Carrier B after Carrier A timeout must still emit EvictPull for B"
    );
    assert!(evict.merge_outcomes(
        2,
        vec![EvictOutcome {
            epoch: 2,
            carrier_url: url_b.clone(),
            ok: true,
            transport_failed: false,
            token: Some(GenToken::test_dummy()),
        }],
        t0 + EVICT_WAIT_FAST_MS + 50
    ));
    assert!(evict.is_drained(2, 2));
}

/// Round 1 Astra H3: Removal quiescence drains removed authors across BOTH `ending - 1` and `ending`, opening
/// buffered `epoch_seq >= 501` messages beneath `final_seq` before membership ends while rejecting `seq > final_seq`.
#[tokio::test(flavor = "multi_thread")]
async fn r1_astra_h3_removal_quiescence_drains_ending_epoch_seq_501_under_final_seq() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    for node in [&alice, &bob] {
        node.inner.carrier.shutdown();
        let tasks: Vec<_> = node.inner.tasks.lock().unwrap().drain(..).collect();
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
    }

    let cur_ep = alice.epoch(&gid.0).unwrap();
    let bob_key = bob.key();
    let bob_joined = bob.inner.read_state().group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();

    // Bob seals seq 501 (epoch_seq = 501) and seq 502 (epoch_seq = 502) in `ending = cur_ep` while seqs 1..500 are missing.
    let seal_bob = |seq: u64, text: &str| {
        let mut st = bob.inner.lock();
        let h = lmk_proto::held::Header {
            group: gid.clone(),
            author: bob_key.clone(),
            joined: bob_joined,
            seq,
            epoch: cur_ep,
            epoch_seq: seq,
            prior_epoch: 0,
            prev: Some((Bytes(vec![seq as u8; 32]), cur_ep)),
            deps: vec![],
            reply_to: None,
            payload: serde_json::json!({ "type": "message", "content": text }),
        };
        let pt = h.encode();
        let State { provider, session, groups, .. } = &mut *st;
        let ct = groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &pt).unwrap();
        (Bytes(lmk_proto::held::id(&pt).to_vec()), ct)
    };
    let (id501, ct501) = seal_bob(501, "under-final-seq-501");
    let (id502, ct502) = seal_bob(502, "above-final-seq-502");

    // Buffer BOTH 501 and 502 in Alice's `SavedUnopened` (both past window while 1..500 missing).
    {
        let mut st = alice.inner.lock();
        alice.inner.take(&mut st, &gid.0, vec![ct501, ct502]).unwrap();
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 2);

        // Alice commits removal of Bob with `final_seqs = [(bob, 501)]`.
        let bob_idx = st
            .group(&gid.0)
            .unwrap()
            .mls
            .members()
            .into_iter()
            .find(|m| m.key == bob_key.0)
            .unwrap()
            .index;
        let carrier = st.group(&gid.0).unwrap().mls.carrier().to_owned();
        let State { provider, session, groups, .. } = &mut *st;
        let commit = groups
            .get_mut(&gid.0)
            .unwrap()
            .mls
            .commit(
                provider,
                session,
                core::Change {
                    remove: vec![bob_idx],
                    carrier,
                    final_seqs: vec![(bob_key.clone(), 501)],
                    ..core::Change::default()
                },
            )
            .unwrap();
        // Pre-mark `cur_ep` and `cur_ep - 1` drained for position 1 so `apply()` runs immediately.
        let pos = st.group(&gid.0).unwrap().rec.position + 1;
        let url = st.group(&gid.0).unwrap().mls.carrier().to_owned();
        let tok = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
        {
            let g = st.group_mut(&gid.0).unwrap();
            g.evict.mark_drained(pos, cur_ep, &url, tok);
            if let Some(prev) = cur_ep.checked_sub(1) {
                g.evict.mark_drained(pos, prev, &url, tok);
            }
        }
        assert!(
            alice
                .inner
                .apply(
                    &mut st,
                    &gid.0,
                    pos,
                    &commit.entry,
                    true,
                    false,
                    false,
                    vec![bob_key.clone()],
                    vec![(bob_key.clone(), 501)],
                )
                .unwrap(),
            "removal apply must succeed"
        );
        assert!(
            st.record(&gid.0, &id501.0).unwrap().is_some(),
            "buffered epoch_seq=501 <= final_seq must open before membership ends"
        );
        assert!(
            st.record(&gid.0, &id502.0).unwrap().is_none(),
            "buffered epoch_seq=502 > final_seq must be dropped"
        );
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 1 Neon H1 + Opus M3: Evicting `e_evicted = 6` finalizes a joiner's `!baseline_exact` author from
/// `epoch_bases[6]` (`e_prime = 6 <= e_evicted`, `prior_ep = 5 <= 6`) BEFORE pruning `epoch_bases <= 6`, preventing
/// gating-floor collapse to `0` and false pre-join `missing: [[1, 41]]`.
#[tokio::test(flavor = "multi_thread")]
async fn r1_neon_h1_opus_m3_eviction_finalizes_e_prime_le_evicted_without_floor_collapse() {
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
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
    }

    let alice_key = alice.key();
    let bob_key = bob.key();
    let mut st = carol.inner.lock();
    let memberships = st.group(&gid.0).unwrap().mls.memberships().to_vec();
    let alice_joined = st.group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();
    let bob_joined = st.group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();

    // Simulate Carol joined at `own = 5`, opened Alice's seq 42 in epoch 6 (`base_seq = 41, prior_epoch = 5`),
    // while `!baseline_exact` and `baseline = 0`.
    {
        let g = st.group_mut(&gid.0).unwrap();
        g.rec.since = 5;
        let a = g.author_mut(&alice_key.0, alice_joined).unwrap();
        a.baseline = 0;
        a.baseline_exact = false;
        a.epoch_bases.clear();
        a.epoch_opened.clear();
        a.epoch_bases.insert(6, (41, 5));
        a.epoch_opened.insert(6, [1u64].into_iter().collect());
        a.held.insert(42);
        a.delivered.insert(42);
        a.known = 42;
    }

    // Evict epoch 6 (`ending = 7` -> `e_evicted = 6`): `epoch_bases[6]` has `e_prime = 6 <= 6` and `prior_ep = 5 <= 6`.
    let applied = core::Applied {
        by: 0,
        added: vec![],
        removed: vec![],
        gone: false,
        own: false,
        updated: false,
        admission: None,
        carrier: st.group(&gid.0).unwrap().mls.carrier().to_owned(),
        memberships: memberships.to_vec(),
        final_seqs: vec![],
    };
    carol.inner.sync_memberships_and_evict_lost(&mut st, &gid.0, &applied, 7).unwrap();

    {
        let g = st.group(&gid.0).unwrap();
        let a = g.author(&alice_key.0, alice_joined).unwrap();
        assert!(a.baseline_exact, "eviction of e_evicted=6 must finalize baseline_exact from epoch_bases[6]");
        // Because `prior_ep = 5 >= own = 5`, seq 41 was post-join (now lost in evicted epoch 5), while pre-join
        // seqs `1..=40` are excluded (`baseline = 40`) — floor never collapses to `0`!
        assert_eq!(a.baseline, 40, "baseline must pin to 40 (excluding pre-join 1..=40) before pruning epoch_bases[6]");
        assert_eq!(a.gating_floor(5), 40, "gating floor must stay 40 (never collapse to 0)");
        assert_eq!(a.lost, Ranges::range(41, 41), "only post-join seq 41 is lost, NOT pre-join 1..=40");
        assert!(a.through(42, 5), "Alice's seq 42 must remain resolved after epoch 6 eviction");
    }

    // Bob's epoch-7 message depending on `Alice:42` delivers cleanly with ONLY lost post-join `[41]` (ZERO pre-join `1..=40`).
    let rec_bob = crate::held::Record {
        id: Bytes(vec![0x77; 32]),
        header: lmk_proto::held::Header {
            group: gid.clone(),
            author: bob_key.clone(),
            joined: bob_joined,
            seq: 1,
            epoch: 7,
            epoch_seq: 1,
            prior_epoch: 0,
            prev: None,
            deps: vec![lmk_proto::held::Ref {
                key: alice_key.clone(),
                joined: alice_joined,
                seq: 42,
                id: Bytes(vec![0x42; 32]),
                epoch: 6,
            }],
            reply_to: None,
            payload: serde_json::json!({ "type": "message", "content": "depends-on-alice-42" }),
        },
        opened: crate::now(),
        released_deps: Vec::new(),
        send_failed: false,
        delivered: None,
    };
    st.store(&gid.0, &rec_bob).unwrap();
    {
        let b = st.group_mut(&gid.0).unwrap().author_mut(&bob_key.0, bob_joined).unwrap();
        b.held.insert(1);
        b.known = 1;
    }
    carol.inner.deliver_ready(&mut st, &gid.0).unwrap();
    let msg = st.message(&gid.0, &[0x77; 32]).unwrap().expect("Bob's message must deliver immediately");
    assert_eq!(
        msg.missing,
        vec![Seqs {
            key: alice_key,
            joined: alice_joined,
            seqs: Ranges::range(41, 41),
        }],
        "must NOT report false pre-join missing 1..=40: {:?}",
        msg.missing
    );
    drop(st);

    for node in [alice, bob, carol] {
        node.shutdown().await.unwrap();
    }
}

/// Round 2 Astra H1 + H2 + Neon H1 + L3 + Opus L-N2:
/// - Part A: Injecting SQLite failure on `b"node/logs"` AND `node/rec/` inside `next_log_in` during `apply()`
///   leaves ZERO phantom log ID in `st.logs`, restores `g.self_rotate`, allows advancing another group, and
///   reopens the session cleanly from disk!
/// - Part B: After a Welcome write rollback, public `caught_up()` (WITHOUT calling private `advance()` or restarting!)
///   recovers cleanly via bounded apply retry / matching-head re-advance.
#[tokio::test(flavor = "multi_thread")]
async fn r2_astra_h1_h2_neon_h1_l3_next_log_rollback_and_caught_up_retry() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("alice.db");
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;

    let gid1 = alice.create(net.settings()).unwrap();
    let gid2 = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid1.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid1.0).await.unwrap();
    bob.caught_up(&gid1.0).await.unwrap();
    alice.change_settings(&gid1.0, |s| s.admins.push(bob.key())).await.unwrap();
    alice.caught_up(&gid1.0).await.unwrap();
    bob.caught_up(&gid1.0).await.unwrap();

    // Pause Alice's background tasks for Part A's deterministic trigger assertions.
    alice.inner.carrier.shutdown();
    let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for t in tasks {
        t.abort();
        let _ = t.await;
    }

    // Bob commits a new epoch on `gid1` so `next_log_in` runs on Alice.
    let dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[81; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid1.0, |s| s.admitted.push(dev.clone())).await.unwrap();

    let (ep1_before, logs_before) = {
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid1.0).unwrap();
        g.self_rotate = true;
        let ep = g.mls.epoch();
        // Pre-mark `ep - 1` drained for next position so `read()`/`advance()` runs `apply()` immediately without
        // waiting on `EvictPull` while background tasks are paused.
        let next_pos = g.rec.position + 1;
        let url = g.mls.carrier().to_owned();
        let tok = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
        if let Some(prev) = ep.checked_sub(1) {
            g.evict.mark_drained(next_pos, prev, &url, tok);
        }
        (ep, st.logs.len())
    };

    let trigger_conn = rusqlite::Connection::open(&db_path).unwrap();
    // 1. Abort write to `b"node/logs"` (`6e6f64652f6c6f6773`) during `next_log_in`!
    trigger_conn
        .execute_batch(
            "CREATE TRIGGER fail_node_logs_index
             BEFORE INSERT ON lmk
             WHEN NEW.key = X'6e6f64652f6c6f6773'
             BEGIN
                 SELECT RAISE(ABORT, 'injected node/logs index failure');
             END;",
        )
        .unwrap();

    let log1_before = alice.inner.read_state().group(&gid1.0).unwrap().rec.log.0.clone();
    let err = alice.inner.read(&log1_before).await.unwrap_err();
    assert!(format!("{err:#}").contains("injected node/logs index failure"), "got: {err:#}");
    {
        let st = alice.inner.lock();
        assert_eq!(st.logs.len(), logs_before, "Astra H1/Neon H1: st.logs MUST NOT retain phantom log ID");
        let g1 = st.group(&gid1.0).unwrap();
        assert_eq!(g1.mls.epoch(), ep1_before);
        assert!(g1.self_rotate, "Neon L3: g.self_rotate must be restored on apply() rollback");
    }

    // 2. Drop `node/logs` trigger and abort `Rec` write (`node/group/<gid1>`) during `apply()`!
    let rec_key_hex = crate::hex(&crate::rec_key(&gid1.0));
    trigger_conn
        .execute_batch(&format!(
            "DROP TRIGGER fail_node_logs_index;
             CREATE TRIGGER fail_gid1_rec
             BEFORE INSERT ON lmk
             WHEN hex(NEW.key) = '{}'
             BEGIN
                 SELECT RAISE(ABORT, 'injected gid1 rec failure');
             END;",
            rec_key_hex.to_uppercase()
        ))
        .unwrap();
    {
        let mut st = alice.inner.lock();
        let err = alice.inner.advance(&mut st, &gid1.0).unwrap_err();
        assert!(format!("{err:#}").contains("injected gid1 rec failure"), "got: {err:#}");
        assert_eq!(st.logs.len(), logs_before, "st.logs MUST NOT retain phantom log ID on Rec write failure");
        assert!(st.group(&gid1.0).unwrap().self_rotate, "g.self_rotate must still be restored");
    }

    // 3. While `gid1` is STILL rolled back, advance `gid2` cleanly (persisting `b"node/logs"`), then shut down
    //    and reopen DB from disk -> MUST NOT crash with "a log without its record"!
    let dev2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[82; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid2.0, |s| s.admitted.push(dev2.clone())).await.unwrap();
    trigger_conn.execute_batch("DROP TRIGGER fail_gid1_rec;").unwrap();
    drop(trigger_conn);
    alice.shutdown().await.unwrap();

    // Reopen Alice (with all background tasks running!) — Part B (Astra H2): inject Welcome failure on a fresh
    // commit, drop the trigger, and verify public `caught_up()` recovers WITHOUT calling private `advance()`!
    let (alice2, _) = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap();
    alice2.caught_up(&gid1.0).await.unwrap();
    assert_eq!(alice2.epoch(&gid1.0).unwrap(), ep1_before + 1);

    let ep_part_b = alice2.epoch(&gid1.0).unwrap();
    let log_b = alice2.inner.read_state().group(&gid1.0).unwrap().rec.log.0.clone();
    let old_log_key_hex = crate::hex(&crate::logs::log_key(&log_b)).to_uppercase();
    let trig2 = rusqlite::Connection::open(&db_path).unwrap();
    // Install BEFORE Bob commits so `alice2`'s live background poller cannot apply `ep_part_b + 1` before the trigger
    // exists! Abort ONLY the new epoch's `node/log/` write inside `apply()` (allowing `take_entries` to persist the
    // entry and updated head on `log_b` first!), stranding `position < held_to` cleanly with `apply_retry_at` armed!
    trig2
        .execute_batch(&format!(
            "CREATE TRIGGER fail_apply_part_b
             BEFORE INSERT ON lmk
             WHEN SUBSTR(NEW.key, 1, 9) = X'6e6f64652f6c6f672f' AND hex(NEW.key) != '{old_log_key_hex}'
             BEGIN
                 SELECT RAISE(ABORT, 'injected apply failure part b');
             END;"
        ))
        .unwrap();

    let dev3 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[83; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid1.0, |s| s.admitted.push(dev3.clone())).await.unwrap();
    let _ = alice2.inner.read(&log_b).await;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let armed = alice2.inner.read_state().group(&gid1.0).unwrap().apply_retry_at.is_some();
            if armed {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Astra H2: apply() rollback must arm apply_retry_at");
    assert_eq!(alice2.epoch(&gid1.0).unwrap(), ep_part_b);

    // Drop trigger and call ONLY public `caught_up()` (no private `advance()`, no restart!).
    trig2.execute_batch("DROP TRIGGER fail_apply_part_b;").unwrap();
    drop(trig2);
    tokio::time::timeout(std::time::Duration::from_secs(5), alice2.caught_up(&gid1.0))
        .await
        .expect("Astra H2: public caught_up() must recover from apply() rollback without hanging")
        .unwrap();
    assert_eq!(alice2.epoch(&gid1.0).unwrap(), ep_part_b + 1);

    alice2.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 2 Astra H7 + Opus L-N8 + Neon M3: Pre-removal quiescence `removed_bounds` is built STRICTLY from
/// `Verdict::Commit.removed_keys`:
/// - Removing Bob while surviving Carol ALSO has a held `Control::Leave` MUST drain ONLY Bob and NEVER touch
///   surviving Carol's buffered out-of-window message or mark Carol's gaps skipped;
/// - Removing Bob without a local held Leave (`take_leaves`-style) STILL drains Bob's buffered out-of-window message!
#[tokio::test(flavor = "multi_thread")]
async fn r2_astra_h7_opus_ln8_neon_m3_removed_bounds_strictly_from_removed_keys() {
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
        for t in tasks {
            t.abort();
            let _ = t.await;
        }
    }

    let cur_ep = alice.epoch(&gid.0).unwrap();
    let bob_key = bob.key();
    let carol_key = carol.key();
    let bob_joined = bob.inner.read_state().group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();
    let carol_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&carol_key.0).unwrap();

    // Both Bob and Carol seal out-of-window epoch_seq = 501 messages in `cur_ep`.
    let seal_peer = |peer: &Node, key: &Bytes, joined: u64, seq: u64, text: &str| {
        let mut st = peer.inner.lock();
        let h = lmk_proto::held::Header {
            group: gid.clone(),
            author: key.clone(),
            joined,
            seq,
            epoch: cur_ep,
            epoch_seq: seq,
            prior_epoch: 0,
            prev: Some((Bytes(vec![seq as u8; 32]), cur_ep)),
            deps: vec![],
            reply_to: None,
            payload: serde_json::json!({ "type": "message", "content": text }),
        };
        let pt = h.encode();
        let State { provider, session, groups, .. } = &mut *st;
        let ct = groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &pt).unwrap();
        (Bytes(lmk_proto::held::id(&pt).to_vec()), ct)
    };
    let (bob_id501, bob_ct501) = seal_peer(&bob, &bob_key, bob_joined, 501, "bob-501");
    let (carol_id501, carol_ct501) = seal_peer(&carol, &carol_key, carol_joined, 501, "carol-501");

    let bob_leave_sig = {
        let st = bob.inner.read_state();
        st.group(&gid.0).unwrap().mls.leave(&st.session).unwrap()
    };
    let carol_leave_sig = {
        let st = carol.inner.read_state();
        st.group(&gid.0).unwrap().mls.leave(&st.session).unwrap()
    };

    // Non-admin Carol commits the removal of Bob with empty `final_seqs` + `left: [bob_leave_sig]`!
    let commit_entry = {
        let mut st = carol.inner.lock();
        let bob_idx = st.group(&gid.0).unwrap().mls.members().into_iter().find(|m| m.key == bob_key.0).unwrap().index;
        let carrier = st.group(&gid.0).unwrap().mls.carrier().to_owned();
        let State { provider, session, groups, .. } = &mut *st;
        groups
            .get_mut(&gid.0)
            .unwrap()
            .mls
            .commit(
                provider,
                session,
                core::Change {
                    remove: vec![bob_idx],
                    left: vec![bob_leave_sig],
                    carrier,
                    final_seqs: vec![],
                    ..core::Change::default()
                },
            )
            .unwrap()
            .entry
    };

    // On Alice: buffer BOTH Bob:501 and Carol:501, and seed held Leave ONLY for surviving Carol at seq 10!
    // Apply Carol's non-admin commit removing ONLY Bob (empty `final_seqs` and NO local held Leave for Bob).
    {
        let mut st = alice.inner.lock();
        alice.inner.take(&mut st, &gid.0, vec![bob_ct501, carol_ct501]).unwrap();
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 2);
        st.group_mut(&gid.0)
            .unwrap()
            .rec
            .leaves
            .push((carol_key.clone(), carol_joined, 10, carol_leave_sig));

        let pos = st.group(&gid.0).unwrap().rec.position + 1;
        let url = st.group(&gid.0).unwrap().mls.carrier().to_owned();
        let tok = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
        {
            let g = st.group_mut(&gid.0).unwrap();
            g.evict.mark_drained(pos, cur_ep, &url, tok);
            if let Some(prev) = cur_ep.checked_sub(1) {
                g.evict.mark_drained(pos, prev, &url, tok);
            }
        }
        assert!(
            alice
                .inner
                .apply(
                    &mut st,
                    &gid.0,
                    pos,
                    &commit_entry,
                    true,
                    false,
                    false,
                    vec![bob_key.clone()],
                    vec![],
                )
                .unwrap()
        );
        assert!(
            st.record(&gid.0, &bob_id501.0).unwrap().is_some(),
            "Astra H7: removed peer without held Leave must still drain out-of-window message"
        );
        assert!(
            st.record(&gid.0, &carol_id501.0).unwrap().is_none(),
            "Opus L-N8 / Neon M3: surviving peer with held Leave must NOT be drained by another member's removal"
        );
        assert!(
            st.group(&gid.0).unwrap().unopened_meta.contains_key(&(carol_key.clone(), carol_joined, 501)),
            "surviving Carol's buffered seq 501 must remain untouched in SavedUnopened"
        );
        assert!(
            st.group(&gid.0).unwrap().author(&carol_key.0, carol_joined).unwrap().epoch_skipped.is_empty(),
            "surviving Carol's epoch_skipped must NOT be polluted"
        );
    }

    for node in [alice, bob, carol] {
        node.shutdown().await.unwrap();
    }
}

/// Round 2 Astra M2 + Opus L-N1 + Neon H2:
/// - Stale-position `Evict::merge_outcomes` MUST NOT mutate active gate's backoff or `catchup_since`;
/// - `Evict::on_epoch_applied()` drops non-failed `catchup_since` entries (`had_failure == false`);
/// - `Evict::record_overflow_pulled` stops repeated `CapFull` at the same cursor from re-unmarking `drained`.
#[test]
fn r2_astra_m2_opus_ln1_neon_h2_evict_strict_position_catchup_and_no_overflow_spin() {
    let mut evict = Evict::default();
    let url = "https://carrier.example".to_owned();
    let t0 = 100_000u64;

    // 1. Opus L-N1: outbox-only wait (`had_failure == false`) sets `catchup_since`, then `on_epoch_applied()` drops it!
    assert_eq!(evict.arm(t0, EVICT_WAIT_NORMAL_MS, 1, &[], std::slice::from_ref(&url)), ArmOutcome::WaitingBackoff);
    assert!(evict.catchup_since.contains_key(&url));
    evict.on_epoch_applied();
    assert!(
        !evict.catchup_since.contains_key(&url),
        "Opus L-N1: non-failed catchup_since entry must be cleared on epoch advance"
    );

    // 2. Astra M2: arm position 2 with a failure backoff, then deliver stale position-1 `ok: true` completion ->
    //    MUST NOT clear position 2's backoff OR mutate `catchup_since`!
    assert_eq!(evict.arm(t0 + 1_000, EVICT_WAIT_NORMAL_MS, 2, std::slice::from_ref(&url), &[]), ArmOutcome::Emit);
    assert!(!evict.merge_outcomes(
        2,
        vec![EvictOutcome {
            epoch: 1,
            carrier_url: url.clone(),
            ok: false,
            transport_failed: true,
            token: None,
        }],
        t0 + 1_100
    ));
    let next_before = evict.next_wakeup();
    assert!(!evict.merge_outcomes(
        1,
        vec![EvictOutcome {
            epoch: 1,
            carrier_url: url.clone(),
            ok: true,
            transport_failed: false,
            token: Some(GenToken::test_dummy()),
        }],
        t0 + 1_200
    ));
    assert_eq!(evict.next_wakeup(), next_before, "Astra M2: stale position must not alter active backoff");
    assert!(evict.catchup_since.contains_key(&url), "Astra M2: stale position must not clear catchup_since");

    // 3. Neon H2: recording an overflow pull at `(pos=2, ep=1, min_cursor=40)` prevents `needs_overflow_pull` from
    //    returning `true` again for the same cursor `40` (breaking 0 ms spin loop), while an earlier cursor `20` DOES trigger!
    assert!(evict.needs_overflow_pull(2, 1, 40));
    evict.record_overflow_pulled(2, 1, 40, url.clone());
    assert!(!evict.needs_overflow_pull(2, 1, 40), "Neon H2: same overflow cursor must NOT re-trigger 0 ms spin");
    assert!(!evict.needs_overflow_pull(2, 1, 45), "higher cursor already covered");
    assert!(evict.needs_overflow_pull(2, 1, 20), "earlier cursor must still trigger one bounded re-pull");
    evict.clear_overflow_pulled(1);
    assert!(evict.needs_overflow_pull(2, 1, 40), "clearing after window advance re-enables overflow pull");
}

/// Round 3 Astra H2 (Paths 1 & 2):
/// - Path 1: A receiver holding an already-opened seq 12 behind missing seq 11 MUST NEVER deliver seq 12 when an
///   admin removes the author with `final_seq = 11` (neither during `cleared()`/`deliver_ready()` when seq 11
///   arrives NOR after `apply()` finishes and clears `evict`!).
/// - Path 2: Startup `polling()` (`poll_group`) MUST NOT open or deliver buffered `SavedUnopened` ciphertext while
///   `!g.initial_head_checked`.
#[tokio::test(flavor = "multi_thread")]
async fn r3_astra_h2_final_seq_purges_held_record_and_gates_startup_poll() {
    use std::time::Duration;

    use lmk_carrier::EnvelopeCarrier;
    use lmk_proto::sf;
    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let block_bob_p1 = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut bob_cfg = net.config(2);
    {
        let base_post = net.post();
        let block_cl = block_bob_p1.clone();
        bob_cfg.post = std::sync::Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let blocked = block_cl.load(std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                if blocked {
                    anyhow::bail!("simulated Plane 1 block for Bob");
                }
                base(domain, route, body).await
            })
        });
    }
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for n in [&alice, &bob, &carol] {
        n.caught_up(&gid.0).await.unwrap();
    }

    // Stop Carol's background carrier/polling tasks so we inject exact held & unopened states cleanly.
    carol.inner.carrier.shutdown();
    let tasks: Vec<_> = carol.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }

    // Bob sends seq 1..=10, delivered on Alice and Carol.
    let ep = bob.epoch(&gid.0).unwrap();
    let ec = bob.inner.read_state().group(&gid.0).unwrap().epochs[&ep].clone();
    let bob_key = bob.key();
    for i in 1..=10u64 {
        bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("m-{i}") }), None)
            .await
            .unwrap();
    }
    timeout(Duration::from_secs(10), async {
        while alice.messages(&gid.0).unwrap().len() < 10 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must receive seq 1..=10");

    // Pull seq 1..=10 into Carol so Carol delivers 1..=10.
    let page1 = net.carrier.pull(&ec.keys.tag, &lmk_carrier::Cursor::from_u64(0), 256).await.unwrap();
    {
        let mut st = carol.inner.lock();
        for item in &page1.items {
            if let Ok((kind, inner)) = sf::open_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &item.wire)
                && kind == sf::SF_KIND_HELD_INLINE
            {
                let _ = carol.inner.take(&mut st, &gid.0, vec![inner]);
            }
        }
        carol.inner.deliver_ready(&mut st, &gid.0).unwrap();
    }
    assert_eq!(carol.messages(&gid.0).unwrap().len(), 10);

    // Bob sends seq 11 and seq 12. Alice sees seq 11 (capture raw ciphertexts so we feed seq 12 before seq 11).
    let cursor_after_10 = page1.next_cursor;
    let id11 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "m-11" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while !bob.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    let page11 = net.carrier.pull(&ec.keys.tag, &cursor_after_10, 64).await.unwrap();
    let ct11 = page11
        .items
        .iter()
        .find_map(|it| {
            sf::open_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &it.wire)
                .ok()
                .filter(|(k, _)| *k == sf::SF_KIND_HELD_INLINE)
                .map(|(_, inner)| inner)
        })
        .expect("seq 11 wire on carrier");

    // Wait for Alice to receive seq 11, stop Bob's background tasks so Bob does not learn of his removal yet,
    // have Alice remove Bob (`final_seq = 11`), and then have Bob send seq 12 in the old epoch!
    timeout(Duration::from_secs(5), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id11) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must receive seq 11");
    block_bob_p1.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());

    let cursor_after_11 = page11.next_cursor;
    let id12 = {
        let mut st = bob.inner.lock();
        bob.inner
            .send_from_duties(
                &mut st,
                &gid.0,
                &serde_json::json!({ "type": "message", "content": "m-12-excluded" }),
            )
            .unwrap()
    };
    timeout(Duration::from_secs(5), async {
        while !bob.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    let page12 = net.carrier.pull(&ec.keys.tag, &cursor_after_11, 64).await.unwrap();
    let ct12 = page12
        .items
        .iter()
        .find_map(|it| {
            sf::open_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &it.wire)
                .ok()
                .filter(|(k, _)| *k == sf::SF_KIND_HELD_INLINE)
                .map(|(_, inner)| inner)
        })
        .expect("seq 12 wire on carrier");

    // 1. Carol opens seq 12 BEFORE learning of the removal commit (held behind missing seq 11!).
    {
        let mut st = carol.inner.lock();
        carol.inner.take(&mut st, &gid.0, vec![ct12]).unwrap();
        carol.inner.deliver_ready(&mut st, &gid.0).unwrap();
        let bob_joined = st.group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();
        let author = st.group(&gid.0).unwrap().author(&bob_key.0, bob_joined).unwrap();
        assert!(author.held.contains(12), "seq 12 must be opened and held behind missing seq 11");
        assert!(!author.delivered.contains(12), "seq 12 must NOT be delivered while seq 11 is missing");
    }

    // 2. Carol's `cleared()` installs `final_seq = 11` -> MUST purge already-opened seq 12 and refuse delivery!
    //    Then seq 11 arrives during the final pull -> Carol delivers seq 11 and NEVER delivers seq 12!
    let next_pos = carol.inner.read_state().group(&gid.0).unwrap().rec.position + 1;
    {
        let mut st = carol.inner.lock();
        let _ = carol
            .inner
            .cleared(&mut st, &gid.0, next_pos, true, false, false, &[(bob_key.clone(), 11)])
            .unwrap();
        let bob_joined = st.group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();
        assert!(
            !st.group(&gid.0).unwrap().author(&bob_key.0, bob_joined).unwrap().held.contains(12),
            "Astra H2: installing final_seq=11 must purge already-opened undelivered seq 12"
        );
        // Now seq 11 arrives and `deliver_ready` runs:
        carol.inner.take(&mut st, &gid.0, vec![ct11]).unwrap();
        carol.inner.deliver_ready(&mut st, &gid.0).unwrap();
        st.save(&gid.0).unwrap();
    }
    let msgs_during = carol.messages(&gid.0).unwrap();
    assert!(msgs_during.iter().any(|m| m.id == id11), "seq 11 (<= final_seq) must be delivered");
    assert!(
        !msgs_during.iter().any(|m| m.id == id12),
        "Astra H2: excluded seq 12 (> final_seq) must NEVER be delivered when seq 11 arrives"
    );

    // 3. Restart Carol cleanly and let her apply the removal commit (`apply()` clears `evict`) -> seq 12 MUST STILL
    //    NEVER deliver!
    carol.shutdown().await.unwrap();
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;
    carol.caught_up(&gid.0).await.unwrap();
    assert!(
        !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id12),
        "Astra H2: excluded seq 12 must NEVER become visible after removal apply()"
    );

    // 4. Path 2 (`polling.rs:161`): Startup `poll_group` MUST NOT open or deliver buffered `SavedUnopened` ciphertext
    //    while `!g.initial_head_checked`!
    carol.inner.carrier.shutdown();
    let tasks2: Vec<_> = carol.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &tasks2 {
        t.abort();
    }
    for t in tasks2 {
        let _ = t.await;
    }

    let ep2 = alice.epoch(&gid.0).unwrap();
    let ec2 = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep2].clone();
    let cursor_ep2_before =
        net.carrier.pull(&ec2.keys.tag, &lmk_carrier::Cursor::from_u64(0), 64).await.unwrap().next_cursor;
    let id_alice = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "buffered-before-head-check" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while !alice.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    let page_ep2 = net.carrier.pull(&ec2.keys.tag, &cursor_ep2_before, 64).await.unwrap();
    let ct_alice = page_ep2
        .items
        .iter()
        .find_map(|it| {
            sf::open_v1(&ec2.keys.tag, &ec2.keys.outer_aead_key, &it.wire)
                .ok()
                .filter(|(k, _)| *k == sf::SF_KIND_HELD_INLINE)
                .map(|(_, inner)| inner)
        })
        .expect("Alice's ep2 ciphertext on carrier");
    let claim = core::claim(&gid.0, &ct_alice).unwrap();
    {
        let mut st = carol.inner.lock();
        st.group_mut(&gid.0).unwrap().initial_head_checked = false;
        st.put_unopened(&gid.0, claim.key, claim.joined, claim.seq, claim.epoch, claim.epoch_seq, ct_alice).unwrap();
        let now_ms = st.mono_ms();
        carol.inner.poll_group(&mut st, &gid.0, now_ms).unwrap();
        assert!(
            !st.group(&gid.0).unwrap().unopened_meta.is_empty(),
            "Astra H2: poll_group must NOT open buffered SavedUnopened while !initial_head_checked"
        );
    }
    assert!(
        !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id_alice),
        "Astra H2: poll_group must NOT deliver buffered ciphertext before initial_head_checked"
    );
    // Once `initial_head_checked = true`, `poll_group` opens and delivers it immediately!
    {
        let mut st = carol.inner.lock();
        st.group_mut(&gid.0).unwrap().initial_head_checked = true;
        let now_ms = st.mono_ms();
        carol.inner.poll_group(&mut st, &gid.0, now_ms).unwrap();
    }
    assert!(
        carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id_alice),
        "poll_group must open & deliver buffered ciphertext once initial_head_checked = true"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 3 Astra H3 + Opus L5: Reproduces a `> 32 MiB` out-of-window suffix (`5 x 7 MiB = 35 MiB`, exceeding
/// `MAX_UNOPENED_PER_AUTHOR_BYTES = 32 MiB` while staying under `MAX_AUTHOR_EPOCH_BYTES = 64 MiB`) behind missing
/// `epoch_seq = 1..=500` during epoch eviction, proving `run_evict_pull`'s bounded quiescence + re-pull loop frees
/// the `32 MiB` buffer and recovers the entire overflow suffix!
#[tokio::test(flavor = "multi_thread")]
async fn r3_astra_h3_opus_l5_evict_quiescence_recovers_over_32mib_overflow_suffix() {
    use std::time::Duration;

    use crate::held::Bucket;
    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let bob_db = tmp.path().join("bob.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Shut Bob down cleanly so Alice populates `ep_evict` with a missing gap + >32 MiB out-of-window suffix
    // and advances 2 epochs while Bob is offline.
    bob.shutdown().await.unwrap();

    let ep_evict = alice.epoch(&gid.0).unwrap();
    // 1. Alice sends `epoch_seq = 1..=500` in batches, waits for outbox upload, then WIPES the carrier so
    //    `epoch_seq = 1..=500` are permanently absent on the carrier (`epoch_seq = 501..=505` are therefore ALL
    //    out-of-window `>= 1 + WINDOW`, going straight into `SavedUnopened` on Bob!).
    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        for i in batch_start..=batch_end {
            alice
                .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("g-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !alice.only_here(&gid.0).unwrap().is_empty() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    net.carrier.wipe();

    // 2. Send 5 large messages (`epoch_seq = 501..=505`), each ~7 MiB (`5 * 7 MiB = 35 MiB > 32 MiB`
    //    `MAX_UNOPENED_PER_AUTHOR_BYTES`, wire `5 * 8 MiB = 40 MiB < 48 MiB` self-rotate threshold and `< 64 MiB`
    //    `MAX_AUTHOR_EPOCH_BYTES`).
    let big_body = "Z".repeat(7 * 1024 * 1024);
    let mut big_ids = Vec::new();
    for k in 0..5 {
        alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        let id = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("{k}:{big_body}") }), None)
            .await
            .unwrap();
        big_ids.push(id);
        timeout(Duration::from_secs(60), async {
            while !alice.only_here(&gid.0).unwrap().is_empty() {
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();
    }
    assert_eq!(alice.epoch(&gid.0).unwrap(), ep_evict, "all 5 large messages must be in ep_evict");

    // 3. Advance Alice by TWO epochs (`ep_evict -> ep_evict + 1 -> ep_evict + 2`) so the second commit EVICTS
    //    `ep_evict`!
    let d1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[71; 32]).verifying_key().to_bytes().to_vec());
    let d2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[72; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap();
    alice.change_settings(&gid.0, |s| s.admitted.push(d2.clone())).await.unwrap();
    assert_eq!(alice.epoch(&gid.0).unwrap(), ep_evict + 2);

    // 4. Restart Bob and let him catch up through `ep_evict + 1` and `ep_evict + 2` (evicting `ep_evict`)!
    //    During `run_evict_pull`, `501..=504` fill `SavedUnopened` to `~28 MiB`, `505` hits `CapFull` (`> 32 MiB`),
    //    the bounded quiescence loop skips absent `1..=500` and opens `501..=504` (freeing `28 MiB`), re-pulls `505`,
    //    and delivers ALL FIVE 7 MiB messages (`big_ids[0..5]`)!
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    timeout(Duration::from_secs(30), bob.caught_up(&gid.0))
        .await
        .expect("Bob caught_up must not hang during eviction overflow recovery")
        .unwrap();
    assert_eq!(bob.epoch(&gid.0).unwrap(), ep_evict + 2);

    let delivered_ids: std::collections::HashSet<Bytes> =
        bob.messages(&gid.0).unwrap().into_iter().map(|m| m.id).collect();
    for (idx, id) in big_ids.iter().enumerate() {
        assert!(
            delivered_ids.contains(id),
            "Astra H3 / Opus L5: Bob MUST recover & deliver >32 MiB overflow suffix message #{idx} during eviction!"
        );
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 4 Astra R4-1: During multi-epoch startup catch-up (`e -> e+1 -> e+2 -> e+3`), an intermediate ordinary
/// update commit (`e+1 -> e+2`, evicting `e`) MUST NOT call `deliver_ready()` to publish a peer's excluded seq 12
/// while `!g.initial_head_checked` before the subsequent removal commit (`e+2 -> e+3`, `final_seq = 11`) is read
/// and purges seq 12. Meanwhile, legitimate messages from the evicted epoch `e` (both Alice's message and Bob's
/// `seq <= 11`) MUST still be decrypted before `e` is evicted and delivered immediately once `initial_head_checked`
/// flips to `true`.
#[tokio::test(flavor = "multi_thread")]
async fn r4_astra_r4_1_multi_epoch_startup_catchup_never_publishes_excluded_seq() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let block_bob_p1 = Arc::new(AtomicBool::new(false));
    let mut bob_cfg = net.config(2);
    {
        let base_post = net.post();
        let block_cl = block_bob_p1.clone();
        bob_cfg.post = Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let blocked = block_cl.load(Ordering::SeqCst);
            Box::pin(async move {
                if blocked {
                    anyhow::bail!("simulated Plane 1 block for Bob");
                }
                base(domain, route, body).await
            })
        });
    }
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for n in [&alice, &bob, &carol] {
        n.caught_up(&gid.0).await.unwrap();
    }

    // Bob sends seq 1..=10; Alice and Carol both receive and deliver them.
    let bob_key = bob.key();
    for i in 1..=10u64 {
        bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("m-{i}") }), None)
            .await
            .unwrap();
    }
    timeout(Duration::from_secs(10), async {
        while alice.messages(&gid.0).unwrap().len() < 10 || carol.messages(&gid.0).unwrap().len() < 10 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice and Carol must receive seq 1..=10");

    // Carol goes offline cleanly at epoch `e`.
    let e_start = carol.epoch(&gid.0).unwrap();
    carol.shutdown().await.unwrap();

    // While Carol is offline:
    // 1. Alice sends a legitimate message in epoch `e_start`, and Bob sends seq 11 in `e_start`.
    let id_alice_e = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "alice-legit-in-evicted-epoch" }), None)
        .await
        .unwrap();
    let id11 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "bob-seq-11-allowed" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(10), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id11)
            || !alice.only_here(&gid.0).unwrap().is_empty()
            || !bob.only_here(&gid.0).unwrap().is_empty()
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must receive Bob seq 11 and both uploads must finish");

    // 2. Partition Bob from Plane 1 so Bob stays at `e_start` while Alice advances TWO ordinary update commits
    //    (`e_start -> e_start + 1 -> e_start + 2`) followed by removing Bob (`e_start + 2 -> e_start + 3`,
    //    recording `final_seq = 11` for Bob!).
    block_bob_p1.store(true, Ordering::SeqCst);
    let d1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[81; 32]).verifying_key().to_bytes().to_vec());
    let d2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[82; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d2.clone())).await.unwrap());
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    assert_eq!(alice.epoch(&gid.0).unwrap(), e_start + 3);

    // 3. Bob (still at `e_start`, bypassing Plane 1 check like a partitioned/rogue removed sender) uploads
    //    excluded seq 12 onto `e_start`'s carrier tag!
    let id12 = {
        let mut st = bob.inner.lock();
        bob.inner
            .send_from_duties(
                &mut st,
                &gid.0,
                &serde_json::json!({ "type": "message", "content": "bob-seq-12-excluded" }),
            )
            .unwrap()
    };
    timeout(Duration::from_secs(5), async {
        while !bob.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Bob's excluded seq 12 must land on e_start carrier tag");

    // 4. Carol restarts at `e_start` (`initial_head_checked = false`) and catches up through:
    //    - `e_start -> e_start + 1` (ordinary update)
    //    - `e_start + 1 -> e_start + 2` (ordinary update, evicting `e_start` via EvictPull!)
    //    - `e_start + 2 -> e_start + 3` (admin removes Bob with `final_seq = 11`)
    //    Observe BOTH the live event stream AND `carol.messages()` to ensure excluded seq 12 is NEVER emitted!
    let (carol, mut carol_events) = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    timeout(Duration::from_secs(15), carol.caught_up(&gid.0))
        .await
        .expect("Carol must finish multi-epoch startup catch-up")
        .unwrap();
    assert_eq!(carol.epoch(&gid.0).unwrap(), e_start + 3);
    assert!(carol.inner.read_state().group(&gid.0).unwrap().initial_head_checked);

    // Drain every emitted event from `carol_events`.
    let mut emitted_ids = Vec::new();
    while let Ok(ev) = carol_events.try_recv() {
        if let crate::Event::Message(msg) = ev {
            emitted_ids.push(msg.id);
        }
    }
    let stored_ids: Vec<Bytes> = carol.messages(&gid.0).unwrap().into_iter().map(|m| m.id).collect();

    assert!(
        !emitted_ids.contains(&id12) && !stored_ids.contains(&id12),
        "Astra R4-1: intermediate non-removal commit during startup catch-up must NEVER publish excluded seq 12"
    );
    assert!(
        stored_ids.contains(&id11),
        "Bob's allowed seq 11 (<= final_seq) from evicted epoch e_start must still be delivered after head check"
    );
    assert!(
        stored_ids.contains(&id_alice_e),
        "Alice's legitimate message from evicted epoch e_start must NOT be lost when delivery waits for head check"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 4 Astra R4-2: When an author's shared 32 MiB unopened buffer is occupied by rows from epoch `e` so
/// quiescing evicted epoch `e - 1` frees 0 bytes while `e - 1` still has a confirmed `CapFull` overflow,
/// `run_evict_pull` MUST NOT mark `e - 1` drained (`ok = false`, retryable backoff, preserving
/// `overflow_retry_cursor`). Once epoch `e` frees buffer space, the retry MUST recover and deliver `e - 1`'s suffix!
#[tokio::test(flavor = "multi_thread")]
async fn r4_astra_r4_2_shared_buffer_overflow_keeps_evict_retryable_and_recovers() {
    use std::time::Duration;

    use crate::held::{Bucket, SavedUnopened, unopened_key};
    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let bob_db = tmp.path().join("bob.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    let ep_prev = alice.epoch(&gid.0).unwrap();
    let alice_key = alice.key();
    let alice_joined = bob.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();

    // Shut Bob down cleanly at `ep_prev`.
    bob.shutdown().await.unwrap();

    // 1. In `ep_prev`, Alice sends `epoch_seq = 1..=500`, uploads them, wipes the carrier (so `1..=500` are
    //    absent), and uploads ONE ~6 MiB out-of-window message (`epoch_seq = 501`) in `ep_prev`.
    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        for i in batch_start..=batch_end {
            alice
                .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("g-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !alice.only_here(&gid.0).unwrap().is_empty() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    net.carrier.wipe();

    let big_prev = "P".repeat(6 * 1024 * 1024);
    alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
    let id_prev_501 = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": big_prev }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(60), async {
        while !alice.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(alice.epoch(&gid.0).unwrap(), ep_prev);

    // 2. Alice advances TWO epochs (`ep_prev -> ep_cur -> ep_cur + 1`) so Commit 2 MUST evict `ep_prev`.
    let d1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[91; 32]).verifying_key().to_bytes().to_vec());
    let d2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[92; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap());
    let ep_cur = alice.epoch(&gid.0).unwrap();
    assert_eq!(ep_cur, ep_prev + 1);
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d2.clone())).await.unwrap());
    assert_eq!(alice.epoch(&gid.0).unwrap(), ep_cur + 1);

    // 3. Persist 4 x 7 MiB = 28 MiB of unopened out-of-window rows belonging to `ep_cur` (`epoch_seq = 501..=504`)
    //    for Alice directly in Bob's SQLite DB before restarting Bob! Because the 32 MiB unopened cap is shared
    //    across Alice's epochs, `28 MiB + 6 MiB = 34 MiB > 32 MiB` causes `ep_prev`'s `EvictPull` to hit `CapFull`
    //    while quiescing `ep_prev` frees 0 bytes (all 28 MiB belong to `ep_cur`)!
    let dummy_claims: Vec<(Bytes, u64, u64)> = (10_001..=10_004u64)
        .map(|seq| (alice_key.clone(), alice_joined, seq))
        .collect();
    {
        let prov = SqliteProvider::open(&bob_db).unwrap();
        let filler = vec![0xAAu8; 7 * 1024 * 1024];
        for (idx, claim) in dummy_claims.iter().enumerate() {
            let key = unopened_key(&gid.0, &claim.0.0, claim.1, claim.2);
            crate::put(
                &prov,
                &key,
                &SavedUnopened {
                    epoch: ep_cur,
                    epoch_seq: 501 + idx as u64,
                    ciphertext: Bytes(filler.clone()),
                },
            )
            .unwrap();
        }
    }

    // 4. Restart Bob: Bob advances to `ep_cur`, triggers `EvictPull` for `ep_prev`, hits shared-buffer `CapFull`
    //    with 0 bytes freed by quiescing `ep_prev` -> `EvictPull` MUST finish with `ok = false` (retryable backoff,
    //    NOT marked drained, preserving `overflow_retry_cursor[ep_prev]`, staying at `ep_cur`)!
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    timeout(Duration::from_secs(60), async {
        loop {
            {
                let st = bob.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                if g.mls.epoch() == ep_cur
                    && matches!(g.evict.gate, EvictGate::Waiting { in_flight: None, retry_at: Some(_), .. })
                    && g.author(&alice_key.0, alice_joined)
                        .is_some_and(|a| a.overflow_retry_cursor.contains_key(&ep_prev))
                {
                    break;
                }
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Astra R4-2: EvictPull with unresolved shared-buffer overflow must arm retryable backoff instead of marking ep_prev drained");

    {
        let st = bob.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert_eq!(g.mls.epoch(), ep_cur, "Astra R4-2: must NOT evict ep_prev while confirmed overflow remains");
        let pos = g.rec.position + 1;
        assert!(
            !g.evict.is_drained(pos, ep_prev),
            "Astra R4-2: ep_prev must NOT be marked drained while shared-buffer CapFull remains unresolved"
        );
    }

    // 5. Now free Alice's 28 MiB unopened rows in `ep_cur` (simulating `ep_cur` draining/freeing space) and wake
    //    the retry -> Bob's next `EvictPull` retry MUST recover `id_prev_501`, evict `ep_prev`, advance to
    //    `ep_cur + 1`, and deliver `id_prev_501`!
    {
        let mut st = bob.inner.lock();
        for claim in &dummy_claims {
            st.drop_unopened(&gid.0, claim).unwrap();
        }
        if let EvictGate::Waiting { ref mut retry_at, .. } = st.group_mut(&gid.0).unwrap().evict.gate {
            *retry_at = Some(0);
        }
        st.save(&gid.0).unwrap();
    }
    timeout(Duration::from_secs(60), bob.caught_up(&gid.0))
        .await
        .expect("Bob must finish recovery once ep_cur frees shared unopened buffer")
        .unwrap();
    assert_eq!(bob.epoch(&gid.0).unwrap(), ep_cur + 1);
    assert!(
        bob.messages(&gid.0).unwrap().iter().any(|m| m.id == id_prev_501),
        "Astra R4-2: retry after ep_cur frees shared buffer MUST recover and deliver ep_prev's overflow suffix"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 5 Astra High #2: When the local session itself (`carol`) is removed (`gone == true`), `cleared_with_bounds`
/// MUST pass `only_authors = None` for the current epoch AND `apply()` MUST quiesce ALL authors before deleting all
/// unopened rows, so a surviving sender's (`alice`'s) out-of-window >32 MiB overflow suffix in the current epoch keeps
/// eviction retryable until recovered and delivered rather than being discarded!
#[tokio::test(flavor = "multi_thread")]
async fn r5_astra_h2_self_removal_drains_surviving_sender_overflow_suffix() {
    use std::time::Duration;

    use crate::held::{Bucket, SavedUnopened, unopened_key};
    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    // Advance one epoch so Carol has two retained epochs (`ep_prev` and `ep_cur = ep_prev + 1`), allowing `ep_prev`
    // to legitimately hold 28 MiB of Alice's shared 32 MiB unopened buffer when `ep_cur` is evicted on self-removal!
    let ep_prev = alice.epoch(&gid.0).unwrap();
    let d1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[93; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap());
    alice.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    let ep_cur = alice.epoch(&gid.0).unwrap();
    assert_eq!(ep_cur, ep_prev + 1);
    let alice_key = alice.key();
    let carol_key = carol.key();
    let alice_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();

    // Shut Carol down cleanly at `ep_cur`.
    carol.shutdown().await.unwrap();

    // 1. In `ep_cur`, surviving Alice sends `epoch_seq = 1..=500`, wipes the carrier so `1..=500` are absent,
    //    and uploads ONE ~6 MiB out-of-window message (`epoch_seq = 501`) in `ep_cur`.
    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        for i in batch_start..=batch_end {
            alice
                .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("g-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !alice.only_here(&gid.0).unwrap().is_empty() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    net.carrier.wipe();

    let big_msg = "S".repeat(6 * 1024 * 1024);
    alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
    let id_alice_501 = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": big_msg }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(60), async {
        while !alice.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(alice.epoch(&gid.0).unwrap(), ep_cur);

    // 2. Alice removes Carol (`removed_keys = [carol_key]`, Alice survives!).
    assert!(alice.remove(&gid.0, std::slice::from_ref(&carol_key)).await.unwrap());
    assert_eq!(alice.epoch(&gid.0).unwrap(), ep_cur + 1);

    // 3. Persist 4 x 7 MiB = 28 MiB of unopened rows for Alice in `ep_prev` in Carol's SQLite DB so Alice's
    //    shared 32 MiB unopened cap overflows (`28 + 6 = 34 MiB > 32 MiB`) when Carol's self-removal `EvictPull`
    //    drains `ep_cur`!
    let dummy_claims: Vec<(Bytes, u64, u64)> = (10_001..=10_004u64)
        .map(|seq| (alice_key.clone(), alice_joined, seq))
        .collect();
    {
        let prov = SqliteProvider::open(&carol_db).unwrap();
        let filler = vec![0xBBu8; 7 * 1024 * 1024];
        for (idx, claim) in dummy_claims.iter().enumerate() {
            let key = unopened_key(&gid.0, &claim.0.0, claim.1, claim.2);
            crate::put(
                &prov,
                &key,
                &SavedUnopened {
                    epoch: ep_prev,
                    epoch_seq: 501 + idx as u64,
                    ciphertext: Bytes(filler.clone()),
                },
            )
            .unwrap();
        }
    }

    // 4. Restart Carol: self-removal `EvictPull` for `ep_cur` MUST treat surviving Alice's overflow as relevant
    //    (`only_authors == None`), automatically quiesce already-pulled `ep_prev` to free Alice's shared 32 MiB
    //    unopened buffer (Astra R6 H2), recover `id_alice_501`, deliver it via `Event::Message`, and THEN emit
    //    `Event::Removed` — all WITHOUT manual `drop_unopened` and well before the 30 s deadline!
    let (carol, mut carol_events) =
        Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();

    let mut delivered_ids = Vec::new();
    let mut saw_removed = false;
    timeout(Duration::from_secs(60), async {
        while let Some(ev) = carol_events.recv().await {
            match ev {
                crate::Event::Message(msg) if msg.group == gid => delivered_ids.push(msg.id),
                crate::Event::Removed { group, .. } if group == gid => {
                    saw_removed = true;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("Carol must auto-quiesce ep_prev, recover Alice's suffix, and then apply self-removal");

    assert!(saw_removed, "Carol must complete self-removal after recovering surviving Alice's suffix");
    assert!(
        delivered_ids.contains(&id_alice_501),
        "Astra R5 High #2: Carol MUST recover and deliver surviving Alice's out-of-window suffix before forget()"
    );

    alice.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 5 Astra High #1: A running session (`initial_head_checked == true`) that is suspended/partitioned
/// and then reconnects to catch up across intermediate ordinary updates (`e -> e+1 -> e+2`) followed by an
/// admin removal (`e+2 -> e+3`, `final_seq = 11`) MUST flip `at_log_head = false` as soon as catch-up starts
/// and NEVER publish Bob's excluded seq 12 during intermediate `EvictPull` / `apply()`!
#[tokio::test(flavor = "multi_thread")]
async fn r5_astra_h1_running_session_multi_epoch_catchup_never_publishes_excluded_seq() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, PullPage, WatchResult};
    use tokio::time::{sleep, timeout};

    struct GatedCarrier {
        inner: Arc<dyn EnvelopeCarrier>,
        blocked: Arc<AtomicBool>,
        unblocked: Arc<tokio::sync::Notify>,
    }
    impl GatedCarrier {
        async fn wait_unblocked(blocked: Arc<AtomicBool>, unblocked: Arc<tokio::sync::Notify>) {
            while blocked.load(Ordering::SeqCst) {
                unblocked.notified().await;
            }
        }
    }
    impl EnvelopeCarrier for GatedCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let inner = self.inner.clone();
            let blocked = self.blocked.clone();
            let unblocked = self.unblocked.clone();
            Box::pin(async move {
                Self::wait_unblocked(blocked, unblocked).await;
                inner.put_signed(tag, write_pk, put_sig, wire).await
            })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let inner = self.inner.clone();
            let blocked = self.blocked.clone();
            let unblocked = self.unblocked.clone();
            Box::pin(async move {
                Self::wait_unblocked(blocked, unblocked).await;
                inner.pull(tag, cursor, limit).await
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let inner = self.inner.clone();
            let blocked = self.blocked.clone();
            let unblocked = self.unblocked.clone();
            Box::pin(async move {
                Self::wait_unblocked(blocked, unblocked).await;
                inner.watch(tags, timeout).await
            })
        }
    }

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;

    let block_bob_p1 = Arc::new(AtomicBool::new(false));
    let mut bob_cfg = net.config(2);
    {
        let base_post = net.post();
        let block_cl = block_bob_p1.clone();
        bob_cfg.post = Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let blocked = block_cl.load(Ordering::SeqCst);
            Box::pin(async move {
                if blocked {
                    anyhow::bail!("simulated Plane 1 block for Bob");
                }
                base(domain, route, body).await
            })
        });
    }
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap().0;

    // Carol stays RUNNING throughout (never restarted!), simulating process/network suspend via Plane 1 + carrier gates.
    let block_carol_p1 = Arc::new(AtomicBool::new(false));
    let block_carol_carrier = Arc::new(AtomicBool::new(false));
    let unblocked_carol_carrier = Arc::new(tokio::sync::Notify::new());
    let mut carol_cfg = net.config(3);
    {
        let base_post = net.post();
        let block_cl = block_carol_p1.clone();
        carol_cfg.post = Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let blocked = block_cl.load(Ordering::SeqCst);
            Box::pin(async move {
                if blocked {
                    anyhow::bail!("simulated Plane 1 suspend for Carol");
                }
                base(domain, route, body).await
            })
        });
        let base_carriers = carol_cfg.carriers.clone();
        let cblock = block_carol_carrier.clone();
        let cunblock = unblocked_carol_carrier.clone();
        carol_cfg.carriers = Arc::new(move |u: &str| {
            let inner = (base_carriers)(u)?;
            Ok(Arc::new(GatedCarrier { inner, blocked: cblock.clone(), unblocked: cunblock.clone() }))
        });
    }
    let (carol, mut carol_events) =
        Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), carol_cfg).await.unwrap();

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for n in [&alice, &bob, &carol] {
        n.caught_up(&gid.0).await.unwrap();
    }
    assert!(carol.inner.read_state().group(&gid.0).unwrap().initial_head_checked);
    assert!(carol.inner.read_state().group(&gid.0).unwrap().at_log_head);

    let bob_key = bob.key();
    for i in 1..=10u64 {
        bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("m-{i}") }), None)
            .await
            .unwrap();
    }
    timeout(Duration::from_secs(10), async {
        while alice.messages(&gid.0).unwrap().len() < 10 || carol.messages(&gid.0).unwrap().len() < 10 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice and Carol must receive seq 1..=10");
    while carol_events.try_recv().is_ok() {}

    // Suspend Carol's network while keeping her Node process RUNNING (`initial_head_checked == true`)!
    let e_start = carol.epoch(&gid.0).unwrap();
    block_carol_p1.store(true, Ordering::SeqCst);
    block_carol_carrier.store(true, Ordering::SeqCst);

    // While Carol is suspended:
    // 1. Alice sends a legitimate message in `e_start`, Bob sends seq 11 in `e_start`.
    let id_alice_e = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "alice-legit-suspended" }), None)
        .await
        .unwrap();
    let id11 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "bob-seq-11-allowed" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(10), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id11)
            || !alice.only_here(&gid.0).unwrap().is_empty()
            || !bob.only_here(&gid.0).unwrap().is_empty()
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // 2. Partition Bob from Plane 1; Alice commits 2 ordinary updates + removes Bob (`final_seq = 11`).
    block_bob_p1.store(true, Ordering::SeqCst);
    let d1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[83; 32]).verifying_key().to_bytes().to_vec());
    let d2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[84; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d2.clone())).await.unwrap());
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    assert_eq!(alice.epoch(&gid.0).unwrap(), e_start + 3);

    // 3. Bob (still at `e_start`, bypassing Plane 1 check like a partitioned/rogue removed sender) uploads
    //    excluded seq 12 onto `e_start`'s carrier tag!
    let id12 = {
        let mut st = bob.inner.lock();
        bob.inner
            .send_from_duties(
                &mut st,
                &gid.0,
                &serde_json::json!({ "type": "message", "content": "bob-seq-12-excluded" }),
            )
            .unwrap()
    };
    timeout(Duration::from_secs(5), async {
        while !bob.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // 4. Resume Carol's Plane 1 FIRST so membership catch-up begins BEFORE the carrier delivers Bob's seq 12
    //    (exact Astra R5 High #1 interleaving while `carol.initial_head_checked == true`), then unblock carrier!
    block_carol_p1.store(false, Ordering::SeqCst);
    carol.inner.check_group_head_once(&gid.0).await;
    assert!(carol.inner.read_state().group(&gid.0).unwrap().initial_head_checked);
    assert!(
        !carol.inner.read_state().group(&gid.0).unwrap().at_log_head,
        "Astra R5 High #1: running session entering catch-up must drop at_log_head to false"
    );
    block_carol_carrier.store(false, Ordering::SeqCst);
    unblocked_carol_carrier.notify_waiters();
    timeout(Duration::from_secs(15), carol.caught_up(&gid.0))
        .await
        .expect("running Carol must finish multi-epoch catch-up after resume")
        .unwrap();
    assert_eq!(carol.epoch(&gid.0).unwrap(), e_start + 3);
    assert!(carol.inner.read_state().group(&gid.0).unwrap().at_log_head);

    let mut emitted_ids = Vec::new();
    while let Ok(ev) = carol_events.try_recv() {
        if let crate::Event::Message(msg) = ev {
            emitted_ids.push(msg.id);
        }
    }
    let stored_ids: Vec<Bytes> = carol.messages(&gid.0).unwrap().into_iter().map(|m| m.id).collect();
    assert!(
        !emitted_ids.contains(&id12) && !stored_ids.contains(&id12),
        "Astra R5 High #1: suspended/reconnected running session must NEVER publish excluded seq 12 during multi-epoch catch-up"
    );
    assert!(stored_ids.contains(&id11), "Bob's allowed seq 11 must be delivered once catch-up reaches head");
    assert!(stored_ids.contains(&id_alice_e), "Alice's legitimate message from e_start must be delivered");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 5 Astra Med #1: A cold-restarted session catching up across ordinary updates + admin removal
/// (`final_seq = 11`) with an excluded `Control::Lost` at seq 12 naming one of Carol's messages MUST NEVER
/// emit `Event::Lost` for seq 12 (while legitimate `Control::Lost` at head still emits `Event::Lost`).
#[tokio::test(flavor = "multi_thread")]
async fn r5_astra_m1_excluded_control_lost_never_emits_event_lost() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use lmk_proto::group::Control;
    use lmk_proto::peer::Seqs;
    use lmk_proto::ranges::Ranges;
    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let block_bob_p1 = Arc::new(AtomicBool::new(false));
    let mut bob_cfg = net.config(2);
    {
        let base_post = net.post();
        let block_cl = block_bob_p1.clone();
        bob_cfg.post = Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let blocked = block_cl.load(Ordering::SeqCst);
            Box::pin(async move {
                if blocked {
                    anyhow::bail!("simulated Plane 1 block for Bob");
                }
                base(domain, route, body).await
            })
        });
    }
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for n in [&alice, &bob, &carol] {
        n.caught_up(&gid.0).await.unwrap();
    }

    // Carol sends her own seq 1 so a `Control::Lost` naming Carol's seq 1 WOULD emit `Event::Lost` if processed!
    let carol_key = carol.key();
    let carol_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&carol_key.0).unwrap();
    let carol_msg_id = carol
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "carol-msg-1" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(10), async {
        while !carol.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Bob sends seq 1..=10; Alice and Carol receive them.
    let bob_key = bob.key();
    for i in 1..=10u64 {
        bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("m-{i}") }), None)
            .await
            .unwrap();
    }
    timeout(Duration::from_secs(10), async {
        while alice.messages(&gid.0).unwrap().len() < 10 || carol.messages(&gid.0).unwrap().len() < 10 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Shut Carol down cleanly at `e_start`.
    let e_start = carol.epoch(&gid.0).unwrap();
    carol.shutdown().await.unwrap();

    // Bob sends allowed seq 11 in `e_start`; Alice receives it.
    let id11 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "bob-seq-11-allowed" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(10), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id11)
            || !bob.only_here(&gid.0).unwrap().is_empty()
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Partition Bob from Plane 1; Alice commits 2 ordinary updates + removes Bob (`final_seq = 11`).
    block_bob_p1.store(true, Ordering::SeqCst);
    let d1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[85; 32]).verifying_key().to_bytes().to_vec());
    let d2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[86; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d2.clone())).await.unwrap());
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    assert_eq!(alice.epoch(&gid.0).unwrap(), e_start + 3);

    // Bob (still at `e_start`) uploads an EXCLUDED `Control::Lost` at seq 12 naming Carol's `seq = 1`!
    {
        let mut st = bob.inner.lock();
        let lost_ctrl = Control::Lost {
            lost: vec![Seqs { key: carol_key.clone(), joined: carol_joined, seqs: Ranges::range(1, 1) }],
        };
        bob.inner
            .send_from_duties(&mut st, &gid.0, &serde_json::to_value(lost_ctrl).unwrap())
            .unwrap();
    }
    timeout(Duration::from_secs(5), async {
        while !bob.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Cold-restart Carol: catches up through `e_start -> e_start+1 -> e_start+2 -> e_start+3 (remove Bob, final_seq=11)`.
    // Intermediate eviction opens Bob's seq 12 (`Control::Lost`), which MUST NOT emit `Event::Lost` before head check
    // and gets purged by the removal commit!
    let (carol, mut carol_events) =
        Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    timeout(Duration::from_secs(15), carol.caught_up(&gid.0))
        .await
        .expect("Carol must finish multi-epoch startup catch-up")
        .unwrap();
    assert_eq!(carol.epoch(&gid.0).unwrap(), e_start + 3);

    let mut lost_events = Vec::new();
    while let Ok(ev) = carol_events.try_recv() {
        if let crate::Event::Lost(lost) = ev {
            lost_events.push(lost);
        }
    }
    assert!(
        lost_events.iter().all(|l| l.member.key != bob_key),
        "Astra R5 Med #1: excluded Control::Lost at seq 12 behind final_seq=11 MUST NEVER emit Event::Lost (got {lost_events:?})"
    );
    assert!(
        carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id11),
        "Bob's allowed seq 11 must still be delivered"
    );

    // Sanity check: a legitimate `Control::Lost` from surviving Alice at head DOES emit `Event::Lost` with `carol_msg_id`!
    {
        let mut st = alice.inner.lock();
        let lost_ctrl = Control::Lost {
            lost: vec![Seqs { key: carol_key.clone(), joined: carol_joined, seqs: Ranges::range(1, 1) }],
        };
        alice
            .inner
            .send_from_duties(&mut st, &gid.0, &serde_json::to_value(lost_ctrl).unwrap())
            .unwrap();
    }
    let alice_key = alice.key();
    timeout(Duration::from_secs(10), async {
        loop {
            if let Some(crate::Event::Lost(lost)) = carol_events.recv().await
                && lost.member.key == alice_key
            {
                assert_eq!(lost.messages.len(), 1);
                assert_eq!(lost.messages[0].ids, vec![carol_msg_id.clone()]);
                break;
            }
        }
    })
    .await
    .expect("legitimate Control::Lost at head must still emit Event::Lost on delivery");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 5 Astra Med #7 + Neon L1:
/// - Part A: A transient SQLite error in `on_initial_head_checked`'s `deliver_ready()` when `unopened_meta` is
///   empty and there are no gaps MUST NOT strand ready held records; the next `poll_group()` tick automatically
///   delivers them!
/// - Part B: A transient SQLite error in `deliver_ready_unconditional()` during self-removal (`apply()` with
///   `gone == true`) MUST propagate BEFORE `gone()` / `forget()` runs (preserving the group and held records),
///   and once the transient error clears, the subsequent poll delivers the held message FIRST and THEN forgets!
#[tokio::test(flavor = "multi_thread")]
async fn r5_astra_m7_transient_deliver_ready_error_recovers_on_poll_and_self_removal() {
    use std::time::Duration;

    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    // Part A: Open a dependency-free message into `author.held` while `!initial_head_checked` (leaving
    // `unopened_meta` empty and zero gaps), inject a SQLite trigger failing `node/delivered/` writes across
    // `on_initial_head_checked`, then drop the trigger and verify `poll_group` delivers the stranded message!
    let msg_a = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "stranded-at-head-handoff" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while !alice.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    timeout(Duration::from_secs(5), async {
        while !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == msg_a) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    carol.shutdown().await.unwrap();

    // Send a second message from Alice while Carol is stopped, then open it on Carol BEFORE `initial_head_checked`!
    let msg_stranded = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "head-handoff-retry" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while !alice.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let ep = alice.epoch(&gid.0).unwrap();
    let ec = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep].clone();
    let page = lmk_carrier::EnvelopeCarrier::pull(&net.carrier, &ec.keys.tag, &lmk_carrier::Cursor::empty(), 64)
        .await
        .unwrap();
    let ct_stranded = page
        .items
        .iter()
        .rev()
        .find_map(|it| {
            lmk_proto::sf::open_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &it.wire)
                .ok()
                .filter(|(k, _)| *k == lmk_proto::sf::SF_KIND_HELD_INLINE)
                .map(|(_, inner)| inner)
        })
        .expect("Alice's msg_stranded ciphertext on carrier");

    // Inject transient SQLite failure on `node/delivered/` BEFORE restarting Carol!
    let conn = rusqlite::Connection::open(&carol_db).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_delivered_write BEFORE INSERT ON lmk
         WHEN substr(NEW.key, 1, 15) = CAST('node/delivered/' AS BLOB)
         BEGIN
             SELECT RAISE(ABORT, 'injected transient delivered write failure');
         END;",
    )
    .unwrap();

    let (carol, mut carol_events) =
        Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    // Open `ct_stranded` directly into `held` (empty `unopened_meta`, no gaps!) and verify `on_initial_head_checked`
    // completes with `initial_head_checked = true, at_log_head = true` while `deliver_ready` failed transiently!
    {
        let mut st = carol.inner.lock();
        let _ = carol.inner.open_one(&mut st, &gid.0, ct_stranded);
    }
    timeout(Duration::from_secs(5), async {
        while !carol
            .inner
            .read_state()
            .group(&gid.0)
            .is_ok_and(|g| g.initial_head_checked && g.at_log_head)
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(carol.inner.read_state().group(&gid.0).unwrap().unopened_meta.is_empty());
    assert!(
        !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == msg_stranded),
        "message must remain undelivered while delivered trigger is active"
    );

    // Drop the transient trigger: background `polling` MUST automatically deliver `msg_stranded` within 3 s
    // even with empty `unopened_meta` and zero gaps!
    conn.execute_batch("DROP TRIGGER fail_delivered_write;").unwrap();
    timeout(Duration::from_secs(5), async {
        while !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == msg_stranded) {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Astra R5 Med #7 / Neon L1: poll_group must automatically retry and deliver stranded ready record");
    while carol_events.try_recv().is_ok() {}

    // Part B: Self-removal transient `deliver_ready_unconditional` failure BEFORE `forget()`!
    // Shut Carol down, let Alice send `msg_final` AND remove Carol, re-install the `node/delivered/` trigger,
    // restart Carol, verify Carol does NOT forget the group while `deliver_ready_unconditional` fails, then drop
    // the trigger and verify Carol delivers `msg_final` via `Event::Message` AND THEN emits `Event::Removed`!
    let carol_key = carol.key();
    let alice_key = alice.key();
    carol.shutdown().await.unwrap();

    let msg_final = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "final-before-removal" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while !alice.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(alice.remove(&gid.0, &[carol_key]).await.unwrap());

    conn.execute_batch(
        "CREATE TRIGGER fail_delivered_write BEFORE INSERT ON lmk
         WHEN substr(NEW.key, 1, 15) = CAST('node/delivered/' AS BLOB)
         BEGIN
             SELECT RAISE(ABORT, 'injected transient self-removal delivered write failure');
         END;",
    )
    .unwrap();

    let (carol, mut carol_events) =
        Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    // Wait until `apply()` has committed self-removal (`!g.mls.active()`) and failed on `deliver_ready_unconditional`.
    timeout(Duration::from_secs(10), async {
        loop {
            if carol
                .inner
                .read_state()
                .groups
                .get(&gid.0)
                .is_some_and(|g| !g.mls.active())
            {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Carol must apply self-removal commit and preserve inactive group when deliver_ready_unconditional fails");

    assert!(
        carol.inner.read_state().groups.contains_key(&gid.0),
        "Astra R5 Med #7: failed deliver_ready_unconditional on self-removal MUST NOT proceed into forget()"
    );
    while let Ok(ev) = carol_events.try_recv() {
        assert!(
            !matches!(ev, crate::Event::Removed { ref group, .. } if *group == gid),
            "Event::Removed must NOT fire before final delivery succeeds"
        );
    }

    // Drop the transient trigger -> poll retry MUST deliver `msg_final` FIRST and THEN forget & emit `Event::Removed`!
    conn.execute_batch("DROP TRIGGER fail_delivered_write;").unwrap();
    let mut saw_final_msg = false;
    let mut saw_removed_by_alice = false;
    timeout(Duration::from_secs(10), async {
        while let Some(ev) = carol_events.recv().await {
            match ev {
                crate::Event::Message(m) if m.group == gid && m.id == msg_final => {
                    assert!(!saw_removed_by_alice, "final message must arrive before Event::Removed");
                    saw_final_msg = true;
                }
                crate::Event::Removed { group, by, .. } if group == gid => {
                    saw_removed_by_alice = by.as_ref().is_some_and(|m| m.key == alice_key);
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("poll retry must deliver final message and complete self-removal after transient error clears");

    assert!(saw_final_msg, "Astra R5 Med #7: final message must be delivered once transient error clears");
    assert!(saw_removed_by_alice, "Event::Removed must preserve committer `by` after retry");
    assert!(!carol.inner.read_state().groups.contains_key(&gid.0));

    alice.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 6 Opus M1 + Neon M1 + Astra M7:
/// - Part A: When an own outbox row finishes uploading AFTER `EvictPull` has already drained and unblocks `apply()`
///   in `uplink.rs::outbox_worker_loop`, `advance_and_follow` MUST reset `next_heads_check_at` and immediately
///   schedule `CarrierOp::ReadGroup` so `at_log_head` recovers to `true` and inbound `e+1` messages deliver right
///   away instead of freezing for 12-18 minutes!
/// - Part B: When a verified `EpochMoved` hint triggers a Plane 1 read that fails once, `mark_log_catchup()` MUST
///   reset `next_heads_check_at = 0` and `initial_heads_retry_step = 0` so `heads_safety_loop` recovers promptly
///   instead of waiting 12-18 minutes!
#[tokio::test(flavor = "multi_thread")]
async fn r6_opus_m1_neon_m1_astra_m7_log_catchup_resets_heads_timer_and_follows_read_group() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, PullPage, WatchResult};
    use tokio::time::{sleep, timeout};

    struct PutGatedCarrier {
        inner: Arc<dyn EnvelopeCarrier>,
        block_put: Arc<AtomicBool>,
        unblocked: Arc<tokio::sync::Notify>,
    }
    impl EnvelopeCarrier for PutGatedCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let inner = self.inner.clone();
            let block_put = self.block_put.clone();
            let unblocked = self.unblocked.clone();
            Box::pin(async move {
                while block_put.load(Ordering::SeqCst) {
                    unblocked.notified().await;
                }
                inner.put_signed(tag, write_pk, put_sig, wire).await
            })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            self.inner.pull(tag, cursor, limit)
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            self.inner.watch(tags, timeout)
        }
    }

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;

    let block_bob_put = Arc::new(AtomicBool::new(false));
    let unblock_bob_put = Arc::new(tokio::sync::Notify::new());
    let fail_bob_p1_reads = Arc::new(AtomicUsize::new(0));
    let mut bob_cfg = net.config(2);
    {
        let base_post = net.post();
        let fail_reads = fail_bob_p1_reads.clone();
        bob_cfg.post = Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let should_fail = route == "/read"
                && fail_reads
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok();
            Box::pin(async move {
                if should_fail {
                    anyhow::bail!("injected single transient Plane 1 /read error");
                }
                base(domain, route, body).await
            })
        });
        let base_carriers = bob_cfg.carriers.clone();
        let bp = block_bob_put.clone();
        let ub = unblock_bob_put.clone();
        bob_cfg.carriers = Arc::new(move |u: &str| {
            let inner = (base_carriers)(u)?;
            Ok(Arc::new(PutGatedCarrier { inner, block_put: bp.clone(), unblocked: ub.clone() }))
        });
    }
    let (bob, _bob_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap();
    let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();
    assert!(bob.inner.read_state().group(&gid.0).unwrap().at_log_head);
    let carol_key = carol.key();
    carol.shutdown().await.unwrap();

    // Part A: Push Bob's healthy `next_heads_check_at` 15 minutes out, pause Bob's carrier PUTs, and queue an
    // own message in epoch `e0` so Bob's outbox blocks Alice's removal commit `e0 -> e0+1` (which evicts `{e0-1, e0}`)
    // AFTER `EvictPull` drains cleanly!
    let e0 = bob.epoch(&gid.0).unwrap();
    {
        let mut st = bob.inner.lock();
        let mono_now = st.mono_ms();
        st.group_mut(&gid.0).unwrap().next_heads_check_at = mono_now + 900_000;
        st.quiet = true;
    }
    block_bob_put.store(true, Ordering::SeqCst);
    let _bob_pending = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "bob-slow-upload" }), None)
        .await
        .unwrap();

    // Alice removes Carol (`e0 -> e0+1`, `has_removals = true` -> Bob's `apply` waits on Bob's own outbox row in `e0`).
    assert!(alice.remove(&gid.0, std::slice::from_ref(&carol_key)).await.unwrap());
    assert_eq!(alice.epoch(&gid.0).unwrap(), e0 + 1);

    // Wait for Bob to read `log_{e0}` and enter `evict.is_waiting()` (drained carrier, still waiting on own outbox).
    timeout(Duration::from_secs(5), async {
        loop {
            let waiting = {
                let st = bob.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                let pos = g.rec.position + 1;
                g.mls.epoch() == e0
                    && g.evict.is_waiting()
                    && g.evict.is_drained(pos, e0)
                    && g.evict.is_drained(pos, e0.saturating_sub(1))
            };
            if waiting {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Bob must enter EvictPull wait blocked on own outbox row");

    // Re-arm a far-future `next_heads_check_at` before retiring Bob's outbox row to prove `advance_and_follow`
    // + `mark_log_catchup` immediately verify `log_{e0+1}` without waiting 15 minutes.
    let msg_after_commit = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "alice-in-e1" }), None)
        .await
        .unwrap();

    block_bob_put.store(false, Ordering::SeqCst);
    unblock_bob_put.notify_waiters();

    timeout(Duration::from_secs(5), async {
        loop {
            let delivered = bob.messages(&gid.0).unwrap().iter().any(|m| m.id == msg_after_commit);
            let at_head = bob.inner.read_state().group(&gid.0).unwrap().at_log_head;
            if delivered && at_head && bob.epoch(&gid.0).unwrap() == e0 + 1 {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Opus R6 M1 / Neon R6 M1: retiring own outbox row must follow ReadGroup and deliver e+1 promptly");

    // Part B (Astra R6 M7): Push Bob's healthy `next_heads_check_at` 15 minutes into the future, inject ONE
    // transient `/read` failure when the `EpochMoved` hint triggers `read_group`, and verify `heads_safety_loop`
    // recovers `at_log_head = true` and delivers Alice's `e0+2` message promptly (within ~8 s, NOT 12-18 min!).
    {
        let mut st = bob.inner.lock();
        let mono_now = st.mono_ms();
        st.group_mut(&gid.0).unwrap().next_heads_check_at = mono_now + 900_000;
        st.quiet = true;
    }
    fail_bob_p1_reads.store(1, Ordering::SeqCst);
    let d2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[92; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d2.clone())).await.unwrap());
    let msg_in_e2 = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "alice-in-e2-after-failed-hint-read" }), None)
        .await
        .unwrap();

    // `heads_safety_loop` ticks every 5 s; with `next_heads_check_at = 0` it must recover within ~8 s!
    timeout(Duration::from_secs(10), async {
        loop {
            let delivered = bob.messages(&gid.0).unwrap().iter().any(|m| m.id == msg_in_e2);
            let at_head = bob.inner.read_state().group(&gid.0).unwrap().at_log_head;
            if delivered && at_head && bob.epoch(&gid.0).unwrap() == e0 + 2 {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("Astra R6 M7: failed hint-triggered read must reset next_heads_check_at so heads_safety_loop recovers promptly");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 6 Astra H1:
/// 1. A running session whose carrier resumes BEFORE Plane 1 and receives a single carrier page containing a genuine
///    signed `EpochMoved` hint + Bob's excluded seq 12 (and excluded `Control::Lost`) MUST verify and apply the hint
///    (setting `at_log_head = false` and recording `seen_heads`) BEFORE opening/delivering messages on that page, so
///    neither seq 12 nor `Event::Lost` is ever emitted!
/// 2. An older in-flight `/heads` response at the pre-hint log length arriving AFTER the verified `EpochMoved` hint
///    MUST be caught by `seen_heads` (returning `CatchUp`) and MUST NOT flip `at_log_head` back to `true`!
#[tokio::test(flavor = "multi_thread")]
async fn r6_astra_h1_epoch_moved_hint_fences_same_page_delivery_and_stale_heads() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, PullPage, WatchResult};
    use tokio::time::{Instant, sleep, timeout};

    struct GatedCarrier {
        inner: Arc<dyn EnvelopeCarrier>,
        blocked: Arc<AtomicBool>,
        unblocked: Arc<tokio::sync::Notify>,
    }
    impl GatedCarrier {
        async fn wait_unblocked(blocked: Arc<AtomicBool>, unblocked: Arc<tokio::sync::Notify>) {
            while blocked.load(Ordering::SeqCst) {
                unblocked.notified().await;
            }
        }
    }
    impl EnvelopeCarrier for GatedCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let inner = self.inner.clone();
            let blocked = self.blocked.clone();
            let unblocked = self.unblocked.clone();
            Box::pin(async move {
                Self::wait_unblocked(blocked, unblocked).await;
                inner.put_signed(tag, write_pk, put_sig, wire).await
            })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let inner = self.inner.clone();
            let blocked = self.blocked.clone();
            let unblocked = self.unblocked.clone();
            Box::pin(async move {
                Self::wait_unblocked(blocked, unblocked).await;
                inner.pull(tag, cursor, limit).await
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let inner = self.inner.clone();
            let blocked = self.blocked.clone();
            let unblocked = self.unblocked.clone();
            Box::pin(async move {
                Self::wait_unblocked(blocked, unblocked).await;
                inner.watch(tags, timeout).await
            })
        }
    }

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;

    let block_bob_p1 = Arc::new(AtomicBool::new(false));
    let block_bob_carrier = Arc::new(AtomicBool::new(false));
    let unblocked_bob_carrier = Arc::new(tokio::sync::Notify::new());
    let mut bob_cfg = net.config(2);
    {
        let base_post = net.post();
        let block_cl = block_bob_p1.clone();
        bob_cfg.post = Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let blocked = block_cl.load(Ordering::SeqCst);
            Box::pin(async move {
                if blocked {
                    anyhow::bail!("simulated Plane 1 block for Bob");
                }
                base(domain, route, body).await
            })
        });
        let base_carriers = bob_cfg.carriers.clone();
        let bblock = block_bob_carrier.clone();
        let bunblock = unblocked_bob_carrier.clone();
        bob_cfg.carriers = Arc::new(move |u: &str| {
            let inner = (base_carriers)(u)?;
            Ok(Arc::new(GatedCarrier { inner, blocked: bblock.clone(), unblocked: bunblock.clone() }))
        });
    }
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap().0;

    let block_carol_p1 = Arc::new(AtomicBool::new(false));
    let block_carol_carrier = Arc::new(AtomicBool::new(false));
    let unblocked_carol_carrier = Arc::new(tokio::sync::Notify::new());
    let mut carol_cfg = net.config(3);
    {
        let base_post = net.post();
        let block_cl = block_carol_p1.clone();
        carol_cfg.post = Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let blocked = block_cl.load(Ordering::SeqCst);
            Box::pin(async move {
                if blocked {
                    anyhow::bail!("simulated Plane 1 block for Carol");
                }
                base(domain, route, body).await
            })
        });
        let base_carriers = carol_cfg.carriers.clone();
        let cblock = block_carol_carrier.clone();
        let cunblock = unblocked_carol_carrier.clone();
        carol_cfg.carriers = Arc::new(move |u: &str| {
            let inner = (base_carriers)(u)?;
            Ok(Arc::new(GatedCarrier { inner, blocked: cblock.clone(), unblocked: cunblock.clone() }))
        });
    }
    let (carol, mut carol_events) =
        Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), carol_cfg).await.unwrap();

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for n in [&alice, &bob, &carol] {
        n.caught_up(&gid.0).await.unwrap();
    }
    assert!(carol.inner.read_state().group(&gid.0).unwrap().at_log_head);

    let bob_key = bob.key();
    let carol_key = carol.key();
    let carol_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&carol_key.0).unwrap();
    carol
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "carol-msg-1" }), None)
        .await
        .unwrap();
    for i in 1..=10u64 {
        bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("m-{i}") }), None)
            .await
            .unwrap();
    }
    timeout(Duration::from_secs(10), async {
        while alice.messages(&gid.0).unwrap().len() < 11
            || carol.messages(&gid.0).unwrap().len() < 10
            || !carol.only_here(&gid.0).unwrap().is_empty()
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    while carol_events.try_recv().is_ok() {}

    // Capture a genuine pre-hint `/heads` response at `log_e` length 0 (`asked_before_hint`) BEFORE suspending Carol!
    let e_start = carol.epoch(&gid.0).unwrap();
    let (log_e_id, log_e_service, log_e_cap) = {
        let st = carol.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        let log_id = g.rec.log.0.clone();
        let cap = st.capability(&log_id).unwrap();
        (log_id, g.mls.settings().membership, cap)
    };
    let asked_before_hint = Instant::now();
    let stale_head_answer = carol
        .inner
        .clients
        .client(&log_e_service)
        .unwrap()
        .heads(&[log_e_cap])
        .await
        .unwrap()
        .pop()
        .unwrap();

    // Suspend Carol on BOTH Plane 1 and carrier.
    block_carol_p1.store(true, Ordering::SeqCst);
    block_carol_carrier.store(true, Ordering::SeqCst);
    sleep(Duration::from_millis(5)).await;

    // Bob sends allowed seq 11; Alice receives it.
    let id11 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "bob-seq-11-allowed" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(10), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id11)
            || !bob.only_here(&gid.0).unwrap().is_empty()
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Partition Bob from BOTH Plane 1 and carrier before Alice removes Bob (`final_seq = 11`), so Bob never sees
    // `EpochMoved`, seals excluded seq 12 offline (into Bob's durable outbox), and uploads seq 12 onto `tag_e`
    // right AFTER Alice's `EpochMoved`!
    block_bob_p1.store(true, Ordering::SeqCst);
    block_bob_carrier.store(true, Ordering::SeqCst);
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    // Wait until Alice finishes uploading `EpochMoved` onto `tag_e`!
    timeout(Duration::from_secs(5), async {
        while alice.inner.read_state().group(&gid.0).unwrap().rec.pending_epoch_moved.is_some() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must upload EpochMoved onto tag_e");

    // Bob (still in `e_start`, unaware of `EpochMoved`) seals excluded seq 12 (chat) AND excluded seq 13
    // (`Control::Lost` naming Carol's seq 1) and uploads them onto `tag_e` right AFTER Alice's `EpochMoved`!
    let id12 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "bob-seq-12-excluded-same-page" }), None)
        .await
        .unwrap();
    {
        let mut st = bob.inner.lock();
        let lost_ctrl = lmk_proto::group::Control::Lost {
            lost: vec![lmk_proto::peer::Seqs {
                key: carol_key.clone(),
                joined: carol_joined,
                seqs: lmk_proto::ranges::Ranges::range(1, 1),
            }],
        };
        bob.inner
            .send_from_duties(&mut st, &gid.0, &serde_json::to_value(lost_ctrl).unwrap())
            .unwrap();
    }
    block_bob_carrier.store(false, Ordering::SeqCst);
    unblocked_bob_carrier.notify_waiters();
    timeout(Duration::from_secs(5), async {
        while !bob.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Push Carol's `next_heads_check_at` far out, then resume Carol's CARRIER FIRST while Plane 1 stays BLOCKED!
    // Carol pulls one page containing BOTH `EpochMoved` AND Bob's seq 11 + seq 12!
    {
        let mut st = carol.inner.lock();
        let mono_now = st.mono_ms();
        st.group_mut(&gid.0).unwrap().next_heads_check_at = mono_now + 900_000;
        st.quiet = true;
    }
    block_carol_carrier.store(false, Ordering::SeqCst);
    unblocked_carol_carrier.notify_waiters();

    // Wait until Carol's watcher has pulled and committed the page (both Bob seq 12 held AND `seen_heads` populated).
    timeout(Duration::from_secs(5), async {
        loop {
            let pulled = {
                let st = carol.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                let bob_held_12 = g
                    .rec
                    .authors
                    .iter()
                    .find(|a| a.key == bob_key)
                    .is_some_and(|a| a.held.contains(12));
                bob_held_12 && !g.at_log_head
            };
            if pulled {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Carol must pull the carrier page containing EpochMoved + seq 12 and drop at_log_head = false");

    // 1. Seq 12 MUST NOT have been delivered or emitted while Plane 1 is still blocked!
    {
        let st = carol.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(!g.at_log_head, "Astra R6 H1: EpochMoved hint must clear at_log_head BEFORE page messages deliver");
        assert!(
            g.next_heads_check_at <= st.mono_ms() + 75_000,
            "EpochMoved hint must reset next_heads_check_at onto short retry ladder (got {})",
            g.next_heads_check_at
        );
        assert!(
            st.logs.get(&log_e_id).is_some_and(|l| l.behind_seen() && l.verified.is_none()),
            "Astra R6 H1: verified EpochMoved head must be recorded into log.seen_heads and clear log.verified"
        );
    }
    let mut emitted_before_p1 = Vec::new();
    let mut lost_before_p1 = Vec::new();
    while let Ok(ev) = carol_events.try_recv() {
        match ev {
            crate::Event::Message(m) => emitted_before_p1.push(m.id),
            crate::Event::Lost(l) => lost_before_p1.push(l),
            _ => {}
        }
    }
    assert!(
        !emitted_before_p1.contains(&id12) && !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id12),
        "Astra R6 H1: excluded seq 12 in same carrier page as EpochMoved MUST NEVER be delivered"
    );
    assert!(
        lost_before_p1.is_empty(),
        "Astra R6 H1: excluded Control::Lost in same carrier page as EpochMoved MUST NEVER emit Event::Lost (got {lost_before_p1:?})"
    );

    // 2. Now simulate the older in-flight `/heads` answer at length 0 (`asked_before_hint`) completing AFTER the hint!
    //    `seen_heads` MUST catch it (NOT flip `at_log_head = true`, and NOT report a false contradiction)!
    {
        let mut st = carol.inner.lock();
        let verdict = carol
            .inner
            .evaluate_head_answer(&mut st, &log_e_id, asked_before_hint, stale_head_answer, true)
            .expect("older pre-hint /heads answer must not trigger false contradiction");
        assert!(
            !st.group(&gid.0).unwrap().at_log_head,
            "Astra R6 H1: stale pre-hint /heads response MUST NOT flip at_log_head back to true (verdict={verdict:?})"
        );
        assert!(
            !st.logs.get(&log_e_id).unwrap().contradicted,
            "stale pre-hint /heads answer must not mark log contradicted"
        );
    }

    // 3. Unblock Carol's Plane 1 -> Carol catches up, purges excluded seq 12, delivers allowed seq 11, and reaches head!
    block_carol_p1.store(false, Ordering::SeqCst);
    timeout(Duration::from_secs(10), carol.caught_up(&gid.0))
        .await
        .expect("Carol must finish catch-up once Plane 1 unblocks")
        .unwrap();
    assert_eq!(carol.epoch(&gid.0).unwrap(), e_start + 1);
    assert!(carol.inner.read_state().group(&gid.0).unwrap().at_log_head);

    let mut emitted_after_p1 = Vec::new();
    let mut lost_after_p1 = Vec::new();
    while let Ok(ev) = carol_events.try_recv() {
        match ev {
            crate::Event::Message(m) => emitted_after_p1.push(m.id),
            crate::Event::Lost(l) => lost_after_p1.push(l),
            _ => {}
        }
    }
    let stored_ids: Vec<Bytes> = carol.messages(&gid.0).unwrap().into_iter().map(|m| m.id).collect();
    assert!(
        !emitted_after_p1.contains(&id12) && !stored_ids.contains(&id12),
        "Astra R6 H1: excluded seq 12 must NEVER be delivered even after catch-up"
    );
    assert!(
        lost_after_p1.is_empty(),
        "Astra R6 H1: excluded Control::Lost at seq 13 must NEVER emit Event::Lost after catch-up (got {lost_after_p1:?})"
    );
    assert!(stored_ids.contains(&id11), "allowed seq 11 must be delivered once catch-up reaches head");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 6 Astra H3 + Neon L1 + Opus L1/L3:
/// 1. When a session stops and restarts with an inactive (`!mls.active()`) group pending final delivery / `forget()`
///    alongside a second healthy group, `Node::start()` MUST skip `ensure_epoch_keys` on the inactive group so the
///    session opens cleanly, the healthy group stays fully operational, and the inactive group finishes delivering
///    its final message, forgets cleanly, and preserves `Event::Removed { by: Some(alice) }`!
/// 2. If `deliver_ready_unconditional` succeeds during self-removal and `forget_with_removed` fails transiently,
///    poll retry MUST still preserve `Event::Removed { by: Some(alice) }` (Neon R6 L1).
/// 3. `deliver_retry_needed` stays `false` when no delivery error occurred (Opus R6 L1).
#[tokio::test(flavor = "multi_thread")]
async fn r6_astra_h3_restart_with_pending_self_removal_and_second_group() {
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;

    let gid1 = alice.create(net.settings()).unwrap();
    let gid2 = alice.create(net.settings()).unwrap();
    carol.join(&alice.invite(&gid1.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid2.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for g in [&gid1, &gid2] {
        alice.caught_up(&g.0).await.unwrap();
        carol.caught_up(&g.0).await.unwrap();
    }
    assert!(
        !carol.inner.read_state().group(&gid2.0).unwrap().deliver_retry_needed,
        "Opus R6 L1: healthy group must start with deliver_retry_needed = false"
    );

    let alice_key = alice.key();
    let carol_key = carol.key();
    carol.shutdown().await.unwrap();

    // Alice sends final message in `gid1` and removes Carol from `gid1` (while `gid2` stays healthy).
    let msg_final = alice
        .send(&gid1.0, &serde_json::json!({ "type": "message", "content": "final-before-restart" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while !alice.only_here(&gid1.0).unwrap().is_empty() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(alice.remove(&gid1.0, std::slice::from_ref(&carol_key)).await.unwrap());

    // Inject transient delivery failure so `gid1` applies self-removal (`!mls.active()`) and stays unforgotten.
    let conn = rusqlite::Connection::open(&carol_db).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_delivered_write BEFORE INSERT ON lmk
         WHEN substr(NEW.key, 1, 15) = CAST('node/delivered/' AS BLOB)
         BEGIN
             SELECT RAISE(ABORT, 'injected transient self-removal delivery failure');
         END;",
    )
    .unwrap();

    let (carol, _events1) = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    timeout(Duration::from_secs(10), async {
        loop {
            if carol
                .inner
                .read_state()
                .groups
                .get(&gid1.0)
                .is_some_and(|g| !g.mls.active() && g.deliver_retry_needed)
            {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Carol must persist inactive gid1 after transient delivery failure");

    // STOP Carol while `gid1` is `!mls.active()` and clear the SQLite trigger!
    carol.shutdown().await.unwrap();
    conn.execute_batch("DROP TRIGGER fail_delivered_write;").unwrap();

    // Inject a one-phase `node/notify/` failure first to also test Neon R6 L1 (delivery succeeds, forget fails,
    // then next poll succeeds and STILL preserves `Event::Removed { by: Some(alice) }`)!
    conn.execute_batch(
        "CREATE TRIGGER fail_notify_write BEFORE INSERT ON lmk
         WHEN substr(NEW.key, 1, 12) = CAST('node/notify/' AS BLOB)
         BEGIN
             SELECT RAISE(ABORT, 'injected transient forget notify failure');
         END;",
    )
    .unwrap();

    // RESTART Carol -> MUST SUCCEED without `UseAfterEviction`!
    let (carol, mut carol_events) = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3))
        .await
        .expect("Astra R6 H3: Node::start() must succeed when an inactive self-removed group is pending recovery");

    // Wait until `gid1` delivered `msg_final` cleanly (even while `forget` is still blocked by `fail_notify_write`).
    let mut saw_final_msg = false;
    timeout(Duration::from_secs(10), async {
        while let Some(ev) = carol_events.recv().await {
            if let crate::Event::Message(m) = ev
                && m.group == gid1
                && m.id == msg_final
            {
                saw_final_msg = true;
                break;
            }
        }
    })
    .await
    .expect("restarted Carol must deliver gid1's final message");
    assert!(saw_final_msg);
    assert!(
        carol.inner.read_state().groups.contains_key(&gid1.0),
        "gid1 must remain until forget_with_removed succeeds"
    );

    // Clear the notify trigger -> poll retry MUST forget `gid1` and preserve `by: Some(alice)` (Neon R6 L1 / Opus L3)!
    conn.execute_batch("DROP TRIGGER fail_notify_write;").unwrap();
    let mut saw_removed_by_alice = false;
    timeout(Duration::from_secs(10), async {
        while let Some(ev) = carol_events.recv().await {
            if let crate::Event::Removed { group, by, .. } = ev
                && group == gid1
            {
                saw_removed_by_alice = by.as_ref().is_some_and(|m| m.key == alice_key);
                break;
            }
        }
    })
    .await
    .expect("restarted Carol must finish forgetting gid1 once notify trigger drops");
    assert!(
        saw_removed_by_alice,
        "Neon R6 L1 / Opus R6 L3: Event::Removed must preserve committer `by` across restart and forget retry"
    );
    assert!(!carol.inner.read_state().groups.contains_key(&gid1.0));

    // Verify healthy `gid2` works completely normally!
    let msg_g2 = alice
        .send(&gid2.0, &serde_json::json!({ "type": "message", "content": "hello-healthy-gid2" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(10), async {
        while !carol.messages(&gid2.0).unwrap().iter().any(|m| m.id == msg_g2) {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Astra R6 H3: healthy second group gid2 must load and deliver normally after restart");
    assert!(
        !carol.inner.read_state().group(&gid2.0).unwrap().deliver_retry_needed,
        "Opus R6 L1: deliver_retry_needed must remain false after healthy delivery"
    );

    alice.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 6 Astra H2: Fill most of Alice's shared 32 MiB unopened allowance with VALID out-of-window rows from `e - 1`
/// behind a missing gap at the start of `e - 1`, put a VALID out-of-window row from `e` exceeding the remaining
/// allowance on the carrier, then remove Carol. Without any manual buffer cleanup and well before the 30 s deadline,
/// Carol's self-removal `EvictPull` MUST automatically quiesce already-pulled `e - 1` (opening & freeing its rows),
/// re-pull `e`'s overflow row, and deliver ALL recovered messages from BOTH `e - 1` and `e` before `Event::Removed`!
#[tokio::test(flavor = "multi_thread")]
async fn r6_astra_h2_self_removal_auto_quiesces_prior_epoch_buffer_for_current_overflow() {
    use std::time::Duration;

    use crate::held::Bucket;
    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    let ep_prev = alice.epoch(&gid.0).unwrap();
    let carol_key = carol.key();
    let alice_key = alice.key();
    let alice_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();

    // Shut Carol down while Alice produces a missing gap `1..=500` followed by 4 VALID 7 MiB out-of-window rows
    // (`epoch_seq = 501..=504`, ~28 MiB total!) in `ep_prev`.
    carol.shutdown().await.unwrap();

    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        for i in batch_start..=batch_end {
            alice
                .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("p-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !alice.only_here(&gid.0).unwrap().is_empty() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    net.carrier.wipe();

    let mut prev_big_ids = Vec::new();
    let big_7m = "P".repeat(7 * 1024 * 1024);
    for _ in 0..4 {
        alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        let id = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": big_7m }), None)
            .await
            .unwrap();
        prev_big_ids.push(id);
        timeout(Duration::from_secs(60), async {
            while !alice.only_here(&gid.0).unwrap().is_empty() {
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();
    }

    // Start Carol briefly so Carol pulls and durably buffers all 4 valid 7 MiB out-of-window rows of `ep_prev`
    // (~28 MiB occupying Alice's shared 32 MiB unopened allowance behind missing `epoch_seq = 1..=500`)!
    let (carol, _events0) = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    timeout(Duration::from_secs(60), async {
        loop {
            let buffered = {
                let st = carol.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                let count = g
                    .unopened_meta
                    .iter()
                    .filter(|((k, j, _), (ep, _, _))| *k == alice_key && *j == alice_joined && *ep == ep_prev)
                    .count();
                count == 4
            };
            if buffered {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Carol must buffer all 4 valid 7 MiB out-of-window rows of ep_prev");

    // Advance one ordinary commit `ep_prev -> ep_cur` (retaining `{ep_prev, ep_cur}`) and catch Carol up to `ep_cur`!
    // Notice `ep_prev` is NOT evicted yet, so its 4 valid 7 MiB rows stay buffered in Carol's `SavedUnopened`.
    let d1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[94; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap());
    carol.caught_up(&gid.0).await.unwrap();
    let ep_cur = carol.epoch(&gid.0).unwrap();
    assert_eq!(ep_cur, ep_prev + 1);
    assert_eq!(
        carol
            .inner
            .read_state()
            .group(&gid.0)
            .unwrap()
            .unopened_meta
            .iter()
            .filter(|((k, j, _), (ep, _, _))| *k == alice_key && *j == alice_joined && *ep == ep_prev)
            .count(),
        4,
        "all 4 valid 7 MiB ep_prev rows must still occupy Alice's shared buffer in ep_cur"
    );
    carol.shutdown().await.unwrap();

    // Now in `ep_cur`, Alice sends `epoch_seq = 1..=500`, wipes the carrier so `1..=500` are absent, uploads
    // ONE valid ~6 MiB out-of-window row (`epoch_seq = 501`, exceeding `32 - 28 = 4 MiB` remaining allowance!),
    // and removes Carol!
    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        for i in batch_start..=batch_end {
            alice
                .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("c-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !alice.only_here(&gid.0).unwrap().is_empty() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    net.carrier.wipe();

    let big_6m = "C".repeat(6 * 1024 * 1024);
    alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
    let id_cur_501 = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": big_6m }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(60), async {
        while !alice.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(alice.remove(&gid.0, std::slice::from_ref(&carol_key)).await.unwrap());

    // Restart Carol: with ZERO manual buffer cleanup and well under the 30 s `EVICT_WAIT_FAST_MS` deadline,
    // Carol MUST auto-quiesce `ep_prev`, re-pull `ep_cur`'s 6 MiB overflow row, deliver ALL 5 valid messages
    // (4 from `ep_prev` + 1 from `ep_cur`), and THEN emit `Event::Removed`!
    let (carol, mut carol_events) =
        Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    let mut delivered_ids = Vec::new();
    let mut saw_removed = false;
    timeout(Duration::from_secs(60), async {
        while let Some(ev) = carol_events.recv().await {
            match ev {
                crate::Event::Message(msg) if msg.group == gid => delivered_ids.push(msg.id),
                crate::Event::Removed { group, .. } if group == gid => {
                    saw_removed = true;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("Astra R6 H2: Carol must auto-quiesce ep_prev and recover ep_cur overflow well before 30 s deadline");

    assert!(saw_removed);
    for id in &prev_big_ids {
        assert!(
            delivered_ids.contains(id),
            "Astra R6 H2: valid out-of-window ep_prev message must be delivered before Event::Removed"
        );
    }
    assert!(
        delivered_ids.contains(&id_cur_501),
        "Astra R6 H2: valid 6 MiB ep_cur overflow message must be recovered and delivered before Event::Removed"
    );

    alice.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 6 Astra M2: When Carol opens Bob's allowed seq 2 while seq 1 is missing (baseline_exact=true, baseline=0),
/// and in a single offline catch-up Alice removes Bob (`final_seq = 2`), applies an ordinary update evicting the
/// epoch containing seq 2, and then removes Carol, the ended-author branch MUST finalize Bob's missing hole (seq 1)
/// into `author.given_up` BEFORE pruning `epoch_bases` (without emitting `Event::Lost` for ended Bob) so Carol
/// delivers Bob's allowed seq 2 (with `missing` reporting seq 1) before `forget()`!
#[tokio::test(flavor = "multi_thread")]
async fn r6_astra_m2_previously_ended_author_allowed_message_survives_terminal_catchup() {
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    // Join Carol BEFORE Bob so Bob's membership starts at `bob_joined >= carol.rec.since` (`baseline_exact = true, baseline = 0`).
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for n in [&alice, &bob, &carol] {
        n.caught_up(&gid.0).await.unwrap();
    }
    let bob_key = bob.key();
    let carol_key = carol.key();
    let bob_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();
    let ep_e = carol.epoch(&gid.0).unwrap();
    let tag_e = carol.inner.read_state().group(&gid.0).unwrap().epochs[&ep_e].keys.tag;

    // Pause Carol while Bob sends seq 1 (delivered to Alice, then evicted from carrier so Carol misses seq 1!) and
    // then Bob sends seq 2 (delivered to Alice AND kept on carrier so Carol opens seq 2 while seq 1 is missing!).
    carol.shutdown().await.unwrap();

    let id_bob_1 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "bob-seq-1-dropped" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id_bob_1)
            || !bob.only_here(&gid.0).unwrap().is_empty()
        {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    // Evict seq 1 from the carrier tag so Carol misses Bob's seq 1 while keeping store_epoch stable!
    net.carrier.evict_tag(&tag_e);

    let id_bob_2 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "bob-seq-2-allowed-must-deliver" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id_bob_2)
            || !bob.only_here(&gid.0).unwrap().is_empty()
        {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // Start Carol briefly so Carol opens Bob's seq 2 (held behind missing seq 1, with `baseline_exact=true, baseline=0`)!
    let (carol, _events0) = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            let held_2 = {
                let st = carol.inner.read_state();
                st.group(&gid.0)
                    .unwrap()
                    .author(&bob_key.0, bob_joined)
                    .is_some_and(|a| a.baseline_exact && a.baseline == 0 && a.held.contains(2) && !a.delivered.contains(2))
            };
            if held_2 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Carol must open and hold Bob's seq 2 behind missing seq 1");
    carol.shutdown().await.unwrap();

    // While Carol is offline, Alice performs the exact 3-commit sequence:
    // 1. Remove Bob (`final_seq = 2`, marking Bob `author.ended = true`);
    // 2. Ordinary update evicting the epoch containing Bob's seq 2;
    // 3. Remove Carol (terminal self-removal -> `deliver_ready_unconditional` + `forget`)!
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    let d1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[95; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap());
    assert!(alice.remove(&gid.0, std::slice::from_ref(&carol_key)).await.unwrap());

    // Restart Carol for terminal catch-up -> Carol MUST deliver Bob's allowed seq 2 (reporting seq 1 missing)
    // BEFORE `Event::Removed`, and MUST NOT emit `Event::Lost` for ended Bob!
    let (carol, mut carol_events) =
        Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    let mut delivered_bob_2 = None;
    let mut bob_lost_events = Vec::new();
    let mut saw_removed = false;
    timeout(Duration::from_secs(15), async {
        while let Some(ev) = carol_events.recv().await {
            match ev {
                crate::Event::Message(msg) if msg.group == gid && msg.id == id_bob_2 => {
                    assert!(!saw_removed, "Bob's allowed seq 2 must deliver before Event::Removed");
                    delivered_bob_2 = Some(msg);
                }
                crate::Event::Lost(lost) if lost.group == gid => {
                    if lost.messages.iter().any(|m| m.from.key == bob_key) {
                        bob_lost_events.push(lost);
                    }
                }
                crate::Event::Removed { group, .. } if group == gid => {
                    saw_removed = true;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("Carol must complete terminal catch-up and emit Event::Removed");

    assert!(saw_removed);
    let msg2 = delivered_bob_2.expect("Astra R6 M2: previously ended Bob's allowed seq 2 MUST be delivered before forget()");
    assert!(
        msg2.missing.iter().any(|s| s.key == bob_key && s.seqs.contains(1)),
        "Bob's seq 2 must report missing seq 1 in Message.missing (got {:?})",
        msg2.missing
    );
    assert!(
        bob_lost_events.is_empty(),
        "ended Bob must NOT emit Event::Lost on eviction (got {bob_lost_events:?})"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Neon R7 M1 / Astra R7 H2 (Direction A): on **peer removal** (`has_removals == true, self_removed == false`),
/// when removed peer Bob has valid out-of-window rows in `e - 1` (~28 MiB) occupying Bob's shared 32 MiB unopened
/// buffer and an allowed (`<= final_seq`) 6 MiB out-of-window row in `e`, surviving receiver Carol MUST
/// cross-epoch-quiesce Bob's already-pulled `e - 1` rows, recover Bob's 6 MiB `e` row well before the 30 s
/// deadline, deliver ALL 5 messages, and leave surviving peer Alice's live `e` unopened row completely untouched.
#[tokio::test]
async fn r7_neon_m1_astra_h2_peer_removal_quiesces_prior_epoch_for_current_overflow() {
    use crate::held::Bucket;
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    let ep_prev = alice.epoch(&gid.0).unwrap();
    let alice_key = alice.key();
    let bob_key = bob.key();
    let alice_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();
    let bob_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();
    let tag_prev = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep_prev].keys.tag;

    // 1. Shut Carol down while Bob sends `1..=500` in `ep_prev`, Alice delivers them, we evict `tag_prev`, and
    //    Bob sends four 7 MiB valid out-of-window rows (`501..=504`, ~28 MiB) in `ep_prev`.
    carol.shutdown().await.unwrap();

    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        for i in batch_start..=batch_end {
            bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("bp-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty()
                || alice
                    .inner
                    .read_state()
                    .group(&gid.0)
                    .unwrap()
                    .author(&bob_key.0, bob_joined)
                    .is_none_or(|a| !a.delivered.contains(batch_end))
            {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Alice must deliver Bob's ep_prev batch");
    }
    net.carrier.evict_tag(&tag_prev);

    let mut prev_big_ids = Vec::new();
    let big_7m = "B".repeat(7 * 1024 * 1024);
    for _ in 0..4 {
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        let id = bob
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": big_7m }), None)
            .await
            .unwrap();
        prev_big_ids.push(id);
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty() {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();
    }
    timeout(Duration::from_secs(60), async {
        while alice
            .inner
            .read_state()
            .group(&gid.0)
            .unwrap()
            .author(&bob_key.0, bob_joined)
            .is_none_or(|a| !a.delivered.contains(504))
        {
            alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must deliver Bob's four 7 MiB ep_prev rows");

    // Start Carol briefly so Carol buffers Bob's 4 valid 7 MiB out-of-window rows of `ep_prev` (~28 MiB).
    let (carol, _events0) = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    timeout(Duration::from_secs(60), async {
        loop {
            let count = carol
                .inner
                .read_state()
                .group(&gid.0)
                .unwrap()
                .unopened_meta
                .iter()
                .filter(|((k, j, _), (ep, _, _))| *k == bob_key && *j == bob_joined && *ep == ep_prev)
                .count();
            if count == 4 {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Carol must buffer all 4 valid 7 MiB ep_prev rows of Bob");

    // 2. Advance one ordinary commit `ep_prev -> ep_cur` (retaining `{ep_prev, ep_cur}`), catch Bob & Carol up.
    let d1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[95; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap());
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();
    let ep_cur = carol.epoch(&gid.0).unwrap();
    assert_eq!(ep_cur, ep_prev + 1);
    let tag_cur = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep_cur].keys.tag;

    // 3. Shut Carol down while surviving Alice creates ONE buffered out-of-window row in `ep_cur` so we verify
    //    that cross-epoch peer-removal quiescence NEVER touches surviving peers' live `ep_cur` rows!
    carol.shutdown().await.unwrap();
    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        for i in batch_start..=batch_end {
            alice
                .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("ac-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !alice.only_here(&gid.0).unwrap().is_empty() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    net.carrier.evict_tag(&tag_cur);
    alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
    let id_alice_surviving = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "alice-surviving-ep-cur-501" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(60), async {
        while !alice.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let (carol, _events1) = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    timeout(Duration::from_secs(60), async {
        loop {
            let has_alice = carol
                .inner
                .read_state()
                .group(&gid.0)
                .unwrap()
                .unopened_meta
                .iter()
                .any(|((k, j, _), (ep, _, _))| *k == alice_key && *j == alice_joined && *ep == ep_cur);
            if has_alice {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Carol must buffer surviving Alice's out-of-window ep_cur row");
    carol.shutdown().await.unwrap();

    // 4. Now in `ep_cur`, Bob sends `1..=500` (Alice delivers), we evict `tag_cur`, Bob sends ONE allowed 6 MiB
    //    out-of-window row (`epoch_seq = 501`, `seq = 1005`, exceeding Bob's `32 - 28 = 4 MiB` remaining allowance),
    //    Alice delivers it, and Alice removes **Bob** (Carol survives)!
    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        for i in batch_start..=batch_end {
            bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("bc-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty()
                || alice
                    .inner
                    .read_state()
                    .group(&gid.0)
                    .unwrap()
                    .author(&bob_key.0, bob_joined)
                    .is_none_or(|a| !a.delivered.contains(504 + batch_end))
            {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Alice must deliver Bob's ep_cur batch");
    }
    net.carrier.evict_tag(&tag_cur);

    let big_6m = "C".repeat(6 * 1024 * 1024);
    bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
    let id_bob_cur_501 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": big_6m }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(60), async {
        while !bob.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    timeout(Duration::from_secs(60), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id_bob_cur_501) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must deliver Bob's allowed 6 MiB ep_cur row before removing Bob");

    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    let ep_after = alice.epoch(&gid.0).unwrap();
    assert_eq!(ep_after, ep_cur + 1);

    // 5. Restart Carol: well before the 30 s `EVICT_WAIT_FAST_MS` deadline, Carol MUST quiesce Bob's `ep_prev`
    //    buffer, re-pull Bob's allowed 6 MiB `ep_cur` row, advance to `ep_after`, deliver ALL 5 of Bob's messages,
    //    and leave surviving Alice's `ep_cur` unopened row untouched!
    let (carol, _events2) = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    timeout(Duration::from_secs(60), async {
        while carol.epoch(&gid.0).unwrap() < ep_after {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Neon R7 M1 / Astra R7 H2 (Dir A): Carol must auto-quiesce Bob's ep_prev buffer and commit well before 30 s");

    let carol_msgs = carol.messages(&gid.0).unwrap();
    for id in &prev_big_ids {
        assert!(
            carol_msgs.iter().any(|m| m.id == *id),
            "Neon R7 M1 / Astra R7 H2 (Dir A): Bob's ep_prev 7 MiB message must be delivered"
        );
    }
    assert!(
        carol_msgs.iter().any(|m| m.id == id_bob_cur_501),
        "Neon R7 M1 / Astra R7 H2 (Dir A): Bob's allowed 6 MiB ep_cur overflow message must be recovered and delivered"
    );
    assert!(
        !carol_msgs.iter().any(|m| m.id == id_alice_surviving),
        "surviving Alice's out-of-window ep_cur message must NOT be prematurely delivered during Bob's removal"
    );
    assert!(
        carol
            .inner
            .read_state()
            .group(&gid.0)
            .unwrap()
            .unopened_meta
            .iter()
            .any(|((k, j, _), (ep, _, _))| *k == alice_key && *j == alice_joined && *ep == ep_cur),
        "surviving Alice's live ep_cur unopened row must remain untouched during Bob's peer removal"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Neon R7 M1 / Astra R7 H2 (Direction B): symmetrical peer-removal case where removed peer Bob's shared 32 MiB
/// unopened buffer is occupied by four 7 MiB rows in `e` (~28 MiB) while Bob's allowed 6 MiB out-of-window row
/// sits on the healthy carrier in `e - 1`. Carol pulls `e` cleanly on Pass 1, then on Pass 2 quiesces Bob's
/// already-drained `e` rows (leaving surviving Alice's `e` row untouched), recovers Bob's 6 MiB `e - 1` row well
/// before the 30 s deadline, and delivers ALL 5 messages!
#[tokio::test]
async fn r7_neon_m1_astra_h2_peer_removal_quiesces_current_epoch_for_prior_overflow() {
    use crate::carrier::{outbox_meta_key, outbox_wire_key};
    use crate::held::Bucket;
    use crate::sending::OutboxMeta;
    use lmk_carrier::EnvelopeCarrier;
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    let ep_prev = alice.epoch(&gid.0).unwrap();
    let alice_key = alice.key();
    let bob_key = bob.key();
    let alice_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();
    let bob_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();
    let tag_prev = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep_prev].keys.tag;

    // 1. Shut Carol down while Bob creates missing gap `1..=500` in `ep_prev` and ONE valid 6 MiB out-of-window
    //    row (`epoch_seq = 501`, `seq = 501`). Capture its signed wire bytes before letting it upload so we can
    //    re-place it onto `tag_prev` after Carol buffers Bob's `ep_cur` rows!
    carol.shutdown().await.unwrap();

    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        for i in batch_start..=batch_end {
            bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("dp-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty()
                || alice
                    .inner
                    .read_state()
                    .group(&gid.0)
                    .unwrap()
                    .author(&bob_key.0, bob_joined)
                    .is_none_or(|a| !a.delivered.contains(batch_end))
            {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Alice must deliver Bob's Dir B ep_prev batch");
    }
    net.carrier.evict_tag(&tag_prev);

    let big_6m = "D".repeat(6 * 1024 * 1024);
    net.carrier.set_offline(true);
    bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
    let id_bob_prev_501 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": big_6m }), None)
        .await
        .unwrap();
    let (prev_meta, prev_wire): (OutboxMeta, Vec<u8>) = {
        let st = bob.inner.read_state();
        let meta: OutboxMeta = crate::get(&st.provider, &outbox_meta_key(&gid.0, ep_prev, 501))
            .unwrap()
            .expect("Bob's ep_prev 501 outbox_meta must exist while carrier is offline");
        let wire = st
            .provider
            .get(&outbox_wire_key(&gid.0, ep_prev, 501))
            .unwrap()
            .expect("Bob's ep_prev 501 outbox_wire must exist");
        (meta, wire)
    };
    net.carrier.set_offline(false);
    bob.inner.poke.notify_one();
    timeout(Duration::from_secs(60), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id_bob_prev_501) {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Alice must deliver Bob's 6 MiB ep_prev row");
    // Temporarily clear `tag_prev` so Carol catches up to `ep_cur` and buffers `ep_cur` rows first.
    net.carrier.evict_tag(&tag_prev);

    // 2. Advance `ep_prev -> ep_cur` and catch Bob up; then in `ep_cur` both Alice (1 small surviving row) and
    //    Bob (4x 7 MiB = ~28 MiB rows) create out-of-window rows behind gaps `1..=500`.
    let d1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[96; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap());
    bob.caught_up(&gid.0).await.unwrap();
    let ep_cur = alice.epoch(&gid.0).unwrap();
    assert_eq!(ep_cur, ep_prev + 1);
    let tag_cur = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep_cur].keys.tag;

    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        bob.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        for i in batch_start..=batch_end {
            alice
                .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("da-{i}") }), None)
                .await
                .unwrap();
            bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("db-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !alice.only_here(&gid.0).unwrap().is_empty()
                || !bob.only_here(&gid.0).unwrap().is_empty()
                || alice
                    .inner
                    .read_state()
                    .group(&gid.0)
                    .unwrap()
                    .author(&bob_key.0, bob_joined)
                    .is_none_or(|a| !a.delivered.contains(501 + batch_end))
            {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                bob.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Alice must deliver Bob's Dir B ep_cur batch");
    }
    net.carrier.evict_tag(&tag_cur);

    alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
    let id_alice_surviving = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "alice-surviving-dir-b-501" }), None)
        .await
        .unwrap();

    let mut cur_big_ids = Vec::new();
    let big_7m = "E".repeat(7 * 1024 * 1024);
    for _ in 0..4 {
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        let id = bob
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": big_7m }), None)
            .await
            .unwrap();
        cur_big_ids.push(id);
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty() {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();
    }
    timeout(Duration::from_secs(60), async {
        while !alice.only_here(&gid.0).unwrap().is_empty()
            || alice
                .inner
                .read_state()
                .group(&gid.0)
                .unwrap()
                .author(&bob_key.0, bob_joined)
                .is_none_or(|a| !a.delivered.contains(1005))
        {
            alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must deliver Bob's four 7 MiB ep_cur rows");

    // 3. Start Carol briefly so Carol catches up to `ep_cur` and buffers Bob's 4x 7 MiB `ep_cur` rows (~28 MiB)
    //    AND surviving Alice's `ep_cur` row!
    let (carol, _events0) = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();
    timeout(Duration::from_secs(60), async {
        loop {
            let (bob_cnt, has_alice) = {
                let st = carol.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                let bob_cnt = g
                    .unopened_meta
                    .iter()
                    .filter(|((k, j, _), (ep, _, _))| *k == bob_key && *j == bob_joined && *ep == ep_cur)
                    .count();
                let has_alice = g
                    .unopened_meta
                    .iter()
                    .any(|((k, j, _), (ep, _, _))| *k == alice_key && *j == alice_joined && *ep == ep_cur);
                (bob_cnt, has_alice)
            };
            if bob_cnt == 4 && has_alice {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Carol must buffer Bob's four 7 MiB ep_cur rows and Alice's surviving ep_cur row");
    carol.shutdown().await.unwrap();

    // 4. Re-upload Bob's genuine signed 6 MiB `ep_prev` row onto `tag_prev` and have Alice remove **Bob**!
    net.carrier
        .put_signed(&prev_meta.tag, &prev_meta.write_pk, &prev_meta.put_sig, prev_wire)
        .await
        .unwrap();
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    let ep_after = alice.epoch(&gid.0).unwrap();
    assert_eq!(ep_after, ep_cur + 1);

    // 5. Restart Carol: Pass 1 pulls `ep_cur` cleanly while `ep_prev` hits `CapFull`; Pass 2 (~1 s later)
    //    quiesces Bob's already-drained `ep_cur` rows (leaving surviving Alice's `ep_cur` row untouched), recovers
    //    Bob's 6 MiB `ep_prev` row, commits `ep_after`, and delivers ALL 5 of Bob's messages well before 30 s!
    let (carol, _events1) = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    timeout(Duration::from_secs(60), async {
        while carol.epoch(&gid.0).unwrap() < ep_after
            || !carol.inner.read_state().group(&gid.0).unwrap().at_log_head
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Neon R7 M1 / Astra R7 H2 (Dir B): Carol must auto-quiesce Bob's ep_cur buffer and commit well before 30 s");

    let carol_msgs = carol.messages(&gid.0).unwrap();
    assert!(
        carol_msgs.iter().any(|m| m.id == id_bob_prev_501),
        "Neon R7 M1 / Astra R7 H2 (Dir B): Bob's 6 MiB ep_prev overflow message must be recovered and delivered"
    );
    for id in &cur_big_ids {
        assert!(
            carol_msgs.iter().any(|m| m.id == *id),
            "Neon R7 M1 / Astra R7 H2 (Dir B): Bob's ep_cur 7 MiB message must be delivered"
        );
    }
    assert!(
        !carol_msgs.iter().any(|m| m.id == id_alice_surviving),
        "surviving Alice's out-of-window ep_cur message must NOT be prematurely delivered during Bob's removal"
    );
    assert!(
        carol
            .inner
            .read_state()
            .group(&gid.0)
            .unwrap()
            .unopened_meta
            .iter()
            .any(|((k, j, _), (ep, _, _))| *k == alice_key && *j == alice_joined && *ep == ep_cur),
        "surviving Alice's live ep_cur unopened row must remain untouched during Bob's peer removal"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 7 Astra H1: Even when Carol's per-group `EpochMoved` Ed25519 verification rate limiter is at capacity,
/// a carrier page containing a genuine `EpochMoved` hint + Bob's excluded seq 12 (`final_seq = 11`) MUST fence
/// delivery BEFORE ingesting items on that page (`at_log_head = false`, `log.verified = None`, short heads retry
/// bound), block any older pre-hint `/heads` answer from re-enabling `at_log_head`, and automatically trigger
/// catch-up once Plane 1 is reachable — NEVER delivering excluded seq 12!
#[tokio::test(flavor = "multi_thread")]
async fn r7_astra_h1_rate_limited_epoch_moved_hint_fences_same_page_delivery_and_wakes_catchup() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, PullPage, WatchResult};
    use tokio::time::{Instant, sleep, timeout};

    struct GatedCarrier {
        inner: Arc<dyn EnvelopeCarrier>,
        blocked: Arc<AtomicBool>,
        unblocked: Arc<tokio::sync::Notify>,
    }
    impl GatedCarrier {
        async fn wait_unblocked(blocked: Arc<AtomicBool>, unblocked: Arc<tokio::sync::Notify>) {
            while blocked.load(Ordering::SeqCst) {
                unblocked.notified().await;
            }
        }
    }
    impl EnvelopeCarrier for GatedCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let inner = self.inner.clone();
            let blocked = self.blocked.clone();
            let unblocked = self.unblocked.clone();
            Box::pin(async move {
                Self::wait_unblocked(blocked, unblocked).await;
                inner.put_signed(tag, write_pk, put_sig, wire).await
            })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let inner = self.inner.clone();
            let blocked = self.blocked.clone();
            let unblocked = self.unblocked.clone();
            Box::pin(async move {
                Self::wait_unblocked(blocked, unblocked).await;
                inner.pull(tag, cursor, limit).await
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let inner = self.inner.clone();
            let blocked = self.blocked.clone();
            let unblocked = self.unblocked.clone();
            Box::pin(async move {
                Self::wait_unblocked(blocked, unblocked).await;
                inner.watch(tags, timeout).await
            })
        }
    }

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;

    let block_bob_p1 = Arc::new(AtomicBool::new(false));
    let block_bob_carrier = Arc::new(AtomicBool::new(false));
    let unblocked_bob_carrier = Arc::new(tokio::sync::Notify::new());
    let mut bob_cfg = net.config(2);
    {
        let base_post = net.post();
        let block_cl = block_bob_p1.clone();
        bob_cfg.post = Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let blocked = block_cl.load(Ordering::SeqCst);
            Box::pin(async move {
                if blocked {
                    anyhow::bail!("simulated Plane 1 block for Bob");
                }
                base(domain, route, body).await
            })
        });
        let base_carriers = bob_cfg.carriers.clone();
        let bblock = block_bob_carrier.clone();
        let bunblock = unblocked_bob_carrier.clone();
        bob_cfg.carriers = Arc::new(move |u: &str| {
            let inner = (base_carriers)(u)?;
            Ok(Arc::new(GatedCarrier { inner, blocked: bblock.clone(), unblocked: bunblock.clone() }))
        });
    }
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap().0;

    let carol_tmp = tempfile::tempdir().unwrap();
    let carol_db = carol_tmp.path().join("carol.db");
    let block_carol_p1 = Arc::new(AtomicBool::new(false));
    let block_carol_carrier = Arc::new(AtomicBool::new(false));
    let unblocked_carol_carrier = Arc::new(tokio::sync::Notify::new());
    let make_carol_cfg = || {
        let mut carol_cfg = net.config(3);
        let base_post = net.post();
        let block_cl = block_carol_p1.clone();
        carol_cfg.post = Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let blocked = block_cl.load(Ordering::SeqCst);
            Box::pin(async move {
                if blocked {
                    anyhow::bail!("simulated Plane 1 block for Carol");
                }
                base(domain, route, body).await
            })
        });
        let base_carriers = carol_cfg.carriers.clone();
        let cblock = block_carol_carrier.clone();
        let cunblock = unblocked_carol_carrier.clone();
        carol_cfg.carriers = Arc::new(move |u: &str| {
            let inner = (base_carriers)(u)?;
            Ok(Arc::new(GatedCarrier { inner, blocked: cblock.clone(), unblocked: cunblock.clone() }))
        });
        carol_cfg
    };
    let (carol, mut carol_events) =
        Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap();

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for n in [&alice, &bob, &carol] {
        n.caught_up(&gid.0).await.unwrap();
    }
    assert!(carol.inner.read_state().group(&gid.0).unwrap().at_log_head);

    let bob_key = bob.key();
    for i in 1..=10u64 {
        bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("rl-{i}") }), None)
            .await
            .unwrap();
    }
    timeout(Duration::from_secs(10), async {
        while alice.messages(&gid.0).unwrap().len() < 10 || carol.messages(&gid.0).unwrap().len() < 10 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    while carol_events.try_recv().is_ok() {}

    // Capture a pre-hint `/heads` answer at length 0 before suspending Carol.
    let e_start = carol.epoch(&gid.0).unwrap();
    let (log_e_id, log_e_service, log_e_cap) = {
        let st = carol.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        let log_id = g.rec.log.0.clone();
        let cap = st.capability(&log_id).unwrap();
        (log_id, g.mls.settings().membership, cap)
    };
    let asked_before_hint = Instant::now();
    let stale_head_answer = carol
        .inner
        .clients
        .client(&log_e_service)
        .unwrap()
        .heads(&[log_e_cap])
        .await
        .unwrap()
        .pop()
        .unwrap();

    // Suspend Carol on BOTH Plane 1 and carrier, and fill Carol's per-group hint verification limiter to capacity!
    block_carol_p1.store(true, Ordering::SeqCst);
    block_carol_carrier.store(true, Ordering::SeqCst);
    sleep(Duration::from_millis(5)).await;
    carol.inner.carrier.epoch_moved_verify_times.lock().unwrap().fill_for_test(gid.0.clone(), carol.inner.carrier.mono_ms());

    // Bob sends allowed seq 11 -> Alice delivers it -> Bob partitioned -> Alice removes Bob (`final_seq = 11`) ->
    // Alice posts genuine `EpochMoved` hint onto `tag_e` -> Bob uploads excluded seq 12 onto the SAME `tag_e` page!
    let id11 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "rl-bob-11-allowed" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(10), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id11)
            || !bob.only_here(&gid.0).unwrap().is_empty()
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    block_bob_p1.store(true, Ordering::SeqCst);
    block_bob_carrier.store(true, Ordering::SeqCst);
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    timeout(Duration::from_secs(5), async {
        while alice.inner.read_state().group(&gid.0).unwrap().rec.pending_epoch_moved.is_some() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must upload EpochMoved onto tag_e");

    let id12 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "rl-bob-12-excluded" }), None)
        .await
        .unwrap();
    block_bob_carrier.store(false, Ordering::SeqCst);
    unblocked_bob_carrier.notify_waiters();
    timeout(Duration::from_secs(5), async {
        while !bob.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Push Carol's `next_heads_check_at` far out, then release Carol's CARRIER FIRST while Plane 1 stays blocked!
    {
        let mut st = carol.inner.lock();
        let mono_now = st.mono_ms();
        st.group_mut(&gid.0).unwrap().next_heads_check_at = mono_now + 900_000;
        st.quiet = true;
    }
    block_carol_carrier.store(false, Ordering::SeqCst);
    unblocked_carol_carrier.notify_waiters();

    timeout(Duration::from_secs(5), async {
        loop {
            let pulled = {
                let st = carol.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                let bob_held_12 = g
                    .rec
                    .authors
                    .iter()
                    .find(|a| a.key == bob_key)
                    .is_some_and(|a| a.held.contains(12));
                bob_held_12 && !g.at_log_head
            };
            if pulled {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Astra R7 H1: Carol must pull the page and fence at_log_head = false even when hint limiter is full");

    // 1. Seq 12 MUST NOT be delivered while Plane 1 is blocked, and heads retry timer must be on the short ladder!
    {
        let st = carol.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(!g.at_log_head, "Astra R7 H1: rate-limited hint must clear at_log_head BEFORE opening page messages");
        assert!(
            g.next_heads_check_at <= st.mono_ms() + 75_000,
            "Astra R7 H1: rate-limited hint must reset next_heads_check_at onto short retry ladder (got {})",
            g.next_heads_check_at
        );
        assert!(
            st.logs.get(&log_e_id).is_some_and(|l| l.verified.is_none()),
            "Astra R7 H1: rate-limited hint must clear log.verified"
        );
    }
    let mut emitted_before_p1 = Vec::new();
    while let Ok(ev) = carol_events.try_recv() {
        if let crate::Event::Message(m) = ev {
            emitted_before_p1.push(m.id);
        }
    }
    assert!(
        !emitted_before_p1.contains(&id12) && !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id12),
        "Astra R7 H1: excluded seq 12 in same page as rate-limited EpochMoved hint MUST NEVER be delivered"
    );

    // 2. Older pre-hint `/heads` answer arriving AFTER the rate-limited hint MUST return `HeadVerdict::CatchUp`
    //    (Neon R8 L3) and MUST NOT flip `at_log_head` back to true!
    {
        let mut st = carol.inner.lock();
        let verdict = carol
            .inner
            .evaluate_head_answer(&mut st, &log_e_id, asked_before_hint, stale_head_answer, true)
            .unwrap();
        assert_eq!(
            verdict,
            crate::logs::HeadVerdict::CatchUp,
            "Neon R8 L3: pre-fence /heads answer rejected by catchup_fence_at MUST return HeadVerdict::CatchUp"
        );
        assert!(
            !st.group(&gid.0).unwrap().at_log_head,
            "Astra R7 H1: pre-hint /heads response MUST NOT bypass catchup_fence_at to re-enable at_log_head"
        );
    }

    // 2b. Astra R8 H1: While Plane 1 is STILL unavailable after Carol consumed the rate-limited removal hint,
    //     Carol calling `send()` MUST fail closed (NOT seal a new message with old-epoch keys that Bob can read)!
    let carol_own_before = carol.inner.read_state().group(&gid.0).unwrap().rec.own_last.clone();
    let send_res = carol
        .send(
            &gid.0,
            &serde_json::json!({ "type": "message", "content": "secret-blocked-while-fenced-h1" }),
            None,
        )
        .await;
    assert!(
        send_res.is_err(),
        "Astra R8 H1: send() MUST fail closed while catchup_fence_at is active and Plane 1 is down"
    );
    assert_eq!(
        carol.inner.read_state().group(&gid.0).unwrap().rec.own_last,
        carol_own_before,
        "Astra R8 H1: fenced send() MUST NOT seal or persist any new message in the old epoch"
    );
    assert!(
        carol.only_here(&gid.0).unwrap().is_empty(),
        "Astra R8 H1: fenced send() MUST NOT enqueue any outbox row in the old epoch"
    );

    // 2c. Neon R10 H1 / Astra R10 H1: Restart file-backed Carol while Plane 1 stays down — `rec.catchup_fenced`
    //     MUST survive reload and keep `send()` failing closed instead of sealing under old-epoch keys!
    assert!(
        carol.inner.read_state().group(&gid.0).unwrap().rec.catchup_fenced,
        "catchup_fenced must be persisted on Rec when rate-limited EpochMoved hint is consumed"
    );
    carol.shutdown().await.unwrap();
    drop(carol_events);
    let (carol, mut carol_events) =
        Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap();
    {
        let st = carol.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(g.rec.catchup_fenced, "R10 H1: rec.catchup_fenced must survive restart");
        assert!(g.catchup_fence_at.is_some(), "R10 H1: G::new must re-arm catchup_fence_at on reload");
    }
    let send_after_restart = carol
        .send(
            &gid.0,
            &serde_json::json!({ "type": "message", "content": "secret-blocked-after-restart-r10-h1" }),
            None,
        )
        .await;
    assert!(
        send_after_restart.is_err(),
        "R10 H1: send() MUST still fail closed after restart while Plane 1 remains unavailable"
    );
    assert_eq!(
        carol.inner.read_state().group(&gid.0).unwrap().rec.own_last,
        carol_own_before,
        "R10 H1: post-restart fenced send() MUST NOT seal any old-epoch message"
    );
    assert!(
        carol.only_here(&gid.0).unwrap().is_empty(),
        "R10 H1: post-restart fenced send() MUST NOT enqueue any old-epoch outbox row"
    );

    // 3. Unblock Carol's Plane 1 (WITHOUT manually calling `read_group`!): automatic catch-up MUST advance Carol to
    //    `e_start + 1`, purge excluded seq 12, and deliver allowed seq 11!
    block_carol_p1.store(false, Ordering::SeqCst);
    timeout(Duration::from_secs(15), async {
        while carol.epoch(&gid.0).unwrap() <= e_start
            || !carol.inner.read_state().group(&gid.0).unwrap().at_log_head
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Astra R7 H1: automatic catch-up must advance Carol to e_start + 1 once Plane 1 unblocks");
    assert!(
        !carol.inner.read_state().group(&gid.0).unwrap().rec.catchup_fenced,
        "R10 H1: post-fence head verification must clear persisted rec.catchup_fenced"
    );

    let mut emitted_after_p1 = Vec::new();
    while let Ok(ev) = carol_events.try_recv() {
        if let crate::Event::Message(m) = ev {
            emitted_after_p1.push(m.id);
        }
    }
    let stored_ids: Vec<Bytes> = carol.messages(&gid.0).unwrap().into_iter().map(|m| m.id).collect();
    assert!(
        !emitted_after_p1.contains(&id12) && !stored_ids.contains(&id12),
        "Astra R7 H1: excluded seq 12 must NEVER be delivered after catch-up"
    );
    assert!(stored_ids.contains(&id11), "allowed seq 11 must be delivered once catch-up completes");

    // 4. Astra R8 H1 (post-catchup): Once Carol advanced to `e_start + 1` (removing Bob), Carol's `send()` now
    //    succeeds in `e_start + 1` and delivers to Alice while removed Bob NEVER receives it!
    let post_id = carol
        .send(
            &gid.0,
            &serde_json::json!({ "type": "message", "content": "secret-after-catchup-h1" }),
            None,
        )
        .await
        .expect("send() must succeed once Carol catches up past the removal fence");
    timeout(Duration::from_secs(10), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == post_id) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must receive Carol's post-catchup message in e_start + 1");
    assert!(
        !bob.messages(&gid.0).unwrap_or_default().iter().any(|m| m.id == post_id),
        "removed Bob must never receive Carol's post-catchup message"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// B-L1 regression: A malicious group member flooding >30 forged `EpochMoved` hints (invalid membership-service
/// signatures) onto `tag_e` while Carol's Plane 1 is down MUST NOT consume `epoch_moved_verify_times`, MUST NOT fence
/// `at_log_head` or clear `log.verified`, and MUST NOT persist `rec.catchup_fenced = true`. A subsequent genuine
/// `EpochMoved` hint MUST still verify and fence cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn b_l1_forged_epoch_moved_hints_do_not_spend_budget_or_persist_catchup_fenced() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use lmk_carrier::EnvelopeCarrier;
    use lmk_proto::head::Head;
    use lmk_proto::sf::{self, EpochMoved};
    use tokio::time::{sleep, timeout};

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;

    let block_carol_p1 = Arc::new(AtomicBool::new(false));
    let mut carol_cfg = net.config(3);
    {
        let base_post = net.post();
        let block = block_carol_p1.clone();
        carol_cfg.post = Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let blocked = block.load(Ordering::SeqCst);
            Box::pin(async move {
                if blocked {
                    anyhow::bail!("simulated Plane 1 block for Carol");
                }
                base(domain, route, body).await
            })
        });
    }
    let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), carol_cfg).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for n in [&alice, &bob, &carol] {
        n.caught_up(&gid.0).await.unwrap();
    }
    carol.inner.refresh(&gid.0, crate::logs::Check::Strict).await.unwrap();

    let e_start = carol.epoch(&gid.0).unwrap();
    let (log_e_id, ec, log_e_len) = {
        let st = carol.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        let ec = g.epochs.get(&e_start).unwrap().clone();
        let log_len = st.logs.get(&g.rec.log.0).unwrap().length();
        assert!(st.logs.get(&g.rec.log.0).is_some_and(|l| l.verified.is_some()));
        (g.rec.log.0.clone(), ec, log_len)
    };
    let cursor_key = crate::carrier::keys::cursor_key(&gid.0, e_start, &ec.carrier_url);
    let cursor_before = crate::get::<u64>(&carol.inner.read_state().provider, &cursor_key).unwrap().unwrap_or(0);

    // Block Carol's Plane 1 while leaving her carrier online.
    block_carol_p1.store(true, Ordering::SeqCst);

    // Bob floods 35 distinct forged `EpochMoved` hints onto `tag_e` (exceeding EPOCH_MOVED_VERIFY_PER_MIN = 30).
    let log_ref: [u8; 32] = log_e_id.as_slice().try_into().unwrap();
    for i in 1..=35u64 {
        let forged = EpochMoved {
            epoch: e_start + 1,
            head: Head {
                log_ref,
                length: log_e_len + i,
                hash: [i as u8; 32],
                time: crate::now(),
                sig: Bytes(vec![0xAA; 64]),
            },
        };
        let inner = serde_json::to_vec(&forged).unwrap();
        let wire = sf::seal_v1(
            &ec.keys.tag,
            &ec.keys.outer_aead_key,
            &ec.keys.nonce_key,
            sf::SF_KIND_EPOCH_MOVED,
            &inner,
        )
        .unwrap();
        let (wpk, psig) = sf::put_signature_bytes(&ec.keys.write_sk, &ec.keys.tag, &wire);
        net.carrier.put_signed(&ec.keys.tag, &wpk, &psig, wire).await.unwrap();
    }

    // Wait for Carol's carrier watcher to pull and advance `durable_cursor` past all 35 forged hints.
    timeout(Duration::from_secs(10), async {
        loop {
            let cur = crate::get::<u64>(&carol.inner.read_state().provider, &cursor_key).unwrap().unwrap_or(0);
            if cur >= cursor_before + 35 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Carol must pull all 35 forged EpochMoved items");

    // Verify forged hints did NOT fence Carol, did NOT clear `log.verified`, did NOT persist `catchup_fenced`,
    // and did NOT exhaust `epoch_moved_verify_times`.
    {
        let st = carol.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(g.at_log_head, "B-L1: forged EpochMoved hints must NOT clear at_log_head");
        assert!(!g.rec.catchup_fenced, "B-L1: forged EpochMoved hints must NOT persist catchup_fenced = true");
        assert!(
            st.logs.get(&log_e_id).is_some_and(|l| l.verified.is_some()),
            "B-L1: forged EpochMoved hints must NOT clear log.verified"
        );
    }
    assert!(
        carol.send(&gid.0, &serde_json::json!({ "type": "message", "content": "still-unfenced" }), None).await.is_ok(),
        "B-L1: forged hints must NOT fence send() while Plane 1 is down"
    );

    // Subsequent genuine `EpochMoved` hint from Alice removing Bob MUST NOT be starved by the 35 forged hints!
    let bob_key = bob.key();
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    timeout(Duration::from_secs(10), async {
        loop {
            let fenced = {
                let st = carol.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                !g.at_log_head
                    && g.rec.catchup_fenced
                    && st.logs.get(&log_e_id).is_some_and(|l| l.behind_seen())
            };
            if fenced {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("B-L1: genuine EpochMoved hint must still verify into seen_heads and fence after forged flood");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 8 Astra H2: When `e - 1` and `e` use different carrier URLs (`carrier_old` -> `carrier_new`) and ONLY
/// `carrier_old` becomes unavailable while removed peer Bob has ~28 MiB buffered in `e - 1` and an allowed 6 MiB
/// out-of-window row on healthy `carrier_new` in `e`, Carol's eviction sweep MUST still cross-epoch-quiesce Bob's
/// `e - 1` buffer (recognizing `carrier_old` failed), recover Bob's allowed 6 MiB `e` row from `carrier_new`, and
/// deliver ALL 5 of Bob's messages when removal applies — even while `carrier_old` stays down throughout!
#[tokio::test(flavor = "multi_thread")]
async fn r8_astra_h2_failed_prior_carrier_quiesces_prior_buffer_and_recovers_healthy_current_row() {
    use crate::held::Bucket;
    use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, MemoryCarrier, PullPage, WatchResult};
    use lmk_proto::group::{Carrier, Settings};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    struct FailSwitchCarrier {
        inner: Arc<MemoryCarrier>,
        down: Arc<AtomicBool>,
    }
    impl EnvelopeCarrier for FailSwitchCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let inner = self.inner.clone();
            let down = self.down.load(Ordering::SeqCst);
            Box::pin(async move {
                if down {
                    return Err(CarrierError::Transport("prior carrier unavailable".into()));
                }
                inner.put_signed(tag, write_pk, put_sig, wire).await
            })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let inner = self.inner.clone();
            let down = self.down.load(Ordering::SeqCst);
            Box::pin(async move {
                if down {
                    return Err(CarrierError::Transport("prior carrier unavailable".into()));
                }
                inner.pull(tag, cursor, limit).await
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let inner = self.inner.clone();
            let down = self.down.load(Ordering::SeqCst);
            Box::pin(async move {
                if down {
                    return Err(CarrierError::Transport("prior carrier unavailable".into()));
                }
                inner.watch(tags, timeout).await
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let url_old = "https://old-carrier.r8-h2.example".to_owned();
    let url_new = "https://new-carrier.r8-h2.example".to_owned();
    let mem_old = Arc::new(MemoryCarrier::new());
    let mem_new = Arc::new(MemoryCarrier::new());
    let old_down = Arc::new(AtomicBool::new(false));
    let carrier_old: Arc<dyn EnvelopeCarrier> = Arc::new(FailSwitchCarrier {
        inner: mem_old.clone(),
        down: old_down.clone(),
    });
    let carrier_new: Arc<dyn EnvelopeCarrier> = mem_new.clone();

    let make_cfg = |seed: u8| {
        let mut cfg = net.config(seed);
        let uo = url_old.clone();
        let un = url_new.clone();
        let co = carrier_old.clone();
        let cn = carrier_new.clone();
        let base = cfg.carriers.clone();
        cfg.carriers = Arc::new(move |u: &str| {
            if u == uo {
                Ok(co.clone())
            } else if u == un {
                Ok(cn.clone())
            } else {
                (base)(u)
            }
        });
        cfg
    };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_cfg(3)).await.unwrap().0;

    let settings = Settings {
        carrier: Some(Carrier::Mailbox { url: url_old.clone(), rest: Default::default() }),
        ..net.settings()
    };
    let gid = alice.create(settings).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    let ep_prev = alice.epoch(&gid.0).unwrap();
    let bob_key = bob.key();
    let bob_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();
    let tag_prev = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep_prev].keys.tag;

    // 1. Shut Carol down while Bob sends `1..=500` in `ep_prev` (on `url_old`), Alice delivers, evict `tag_prev`,
    //    and Bob sends four 7 MiB valid out-of-window rows (`501..=504`, ~28 MiB) on `url_old`.
    carol.shutdown().await.unwrap();
    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        for i in batch_start..=batch_end {
            bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("h2p-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty()
                || alice
                    .inner
                    .read_state()
                    .group(&gid.0)
                    .unwrap()
                    .author(&bob_key.0, bob_joined)
                    .is_none_or(|a| !a.delivered.contains(batch_end))
            {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Alice must deliver Bob's ep_prev batch");
    }
    mem_old.evict_tag(&tag_prev);

    let mut prev_big_ids = Vec::new();
    let big_7m = "B".repeat(7 * 1024 * 1024);
    for _ in 0..4 {
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        let id = bob
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": big_7m }), None)
            .await
            .unwrap();
        prev_big_ids.push(id);
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty() {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();
    }
    timeout(Duration::from_secs(60), async {
        while alice
            .inner
            .read_state()
            .group(&gid.0)
            .unwrap()
            .author(&bob_key.0, bob_joined)
            .is_none_or(|a| !a.delivered.contains(504))
        {
            alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must deliver Bob's four 7 MiB ep_prev rows");

    // Start Carol briefly so Carol buffers Bob's 4 × 7 MiB `ep_prev` rows (~28 MiB).
    let (carol, _events0) = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_cfg(3)).await.unwrap();
    timeout(Duration::from_secs(60), async {
        loop {
            let count = carol
                .inner
                .read_state()
                .group(&gid.0)
                .unwrap()
                .unopened_meta
                .iter()
                .filter(|((k, j, _), (ep, _, _))| *k == bob_key && *j == bob_joined && *ep == ep_prev)
                .count();
            if count == 4 {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Carol must buffer all 4 valid 7 MiB ep_prev rows of Bob");

    // 2. Switch carrier URL from `url_old` to `url_new` (`ep_prev -> ep_cur`), catch Bob & Carol up!
    assert!(
        alice
            .change_settings(&gid.0, |s| {
                s.carrier = Some(Carrier::Mailbox { url: url_new.clone(), rest: Default::default() });
            })
            .await
            .unwrap()
    );
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();
    let ep_cur = carol.epoch(&gid.0).unwrap();
    assert_eq!(ep_cur, ep_prev + 1);
    assert_eq!(carol.inner.read_state().group(&gid.0).unwrap().epochs[&ep_prev].carrier_url, url_old);
    assert_eq!(carol.inner.read_state().group(&gid.0).unwrap().epochs[&ep_cur].carrier_url, url_new);
    let tag_cur = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep_cur].keys.tag;

    // 3. Shut Carol down, make ONLY `url_old` unavailable (keeping `url_new` healthy!), have Bob send `1..=500`
    //    + one allowed 6 MiB out-of-window row (`epoch_seq = 501`, `seq = 1005`) on healthy `url_new`, let Alice
    //    deliver it, and remove Bob (`ep_cur -> ep_after`)!
    carol.shutdown().await.unwrap();
    old_down.store(true, Ordering::SeqCst);

    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        for i in batch_start..=batch_end {
            bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("h2c-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty()
                || alice
                    .inner
                    .read_state()
                    .group(&gid.0)
                    .unwrap()
                    .author(&bob_key.0, bob_joined)
                    .is_none_or(|a| !a.delivered.contains(504 + batch_end))
            {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Alice must deliver Bob's ep_cur batch on healthy new carrier");
    }
    mem_new.evict_tag(&tag_cur);

    let big_6m = "C".repeat(6 * 1024 * 1024);
    bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
    let id_bob_cur_501 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": big_6m }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(60), async {
        while !bob.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    timeout(Duration::from_secs(60), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id_bob_cur_501) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must deliver Bob's allowed 6 MiB ep_cur row before removing Bob");

    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    let ep_after = alice.epoch(&gid.0).unwrap();
    assert_eq!(ep_after, ep_cur + 1);

    // 4. Restart Carol while `url_old` remains UNAVAILABLE: Carol MUST recognize `url_old` failed, cross-epoch
    //    quiesce Bob's 28 MiB `ep_prev` buffer, re-pull `ep_cur` on healthy `url_new`, recover Bob's allowed 6 MiB
    //    row (`seq = 1005`, out-of-window so buffered in `unopened_meta` until `apply()` drains `ep_cur`), clear
    //    Bob's `ep_cur` overflow cursor, and mark `ep_cur` drained — all well before the 30 s deadline!
    let (carol, _events1) = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_cfg(3)).await.unwrap();
    timeout(Duration::from_secs(60), async {
        loop {
            let recovered = {
                let st = carol.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                let pos = g.rec.position + 1;
                let has_1005 = g
                    .unopened_meta
                    .contains_key(&(bob_key.clone(), bob_joined, 1005))
                    || g.author(&bob_key.0, bob_joined).is_some_and(|a| a.held.contains(1005));
                let ep_cur_overflow_cleared = g
                    .author(&bob_key.0, bob_joined)
                    .is_some_and(|a| !a.overflow_retry_cursor.contains_key(&ep_cur));
                has_1005 && ep_cur_overflow_cleared && g.evict.is_drained(pos, ep_cur)
            };
            if recovered {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Astra R8 H2: Carol MUST quiesce Bob's dead-carrier ep_prev buffer and recover allowed 6 MiB ep_cur row");

    // 5. Expire the 30 s wait on dead `url_old` (keeping `url_old` down!) -> Carol applies removal (`ep_cur ->
    //    ep_after`) and delivers ALL 5 of Bob's messages (the 4 × 7 MiB `ep_prev` rows AND the 6 MiB `ep_cur` row)!
    {
        let st = carol.inner.lock();
        st.advance_mono_ms(EVICT_WAIT_FAST_MS + 1_000);
    }
    carol.inner.poke.notify_one();

    timeout(Duration::from_secs(60), async {
        while carol.epoch(&gid.0).unwrap() < ep_after
            || !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id_bob_cur_501)
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Astra R8 H2: Carol must commit removal at deadline and deliver Bob's recovered 6 MiB ep_cur row");

    let carol_msgs = carol.messages(&gid.0).unwrap();
    for id in &prev_big_ids {
        assert!(
            carol_msgs.iter().any(|m| m.id == *id),
            "Astra R8 H2: Bob's ep_prev 7 MiB message must be delivered"
        );
    }
    assert!(
        carol_msgs.iter().any(|m| m.id == id_bob_cur_501),
        "Astra R8 H2: Bob's allowed 6 MiB ep_cur row on healthy new carrier MUST be delivered!"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 9 Astra H2: When `e - 1` and `e` share the SAME carrier URL and the carrier fails pulls ONLY for the prior
/// epoch's tag (`tag_prev`) while `tag_cur` stays healthy, Carol's eviction sweep MUST still cross-epoch-quiesce
/// removed peer Bob's 28 MiB `e - 1` buffer, recover Bob's allowed 6 MiB `e` row from `tag_cur`, and deliver ALL 5
/// messages when removal commits!
#[tokio::test(flavor = "multi_thread")]
async fn r9_astra_h2_same_url_failed_prior_tag_quiesces_prior_buffer_and_recovers_current_row() {
    use crate::held::Bucket;
    use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, MemoryCarrier, PullPage, WatchResult};
    use lmk_proto::group::{Carrier, Settings};
    use std::sync::{Arc, Mutex};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    struct FailPriorTagCarrier {
        inner: Arc<MemoryCarrier>,
        fail_tag: Arc<Mutex<Option<[u8; 32]>>>,
        fail_active: Arc<AtomicBool>,
    }
    impl EnvelopeCarrier for FailPriorTagCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let inner = self.inner.clone();
            Box::pin(async move { inner.put_signed(tag, write_pk, put_sig, wire).await })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let inner = self.inner.clone();
            let should_fail = self.fail_active.load(Ordering::SeqCst)
                && self.fail_tag.lock().unwrap().is_some_and(|t| t == *tag);
            Box::pin(async move {
                if should_fail {
                    return Err(CarrierError::Transport("prior tag unavailable on same URL".into()));
                }
                inner.pull(tag, cursor, limit).await
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let inner = self.inner.clone();
            Box::pin(async move { inner.watch(tags, timeout).await })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let url_same = "https://same-carrier.r9-h2.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let fail_tag = Arc::new(Mutex::new(None));
    let fail_active = Arc::new(AtomicBool::new(false));
    let carrier: Arc<dyn EnvelopeCarrier> = Arc::new(FailPriorTagCarrier {
        inner: mem.clone(),
        fail_tag: fail_tag.clone(),
        fail_active: fail_active.clone(),
    });

    let make_cfg = |seed: u8| {
        let mut cfg = net.config(seed);
        let us = url_same.clone();
        let c = carrier.clone();
        let base = cfg.carriers.clone();
        cfg.carriers = Arc::new(move |u: &str| {
            if u == us {
                Ok(c.clone())
            } else {
                (base)(u)
            }
        });
        cfg
    };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_cfg(3)).await.unwrap().0;

    let settings = Settings {
        carrier: Some(Carrier::Mailbox { url: url_same.clone(), rest: Default::default() }),
        ..net.settings()
    };
    let gid = alice.create(settings).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    let ep_prev = alice.epoch(&gid.0).unwrap();
    let bob_key = bob.key();
    let bob_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();
    let tag_prev = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep_prev].keys.tag;
    *fail_tag.lock().unwrap() = Some(tag_prev);

    // 1. Shut Carol down while Bob sends `1..=500` in `ep_prev`, Alice delivers, evict `tag_prev`, and Bob sends
    //    four 7 MiB valid out-of-window rows (`501..=504`, ~28 MiB) on `url_same`.
    carol.shutdown().await.unwrap();
    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        for i in batch_start..=batch_end {
            bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("r9h2p-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty()
                || alice
                    .inner
                    .read_state()
                    .group(&gid.0)
                    .unwrap()
                    .author(&bob_key.0, bob_joined)
                    .is_none_or(|a| !a.delivered.contains(batch_end))
            {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Alice must deliver Bob's ep_prev batch");
    }
    mem.evict_tag(&tag_prev);

    let mut prev_big_ids = Vec::new();
    let big_7m = "B".repeat(7 * 1024 * 1024);
    for _ in 0..4 {
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        let id = bob
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": big_7m }), None)
            .await
            .unwrap();
        prev_big_ids.push(id);
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty() {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();
    }
    timeout(Duration::from_secs(60), async {
        while alice
            .inner
            .read_state()
            .group(&gid.0)
            .unwrap()
            .author(&bob_key.0, bob_joined)
            .is_none_or(|a| !a.delivered.contains(504))
        {
            alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must deliver Bob's four 7 MiB ep_prev rows");

    // Start Carol briefly so Carol buffers Bob's 4 × 7 MiB `ep_prev` rows (~28 MiB).
    let (carol, _events0) = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_cfg(3)).await.unwrap();
    timeout(Duration::from_secs(60), async {
        loop {
            let count = carol
                .inner
                .read_state()
                .group(&gid.0)
                .unwrap()
                .unopened_meta
                .iter()
                .filter(|((k, j, _), (ep, _, _))| *k == bob_key && *j == bob_joined && *ep == ep_prev)
                .count();
            if count == 4 {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Carol must buffer all 4 valid 7 MiB ep_prev rows of Bob");

    // 2. Rotate epoch (`ep_prev -> ep_cur`) while KEEPING THE SAME `url_same`!
    let dummy_dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[91; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(dummy_dev.clone())).await.unwrap());
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();
    let ep_cur = carol.epoch(&gid.0).unwrap();
    assert_eq!(ep_cur, ep_prev + 1);
    assert_eq!(carol.inner.read_state().group(&gid.0).unwrap().epochs[&ep_prev].carrier_url, url_same);
    assert_eq!(carol.inner.read_state().group(&gid.0).unwrap().epochs[&ep_cur].carrier_url, url_same);
    let tag_cur = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep_cur].keys.tag;

    // 3. Shut Carol down, fail pulls ONLY for `tag_prev` on `url_same` (keeping `tag_cur` healthy!), have Bob send
    //    `1..=500` + one allowed 6 MiB out-of-window row (`epoch_seq = 501`, `seq = 1005`) on `tag_cur`, let Alice
    //    deliver it, and remove Bob (`ep_cur -> ep_after`)!
    carol.shutdown().await.unwrap();
    fail_active.store(true, Ordering::SeqCst);

    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        for i in batch_start..=batch_end {
            bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("r9h2c-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty()
                || alice
                    .inner
                    .read_state()
                    .group(&gid.0)
                    .unwrap()
                    .author(&bob_key.0, bob_joined)
                    .is_none_or(|a| !a.delivered.contains(504 + batch_end))
            {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Alice must deliver Bob's ep_cur batch");
    }
    mem.evict_tag(&tag_cur);

    let big_6m = "C".repeat(6 * 1024 * 1024);
    bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
    let id_bob_cur_501 = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": big_6m }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(60), async {
        while !bob.only_here(&gid.0).unwrap().is_empty()
            || alice
                .inner
                .read_state()
                .group(&gid.0)
                .unwrap()
                .author(&bob_key.0, bob_joined)
                .is_none_or(|a| !a.delivered.contains(1005))
        {
            alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("Alice must deliver Bob's allowed 6 MiB ep_cur row before removing Bob");

    // Ensure Alice can apply her own removal commit immediately (prior tag failing only affects Carol's pull).
    fail_active.store(false, Ordering::SeqCst);
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    let ep_after = alice.epoch(&gid.0).unwrap();
    assert_eq!(ep_after, ep_cur + 1);
    fail_active.store(true, Ordering::SeqCst);

    // 4. Restart Carol while ONLY `tag_prev` fails on `url_same`: Carol MUST recognize `ep_prev` failed on the same
    //    URL, cross-epoch quiesce Bob's 28 MiB `ep_prev` buffer, re-pull `tag_cur`, recover Bob's allowed 6 MiB row,
    //    clear Bob's `ep_cur` overflow cursor, and mark `ep_cur` drained before the 30 s deadline!
    let (carol, _events1) = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_cfg(3)).await.unwrap();
    timeout(Duration::from_secs(60), async {
        loop {
            let recovered = {
                let st = carol.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                let pos = g.rec.position + 1;
                let has_1005 = g
                    .unopened_meta
                    .contains_key(&(bob_key.clone(), bob_joined, 1005))
                    || g.author(&bob_key.0, bob_joined).is_some_and(|a| a.held.contains(1005));
                let ep_cur_overflow_cleared = g
                    .author(&bob_key.0, bob_joined)
                    .is_some_and(|a| !a.overflow_retry_cursor.contains_key(&ep_cur));
                has_1005 && ep_cur_overflow_cleared && g.evict.is_drained(pos, ep_cur)
            };
            if recovered {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Astra R9 H2: Carol MUST quiesce Bob's same-URL failed-prior-tag buffer and recover allowed 6 MiB row");

    // 5. Expire the 30 s wait on failing `tag_prev` -> Carol commits removal and delivers ALL 5 big messages!
    {
        let st = carol.inner.lock();
        st.advance_mono_ms(EVICT_WAIT_FAST_MS + 1_000);
    }
    carol.inner.poke.notify_one();

    timeout(Duration::from_secs(60), async {
        while carol.epoch(&gid.0).unwrap() < ep_after
            || !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id_bob_cur_501)
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Astra R9 H2: Carol must commit removal at deadline and deliver Bob's recovered 6 MiB ep_cur row");

    let carol_msgs = carol.messages(&gid.0).unwrap();
    for id in &prev_big_ids {
        assert!(
            carol_msgs.iter().any(|m| m.id == *id),
            "Astra R9 H2: Bob's ep_prev 7 MiB message must be delivered"
        );
    }
    assert!(
        carol_msgs.iter().any(|m| m.id == id_bob_cur_501),
        "Astra R9 H2: Bob's allowed 6 MiB ep_cur row on same URL MUST be delivered!"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 10 Neon H1 / Astra H1: A verified `EpochMoved` hint consumed while Plane 1 is down MUST persist
/// `rec.catchup_fenced = true` before advancing `durable_cursor`, so restarting Carol while Plane 1 remains down
/// STILL fails `send()` closed (no old-epoch seal readable by removed Bob). Once Plane 1 recovers and verifies head,
/// `rec.catchup_fenced` clears so a subsequent clean restart with Plane 1 down still permits normal offline sends.
#[tokio::test(flavor = "multi_thread")]
async fn r10_h1_verified_epoch_moved_hint_fence_survives_restart_and_clears_after_head_verify() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;

    let block_carol_p1 = Arc::new(AtomicBool::new(false));
    let make_carol_cfg = || {
        let mut cfg = net.config(3);
        let base_post = net.post();
        let blocked = block_carol_p1.clone();
        cfg.post = Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let is_blocked = blocked.load(Ordering::SeqCst);
            Box::pin(async move {
                if is_blocked {
                    anyhow::bail!("simulated Plane 1 outage for Carol");
                }
                base(domain, route, body).await
            })
        });
        cfg
    };
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for n in [&alice, &bob, &carol] {
        n.caught_up(&gid.0).await.unwrap();
    }
    let e_start = carol.epoch(&gid.0).unwrap();
    let bob_key = bob.key();

    // Block Carol's Plane 1 (leaving carrier reachable), then Alice removes Bob and publishes a verified EpochMoved hint.
    block_carol_p1.store(true, Ordering::SeqCst);
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    timeout(Duration::from_secs(10), async {
        while !carol.inner.read_state().group(&gid.0).unwrap().rec.catchup_fenced {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Carol must consume verified EpochMoved hint and persist rec.catchup_fenced = true");

    // Pre-restart send must fail closed.
    assert!(
        carol
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": "pre-restart-blocked" }), None)
            .await
            .is_err()
    );

    // Restart Carol with Plane 1 STILL down: durable_cursor already passed the hint, yet persisted catchup_fenced
    // MUST keep `send()` failing closed!
    carol.shutdown().await.unwrap();
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap().0;
    {
        let st = carol.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(g.rec.catchup_fenced, "verified EpochMoved fence must survive reload");
        assert!(g.catchup_fence_at.is_some(), "reloaded catchup_fenced group must arm catchup_fence_at");
    }
    assert!(
        carol
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": "post-restart-blocked" }), None)
            .await
            .is_err(),
        "R10 H1: restarted Carol MUST fail send() closed while Plane 1 stays down"
    );
    assert!(carol.only_here(&gid.0).unwrap().is_empty());

    // Unblock Plane 1 -> Carol catches up to e_start + 1 and clears persisted `rec.catchup_fenced`.
    block_carol_p1.store(false, Ordering::SeqCst);
    timeout(Duration::from_secs(15), async {
        while carol.epoch(&gid.0).unwrap() <= e_start
            || !carol.inner.read_state().group(&gid.0).unwrap().at_log_head
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Carol must advance to e_start + 1 and verify head once Plane 1 recovers");
    assert!(!carol.inner.read_state().group(&gid.0).unwrap().rec.catchup_fenced);

    // Clean restart with Plane 1 down again (no removal hint): offline send within STALE MUST still work!
    carol.shutdown().await.unwrap();
    block_carol_p1.store(true, Ordering::SeqCst);
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap().0;
    assert!(!carol.inner.read_state().group(&gid.0).unwrap().rec.catchup_fenced);
    let ok_id = carol
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "clean-offline-send-ok" }), None)
        .await
        .expect("clean restart without removal fence must preserve offline sends within STALE");
    timeout(Duration::from_secs(10), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == ok_id) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must receive Carol's post-catchup offline send");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 10 Astra H2 / Neon M3 (Part 1): Two consecutive removals on the SAME carrier URL where Commit 1 experiences
/// a mixed pass (`tag_{e-1}` fails while `tag_e` succeeds) MUST NOT carry `had_failure = true` across
/// `on_epoch_applied()` into Commit 2; Commit 2 MUST still pull healthy `tag_{e+1}` and deliver Dave's allowed message!
#[tokio::test(flavor = "multi_thread")]
async fn r10_h2_m3_consecutive_removals_mixed_pass_prior_tag_failure_still_pulls_next_tag() {
    use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, MemoryCarrier, PullPage, WatchResult};
    use lmk_proto::group::{Carrier, Settings};
    use std::sync::{Arc, Mutex};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    struct FailOneTagCarrier {
        inner: Arc<MemoryCarrier>,
        fail_tag: Arc<Mutex<Option<[u8; 32]>>>,
        fail_active: Arc<AtomicBool>,
    }
    impl EnvelopeCarrier for FailOneTagCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let inner = self.inner.clone();
            Box::pin(async move { inner.put_signed(tag, write_pk, put_sig, wire).await })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let inner = self.inner.clone();
            let should_fail = self.fail_active.load(Ordering::SeqCst)
                && self.fail_tag.lock().unwrap().is_some_and(|t| t == *tag);
            Box::pin(async move {
                if should_fail {
                    return Err(CarrierError::Transport("prior tag failing on same URL".into()));
                }
                inner.pull(tag, cursor, limit).await
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let inner = self.inner.clone();
            Box::pin(async move { inner.watch(tags, timeout).await })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let url_same = "https://same-carrier.r10-h2.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let fail_tag = Arc::new(Mutex::new(None));
    let fail_active = Arc::new(AtomicBool::new(false));
    let carrier: Arc<dyn EnvelopeCarrier> = Arc::new(FailOneTagCarrier {
        inner: mem.clone(),
        fail_tag: fail_tag.clone(),
        fail_active: fail_active.clone(),
    });

    let make_mem_cfg = |seed: u8| {
        let mut cfg = net.config(seed);
        let us = url_same.clone();
        let c: Arc<dyn EnvelopeCarrier> = mem.clone();
        let base = cfg.carriers.clone();
        cfg.carriers = Arc::new(move |u: &str| {
            if u == us { Ok(c.clone()) } else { (base)(u) }
        });
        cfg
    };
    let make_carol_cfg = || {
        let mut cfg = net.config(3);
        let us = url_same.clone();
        let c = carrier.clone();
        let base = cfg.carriers.clone();
        cfg.carriers = Arc::new(move |u: &str| {
            if u == us { Ok(c.clone()) } else { (base)(u) }
        });
        cfg
    };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_mem_cfg(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_mem_cfg(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap().0;
    let dave = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_mem_cfg(4)).await.unwrap().0;

    let settings = Settings {
        carrier: Some(Carrier::Mailbox { url: url_same.clone(), rest: Default::default() }),
        ..net.settings()
    };
    let gid = alice.create(settings).unwrap();
    for peer in [&bob, &carol, &dave] {
        peer.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    }
    for n in [&alice, &bob, &carol, &dave] {
        n.caught_up(&gid.0).await.unwrap();
    }

    // Rotate once on `url_same` so Carol retains `{ep_prev, ep_cur}` on the same URL.
    let ep_prev = carol.epoch(&gid.0).unwrap();
    let tag_prev = carol.inner.read_state().group(&gid.0).unwrap().epochs[&ep_prev].keys.tag;
    *fail_tag.lock().unwrap() = Some(tag_prev);
    let dummy_dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[92; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(dummy_dev.clone())).await.unwrap());
    for n in [&alice, &bob, &carol, &dave] {
        n.caught_up(&gid.0).await.unwrap();
    }
    let ep_cur = carol.epoch(&gid.0).unwrap();
    assert_eq!(ep_cur, ep_prev + 1);

    let bob_key = bob.key();
    let dave_key = dave.key();

    // Shut Carol down at `ep_cur`.
    carol.shutdown().await.unwrap();

    // Commit 1: Alice removes Bob (`ep_cur -> ep_1`), then Dave catches up to `ep_1`, sends an allowed message on
    // healthy `tag_1`, Alice delivers it, and Commit 2: Alice removes Dave (`ep_1 -> ep_2`)!
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    let ep_1 = alice.epoch(&gid.0).unwrap();
    assert_eq!(ep_1, ep_cur + 1);
    dave.caught_up(&gid.0).await.unwrap();

    let id_dave_allowed = dave
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "r10-h2-dave-allowed-on-tag-e1" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(10), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id_dave_allowed) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must deliver Dave's allowed ep_1 message before removing Dave");

    assert!(alice.remove(&gid.0, std::slice::from_ref(&dave_key)).await.unwrap());
    let ep_2 = alice.epoch(&gid.0).unwrap();
    assert_eq!(ep_2, ep_1 + 1);

    // Fail ONLY `tag_prev` on `url_same` (`tag_cur` and `tag_1` stay healthy!) and restart Carol.
    fail_active.store(true, Ordering::SeqCst);
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap().0;

    // Wait until Commit 1 has drained healthy `tag_cur` while `tag_prev` failed on the same URL.
    timeout(Duration::from_secs(10), async {
        loop {
            let ready = {
                let st = carol.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                let pos = g.rec.position + 1;
                g.mls.epoch() == ep_cur && g.evict.is_drained(pos, ep_cur) && g.evict.has_failed_epoch(pos, ep_prev)
            };
            if ready {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Commit 1 must drain healthy tag_cur while tag_prev fails on url_same");

    // Expire Commit 1's 30 s wait bound -> Commit 1 applies, clears `catchup_since[url_same]`, and Commit 2
    // MUST still pull healthy `tag_1`, deliver Dave's allowed message, and advance Carol to `ep_2`!
    {
        let st = carol.inner.lock();
        st.advance_mono_ms(EVICT_WAIT_FAST_MS + 1_000);
    }
    carol.inner.poke.notify_one();

    timeout(Duration::from_secs(15), async {
        while carol.epoch(&gid.0).unwrap() < ep_2
            || !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id_dave_allowed)
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Astra R10 H2: Commit 2 MUST pull healthy tag_{e+1} and deliver Dave's allowed message!");

    assert!(
        carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id_dave_allowed),
        "Dave's allowed message on healthy tag_(e+1) must be delivered"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
    dave.shutdown().await.unwrap();
}

/// Round 10 Neon M3 (Part 2): Local `CapFull` (`EvictOverflowStep::Unresolved`, `transport_failed == false`) on a
/// 100% healthy carrier MUST NEVER poison `Evict.catchup_since[url]` across `on_epoch_applied()`, so a subsequent
/// removal commit on the same URL always pulls healthy `tag_{e+1}` and delivers allowed messages!
#[tokio::test(flavor = "multi_thread")]
async fn r10_m3_unresolved_capfull_on_healthy_carrier_never_poisons_catchup_since() {
    use crate::held::Bucket;
    use lmk_proto::group::{Carrier, Settings};
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    // 1. State-machine check: local `Unresolved` (`ok: false, transport_failed: false`) timing out at `limit`
    //    MUST NOT leave `url_budget_exceeded == true` after `on_epoch_applied()`.
    {
        let mut evict = Evict::default();
        let url = "https://healthy-overflow.example".to_owned();
        let t0 = 100_000u64;
        assert_eq!(evict.arm(t0, EVICT_WAIT_NORMAL_MS, 1, std::slice::from_ref(&url), &[]), ArmOutcome::Emit);
        evict.pull_done(1);
        assert!(!evict.merge_outcomes(
            1,
            vec![EvictOutcome {
                epoch: 0,
                carrier_url: url.clone(),
                ok: false,
                transport_failed: false,
                token: None,
            }],
            t0 + 100,
        ));
        assert!(
            !evict.has_failed_url(&url),
            "Neon R10 M3: local CapFull Unresolved must not set had_failure on healthy carrier URL"
        );
        assert_eq!(
            evict.arm(t0 + EVICT_WAIT_NORMAL_MS, EVICT_WAIT_NORMAL_MS, 1, std::slice::from_ref(&url), &[]),
            ArmOutcome::TimedOut
        );
        evict.on_epoch_applied();
        assert!(
            !evict.url_budget_exceeded(&url, t0 + EVICT_WAIT_NORMAL_MS + 10, EVICT_WAIT_FAST_MS),
            "Neon R10 M3: local CapFull timeout must not poison catchup_since for subsequent removal"
        );
        assert_eq!(
            evict.arm(t0 + EVICT_WAIT_NORMAL_MS + 10, EVICT_WAIT_FAST_MS, 2, std::slice::from_ref(&url), &[]),
            ArmOutcome::Emit,
            "Neon R10 M3: subsequent removal on healthy URL must emit EvictPull"
        );
    }

    // 2. Full end-to-end 4-member test on a 100% healthy carrier:
    //    Bob holds 28 MiB buffered behind a missing gap in live `ep_cur` and 6 MiB behind a gap in `ep_prev`.
    //    Normal Commit 1 (`ep_cur -> ep_1`, evicting `ep_prev`) hits local `EvictOverflowStep::Unresolved` on `ep_prev`
    //    until its deadline, then applies; Commit 2 (removing Dave in `ep_1`) MUST still pull healthy `tag_1` and
    //    deliver Dave's allowed message!
    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let url_same = "https://healthy-capfull.r10-m3.example".to_owned();
    let mem = std::sync::Arc::new(lmk_carrier::MemoryCarrier::new());
    let make_cfg = |seed: u8| {
        let mut cfg = net.config(seed);
        let us = url_same.clone();
        let c: std::sync::Arc<dyn lmk_carrier::EnvelopeCarrier> = mem.clone();
        let base = cfg.carriers.clone();
        cfg.carriers = std::sync::Arc::new(move |u: &str| {
            if u == us { Ok(c.clone()) } else { (base)(u) }
        });
        cfg
    };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_cfg(3)).await.unwrap().0;
    let dave = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(4)).await.unwrap().0;

    let settings = Settings {
        carrier: Some(Carrier::Mailbox { url: url_same.clone(), rest: Default::default() }),
        ..net.settings()
    };
    let gid = alice.create(settings).unwrap();
    for peer in [&bob, &carol, &dave] {
        peer.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    }
    for n in [&alice, &bob, &carol, &dave] {
        n.caught_up(&gid.0).await.unwrap();
    }
    let ep_prev = carol.epoch(&gid.0).unwrap();
    let bob_key = bob.key();
    let dave_key = dave.key();
    let bob_joined = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();
    let tag_prev = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep_prev].keys.tag;

    // Shut Carol down while Bob creates an unresolvable `ep_prev` gap + 6 MiB row (seq 501) on `tag_prev`.
    carol.shutdown().await.unwrap();
    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        for i in batch_start..=batch_end {
            bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("m3p-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty()
                || alice
                    .inner
                    .read_state()
                    .group(&gid.0)
                    .unwrap()
                    .author(&bob_key.0, bob_joined)
                    .is_none_or(|a| !a.delivered.contains(batch_end))
            {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    mem.evict_tag(&tag_prev);
    let big_6m = "X".repeat(6 * 1024 * 1024);
    bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
    bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": big_6m }), None).await.unwrap();
    timeout(Duration::from_secs(60), async {
        while !bob.only_here(&gid.0).unwrap().is_empty() {
            alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // Advance `ep_prev -> ep_cur` on `url_same` while Carol catches up to `ep_cur`, then shut Carol down so Bob
    // creates 4 × 7 MiB (~28 MiB) behind a missing gap in live `ep_cur` (`28 + 6 = 34 MiB > 32 MiB` author cap).
    let dev1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[93; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(dev1.clone())).await.unwrap());
    bob.caught_up(&gid.0).await.unwrap();
    dave.caught_up(&gid.0).await.unwrap();

    // Bring Carol up through `ep_prev -> ep_cur`, wait for `tag_prev` cursor to pass Bob's 6 MiB `ep_prev` row
    // (seq 501), then clear `seq 501` from Carol's local unopened buffer (keeping `tag_prev`'s cursor advanced)
    // so Carol deterministically has the full 32 MiB budget available to buffer Bob's 4 × 7 MiB live `ep_cur` rows.
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_cfg(3)).await.unwrap().0;
    carol.caught_up(&gid.0).await.unwrap();
    let ep_cur = carol.epoch(&gid.0).unwrap();
    assert_eq!(ep_cur, ep_prev + 1);
    timeout(Duration::from_secs(60), async {
        while !carol
            .inner
            .read_state()
            .group(&gid.0)
            .unwrap()
            .unopened_meta
            .contains_key(&(bob_key.clone(), bob_joined, 501))
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Carol must first pull Bob's 6 MiB ep_prev row (seq 501)");
    {
        let mut st = carol.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        g.unopened_meta.remove(&(bob_key.clone(), bob_joined, 501));
        if let Some(a) = g.author_mut(&bob_key.0, bob_joined) {
            a.held.remove(501);
        }
        st.provider.delete(&crate::held::unopened_key(&gid.0, &bob_key.0, bob_joined, 501)).unwrap();
        st.save(&gid.0).unwrap();
    }
    let tag_cur = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep_cur].keys.tag;

    // Shut Carol down while Bob sends gap `1..=500` + four 7 MiB rows (~28 MiB) in live `ep_cur`.
    carol.shutdown().await.unwrap();
    for batch_start in (1..=500u64).step_by(64) {
        let batch_end = (batch_start + 63).min(500);
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
        for i in batch_start..=batch_end {
            bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("m3c-{i}") }), None)
                .await
                .unwrap();
        }
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty()
                || alice
                    .inner
                    .read_state()
                    .group(&gid.0)
                    .unwrap()
                    .author(&bob_key.0, bob_joined)
                    .is_none_or(|a| !a.delivered.contains(501 + batch_end))
            {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    mem.evict_tag(&tag_cur);
    let big_7m = "Y".repeat(7 * 1024 * 1024);
    for _ in 0..4 {
        bob.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": big_7m }), None).await.unwrap();
        timeout(Duration::from_secs(60), async {
            while !bob.only_here(&gid.0).unwrap().is_empty() {
                alice.inner.lock().group_mut(&gid.0).unwrap().buckets.clear();
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();
    }

    // Start Carol briefly so she buffers Bob's 4 × 7 MiB (~28 MiB) live `ep_cur` rows; then drop Bob's already-buffered
    // `ep_prev` row (seq 501) and reset `tag_prev`'s durable cursor to 0 so `EvictPull` for `ep_prev` re-pulls the 6 MiB
    // row from healthy `tag_prev` and hits local 32 MiB `CapFull` -> `EvictOverflowStep::Unresolved`!
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_cfg(3)).await.unwrap().0;
    timeout(Duration::from_secs(60), async {
        loop {
            let count = carol
                .inner
                .read_state()
                .group(&gid.0)
                .unwrap()
                .unopened_meta
                .iter()
                .filter(|((k, j, _), (ep, _, _))| *k == bob_key && *j == bob_joined && *ep == ep_cur)
                .count();
            if count == 4 {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Carol must buffer 4 × 7 MiB live ep_cur rows of Bob");
    {
        let mut st = carol.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        g.unopened_meta.remove(&(bob_key.clone(), bob_joined, 501));
        if let Some(a) = g.author_mut(&bob_key.0, bob_joined) {
            a.held.remove(501);
            a.overflow_retry_cursor.insert(ep_prev, 0);
        }
        st.provider.delete(&crate::held::unopened_key(&gid.0, &bob_key.0, bob_joined, 501)).unwrap();
        crate::put(&st.provider, &crate::carrier::keys::cursor_key(&gid.0, ep_prev, &url_same), &0u64).unwrap();
        st.save(&gid.0).unwrap();
    }
    carol.shutdown().await.unwrap();

    // Commit 1 (normal settings commit `ep_cur -> ep_1`, evicting `ep_prev`), followed by Dave sending an allowed
    // message on healthy `tag_1`, followed by Commit 2 (Alice removing Dave `ep_1 -> ep_2`)!
    let dev2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[94; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(dev2.clone())).await.unwrap());
    let ep_1 = alice.epoch(&gid.0).unwrap();
    assert_eq!(ep_1, ep_cur + 1);
    dave.caught_up(&gid.0).await.unwrap();

    let id_dave_m3 = dave
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "r10-m3-dave-allowed-after-capfull" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(60), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id_dave_m3) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must deliver Dave's allowed message before removing Dave");

    assert!(alice.remove(&gid.0, std::slice::from_ref(&dave_key)).await.unwrap());
    let ep_2 = alice.epoch(&gid.0).unwrap();
    assert_eq!(ep_2, ep_1 + 1);

    // Restart Carol on the 100% healthy carrier: Commit 1's `EvictPull` on `ep_prev` hits local `CapFull` ->
    // `EvictOverflowStep::Unresolved` (`failed_epochs` records `ep_prev`, `has_failed_url` MUST stay `false`!).
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_cfg(3)).await.unwrap().0;
    timeout(Duration::from_secs(60), async {
        loop {
            let hit_unresolved = {
                let st = carol.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                let pos = g.rec.position + 1;
                g.mls.epoch() == ep_cur && g.evict.has_failed_epoch(pos, ep_prev)
            };
            if hit_unresolved {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Commit 1 must hit local CapFull Unresolved on ep_prev");
    assert!(
        !carol.inner.read_state().group(&gid.0).unwrap().evict.has_failed_url(&url_same),
        "Neon R10 M3: local CapFull Unresolved on healthy carrier MUST NOT poison catchup_since[url_same]"
    );

    // Expire Commit 1's normal wait bound -> Commit 1 applies, Commit 2 pulls healthy `tag_1`, delivers Dave's
    // allowed message, and advances Carol to `ep_2`!
    {
        let st = carol.inner.lock();
        st.advance_mono_ms(EVICT_WAIT_NORMAL_MS + 1_000);
    }
    carol.inner.poke.notify_one();

    timeout(Duration::from_secs(60), async {
        while carol.epoch(&gid.0).unwrap() < ep_2
            || !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id_dave_m3)
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Neon R10 M3: Commit 2 MUST still pull healthy tag_{e+1} and deliver Dave's allowed message!");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
    dave.shutdown().await.unwrap();
}

/// Round 11 Neon M1 + Astra M6:
/// - Neon M1: A newly welcomed group (`next_log_in(..., true)`) whose Plane 1 is unreachable MUST persist
///   `rec.catchup_fenced = true`, so restarting Carol while Plane 1 stays down STILL fails `send()` closed and
///   never seals/uploads plaintext under old-epoch keys readable by removed Bob.
/// - Astra M6: Calling `set_intro()` while `catchup_fence_at` is active MUST NOT seal or enqueue any carrier PUT
///   under the old epoch keys; once Plane 1 recovers and Carol advances past Bob's removal, the deferred intro
///   publishes ONLY under the new post-removal epoch keys!
#[tokio::test(flavor = "multi_thread")]
async fn r11_neon_m1_astra_m6_delayed_welcome_restart_fences_send_and_intro() {
    use lmk_carrier::EnvelopeCarrier;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;

    let block_carol_p1 = Arc::new(AtomicBool::new(true));
    let make_carol_cfg = || {
        let mut cfg = net.config(3);
        let base_post = net.post();
        let blocked = block_carol_p1.clone();
        cfg.post = Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let is_blocked = blocked.load(Ordering::SeqCst);
            Box::pin(async move {
                if is_blocked {
                    anyhow::bail!("simulated Plane 1 outage for Carol");
                }
                base(domain, route, body).await
            })
        });
        cfg
    };
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Alice invites Carol while Carol's Plane 1 is blocked (delayed Welcome), then removes Bob!
    let invite_carol = alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap();
    carol.join(&invite_carol, None).await.unwrap();
    let e_welcome = carol.epoch(&gid.0).unwrap();
    let tag_welcome = carol.inner.read_state().group(&gid.0).unwrap().epochs[&e_welcome].keys.tag;
    assert!(
        carol.inner.read_state().group(&gid.0).unwrap().rec.catchup_fenced,
        "Neon R11 M1: newly welcomed group MUST persist rec.catchup_fenced = true"
    );

    let bob_key = bob.key();
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    let e_after = alice.epoch(&gid.0).unwrap();
    assert_eq!(e_after, e_welcome + 1);

    // Wait for Alice's async `EpochMoved` hint onto `tag_welcome` to finish uploading and shut down Bob BEFORE
    // evicting `tag_welcome`, so no in-flight pre-removal hint lands on `tag_welcome` after `evict_tag`.
    timeout(Duration::from_secs(10), async {
        while alice.inner.read_state().group(&gid.0).unwrap().rec.pending_epoch_moved.is_some() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("Alice's EpochMoved hint onto tag_welcome must finish before evicting tag_welcome");
    bob.shutdown().await.unwrap();

    // Clear `tag_welcome` so we can detect ANY leaked PUT from Carol under the pre-removal epoch keys!
    net.carrier.evict_tag(&tag_welcome);

    // Restart Carol while Plane 1 stays unreachable!
    carol.shutdown().await.unwrap();
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap().0;
    {
        let st = carol.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(g.rec.catchup_fenced, "Neon R11 M1: delayed Welcome catchup_fenced must survive restart");
        assert!(g.catchup_fence_at.is_some(), "reloaded delayed Welcome must arm catchup_fence_at");
    }

    // 1. Ordinary send MUST fail closed after restart (no old-epoch seal readable by removed Bob).
    assert!(
        carol
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": "r11-m1-secret-blocked" }), None)
            .await
            .is_err(),
        "Neon R11 M1: restarted delayed-Welcome Carol MUST fail send() closed while Plane 1 stays down"
    );
    assert!(carol.only_here(&gid.0).unwrap().is_empty());

    // 2. Editing group intro while fenced MUST NOT queue or upload any PUT sealed under old `tag_welcome`!
    carol.set_intro(&gid.0, Some("r11-m6-secret-intro".into())).unwrap();
    assert!(
        carol.inner.read_state().group(&gid.0).unwrap().rec.intro_pending,
        "Astra R11 M6: fenced set_intro must mark intro_pending for post-catchup upload"
    );
    sleep(Duration::from_millis(250)).await;
    let leaked = net
        .carrier
        .pull(&tag_welcome, &lmk_carrier::Cursor::from_u64(0), 100)
        .await
        .unwrap()
        .items;
    assert!(
        leaked.is_empty(),
        "Astra R11 M6 / Neon R11 M1: ZERO ciphertexts may be uploaded to pre-removal tag_welcome while fenced, got {}",
        leaked.len()
    );

    // 3. Restart Carol one more time, then unblock Plane 1 -> Carol catches up to `e_after` (Bob removed),
    //    clears `catchup_fenced`, and publishes her deferred intro ONLY under `e_after` keys!
    carol.shutdown().await.unwrap();
    block_carol_p1.store(false, Ordering::SeqCst);
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap().0;
    let carol_key = carol.key();
    timeout(Duration::from_secs(15), async {
        while carol.epoch(&gid.0).unwrap() < e_after
            || !carol.inner.read_state().group(&gid.0).unwrap().at_log_head
            || carol.inner.read_state().group(&gid.0).unwrap().rec.intro_pending
            || alice.intros(&gid.0).unwrap().get(&carol_key).map(String::as_str) != Some("r11-m6-secret-intro")
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Carol must advance to e_after and deliver her deferred intro under post-removal epoch keys");

    assert!(!carol.inner.read_state().group(&gid.0).unwrap().rec.catchup_fenced);
    assert!(!carol.inner.read_state().group(&gid.0).unwrap().rec.intro_pending);
    let leaked_after = net
        .carrier
        .pull(&tag_welcome, &lmk_carrier::Cursor::from_u64(0), 100)
        .await
        .unwrap()
        .items;
    assert!(
        leaked_after.is_empty(),
        "old pre-removal tag_welcome must STILL contain zero ciphertexts from Carol"
    );

    alice.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// Round 11 Astra H1: During a multi-target `EvictPull` on the same carrier URL, if Target 1 succeeds (HTTP 200) and
/// Target 2 is still in flight (e.g. slow pagination) when Commit 1's eviction deadline expires, `pull_tag_from_inner`
/// MUST already have recorded `url` in `g.evict.healthy_urls`, so Commit 1's deadline expiry does NOT poison
/// `catchup_since[url]` and Commit 2 still pulls Dave's healthy `tag_{e+1}`!
#[tokio::test(flavor = "multi_thread")]
async fn r11_astra_h1_in_flight_evict_records_url_health_before_deadline() {
    use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, MemoryCarrier, PullPage, WatchResult};
    use lmk_proto::group::{Carrier, Settings};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::Notify;
    use tokio::time::{sleep, timeout};

    struct StallSecondTagCarrier {
        inner: Arc<MemoryCarrier>,
        stall_tag: Arc<Mutex<Option<[u8; 32]>>>,
        stall_active: Arc<AtomicBool>,
        stalled_entered: Arc<Notify>,
        release_stall: Arc<Notify>,
    }

    impl EnvelopeCarrier for StallSecondTagCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let inner = self.inner.clone();
            Box::pin(async move { inner.put_signed(tag, write_pk, sig, body).await })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let inner = self.inner.clone();
            let should_stall = self.stall_active.load(Ordering::SeqCst)
                && self.stall_tag.lock().unwrap().is_some_and(|t| t == *tag);
            let entered = self.stalled_entered.clone();
            let release = self.release_stall.clone();
            Box::pin(async move {
                if should_stall {
                    entered.notify_one();
                    release.notified().await;
                }
                inner.pull(tag, cursor, limit).await
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let inner = self.inner.clone();
            Box::pin(async move { inner.watch(tags, timeout).await })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let url_same = "https://same-carrier.r11-h1.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let stall_tag = Arc::new(Mutex::new(None));
    let stall_active = Arc::new(AtomicBool::new(false));
    let stalled_entered = Arc::new(Notify::new());
    let release_stall = Arc::new(Notify::new());
    let carrier: Arc<dyn EnvelopeCarrier> = Arc::new(StallSecondTagCarrier {
        inner: mem.clone(),
        stall_tag: stall_tag.clone(),
        stall_active: stall_active.clone(),
        stalled_entered: stalled_entered.clone(),
        release_stall: release_stall.clone(),
    });

    let make_mem_cfg = |seed: u8| {
        let mut cfg = net.config(seed);
        let us = url_same.clone();
        let c: Arc<dyn EnvelopeCarrier> = mem.clone();
        let base = cfg.carriers.clone();
        cfg.carriers = Arc::new(move |u: &str| {
            if u == us { Ok(c.clone()) } else { (base)(u) }
        });
        cfg
    };
    let make_carol_cfg = || {
        let mut cfg = net.config(3);
        let us = url_same.clone();
        let c = carrier.clone();
        let base = cfg.carriers.clone();
        cfg.carriers = Arc::new(move |u: &str| {
            if u == us { Ok(c.clone()) } else { (base)(u) }
        });
        cfg
    };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_mem_cfg(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_mem_cfg(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap().0;
    let dave = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_mem_cfg(4)).await.unwrap().0;

    let settings = Settings {
        carrier: Some(Carrier::Mailbox { url: url_same.clone(), rest: Default::default() }),
        ..net.settings()
    };
    let gid = alice.create(settings).unwrap();
    for peer in [&bob, &carol, &dave] {
        peer.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    }
    for n in [&alice, &bob, &carol, &dave] {
        n.caught_up(&gid.0).await.unwrap();
    }

    // Rotate once on `url_same` so Carol retains `{ep_prev, ep_cur}` on the same URL.
    let ep_prev = carol.epoch(&gid.0).unwrap();
    let dummy_dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[91; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(dummy_dev.clone())).await.unwrap());
    for n in [&alice, &bob, &carol, &dave] {
        n.caught_up(&gid.0).await.unwrap();
    }
    let ep_cur = carol.epoch(&gid.0).unwrap();
    assert_eq!(ep_cur, ep_prev + 1);
    // Stall the SECOND target (`tag_cur`, since `targets` are ordered ascending by epoch: `ep_prev` then `ep_cur`).
    let tag_cur = carol.inner.read_state().group(&gid.0).unwrap().epochs[&ep_cur].keys.tag;
    *stall_tag.lock().unwrap() = Some(tag_cur);

    let bob_key = bob.key();
    let dave_key = dave.key();
    carol.shutdown().await.unwrap();

    // Commit 1 removes Bob (`ep_cur -> ep_1`), Dave sends allowed message on `tag_1`, Commit 2 removes Dave (`ep_1 -> ep_2`).
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    dave.caught_up(&gid.0).await.unwrap();
    let id_dave_allowed = dave
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "r11-h1-dave-allowed" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(10), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id_dave_allowed) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must deliver Dave's ep_1 message before removing Dave");
    assert!(alice.remove(&gid.0, std::slice::from_ref(&dave_key)).await.unwrap());
    let ep_2 = alice.epoch(&gid.0).unwrap();

    // Restart Carol with `tag_cur` stalled mid-EvictPull (after `tag_prev` already answered HTTP 200!).
    stall_active.store(true, Ordering::SeqCst);
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap().0;
    timeout(Duration::from_secs(10), stalled_entered.notified())
        .await
        .expect("EvictPull must drain tag_prev and enter stalled tag_cur");

    // WHILE `evict_task` is STILL blocked inside Target 2 (`merge_outcomes` has NOT run yet!), `healthy_urls`
    // MUST already contain `url_same` from Target 1's HTTP 200 page!
    assert!(
        carol.inner.read_state().group(&gid.0).unwrap().evict.healthy_urls.contains(&url_same),
        "Astra R11 H1: Target 1 HTTP 200 MUST immediately record url_same in healthy_urls before worker completes"
    );

    // Expire Commit 1's eviction deadline WHILE Target 2 is still in flight!
    {
        let st = carol.inner.lock();
        st.advance_mono_ms(EVICT_WAIT_FAST_MS + 1_000);
    }
    stall_active.store(false, Ordering::SeqCst);
    carol.inner.poke.notify_one();

    // Wait for Commit 1 to expire & apply and Commit 2 to pull Dave's healthy `tag_1` and deliver Dave's message!
    timeout(Duration::from_secs(15), async {
        while carol.epoch(&gid.0).unwrap() < ep_2
            || !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id_dave_allowed)
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Astra R11 H1: Commit 2 MUST still pull Dave's healthy tag_1 and deliver Dave's message!");

    release_stall.notify_waiters();
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
    dave.shutdown().await.unwrap();
}

/// Round 12 Opus M1 / Astra H1: After a carrier switch `A -> B`, if Commit 1 (`Remove(Bob)`) stalls inside slow
/// Carrier A until the 30 s eviction deadline expires BEFORE Carrier B has been attempted (or while B only just
/// started), Commit 1's timeout MUST NOT charge healthy Carrier B's `catchup_since[B]`, so Commit 2 (`Remove(Dave)`
/// on B) still pulls Dave's healthy tag on B and delivers Dave's allowed message with zero loss!
#[tokio::test(flavor = "multi_thread")]
async fn r12_opus_m1_astra_h1_slow_carrier_a_never_poisons_unattempted_carrier_b() {
    use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, MemoryCarrier, PullPage, WatchResult};
    use lmk_proto::group::{Carrier, Settings};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::Notify;
    use tokio::time::{sleep, timeout};

    // 1. Unit state-machine check: slow/dead A attempted at `t0`, unattempted B (and late-started C) MUST NOT be
    //    charged at Commit 1 deadline, while dead A IS charged.
    {
        let mut evict = Evict::default();
        let url_a = "https://carrier-a.r12.example".to_owned();
        let url_b = "https://carrier-b.r12.example".to_owned();
        let url_c = "https://carrier-c.r12.example".to_owned();
        let t0 = 100_000u64;
        assert_eq!(
            evict.arm(t0, EVICT_WAIT_FAST_MS, 1, &[url_a.clone(), url_b.clone(), url_c.clone()], &[]),
            ArmOutcome::Emit
        );
        evict.record_attempted_url(1, &url_a, t0 + 10);
        // `url_b` never started; `url_c` started 27s into the 30s window.
        evict.record_attempted_url(1, &url_c, t0 + 27_000);
        assert_eq!(
            evict.arm(t0 + EVICT_WAIT_FAST_MS, EVICT_WAIT_FAST_MS, 1, &[url_a.clone(), url_b.clone(), url_c.clone()], &[]),
            ArmOutcome::TimedOut
        );
        evict.on_epoch_applied();
        assert!(
            evict.url_budget_exceeded(&url_a, t0 + EVICT_WAIT_FAST_MS + 10, EVICT_WAIT_FAST_MS),
            "dead attempted Carrier A must still share its expired budget"
        );
        assert!(
            !evict.url_budget_exceeded(&url_b, t0 + EVICT_WAIT_FAST_MS + 10, EVICT_WAIT_FAST_MS),
            "Opus R12 M1 / Astra R12 H1: unattempted Carrier B must NOT be charged"
        );
        assert!(
            !evict.url_budget_exceeded(&url_c, t0 + EVICT_WAIT_FAST_MS + 10, EVICT_WAIT_FAST_MS),
            "late-started Carrier C with only 3s elapsed must NOT be charged"
        );

        // Neon R12b M1 / Opus R12b L1: retired own-outbox URL on healthy Carrier B must NOT remain charged after
        // outbox upload retires while slow Carrier A stalls to deadline!
        let mut evict2 = Evict::default();
        assert_eq!(
            evict2.arm(t0, EVICT_WAIT_FAST_MS, 1, &[url_a.clone(), url_b.clone()], std::slice::from_ref(&url_b)),
            ArmOutcome::Emit
        );
        evict2.record_healthy_url(1, &url_a);
        // Outbox on B retires at t0 + 50 (`outbox_urls` becomes empty).
        assert_eq!(
            evict2.arm(t0 + 50, EVICT_WAIT_FAST_MS, 1, &[url_a.clone(), url_b.clone()], &[]),
            ArmOutcome::AlreadyInFlight
        );
        assert_eq!(
            evict2.arm(t0 + EVICT_WAIT_FAST_MS, EVICT_WAIT_FAST_MS, 1, &[url_a.clone(), url_b.clone()], &[]),
            ArmOutcome::TimedOut
        );
        evict2.on_epoch_applied();
        assert!(
            !evict2.url_budget_exceeded(&url_b, t0 + EVICT_WAIT_FAST_MS + 10, EVICT_WAIT_FAST_MS),
            "Neon R12b M1 / Opus R12b L1: retired outbox on Carrier B must NOT poison Commit 2"
        );

        // Opus R12b L2 / Neon R12b L2: late-started Carrier B hitting 1 transient transport error at t0 + 29.3s
        // rebases its `catchup_since[B]` start to `attempted_at` (t0 + 29.2s) rather than inheriting A's `t0`!
        let mut evict3 = Evict::default();
        assert_eq!(
            evict3.arm(t0, EVICT_WAIT_FAST_MS, 1, &[url_a.clone(), url_b.clone()], &[]),
            ArmOutcome::Emit
        );
        evict3.record_healthy_url(1, &url_a);
        evict3.record_attempted_url(1, &url_b, t0 + 29_200);
        evict3.merge_outcomes(
            1,
            vec![EvictOutcome {
                epoch: 1,
                carrier_url: url_b.clone(),
                ok: false,
                transport_failed: true,
                token: None,
            }],
            t0 + 29_300,
        );
        assert_eq!(
            evict3.arm(t0 + EVICT_WAIT_FAST_MS, EVICT_WAIT_FAST_MS, 1, &[url_a.clone(), url_b.clone()], &[]),
            ArmOutcome::TimedOut
        );
        evict3.on_epoch_applied();
        assert!(
            !evict3.url_budget_exceeded(&url_b, t0 + EVICT_WAIT_FAST_MS + 10, EVICT_WAIT_FAST_MS),
            "Opus/Neon R12b L2: late-started Carrier B's first transient error must rebase catchup_since to attempted_at"
        );
    }

    // 2. Full 4-member two-carrier E2E test: group starts on Carrier A (`ep_prev`), switches to Carrier B (`ep_cur`),
    //    Carol shuts down at `ep_cur`, Alice removes Bob (`ep_cur -> ep_1`), Dave sends allowed message on B in `ep_1`,
    //    Alice removes Dave (`ep_1 -> ep_2`). On Carol's restart, Carrier A stalls mid-pull until Commit 1 expires
    //    before Carrier B is ever pulled -> Commit 2 MUST still pull Dave's healthy `tag_1` on B and deliver it!
    struct StallCarrierA {
        inner: Arc<MemoryCarrier>,
        stall_tag: Arc<Mutex<Option<[u8; 32]>>>,
        stall_active: Arc<AtomicBool>,
        stalled_entered: Arc<Notify>,
        release_stall: Arc<Notify>,
    }

    impl EnvelopeCarrier for StallCarrierA {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let inner = self.inner.clone();
            Box::pin(async move { inner.put_signed(tag, write_pk, sig, body).await })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let inner = self.inner.clone();
            let should_stall = self.stall_active.load(Ordering::SeqCst)
                && self.stall_tag.lock().unwrap().is_some_and(|t| t == *tag);
            let entered = self.stalled_entered.clone();
            let release = self.release_stall.clone();
            Box::pin(async move {
                if should_stall {
                    entered.notify_one();
                    release.notified().await;
                }
                inner.pull(tag, cursor, limit).await
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let inner = self.inner.clone();
            Box::pin(async move { inner.watch(tags, timeout).await })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let carol_db = tmp.path().join("carol.db");

    let net = TestNet::new();
    let url_a = "https://carrier-a.r12-two-carrier.example".to_owned();
    let url_b = "https://carrier-b.r12-two-carrier.example".to_owned();
    let mem_a = Arc::new(MemoryCarrier::new());
    let mem_b = Arc::new(MemoryCarrier::new());
    let stall_tag = Arc::new(Mutex::new(None));
    let stall_active = Arc::new(AtomicBool::new(false));
    let stalled_entered = Arc::new(Notify::new());
    let release_stall = Arc::new(Notify::new());
    let carol_carrier_a: Arc<dyn EnvelopeCarrier> = Arc::new(StallCarrierA {
        inner: mem_a.clone(),
        stall_tag: stall_tag.clone(),
        stall_active: stall_active.clone(),
        stalled_entered: stalled_entered.clone(),
        release_stall: release_stall.clone(),
    });

    let make_peer_cfg = |seed: u8| {
        let mut cfg = net.config(seed);
        let ua = url_a.clone();
        let ub = url_b.clone();
        let ca: Arc<dyn EnvelopeCarrier> = mem_a.clone();
        let cb: Arc<dyn EnvelopeCarrier> = mem_b.clone();
        let base = cfg.carriers.clone();
        cfg.carriers = Arc::new(move |u: &str| {
            if u == ua {
                Ok(ca.clone())
            } else if u == ub {
                Ok(cb.clone())
            } else {
                (base)(u)
            }
        });
        cfg
    };
    let make_carol_cfg = || {
        let mut cfg = net.config(3);
        let ua = url_a.clone();
        let ub = url_b.clone();
        let ca = carol_carrier_a.clone();
        let cb: Arc<dyn EnvelopeCarrier> = mem_b.clone();
        let base = cfg.carriers.clone();
        cfg.carriers = Arc::new(move |u: &str| {
            if u == ua {
                Ok(ca.clone())
            } else if u == ub {
                Ok(cb.clone())
            } else {
                (base)(u)
            }
        });
        cfg
    };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_peer_cfg(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_peer_cfg(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap().0;
    let dave = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_peer_cfg(4)).await.unwrap().0;

    let settings = Settings {
        carrier: Some(Carrier::Mailbox { url: url_a.clone(), rest: Default::default() }),
        ..net.settings()
    };
    let gid = alice.create(settings).unwrap();
    for peer in [&bob, &carol, &dave] {
        peer.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    }
    for n in [&alice, &bob, &carol, &dave] {
        n.caught_up(&gid.0).await.unwrap();
    }

    // Switch group from Carrier A (`ep_prev`) to Carrier B (`ep_cur`) so Carol retains `ep_prev` on A and `ep_cur` on B.
    let ep_prev = carol.epoch(&gid.0).unwrap();
    let tag_prev_a = carol.inner.read_state().group(&gid.0).unwrap().epochs[&ep_prev].keys.tag;
    *stall_tag.lock().unwrap() = Some(tag_prev_a);
    assert!(
        alice
            .set_carrier(&gid.0, Carrier::Mailbox { url: url_b.clone(), rest: Default::default() })
            .await
            .unwrap()
    );
    for n in [&alice, &bob, &carol, &dave] {
        n.caught_up(&gid.0).await.unwrap();
    }
    let ep_cur = carol.epoch(&gid.0).unwrap();
    assert_eq!(ep_cur, ep_prev + 1);
    assert_eq!(carol.carrier(&gid.0).unwrap(), url_b);

    let bob_key = bob.key();
    let dave_key = dave.key();
    carol.shutdown().await.unwrap();

    // Commit 1 removes Bob (`ep_cur -> ep_1`, still on B); Dave sends confirmed message on B in `ep_1`;
    // Commit 2 removes Dave (`ep_1 -> ep_2`).
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
    dave.caught_up(&gid.0).await.unwrap();
    let id_dave_allowed = dave
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "r12-m1-dave-on-carrier-b" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(30), async {
        while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id_dave_allowed) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice must deliver Dave's ep_1 message on Carrier B before removing Dave");
    assert!(alice.remove(&gid.0, std::slice::from_ref(&dave_key)).await.unwrap());
    let ep_2 = alice.epoch(&gid.0).unwrap();

    // Restart Carol while Carrier A's `tag_prev_a` stalls mid-pull BEFORE Carrier B is ever attempted!
    stall_active.store(true, Ordering::SeqCst);
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), make_carol_cfg()).await.unwrap().0;
    timeout(Duration::from_secs(30), stalled_entered.notified())
        .await
        .expect("EvictPull must enter stalled Carrier A target first");

    {
        let st = carol.inner.read_state();
        let evict = &st.group(&gid.0).unwrap().evict;
        assert!(evict.attempted_urls.contains_key(&url_a), "Carrier A must be marked attempted");
        assert!(!evict.attempted_urls.contains_key(&url_b), "Carrier B must NOT yet be marked attempted");
    }

    // Expire Commit 1's 30 s deadline while Carrier A is still stalled and Carrier B was never attempted!
    {
        let st = carol.inner.lock();
        st.advance_mono_ms(EVICT_WAIT_FAST_MS + 1_000);
    }
    stall_active.store(false, Ordering::SeqCst);
    carol.inner.poke.notify_one();

    // Commit 1 expires & applies WITHOUT poisoning Carrier B; Commit 2 MUST pull Dave's healthy tag on B and deliver!
    timeout(Duration::from_secs(45), async {
        while carol.epoch(&gid.0).unwrap() < ep_2
            || !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id_dave_allowed)
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Opus R12 M1 / Astra R12 H1: Commit 2 MUST still pull Dave's healthy Carrier B tag and deliver his message!");

    release_stall.notify_waiters();
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
    dave.shutdown().await.unwrap();
}

/// Opus 5.5 fail-open catch: a SQLite failure while persisting `catchup_fenced = true` in `fence_log_catchup`
/// (called from `evaluate_head_answer` and `take_entries`) MUST keep `rec.catchup_fenced = true` sticky in memory
/// alongside `at_log_head = false` and `catchup_fence_at.is_some()`, so a subsequent `save(gid)` after recovery
/// persists `catchup_fenced = true` across restarts instead of silently dropping the durable fence.
#[tokio::test(flavor = "multi_thread")]
async fn opus_5_5_fence_save_failure_keeps_catchup_fenced_sticky_in_memory() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("alice.db");
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;

    let bob_key = bob.key();
    let gid1 = alice.create(net.settings()).unwrap();
    let gid2 = alice.create(net.settings()).unwrap();
    for gid in [&gid1, &gid2] {
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.change_settings(&gid.0, |s| s.admins.push(bob_key.clone())).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
    }

    // Stop Alice's background tasks so she does not fetch Bob's commits before our controlled fault injection.
    alice.inner.carrier.shutdown();
    let alice_tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &alice_tasks {
        t.abort();
    }
    for t in alice_tasks {
        let _ = t.await;
    }

    let log_id1 = alice.log(&gid1.0).unwrap().0;
    let log_id2 = alice.log(&gid2.0).unwrap().0;
    let dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid1.0, |s| s.admitted.push(dev.clone())).await.unwrap();
    bob.change_settings(&gid2.0, |s| s.admitted.push(dev.clone())).await.unwrap();

    let head1 = bob.inner.read_state().log(&log_id1).unwrap().head.clone().unwrap();
    let head2 = bob.inner.read_state().log(&log_id2).unwrap().head.clone().unwrap();
    let entry2 = bob.inner.read_state().entry(&log_id2, 1).unwrap().unwrap();
    assert!(head1.length > alice.inner.read_state().log(&log_id1).unwrap().length());
    assert!(head2.length > alice.inner.read_state().log(&log_id2).unwrap().length());

    // Inject SQLite write failure on `node/rec/` for both groups.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let rec1_hex = crate::hex(&crate::rec_key(&gid1.0)).to_uppercase();
    let rec2_hex = crate::hex(&crate::rec_key(&gid2.0)).to_uppercase();
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_rec_fence_write
         BEFORE INSERT ON lmk
         WHEN hex(NEW.key) IN ('{rec1_hex}', '{rec2_hex}')
         BEGIN
             SELECT RAISE(ABORT, 'injected fence rec write failure');
         END;"
    ))
    .unwrap();

    // Path 1: `evaluate_head_answer` (`head.length > held`) fails to persist `rec`.
    {
        let mut st = alice.inner.lock();
        let err = alice
            .inner
            .evaluate_head_answer(&mut st, &log_id1, tokio::time::Instant::now(), Ok(head1), false)
            .unwrap_err();
        assert!(format!("{err:#}").contains("injected fence rec write failure"), "got: {err:#}");
        let g1 = st.group(&gid1.0).unwrap();
        assert!(!g1.at_log_head, "at_log_head must remain false when fence save fails");
        assert!(g1.catchup_fence_at.is_some(), "catchup_fence_at must remain armed");
        assert!(g1.rec.catchup_fenced, "Opus 5.5: rec.catchup_fenced MUST remain true in memory on save failure");
    }

    // Path 2: `take_entries` fencing fails to persist `rec`.
    {
        let mut st = alice.inner.lock();
        let err = alice
            .inner
            .take_entries(&mut st, &log_id2, 0, vec![Bytes(entry2)], head2)
            .unwrap_err();
        assert!(format!("{err:#}").contains("injected fence rec write failure"), "got: {err:#}");
        let g2 = st.group(&gid2.0).unwrap();
        assert!(!g2.at_log_head, "at_log_head must remain false when take_entries fence save fails");
        assert!(g2.catchup_fence_at.is_some(), "catchup_fence_at must remain armed");
        assert!(g2.rec.catchup_fenced, "Opus 5.5: rec.catchup_fenced MUST remain true in memory on save failure");
    }

    // Drop the trigger and simulate an unrelated `save(gid)` on both groups; both MUST persist `catchup_fenced = true`.
    conn.execute_batch("DROP TRIGGER fail_rec_fence_write;").unwrap();
    drop(conn);
    {
        let st = alice.inner.lock();
        st.save(&gid1.0).unwrap();
        st.save(&gid2.0).unwrap();
    }
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();

    let mut cfg1_offline = net.config(1);
    cfg1_offline.post = std::sync::Arc::new(|_, _, _| Box::pin(async { Err(anyhow::anyhow!("membership offline")) }));
    let alice2 = Node::start(SqliteProvider::open(&db_path).unwrap(), cfg1_offline).await.unwrap().0;
    {
        let st = alice2.inner.read_state();
        for gid in [&gid1, &gid2] {
            let g = st.group(&gid.0).unwrap();
            assert!(g.rec.catchup_fenced, "persisted catchup_fenced must survive restart after subsequent save");
            assert!(g.catchup_fence_at.is_some(), "reloaded catchup_fenced group must arm catchup_fence_at");
        }
    }
    alice2.shutdown().await.unwrap();
}

/// Astra 6.2 catch: a SQLite failure while clearing persisted `rec.catchup_fenced` in `mark_initial_head_checked_at`
/// / `mark_verified` MUST fail closed BEFORE flipping `initial_head_checked` / `at_log_head`, stamping
/// `log.verified`, clearing `catchup_fence_at`, releasing `pre_startup_outbox`, or queuing `SyncSubscriptions` /
/// `NotifyOutboxWorkers`. Dropping the trigger recovers cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn astra_6_2_clear_fence_save_failure_keeps_fence_and_holds_intact() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("alice.db");
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();

    alice.inner.carrier.shutdown();
    let alice_tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &alice_tasks {
        t.abort();
    }
    for t in alice_tasks {
        let _ = t.await;
    }

    let (ep, log_id) = {
        let mut st = alice.inner.lock();
        st.fence_log_catchup(&gid.0).unwrap();
        let g = st.group_mut(&gid.0).unwrap();
        g.initial_head_checked = false;
        let ep = g.mls.epoch();
        let log_id = g.rec.log.0.clone();
        st.logs.get_mut(&log_id).unwrap().verified = None;
        st.pre_startup_outbox.insert((gid.0.clone(), ep, 1));
        st.carrier_out.clear();
        (ep, log_id)
    };

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let rec_hex = crate::hex(&crate::rec_key(&gid.0)).to_uppercase();
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_rec_clear_fence
         BEFORE INSERT ON lmk
         WHEN hex(NEW.key) = '{rec_hex}'
         BEGIN
             SELECT RAISE(ABORT, 'injected clear fence rec failure');
         END;"
    ))
    .unwrap();

    // Both `mark_initial_head_checked_at` and `mark_verified` must fail closed AND propagate the storage error
    // when `save(gid)` fails (so `refresh`/`send` surfaces the DB error instead of looping indefinitely).
    {
        let mut st = alice.inner.lock();
        let asked = tokio::time::Instant::now();
        assert!(
            st.mark_initial_head_checked_at(&gid.0, Some(asked)).is_err(),
            "failed clear-fence save must return Err instead of swallowing as Ok(false)"
        );
        assert!(
            st.mark_verified(&log_id, asked).is_err(),
            "mark_verified must propagate failed clear-fence save as Err"
        );

        let g = st.group(&gid.0).unwrap();
        assert!(g.rec.catchup_fenced, "rec.catchup_fenced must stay true after failed clear save");
        assert!(!g.initial_head_checked, "initial_head_checked must stay false");
        assert!(!g.at_log_head, "at_log_head must stay false");
        assert!(!g.head_ready(), "head_ready() must stay false");
        assert!(g.catchup_fence_at.is_some(), "catchup_fence_at must stay armed");
        assert!(st.logs.get(&log_id).unwrap().verified.is_none(), "log.verified MUST NOT be stamped");
        assert!(
            st.pre_startup_outbox.contains(&(gid.0.clone(), ep, 1)),
            "pre_startup_outbox hold MUST NOT be released on failed clear save"
        );
        assert!(
            st.carrier_out.is_empty(),
            "NotifyOutboxWorkers / SyncSubscriptions MUST NOT be queued on failed clear save"
        );
    }

    // Drop trigger -> recovery succeeds cleanly.
    conn.execute_batch("DROP TRIGGER fail_rec_clear_fence;").unwrap();
    drop(conn);
    {
        let mut st = alice.inner.lock();
        let asked = tokio::time::Instant::now();
        assert_eq!(st.mark_verified(&log_id, asked).unwrap(), Some(gid.0.clone()));

        let g = st.group(&gid.0).unwrap();
        assert!(!g.rec.catchup_fenced, "rec.catchup_fenced must clear after recovery save");
        assert!(g.initial_head_checked);
        assert!(g.at_log_head);
        assert!(g.head_ready());
        assert!(g.catchup_fence_at.is_none());
        assert!(st.logs.get(&log_id).unwrap().verified.is_some(), "log.verified must stamp on recovery");
        assert!(
            !st.pre_startup_outbox.contains(&(gid.0.clone(), ep, 1)),
            "pre_startup_outbox hold must release once clear save succeeds"
        );
        assert!(
            st.carrier_out
                .iter()
                .any(|op| matches!(op, crate::carrier::CarrierOp::NotifyOutboxWorkers(g_id) if g_id == &gid.0)),
            "NotifyOutboxWorkers must be queued on recovery"
        );
        assert!(
            st.carrier_out.iter().any(|op| matches!(op, crate::carrier::CarrierOp::SyncSubscriptions)),
            "SyncSubscriptions must be queued on recovery"
        );
    }

    alice.shutdown().await.unwrap();

    let alice2 = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap().0;
    assert!(!alice2.inner.read_state().group(&gid.0).unwrap().rec.catchup_fenced);
    alice2.shutdown().await.unwrap();
}

/// Astra Wave 1 High #1 + High #2 + Medium #1 regressions:
/// - H1: `take_entries` must fence `head_ready() == false` & `rec.catchup_fenced = true` BEFORE the first fallible
///   entry/log write so a SQLite write error after validating a newer page never leaves delivery enabled.
/// - H2: After a failed fence save on `/heads`, repeating the exact same signed head once SQLite recovers must retry
///   persisting `rec.catchup_fenced = true` (surviving restart) without advancing `catchup_fence_at`.
/// - M1: A persistent SQLite error while clearing `catchup_fenced` must propagate from `evaluate_head_answer` /
///   `read_log` so `send()` returns `Err` promptly instead of looping `/heads` and `/read` indefinitely.
#[tokio::test(flavor = "multi_thread")]
async fn astra_r1_h1_h2_m1_take_entries_dirty_fence_retry_and_clear_error_propagation() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("alice.db");
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = bob.create(net.settings()).unwrap();
    alice.join(&bob.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    // Append one non-advancing entry to the current epoch's log so Alice holds a nonzero frontier (`length == 1`)
    // on the same epoch log before Bob appends the next commit (`page.after == 1 > 0`).
    {
        let (cap0, svc0) = {
            let st = alice.inner.read_state();
            let log_id0 = st.group(&gid.0).unwrap().rec.log.0.clone();
            (st.capability(&log_id0).unwrap(), st.log(&log_id0).unwrap().service.clone())
        };
        alice.inner.clients.client(&svc0).unwrap().append(&cap0, &[b"non-winning-entry".to_vec()]).await.unwrap();
    }
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Stop Alice's background tasks so fault injection is deterministic.
    alice.inner.carrier.shutdown();
    let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }

    let (log_id, cap, service, frontier) = {
        let st = alice.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(g.head_ready());
        let log_id = g.rec.log.0.clone();
        let log = st.log(&log_id).unwrap();
        (log_id.clone(), st.capability(&log_id).unwrap(), log.service.clone(), log.frontier(&log_id).unwrap())
    };

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let rec_hex = crate::hex(&crate::rec_key(&gid.0)).to_uppercase();

    // --- Part M1: persistent clear-fence save failure propagates Err to `send()` instead of infinite loop! ---
    {
        let mut st = alice.inner.lock();
        st.fence_log_catchup(&gid.0).unwrap();
        st.logs.get_mut(&log_id).unwrap().verified = None;
    }
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_rec_m1
         BEFORE INSERT ON lmk
         WHEN hex(NEW.key) = '{rec_hex}'
         BEGIN
             SELECT RAISE(ABORT, 'injected m1 clear fence failure');
         END;"
    ))
    .unwrap();
    let send_res = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        alice.send(&gid.0, &serde_json::json!({"text": "m1"}), None),
    )
    .await
    .expect("M1: send() must return Err promptly instead of looping /heads + /read indefinitely");
    assert!(
        send_res.is_err(),
        "M1: send() must propagate persistent clear-fence SQLite error"
    );
    conn.execute_batch("DROP TRIGGER fail_rec_m1;").unwrap();
    {
        let mut st = alice.inner.lock();
        assert_eq!(st.mark_verified(&log_id, tokio::time::Instant::now()).unwrap(), Some(gid.0.clone()));
    }

    // Bob advances the group by 1 commit so a real signed page + head ahead of Alice exist on Plane 1 (with `after > 0`).
    let alice_key = alice.key();
    bob.change_settings(&gid.0, |s| s.admins.push(alice_key.clone())).await.unwrap();
    let page = alice.inner.clients.client(&service).unwrap().read(&cap, &frontier).await.unwrap();
    assert!(!page.entries.is_empty());
    assert!(page.after > 0, "frontier must be nonzero so hash_at(after) reads SQLite");
    let ahead_head = page.head.clone();

    // --- Part H2: failed fence save on `/heads` sets `catchup_fence_dirty`; repeating SAME head persists it
    // without moving `catchup_fence_at` forward! ---
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_rec_h2
         BEFORE INSERT ON lmk
         WHEN hex(NEW.key) = '{rec_hex}'
         BEGIN
             SELECT RAISE(ABORT, 'injected h2 rec failure');
         END;"
    ))
    .unwrap();

    let fence1 = {
        let mut st = alice.inner.lock();
        let err = alice
            .inner
            .evaluate_head_answer(&mut st, &log_id, tokio::time::Instant::now(), Ok(ahead_head.clone()), false)
            .unwrap_err();
        assert!(format!("{err:#}").contains("injected h2 rec failure"));
        let g = st.group(&gid.0).unwrap();
        assert!(!g.head_ready());
        assert!(g.rec.catchup_fenced);
        assert!(g.catchup_fence_dirty, "failed fence save must mark catchup_fence_dirty");
        g.catchup_fence_at.expect("catchup_fence_at must be armed")
    };

    // Drop trigger and replay the EXACT SAME signed head: must persist `catchup_fenced = true` without advancing fence1!
    conn.execute_batch("DROP TRIGGER fail_rec_h2;").unwrap();
    {
        let mut st = alice.inner.lock();
        let verdict = alice
            .inner
            .evaluate_head_answer(&mut st, &log_id, tokio::time::Instant::now(), Ok(ahead_head.clone()), false)
            .unwrap();
        assert!(matches!(verdict, crate::logs::HeadVerdict::CatchUp));
        let g = st.group(&gid.0).unwrap();
        assert!(!g.catchup_fence_dirty, "repeated head must persist and clear catchup_fence_dirty");
        assert_eq!(
            g.catchup_fence_at,
            Some(fence1),
            "retrying dirty fence persistence must NOT advance catchup_fence_at"
        );
    }
    // Verify SQLite persisted `catchup_fenced = true`!
    {
        let st = alice.inner.read_state();
        let raw = st.provider.get(&crate::rec_key(&gid.0)).unwrap().unwrap();
        let persisted: crate::Rec = serde_json::from_slice(&raw).unwrap();
        assert!(persisted.catchup_fenced, "H2: repeated head must durably persist catchup_fenced = true");
    }

    // --- Part H1: `take_entries` fences BEFORE first fallible entry write! ---
    {
        // Reset Alice back to ready-at-head so we observe `take_entries` flipping `head_ready()` before entry write.
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        g.initial_head_checked = true;
        g.at_log_head = true;
        g.catchup_fence_at = None;
        g.rec.catchup_fenced = false;
        g.catchup_fence_dirty = false;
        st.logs.get_mut(&log_id).unwrap().seen_heads.clear();
        st.save(&gid.0).unwrap();
    }
    let next_entry_pos = alice.inner.read_state().log(&log_id).unwrap().length() + 1;
    let entry_hex = crate::hex(&[b"node/entry/".as_slice(), &log_id, b"/", &next_entry_pos.to_be_bytes()].concat())
        .to_uppercase();
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_entry_h1
         BEFORE INSERT ON lmk
         WHEN hex(NEW.key) = '{entry_hex}'
         BEGIN
             SELECT RAISE(ABORT, 'injected h1 entry write failure');
         END;"
    ))
    .unwrap();
    {
        let mut st = alice.inner.lock();
        let err = alice
            .inner
            .take_entries(&mut st, &log_id, page.after, page.entries.clone(), page.head.clone())
            .unwrap_err();
        assert!(format!("{err:#}").contains("injected h1 entry write failure"));
        let g = st.group(&gid.0).unwrap();
        assert!(!g.head_ready(), "H1: take_entries must fence head_ready() BEFORE entry write");
        assert!(g.rec.catchup_fenced, "H1: take_entries must set catchup_fenced BEFORE entry write");
        assert!(!g.catchup_fence_dirty, "R3: fence must already be persisted on disk before entry write");
    }
    // Immediate reopen check after entry-only write failure: disk must have `catchup_fenced = true`!
    {
        let reopened = SqliteProvider::open(&db_path).unwrap();
        let rec: crate::Rec = crate::get(&reopened, &crate::rec_key(&gid.0)).unwrap().unwrap();
        assert!(rec.catchup_fenced, "R3: entry-only write failure must leave catchup_fenced = true on disk across restart");
    }
    conn.execute_batch("DROP TRIGGER fail_entry_h1;").unwrap();

    // --- Part R3-LogFrontier: frontier-only (`save_log`) write failure must ALSO leave `catchup_fenced = true` on disk! ---
    {
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        g.initial_head_checked = true;
        g.at_log_head = true;
        g.catchup_fence_at = None;
        g.rec.catchup_fenced = false;
        g.catchup_fence_dirty = false;
        st.save(&gid.0).unwrap();
    }
    let log_hex = crate::hex(&[b"node/log/".as_slice(), &log_id].concat()).to_uppercase();
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_log_r3
         BEFORE INSERT ON lmk
         WHEN hex(NEW.key) = '{log_hex}'
         BEGIN
             SELECT RAISE(ABORT, 'injected r3 log frontier write failure');
         END;"
    ))
    .unwrap();
    {
        let mut st = alice.inner.lock();
        let err = alice
            .inner
            .take_entries(&mut st, &log_id, page.after, page.entries.clone(), page.head.clone())
            .unwrap_err();
        assert!(format!("{err:#}").contains("injected r3 log frontier write failure"));
        assert!(!st.group(&gid.0).unwrap().head_ready());
        // Undo the in-memory `log.head` mutation so later parts see clean state (reopen reads disk directly).
        st.logs = crate::State::load_logs(&st.provider).unwrap();
    }
    {
        let reopened = SqliteProvider::open(&db_path).unwrap();
        let rec: crate::Rec = crate::get(&reopened, &crate::rec_key(&gid.0)).unwrap().unwrap();
        assert!(rec.catchup_fenced, "R3: log-frontier write failure must leave catchup_fenced = true on disk across restart");
    }
    conn.execute_batch("DROP TRIGGER fail_log_r3;").unwrap();

    // --- Part R2-H2: local `hash_at` read failure on authenticated newer page STILL fences in memory & on disk! ---
    {
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        g.initial_head_checked = true;
        g.at_log_head = true;
        g.catchup_fence_at = None;
        g.rec.catchup_fenced = false;
        g.catchup_fence_dirty = false;
        st.save(&gid.0).unwrap();
        // Temporarily remove held entry at `page.after` (nonzero) to make `hash_at` fail before validation completes.
        let saved_entry = st.provider.get(&crate::logs::entry_key(&log_id, page.after)).unwrap().unwrap();
        st.provider.delete(&crate::logs::entry_key(&log_id, page.after)).unwrap();
        let err = alice
            .inner
            .take_entries(&mut st, &log_id, page.after, page.entries.clone(), page.head.clone())
            .unwrap_err();
        assert!(format!("{err:#}").contains("a held entry is missing"));
        let g = st.group(&gid.0).unwrap();
        assert!(!g.head_ready(), "R2-H2: take_entries must fence in memory BEFORE hash_at read");
        assert!(g.rec.catchup_fenced);
        assert!(!g.catchup_fence_dirty);
        // Restore held entry for R2-H1 below.
        st.provider.put(&crate::logs::entry_key(&log_id, page.after), &saved_entry).unwrap();
    }

    // --- Part R2-H1: fault confined ONLY to group record during `take_entries` still persists newer entries +
    // log frontier on disk so an immediate restart WITHOUT any intervening save still sees `!at_head`! ---
    {
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        g.initial_head_checked = true;
        g.at_log_head = true;
        g.catchup_fence_at = None;
        g.rec.catchup_fenced = false;
        g.catchup_fence_dirty = false;
        st.save(&gid.0).unwrap();
    }
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_rec_r2_h1
         BEFORE INSERT ON lmk
         WHEN hex(NEW.key) = '{rec_hex}'
         BEGIN
             SELECT RAISE(ABORT, 'injected r2-h1 rec-only failure');
         END;"
    ))
    .unwrap();
    {
        let mut st = alice.inner.lock();
        let err = alice
            .inner
            .take_entries(&mut st, &log_id, page.after, page.entries.clone(), page.head.clone())
            .unwrap_err();
        assert!(format!("{err:#}").contains("injected r2-h1 rec-only failure"));
        let g = st.group(&gid.0).unwrap();
        assert!(!g.head_ready(), "R2-H1: group must be fenced in memory when rec save fails");
        assert!(g.catchup_fence_dirty);
        assert_eq!(st.log(&log_id).unwrap().length(), page.head.length, "R2-H1: newer log frontier must be persisted");
    }
    conn.execute_batch("DROP TRIGGER fail_rec_r2_h1;").unwrap();
    drop(conn);

    // Immediate restart WITHOUT any intervening successful `save(gid)`: reloaded state must see stored entries
    // ahead of `rec.position` (`!at_head`), preserving durable evidence of the advance!
    alice.shutdown().await.unwrap();
    {
        let provider = SqliteProvider::open(&db_path).unwrap();
        let logs = crate::State::load_logs(&provider).unwrap();
        let rec: crate::Rec = crate::get(&provider, &crate::rec_key(&gid.0)).unwrap().unwrap();
        let held_to = rec.base + logs[&log_id].length();
        assert!(
            held_to > rec.position,
            "R2-H1: immediate restart after rec-only save fault must still see newer log frontier ahead of rec.position (held_to={held_to}, position={})",
            rec.position
        );
    }
    bob.shutdown().await.unwrap();
}
