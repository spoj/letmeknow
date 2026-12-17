use super::downlink::{IngestOutcome, TagRole};
use super::keys::cursor_key;
use super::store_epoch::{Rearm, WatchCursors};
use super::uplink::PutOutcome;
use super::*;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use crate::admission::joining_key;
use crate::directory::DirCarrier;
use crate::held::{AuthorEpochQuota, Bucket, MAX_UNOPENED_PER_AUTHOR_BYTES, PutUnopened};
use crate::sending::{MAX_OUTBOX_ITEMS, OutboxMeta};
use crate::test_support::{
    MockCarrier, PutHook, TestNet, admit_dev, dummy_pending_join, eventually, exec_sql, mock_factory, msg,
    outbox_empty, seal_payload, shutdown_all, stop_node_tasks, wait_event, wait_msg,
};
use crate::{Config, Event, INVITE_VALID, SendError, get, now, put};
use ed25519_dalek::SigningKey;
use lmk_carrier::{Cursor, MemoryCarrier, PullPage, PulledItem, StorageFullScope};
use lmk_proto::Bytes;
use lmk_proto::group::Carrier;
use lmk_proto::peer::{INTRO, Intro, Shown, Signed};
use lmk_proto::sf;
use sha2::{Digest, Sha256};
use tokio::time::{sleep, timeout};

fn held_inline_put_hook(tag_m: [u8; 32], aead: [u8; 32], rem: Arc<AtomicUsize>, err: CarrierError) -> PutHook {
    Arc::new(move |tag, wire| {
        (*tag == tag_m
            && sf::open_v1(tag, &aead, wire).is_ok_and(|(k, _)| k == sf::SF_KIND_HELD_INLINE)
            && rem.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1)).is_ok())
        .then(|| err.clone())
    })
}

/// HalfOpen probe uses `Duration::ZERO` watch timeout and closes in 1 RTT; `PullCurrent` single-flight + cooldown
/// prevents storms; 404 & `get_carrier()` egress errors trip breaker & clear `carrier_healthy`; 503 `Overloaded`
/// never trips breaker and honors `Retry-After`.
#[tokio::test(flavor = "multi_thread")]
async fn breaker_half_open_pull_single_flight_404_and_503_overloaded() {
    let net = TestNet::new();
    let url = net.default_url();
    let bad_404_url = "https://retired-404.example".to_owned();
    let egress_url = "https://egress-blocked.example".to_owned();

    let mock = MockCarrier::new();
    mock.watch_hold_nonzero.store(true, Ordering::SeqCst);
    let bad_404 = MockCarrier::new();
    bad_404.set_error(CarrierError::Rejected(404, "not found".into()));
    for c in [&bad_404.fail_puts, &bad_404.fail_pulls, &bad_404.fail_watches] {
        c.store(100, Ordering::SeqCst);
    }

    let map = HashMap::from([(url.clone(), mock.clone()), (bad_404_url.clone(), bad_404)]);
    let alice = net.start_cfg(Config { carriers: mock_factory(Arc::new(Mutex::new(map))), ..net.config(1) }).await.0;
    let gid = alice.create(net.settings()).unwrap();

    // 1. HalfOpen probe uses `Duration::ZERO` watch timeout and closes cleanly in 1 RTT.
    eventually("watch started", Duration::from_secs(5), || !mock.watch_timeouts.lock().unwrap().is_empty()).await;
    mock.watch_timeouts.lock().unwrap().clear();
    let t0 = alice.inner.carrier.mono_ms();
    alice.inner.carrier.registry.force_open_for_test(&url, 1, t0, t0);
    alice.inner.carrier.sub_notify.notify_waiters();
    eventually("HalfOpen closed", Duration::from_secs(3), || alice.inner.carrier.registry.is_closed_clean_for_test(&url)).await;
    assert!(mock.watch_timeouts.lock().unwrap().contains(&Duration::ZERO));
    mock.watch_hold_nonzero.store(false, Ordering::SeqCst);
    mock.watch_release.notify_waiters();

    // 2. 404 and `get_carrier()` egress rejections trip breaker & set `carrier_healthy = false`.
    let gid1 = alice.create(net.mailbox_settings(&bad_404_url)).unwrap();
    let gid2 = alice.create(net.mailbox_settings(&egress_url)).unwrap();
    stop_node_tasks(&alice).await;
    alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);
    for _ in 0..CB_FAILURE_THRESHOLD {
        assert!(!alice.inner.carrier.pull_current(&alice.inner, &gid1.0, Duration::from_secs(2)).await);
        assert!(!alice.inner.carrier.pull_current(&alice.inner, &gid2.0, Duration::from_secs(2)).await);
    }
    assert!(alice.inner.carrier.is_open(&bad_404_url) && alice.inner.carrier.is_open(&egress_url));
    assert!(!alice.inner.read_state().group(&gid1.0).unwrap().carrier_healthy);
    assert!(!alice.inner.read_state().group(&gid2.0).unwrap().carrier_healthy);

    // 3. `PullCurrent` single-flight + cooldown prevents pull storms.
    *mock.pull_delay.lock().unwrap() = Duration::from_millis(100);
    mock.fail_pulls.store(100, Ordering::SeqCst);
    mock.pull_count.store(0, Ordering::SeqCst);
    for _ in 0..8 {
        alice.inner.carrier.dispatch(&alice.inner, CarrierOp::PullCurrent { gid: gid.0.clone() });
    }
    sleep(Duration::from_millis(180)).await;
    assert_eq!(mock.pull_count.load(Ordering::SeqCst), 1, "single-flight must cap concurrent pulls to 1");
    alice.inner.carrier.dispatch(&alice.inner, CarrierOp::PullCurrent { gid: gid.0.clone() });
    sleep(Duration::from_millis(40)).await;
    assert_eq!(mock.pull_count.load(Ordering::SeqCst), 1, "cooldown must suppress immediate retry");

    // 4. 503 Overloaded never opens breaker and honors `Retry-After` backoff.
    stop_node_tasks(&alice).await;
    alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);
    for _ in 0..(CB_FAILURE_THRESHOLD + 2) {
        alice.inner.carrier.record_error(&alice.inner, &url, None, &CarrierError::Overloaded { retry_after: Some(Duration::from_secs(7)) });
    }
    assert!(!alice.inner.carrier.is_open(&url) && alice.inner.carrier.is_backed_off(&url));
    assert!(alice.inner.carrier.try_acquire_attempt(&url).is_none());
    assert!((5_000..=7_500).contains(&alice.inner.carrier.next_open_wait(&url).unwrap()));
    alice.shutdown().await.unwrap();
}

/// Pending joins retry on recovery; single-URL outbox preserves strict `(epoch, seq)` MLS generation order across
/// epoch advances; `MAX_OUTBOX_ITEMS = 256` fails with `OutboxFull` without consuming an MLS generation.
#[tokio::test(flavor = "multi_thread")]
async fn outbox_ordering_cap_and_pending_join_recovery() {
    let net = TestNet::new();
    let url = net.default_url();
    let mock = MockCarrier::new();
    let alice = net.start_mock(1, mock.clone()).await.0;
    let bob = net.start_mock(2, mock.clone()).await.0;
    let gid = net.join_pair(&alice, &bob).await;
    sleep(Duration::from_millis(80)).await;

    // 1. Cross-epoch `(epoch, seq)` MLS generation ordering on single carrier URL.
    let alice_key = alice.key();
    let ep1 = alice.epoch(&gid.0).unwrap();
    let ec1 = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep1].clone();
    stop_node_tasks(&bob).await;
    mock.put_log.lock().unwrap().clear();
    *mock.put_delay.lock().unwrap() = Duration::from_millis(40);

    let mut expected = Vec::new();
    for i in 1..=3 {
        let id = alice.send(&gid.0, &msg(&format!("ep1-{i}")), None).await.unwrap();
        expected.push((ep1, alice.message(&gid.0, &id.0).unwrap().unwrap().seq));
    }
    admit_dev(&alice, &gid.0, 75).await;
    let ep2 = alice.epoch(&gid.0).unwrap();
    let ec2 = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep2].clone();
    for i in 1..=2 {
        let id = alice.send(&gid.0, &msg(&format!("ep2-{i}")), None).await.unwrap();
        expected.push((ep2, alice.message(&gid.0, &id.0).unwrap().unwrap().seq));
    }
    eventually("outbox drained", Duration::from_secs(10), || outbox_empty(&alice, &gid.0)).await;
    *mock.put_delay.lock().unwrap() = Duration::ZERO;

    let uploaded: Vec<(u64, u64)> = mock.put_log.lock().unwrap().iter().filter_map(|(t, w)| {
        let aead = if *t == ec1.keys.tag { &ec1.keys.outer_aead_key } else if *t == ec2.keys.tag { &ec2.keys.outer_aead_key } else { return None };
        let (sf::SF_KIND_HELD_INLINE, ct) = sf::open_v1(t, aead, w).ok()? else { return None };
        let claim = lmk_core::group::claim_unverified(&ct).ok()?;
        (claim.key == alice_key).then_some((claim.epoch, claim.seq))
    }).collect();
    assert_eq!(uploaded, expected, "strict (epoch, seq) MLS generation order");

    // 2. PendingJoin retries on `complete_carrier_success` URL recovery.
    mock.fail_puts.store(100, Ordering::SeqCst);
    let mut pj = dummy_pending_join(&net.domain, [0x99u8; 16], url.clone(), vec![7, 8, 9], [4; 32]);
    pj.secret = [0x55u8; 16];
    let secret_hash: [u8; 32] = Sha256::digest(pj.secret).into();
    {
        let mut st = alice.inner.lock();
        put(&st.provider, &joining_key(&secret_hash), &pj).unwrap();
        st.pending_joins.insert(secret_hash, pj.clone());
        st.enqueue_join_request(secret_hash, &pj).unwrap();
    }
    eventually("join retry armed", Duration::from_secs(5), || {
        alice.inner.read_state().joining_retry.get(&secret_hash).is_some_and(|r| !r.is_in_flight() && r.wake_at_or_zero().is_some_and(|w| w > 0))
    })
    .await;
    let before_items = mock.inner.item_count();
    mock.fail_puts.store(0, Ordering::SeqCst);
    let tok = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
    let _ = alice.inner.carrier.complete_carrier_success(&alice.inner, &url, None, tok);
    eventually("pending join re-enqueued", Duration::from_secs(10), || mock.inner.item_count() > before_items).await;

    // 3. `MAX_OUTBOX_ITEMS = 256` cap returns `OutboxFull` without consuming MLS generation.
    stop_node_tasks(&alice).await;
    {
        let mut st = alice.inner.lock();
        for i in 1..=(MAX_OUTBOX_ITEMS as u64) {
            let meta = OutboxMeta {
                id: Bytes(vec![i as u8; 32]), seq: 1000 + i, epoch: ep2, tag: [0; 32], write_pk: [0; 32],
                put_sig: [0; 64], carrier_url: url.clone(), what: "message".into(), created_at: now(),
                is_control: false, wire_len: 4096,
            };
            put(&st.provider, &outbox_meta_key(&gid.0, ep2, 1000 + i), &meta).unwrap();
        }
        let prev = (st.group(&gid.0).unwrap().rec.own_last.clone(), st.group(&gid.0).unwrap().rec.own_epoch_state);
        let err = alice.inner.send(&mut st, &gid.0, &msg("over-cap"), None, None).unwrap_err();
        assert!(matches!(err.downcast_ref::<SendError>(), Some(SendError::OutboxFull(_))), "{err:#}");
        assert_eq!((st.group(&gid.0).unwrap().rec.own_last.clone(), st.group(&gid.0).unwrap().rec.own_epoch_state), prev);
        st.provider.delete(&outbox_meta_key(&gid.0, ep2, 1000 + MAX_OUTBOX_ITEMS as u64)).unwrap();
        assert!(alice.inner.send(&mut st, &gid.0, &msg("fits"), None, None).is_ok());
    }
    shutdown_all([alice, bob]).await;
}

/// Backpressure never advances durable cursor; durable cursor is monotonic & never resurrects evicted epochs;
/// L1 empty-page skips stay strictly ephemeral without spinning on expired tags; 3x 11.5 MiB offline catch-up
/// buffers 3rd message in SQLite `unopened` and delivers all 3.
#[tokio::test(flavor = "multi_thread")]
async fn cursor_backpressure_monotonicity_l1_empty_page_and_large_catchup() {
    let net = TestNet::new();
    let url = net.default_url();
    let mock = MockCarrier::new();
    let alice = net.start_mock(1, mock.clone()).await.0;
    let bob = net.start_mock(2, mock.clone()).await.0;
    let gid = net.join_pair(&alice, &bob).await;
    stop_node_tasks(&alice).await;
    stop_node_tasks(&bob).await;
    bob.inner.carrier.shutdown.store(false, Ordering::SeqCst);

    let (ep, ec, alice_key, alice_joined, next_seq, epoch_seq, prior_epoch, prev_ref) = {
        let st_a = alice.inner.lock();
        let g_a = st_a.group(&gid.0).unwrap();
        let ak = Bytes(st_a.me().to_vec());
        let aj = g_a.mls.joined(&ak.0).unwrap();
        let ep = g_a.mls.epoch();
        let (ns, pr) = match &g_a.rec.own_last { Some((s, id, pe)) => (s + 1, Some((id.clone(), *pe))), None => (1, None) };
        let (oe, oes, op, _) = g_a.rec.own_epoch_state;
        let (es, pe) = if oe == ep { (oes + 1, op) } else { (1, g_a.rec.own_last.as_ref().map_or(0, |(_, _, p)| *p)) };
        (ep, g_a.epochs[&ep].clone(), ak, aj, ns, es, pe, pr)
    };
    let (_, ct) = seal_payload(&alice, &gid, Some(alice_joined), next_seq, epoch_seq, prior_epoch, prev_ref, vec![], msg("must-not-skip"));
    let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_HELD_INLINE, &ct).unwrap();

    // 1. Backpressure (exhausted bucket + full unopened cap) caps durable cursor strictly before item seq 5.
    {
        let mut st = bob.inner.lock();
        let t = st.mono_ms() + 60_000;
        let b = st.group_mut(&gid.0).unwrap().buckets.entry((alice_key.clone(), alice_joined)).or_default();
        while b.take(1 << 20, 2.0, t) {}
        while b.take(0, 2.0, t) {}
        assert_eq!(st.put_unopened(&gid.0, alice_key.clone(), alice_joined, 999, ep, 999, vec![0u8; MAX_UNOPENED_PER_AUTHOR_BYTES]).unwrap(), PutUnopened::Stored);
        put(&st.provider, &cursor_key(&gid.0, ep, &url), &0u64).unwrap();
    }
    let roles = vec![TagRole::GroupEpoch { gid: gid.0.clone(), epoch: ep, outer_aead_key: ec.keys.outer_aead_key }];
    let mut eph = WatchCursors::default();
    let tok = bob.inner.carrier.store_epoch_gen(&url).token().unwrap();
    let bp_page = PullPage { items: vec![PulledItem { cursor: Cursor::from_u64(5), wire }], next_cursor: Cursor::from_u64(5), has_more: false, store_epoch: None };
    assert_eq!(bob.inner.carrier.ingest_pull_page(&bob.inner, &url, ec.keys.tag, &roles, &bp_page, 5, &mut eph, tok), IngestOutcome::Backpressure);
    assert!(get::<u64>(&bob.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap().unwrap_or(0) < 5);

    // 2. Monotonicity + evicted epoch non-resurrection + L1 empty-page ephemeral skip (incl. u64::MAX clamp).
    put(&bob.inner.lock().provider, &cursor_key(&gid.0, ep, &url), &10u64).unwrap();
    let empty_page = |n: u64| PullPage { items: vec![], next_cursor: Cursor::from_u64(n), has_more: false, store_epoch: None };
    bob.inner.carrier.ingest_pull_page(&bob.inner, &url, ec.keys.tag, &roles, &empty_page(3), 3, &mut eph, tok);
    assert_eq!(get::<u64>(&bob.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(), Some(10));
    let ev_roles = vec![TagRole::GroupEpoch { gid: gid.0.clone(), epoch: ep + 99, outer_aead_key: ec.keys.outer_aead_key }];
    bob.inner.carrier.ingest_pull_page(&bob.inner, &url, ec.keys.tag, &ev_roles, &empty_page(3), 7, &mut eph, tok);
    assert_eq!(get::<u64>(&bob.inner.lock().provider, &cursor_key(&gid.0, ep + 99, &url)).unwrap(), None);

    bob.inner.carrier.ingest_pull_page(&bob.inner, &url, ec.keys.tag, &roles, &empty_page(u64::MAX), u64::MAX, &mut eph, tok);
    assert_eq!((get::<u64>(&bob.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(), eph.ephemeral_for(&ec.keys.tag)), (Some(10), Some(7)));
    bob.inner.carrier.ingest_pull_page(&bob.inner, &url, ec.keys.tag, &roles, &empty_page(500_000), 500_000, &mut eph, tok);
    assert_eq!((get::<u64>(&bob.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(), eph.ephemeral_for(&ec.keys.tag)), (Some(10), Some(500_000)));

    // Evicted tag does not spin watcher, yet subsequent real item advances durable cursor.
    put(&bob.inner.lock().provider, &cursor_key(&gid.0, ep, &url), &0u64).unwrap();
    let d1 = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, 99, b"old1").unwrap();
    mock.inner.put(&ec.keys.tag, &ec.keys.write_sk, d1).await.unwrap();
    mock.inner.evict_tag(&ec.keys.tag);
    let ev_head = mock.inner.pull(&ec.keys.tag, &Cursor::default(), 1).await.unwrap().next_cursor.as_u64().unwrap();
    mock.pull_count.store(0, Ordering::SeqCst);
    bob.inner.carrier.sync_subscriptions(&bob.inner);
    sleep(Duration::from_millis(250)).await;
    assert!((1..=3).contains(&mock.pull_count.load(Ordering::SeqCst)));
    assert_eq!(get::<u64>(&bob.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(), Some(0));
    let real3 = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, 99, b"new3").unwrap();
    mock.inner.put(&ec.keys.tag, &ec.keys.write_sk, real3).await.unwrap();
    eventually("post-evict real item advances cursor", Duration::from_secs(5), || {
        get::<u64>(&bob.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap().unwrap_or(0) > ev_head
    })
    .await;
    shutdown_all([alice, bob]).await;

    // 3. 3x 11.5 MiB offline catch-up: 2 open immediately, 3rd buffers in SQLite unopened, all 3 deliver after refill!
    let net2 = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let alice2 = net2.start_mem(1).await.0;
    let bob2 = net2.start_db(&bob_db, 2).await.0;
    let gid2 = net2.join_pair(&alice2, &bob2).await;
    bob2.shutdown().await.unwrap();

    let big = "a".repeat(11_500_000);
    let mut ids = Vec::new();
    for idx in 0..3 {
        alice2.inner.lock().group_mut(&gid2.0).unwrap().sending = Bucket::default();
        let before = net2.carrier.item_count();
        ids.push(alice2.send(&gid2.0, &serde_json::json!({ "type": "message", "idx": idx, "blob": big }), None).await.unwrap());
        eventually("big msg landed", Duration::from_secs(30), || net2.carrier.item_count() > before).await;
    }
    let bob2 = net2.start_db(&bob_db, 2).await.0;
    eventually("2 delivered + 3rd buffered", Duration::from_secs(30), || {
        let st = bob2.inner.lock();
        st.message(&gid2.0, &ids[0].0).unwrap().is_some()
            && st.message(&gid2.0, &ids[1].0).unwrap().is_some()
            && (st.message(&gid2.0, &ids[2].0).unwrap().is_some() || !st.group(&gid2.0).unwrap().unopened_meta.is_empty())
    })
    .await;
    {
        let mut st = bob2.inner.lock();
        st.group_mut(&gid2.0).unwrap().buckets.clear();
        bob2.inner.open_unopened(&mut st, &gid2.0).unwrap();
        bob2.inner.deliver_ready(&mut st, &gid2.0).unwrap();
    }
    for id in &ids {
        assert!(bob2.message(&gid2.0, &id.0).unwrap().is_some());
    }
    shutdown_all([alice2, bob2]).await;
}

/// Forged intros never consume sliding-window quota; shutdown aborts outbox workers & guards callbacks;
/// `ensure_epoch_keys` prunes old `epoch_quotas` & no-op `refresh_directories` stays quiet; `trigger_wakeup` records
/// pending hints and applies cooldown on no-op.
#[tokio::test(flavor = "multi_thread")]
async fn intro_cooldown_shutdown_guards_quota_pruning_and_wakeup() {
    let net = TestNet::new();
    let url = net.default_url();
    let (alice, bob) = (net.start_mem(1).await.0, net.start_mem(2).await.0);
    let gid = net.join_pair(&alice, &bob).await;

    // 1. Trigger wakeup records pending hint, advances epoch, and applies cooldown on no-op.
    let ep1 = bob.epoch(&gid.0).unwrap();
    alice.inner.lock().group_mut(&gid.0).unwrap().epochs.retain(|&e, _| e == ep1);
    alice.inner.carrier.shutdown();
    bob.inner.carrier.wakeup.lock().unwrap().in_flight.insert(gid.0.clone());
    bob.inner.carrier.trigger_wakeup(&bob.inner, gid.0.clone(), ep1);
    assert!(bob.inner.carrier.wakeup.lock().unwrap().pending.contains(&gid.0));
    {
        let mut w = bob.inner.carrier.wakeup.lock().unwrap();
        w.in_flight.clear();
        w.pending.clear();
    }
    let bob_key = bob.key();
    alice.change_settings(&gid.0, |s| s.admins.push(bob_key.clone())).await.unwrap();
    let ep2 = alice.epoch(&gid.0).unwrap();
    bob.inner.carrier.trigger_wakeup(&bob.inner, gid.0.clone(), ep1);
    eventually("wakeup advances epoch", Duration::from_secs(5), || {
        let w = bob.inner.carrier.wakeup.lock().unwrap();
        !w.in_flight.contains(&gid.0) && !w.pending.contains(&gid.0) && bob.epoch(&gid.0).unwrap() == ep2
    })
    .await;
    bob.inner.carrier.wakeup.lock().unwrap().cooldowns.clear();
    bob.inner.carrier.trigger_wakeup(&bob.inner, gid.0.clone(), ep2);
    eventually("no-op wakeup cooldown", Duration::from_secs(5), || {
        let w = bob.inner.carrier.wakeup.lock().unwrap();
        !w.in_flight.contains(&gid.0) && w.cooldowns.contains_key(&(gid.0.clone(), ep2))
    })
    .await;

    // 2. Forged intros never arm 10 s cooldown; honest intro enforces 10 s cooldown on MonoClock.
    stop_node_tasks(&alice).await;
    stop_node_tasks(&bob).await;
    let (bj, ep, cap) = {
        let st = bob.inner.lock();
        let g = st.group(&gid.0).unwrap();
        (g.mls.joined(&bob_key.0).unwrap(), g.mls.epoch(), g.mls.capability(&st.provider).unwrap())
    };
    let make_intro = |ver: u64, ok: bool| {
        let st = bob.inner.lock();
        let body = serde_json::to_vec(&Intro { group: gid.clone(), member: bob_key.clone(), joined: bj, version: ver, shown: Shown { epoch: ep, capability: cap }, text: Some(format!("v{ver}")), routes: Default::default() }).unwrap();
        let sig = if ok { st.session.sign(&[INTRO, &body].concat()) } else { vec![0xBB; 64] };
        Signed { body: Bytes(body), sig: Bytes(sig) }
    };
    {
        let mut st = alice.inner.lock();
        st.group_mut(&gid.0).unwrap().intro_limiter.clear();
        for i in 0..10u64 {
            assert!(!st.ingest_intro(&gid.0, make_intro(u64::MAX - i, false)).unwrap());
        }
        let v0 = now() + 1_000_000;
        // Forged sigs never consume budget; up to `MAX_INTROS_PER_WINDOW` valid updates (e.g. present + intro set/clear)
        // succeed in a burst, then the next update within 60 s is rate-limited until the window elapses.
        for i in 0..crate::carrier::peer::MAX_INTROS_PER_WINDOW as u64 {
            assert!(st.ingest_intro(&gid.0, make_intro(v0 + i, true)).unwrap());
        }
        let limit = crate::carrier::peer::MAX_INTROS_PER_WINDOW as u64;
        assert!(!st.ingest_intro(&gid.0, make_intro(v0 + limit, true)).unwrap());
        st.advance_mono_ms(crate::carrier::peer::INTRO_WINDOW_MS);
        assert!(st.ingest_intro(&gid.0, make_intro(v0 + limit + 1, true)).unwrap());

        // 3. F49: `ensure_epoch_keys` prunes old `epoch_quotas`; no-op `refresh_directories` stays quiet.
        let g = st.group_mut(&gid.0).unwrap();
        g.epoch_quotas.insert((Bytes(vec![1; 32]), 0, 0), AuthorEpochQuota { msgs: 5, bytes: 100, chat_msgs: 5, chat_bytes: 100 });
        g.epoch_quotas.insert((Bytes(vec![1; 32]), 0, ep), AuthorEpochQuota { msgs: 2, bytes: 50, chat_msgs: 2, chat_bytes: 50 });
        g.epochs.remove(&ep);
        st.ensure_epoch_keys(&gid.0).unwrap();
        assert!(!st.group(&gid.0).unwrap().epoch_quotas.contains_key(&(Bytes(vec![1; 32]), 0, 0)));
        assert!(st.group(&gid.0).unwrap().epoch_quotas.contains_key(&(Bytes(vec![1; 32]), 0, ep)));
    }
    alice.inner.refresh_directories().await;
    let _ = timeout(Duration::from_millis(1), alice.inner.poke.notified()).await;
    {
        let poked = alice.inner.poke.notified();
        tokio::pin!(poked);
        poked.as_mut().enable();
        alice.inner.refresh_directories().await;
        assert!(timeout(Duration::from_millis(40), poked).await.is_err());
    }
    shutdown_all([alice, bob]).await;

    // 4. Shutdown aborts in-flight outbox workers and makes post-shutdown callbacks no-ops.
    let mock = MockCarrier::new();
    *mock.put_delay.lock().unwrap() = Duration::from_secs(10);
    let node = net.start_mock(3, mock.clone()).await.0;
    let gid3 = node.create(net.settings()).unwrap();
    node.send(&gid3.0, &msg("slow"), None).await.unwrap();
    eventually("put entered", Duration::from_secs(2), || mock.put_count.load(Ordering::SeqCst) > 0).await;
    let before = mock.inner.item_count();
    node.shutdown().await.unwrap();
    let tok = node.inner.carrier.store_epoch_gen(&url).token().unwrap();
    let comp = node.inner.carrier.complete_carrier_success(&node.inner, &url, Some("abcdef0123456789".into()), tok);
    assert!(!comp.recovered && !comp.wiped);
    node.inner.carrier.record_error(&node.inner, &url, None, &CarrierError::Timeout);
    assert!(!node.inner.carrier.on_store_epoch_changed(&node.inner, &url, "abcdef0123456789"));
    assert_eq!(mock.inner.item_count(), before);
}

/// Join-request semaphore saturation and per-invite rate limit cap `WatchCursors` ephemeral cursor and retry cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn m2_join_request_backpressure_caps_ephemeral_cursor_and_retries() {
    let net = TestNet::new();
    let url = net.default_url();
    let (alice, bob) = (net.start_mem(1).await.0, net.start_mem(2).await.0);
    let gid = alice.create(net.settings()).unwrap();
    let invite = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    let invite_hash: [u8; 32] = lmk_core::group::Invited::new(Bytes(invite.by.to_vec()), invite.joined, &invite.secret).hash(&invite.group).0.try_into().unwrap();
    use lmk_proto::hybrid;
    let req_ch = hybrid::request_keys(&invite.group, &invite_hash, &invite.invite_pk);
    let keys = alice.inner.lock().invite_sks[&(gid.0.clone(), invite_hash)].keys.clone();
    let super::peer::InviteKeys::Hybrid { seed, .. } = &keys else { panic!("expected hybrid") };
    let public = hybrid::public_key(seed);
    stop_node_tasks(&alice).await;
    alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);

    let make_item = |seq: u64| {
        let join = lmk_proto::peer::Join { group: gid.clone(), by: Bytes(invite.by.to_vec()), joined: invite.joined, secret: Bytes(invite.secret.to_vec()), key_package: Bytes(vec![seq as u8; 32]), leave: None };
        let (ct, shared) = hybrid::encapsulate(&public).unwrap();
        let wire = hybrid::seal_request(&req_ch.tag, &invite.invite_pk, &ct, &shared, &serde_json::to_vec(&join).unwrap()).unwrap();
        PulledItem { cursor: Cursor::from_u64(seq), wire }
    };

    let held: Vec<_> = (0..(MAX_CONCURRENT_JOIN_HANDLERS - 2)).map(|_| alice.inner.carrier.join_handler_sem.clone().try_acquire_owned().unwrap()).collect();
    let roles = vec![TagRole::InviteReq { gid: gid.0.clone(), invite_hash, keys }];
    let mut eph = WatchCursors::default();
    let tok = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
    let p1 = PullPage { items: (1..=6).map(make_item).collect(), next_cursor: Cursor::from_u64(6), has_more: false, store_epoch: None };
    assert_eq!(alice.inner.carrier.ingest_pull_page(&alice.inner, &url, req_ch.tag, &roles, &p1, 6, &mut eph, tok), IngestOutcome::Backpressure);
    assert_eq!((eph.ephemeral_for(&req_ch.tag), alice.inner.join_req_times.lock().unwrap().count(&(gid.0.clone(), invite_hash))), (Some(2), 2));
    drop(held);
    eventually("permits released", Duration::from_secs(5), || alice.inner.carrier.join_handler_sem.available_permits() == MAX_CONCURRENT_JOIN_HANDLERS).await;

    let p2 = PullPage { items: (3..=6).map(make_item).collect(), next_cursor: Cursor::from_u64(6), has_more: false, store_epoch: None };
    assert_eq!(alice.inner.carrier.ingest_pull_page(&alice.inner, &url, req_ch.tag, &roles, &p2, 6, &mut eph, tok), IngestOutcome::Ok);
    assert_eq!(eph.ephemeral_for(&req_ch.tag), Some(6));
    eventually("permits released 2", Duration::from_secs(5), || alice.inner.carrier.join_handler_sem.available_permits() == MAX_CONCURRENT_JOIN_HANDLERS).await;

    alice.inner.join_req_times.lock().unwrap().fill_for_test((gid.0.clone(), invite_hash), now());
    let p3 = PullPage { items: vec![make_item(7)], next_cursor: Cursor::from_u64(7), has_more: false, store_epoch: None };
    assert_eq!(alice.inner.carrier.ingest_pull_page(&alice.inner, &url, req_ch.tag, &roles, &p3, 7, &mut eph, tok), IngestOutcome::Backpressure);
    assert_eq!(eph.ephemeral_for(&req_ch.tag), Some(6));
    alice.shutdown().await.unwrap();

    // End-to-end join waits while all permits are held and succeeds once released.
    let alice2 = net.start_mem(3).await.0;
    let gid2 = alice2.create(net.settings()).unwrap();
    let inv2 = alice2.invite(&gid2.0, INVITE_VALID, None).await.unwrap();
    let all: Vec<_> = (0..MAX_CONCURRENT_JOIN_HANDLERS).map(|_| alice2.inner.carrier.join_handler_sem.clone().try_acquire_owned().unwrap()).collect();
    let bj = tokio::spawn(async move { let r = bob.join(&inv2, None).await; let _ = bob.shutdown().await; r });
    sleep(Duration::from_millis(200)).await;
    assert!(!bj.is_finished());
    drop(all);
    assert_eq!(timeout(Duration::from_secs(10), bj).await.unwrap().unwrap().unwrap(), gid2);
    alice2.shutdown().await.unwrap();
}

/// Outbox worker handles targeted 429, non-semantic 403 retry, semantic 400 `SendFailed` without wedging,
/// Tag vs Other 507 StorageFull (never tripping breaker), headerless carrier 507 Tag unstranding, and SQLite
/// I/O backoff without destroying rows.
#[tokio::test(flavor = "multi_thread")]
async fn outbox_429_403_400_scoped_507_headerless_and_sqlite_backoff() {
    // 1. Targeted 429, non-semantic 403 retry, and semantic 400 SendFailed.
    {
        let net = TestNet::new();
        let url = net.default_url();
        let mock = MockCarrier::new();
        let (alice, mut a_ev) = net.start_mock(1, mock.clone()).await;
        let (bob, mut b_ev) = net.start_mock(2, mock.clone()).await;
        let gid = net.join_pair(&alice, &bob).await;
        sleep(Duration::from_millis(80)).await;
        while a_ev.try_recv().is_ok() {}
        let ep = alice.epoch(&gid.0).unwrap();
        let ec = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep].clone();
        let (tag_m, aead) = (ec.keys.tag, ec.keys.outer_aead_key);

        let rem_429 = Arc::new(AtomicUsize::new(2));
        mock.set_put_hook(Some(held_inline_put_hook(tag_m, aead, rem_429.clone(), CarrierError::RateLimited { retry_after: Some(Duration::from_millis(250)) })));
        let mut ids = Vec::new();
        for i in 1..=3 {
            ids.push(alice.send(&gid.0, &msg(&format!("rl-{i}")), None).await.unwrap());
        }
        let mut rec = Vec::new();
        wait_event(&mut b_ev, Duration::from_secs(10), |e| match e {
            Event::Message(m) => { rec.push(m.id); (rec.len() == 3).then_some(()) }
            _ => None,
        }).await;
        assert_eq!((rec, rem_429.load(Ordering::SeqCst), alice.inner.carrier.is_open(&url)), (ids, 0, false));

        // Transient 403 retries and delivers; semantic 400 fails immediately & advances FIFO.
        mock.set_put_hook(Some(held_inline_put_hook(tag_m, aead, Arc::new(AtomicUsize::new(1)), CarrierError::Rejected(403, "proxy 403".into()))));
        let id_403 = alice.send(&gid.0, &msg("retry-403"), None).await.unwrap();
        eventually("403 delivered", Duration::from_secs(10), || bob.message(&gid.0, &id_403.0).unwrap().is_some()).await;

        mock.set_put_hook(Some(held_inline_put_hook(tag_m, aead, Arc::new(AtomicUsize::new(1)), CarrierError::Rejected(400, "permanent".into()))));
        let bad_id = alice.send(&gid.0, &msg("perm-400"), None).await.unwrap();
        let _ok_id = alice.send(&gid.0, &msg("after-400"), None).await.unwrap();
        wait_event(&mut a_ev, Duration::from_secs(5), |ev| matches!(ev, Event::SendFailed { group, id, .. } if group == gid && id == bad_id).then_some(())).await;
        assert!(alice.inner.read_state().record(&gid.0, &bad_id.0).unwrap().unwrap().send_failed);
        eventually("FIFO drained past 400", Duration::from_secs(5), || outbox_empty(&alice, &gid.0)).await;
        mock.set_put_hook(None);
        shutdown_all([alice, bob]).await;
    }

    // 2. Scoped 507 Tag (rotates, never trips breaker, fails old row, uploads e+1) vs Other (no rotation, no breaker trip)
    //    + headerless carrier 507 Tag unstranding.
    {
        let net = TestNet::new();
        let url = net.default_url();
        let mock = MockCarrier::wrap(net.carrier.clone());
        mock.strip_store_epoch.store(true, Ordering::SeqCst);
        let (alice, mut a_ev) = net.start_mock(1, mock.clone()).await;
        let bob = net.start_mock(2, mock.clone()).await.0;
        let gid = net.join_pair(&alice, &bob).await;
        let ep0 = alice.epoch(&gid.0).unwrap();
        let tag0 = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep0].keys.tag;

        // First verify Other-scoped 507 does not rotate or trip breaker, emits a warning, and honors Retry-After on new sends.
        mock.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::StorageFull { scope: StorageFullScope::Other, retry_after: Some(Duration::from_secs(60)) }))));
        let _ = alice.send(&gid.0, &msg("global-full"), None).await.unwrap();
        eventually("other 507 attempted", Duration::from_secs(5), || mock.put_count.load(Ordering::SeqCst) > 0).await;
        wait_event(&mut a_ev, Duration::from_secs(5), |ev| {
            matches!(ev, Event::Warning { group: Some(g), text } if g == gid && text.contains("carrier storage full")).then_some(())
        }).await;
        let puts_after_first = mock.put_count.load(Ordering::SeqCst);
        let _ = alice.send(&gid.0, &msg("queued-behind-507"), None).await.unwrap();
        sleep(Duration::from_millis(120)).await;
        assert_eq!(mock.put_count.load(Ordering::SeqCst), puts_after_first, "new enqueue must not hammer carrier inside 507 Retry-After");
        assert_eq!(alice.epoch(&gid.0).unwrap(), ep0);
        assert!(!alice.inner.read_state().group(&gid.0).unwrap().self_rotate);
        assert!(alice.inner.carrier.registry.try_acquire_attempt(&url).is_some());
        mock.set_put_hook(None);
        alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
        eventually("other cleared", Duration::from_secs(5), || outbox_empty(&alice, &gid.0)).await;

        // Now fill `tag0` on headerless carrier -> Tag 507 self-rotates to `ep0 + 1`, fails `id_old`, delivers `id_new`!
        net.carrier.set_tag_full(&tag0, true);
        let id_old = alice.send(&gid.0, &msg("full-tag-old"), None).await.unwrap();
        eventually("507 Tag rotated", Duration::from_secs(10), || alice.epoch(&gid.0).unwrap() > ep0).await;
        assert!(alice.inner.carrier.registry.try_acquire_attempt(&url).is_some());
        bob.caught_up(&gid.0).await.unwrap();
        let id_new = alice.send(&gid.0, &msg("new-ep-ok"), None).await.unwrap();
        wait_event(&mut a_ev, Duration::from_secs(10), |ev| matches!(ev, Event::SendFailed { group, id, .. } if group == gid && id == id_old).then_some(())).await;
        eventually("new-ep delivered", Duration::from_secs(10), || bob.messages(&gid.0).unwrap().iter().any(|m| m.id == id_new)).await;

        // Verify Tag-scoped 507 on a large same-epoch row skips head-of-line so a smaller same-epoch row uploads immediately.
        let ep1 = alice.epoch(&gid.0).unwrap();
        let tag1 = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep1].keys.tag;
        mock.set_put_hook(Some(Arc::new(move |tag, wire| {
            (*tag == tag1 && wire.len() > 16 * 1024).then_some(CarrierError::StorageFull {
                scope: StorageFullScope::Tag,
                retry_after: Some(Duration::from_secs(60)),
            })
        })));
        let _big_id = alice.send(&gid.0, &msg(&"x".repeat(40_000)), None).await.unwrap();
        let small_id = alice.send(&gid.0, &msg("small-overtakes-tag-full"), None).await.unwrap();
        eventually("small row overtook Tag-full large row without 60s wait", Duration::from_secs(5), || {
            !alice.only_here(&gid.0).unwrap().iter().any(|(id, _)| *id == small_id)
        }).await;
        mock.set_put_hook(None);
        shutdown_all([alice, bob]).await;
    }

    // 3. SQLite I/O error on outbox delete backs off without destroying row or busy-spinning, then retires on recovery.
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("alice.db");
        let net = TestNet::new();
        let mock = MockCarrier::new();
        let (alice, mut ev) = net.start_db_mock(&db, 1, mock.clone()).await;
        let gid = alice.create(net.settings()).unwrap();
        exec_sql(&db, "CREATE TRIGGER fail_ob_del BEFORE DELETE ON lmk WHEN SUBSTR(OLD.key, 1, 17) = X'6e6f64652f6f7574626f785f6d6574612f' BEGIN SELECT RAISE(ABORT, 'injected delete failure'); END;");
        let mid = alice.send(&gid.0, &msg("sqlite-io"), None).await.unwrap();
        for _ in 0..10 {
            alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
            sleep(Duration::from_millis(50)).await;
        }
        assert!((1..=4).contains(&mock.put_count.load(Ordering::SeqCst)) && !outbox_empty(&alice, &gid.0));
        while let Ok(e) = ev.try_recv() {
            assert!(!matches!(e, Event::SendFailed { id, .. } if id == mid));
        }
        exec_sql(&db, "DROP TRIGGER fail_ob_del;");
        alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
        eventually("retired after SQLite recovery", Duration::from_secs(6), || outbox_empty(&alice, &gid.0)).await;
        alice.shutdown().await.unwrap();
    }
}

/// First-contact `None -> Some(ep)` persists without bumping `store_epoch_gen`; restart preloads `store_epoch` so
/// mismatch bumps gen & resets cursors unconditionally; in-flight PUT fenced against wipe retries exact bytes;
/// SQLite failure during reset rolls back atomically.
#[tokio::test(flavor = "multi_thread")]
async fn store_epoch_preload_first_contact_wipe_fence_and_atomic_reset_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("alice.db");
    let net = TestNet::new();
    let url = net.default_url();

    // 1. In-flight PUT fenced against wipe + atomic rollback on SQLite cursor reset error + first-contact no-bump.
    let mock = MockCarrier::new();
    mock.strip_store_epoch.store(true, Ordering::SeqCst);
    let store_ep = Arc::new(Mutex::new("ep-A".to_owned()));
    let put_calls = Arc::new(AtomicUsize::new(0));
    let first_entered = Arc::new(Notify::new());
    let first_release = Arc::new(Notify::new());
    {
        let inner = mock.inner.clone();
        let se = store_ep.clone();
        let pc = put_calls.clone();
        let ent = first_entered.clone();
        let rel = first_release.clone();
        mock.set_async_put_hook(Some(Arc::new(move |tag, wire| {
            let inner = inner.clone();
            let se = se.clone();
            let pc = pc.clone();
            let ent = ent.clone();
            let rel = rel.clone();
            Box::pin(async move {
                if pc.fetch_add(1, Ordering::SeqCst) == 0 {
                    let pre = se.lock().unwrap().clone();
                    ent.notify_one();
                    rel.notified().await;
                    return Some(Ok(Some(pre)));
                }
                let _ = inner.put(&tag, &SigningKey::from_bytes(&[1; 32]), wire).await;
                Some(Ok(Some(se.lock().unwrap().clone())))
            })
        })));
    }
    let alice = net.start_db_mock(&db, 1, mock.clone()).await.0;
    let gid = alice.create(net.settings()).unwrap();

    // First-contact `None -> Some(ep)` persists without bumping `store_epoch_gen`.
    let new_u = "https://first-contact.example";
    let g_new = alice.inner.carrier.store_epoch_gen(new_u);
    let t0 = g_new.token().unwrap();
    let c0 = alice.inner.carrier.complete_carrier_success(&alice.inner, new_u, Some("ep-1".into()), t0);
    assert!(!c0.wiped && !c0.persist_failed && g_new.still(&t0));
    assert_eq!(get::<String>(&alice.inner.read_state().provider, &super::keys::store_epoch_key(new_u)).unwrap().as_deref(), Some("ep-1"));

    let tok = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
    let _ = alice.inner.carrier.complete_carrier_success(&alice.inner, &url, Some("ep-A".into()), tok);

    let entered = first_entered.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();
    alice.send(&gid.0, &msg("fenced-put"), None).await.unwrap();
    if put_calls.load(Ordering::SeqCst) == 0 {
        timeout(Duration::from_secs(5), entered).await.unwrap();
    }
    *store_ep.lock().unwrap() = "ep-B".into();
    assert!(alice.inner.carrier.on_store_epoch_changed(&alice.inner, &url, "ep-B"));
    first_release.notify_one();
    eventually("retried on ep-B", Duration::from_secs(5), || outbox_empty(&alice, &gid.0)).await;
    assert!(put_calls.load(Ordering::SeqCst) >= 2);
    assert_eq!(get::<String>(&alice.inner.read_state().provider, &super::keys::store_epoch_key(&url)).unwrap().as_deref(), Some("ep-B"));

    // Atomic SQLite rollback on cursor reset failure, then unconditional second wipe reset inside cooldown.
    let ep = alice.epoch(&gid.0).unwrap();
    put(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url), &99u64).unwrap();
    exec_sql(&db, "CREATE TRIGGER fail_cur BEFORE INSERT ON lmk WHEN SUBSTR(NEW.key, 1, 20) = X'6e6f64652f636172726965722f637572736f722f' BEGIN SELECT RAISE(ABORT, 'injected cursor reset fail'); END;");
    assert!(!alice.inner.carrier.on_store_epoch_changed(&alice.inner, &url, "ep-C"));
    assert_eq!(get::<String>(&alice.inner.read_state().provider, &super::keys::store_epoch_key(&url)).unwrap().as_deref(), Some("ep-B"));
    assert_eq!(get::<u64>(&alice.inner.read_state().provider, &cursor_key(&gid.0, ep, &url)).unwrap(), Some(99));
    exec_sql(&db, "DROP TRIGGER fail_cur;");
    *store_ep.lock().unwrap() = "ep-C".into();
    assert!(alice.inner.carrier.on_store_epoch_changed(&alice.inner, &url, "ep-C"));
    assert_eq!(get::<u64>(&alice.inner.read_state().provider, &cursor_key(&gid.0, ep, &url)).unwrap(), Some(0));

    // Seed cursor=42 + store_epoch="ep-old" and restart -> eager preload detects mismatch immediately!
    put(&alice.inner.lock().provider, &super::keys::store_epoch_key(&url), &"ep-old".to_owned()).unwrap();
    put(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url), &42u64).unwrap();
    alice.shutdown().await.unwrap();

    let alice2 = net.start_db(&db, 1).await.0;
    let ep_gen = alice2.inner.carrier.store_epoch_gen(&url);
    let t_pre = ep_gen.token().unwrap();
    let comp = alice2.inner.carrier.complete_carrier_success(&alice2.inner, &url, Some("ep-new".into()), t_pre);
    assert!(comp.wiped && !ep_gen.still(&t_pre));
    assert_eq!(get::<u64>(&alice2.inner.read_state().provider, &cursor_key(&gid.0, ep, &url)).unwrap(), Some(0));
    alice2.shutdown().await.unwrap();

    // PUT-driven wipe clears watcher ephemeral cursors so joiner at post-wipe seq 1 succeeds!
    let net3 = TestNet::new();
    let u3 = net3.default_url();
    let (a3, b3) = (net3.start_mem(1).await.0, net3.start_mem(2).await.0);
    let g3 = a3.create(net3.settings()).unwrap();
    let inv = a3.invite(&g3.0, INVITE_VALID, None).await.unwrap();
    let ih: [u8; 32] = lmk_core::group::Invited::new(Bytes(inv.by.to_vec()), inv.joined, &inv.secret).hash(&inv.group).0.try_into().unwrap();
    let rch = lmk_proto::hybrid::request_keys(&inv.group, &ih, &inv.invite_pk);
    let dum = vec![0; 4096];
    net3.carrier.put(&rch.tag, &rch.write_sk, dum).await.unwrap();
    sleep(Duration::from_millis(120)).await;
    let _ = net3.carrier.wipe();
    let ep3 = a3.epoch(&g3.0).unwrap();
    let ec3 = a3.inner.read_state().group(&g3.0).unwrap().epochs[&ep3].clone();
    let pw = sf::seal_v1(&ec3.keys.tag, &ec3.keys.outer_aead_key, &ec3.keys.nonce_key, 99, b"probe").unwrap();
    let (wpk, psig) = sf::put_signature_bytes(&ec3.keys.write_sk, &ec3.keys.tag, &pw);
    let mut out = PutOutcome::AdmissionWait;
    for _ in 0..20 {
        out = a3.inner.carrier.put_signed_once(&a3.inner, &u3, &ec3.keys.tag, &wpk, &psig, pw.clone()).await;
        if !matches!(out, PutOutcome::AdmissionWait) { break; }
        sleep(Duration::from_millis(5)).await;
    }
    assert!(matches!(out, PutOutcome::Ok(_)), "unexpected put outcome: {out:?}");
    assert_eq!(b3.join(&inv, None).await.unwrap(), g3);
    shutdown_all([a3, b3]).await;
}

/// Transient pull blip retries promptly; outer pre-pull timeout leaves breaker clean (Closed & HalfOpen);
/// paginated EvictPull leaves `rec.lost` empty; blackholed EvictPull times out cleanly & records `catchup_since`.
#[tokio::test(flavor = "multi_thread")]
async fn evict_pull_transient_retry_pagination_and_clean_timeout_breaker() {
    // 1. Transient pull blip retries promptly + partial multi-target Evict arms short backoff.
    {
        let net = TestNet::new();
        let mock = MockCarrier::new();
        let (alice, bob) = (net.start_mock(1, mock.clone()).await.0, net.start_mock(2, mock.clone()).await.0);
        let gid = net.join_pair(&alice, &bob).await;
        admit_dev(&alice, &gid.0, 101).await;
        bob.caught_up(&gid.0).await.unwrap();
        let ep_before = bob.epoch(&gid.0).unwrap();

        mock.fail_pulls.store(1, Ordering::SeqCst);
        timeout(Duration::from_secs(8), async {
            admit_dev(&alice, &gid.0, 102).await;
            bob.caught_up(&gid.0).await.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(bob.epoch(&gid.0).unwrap(), ep_before + 1);

        let mut evict = crate::reading::Evict::default();
        let (u_ok, u_bad) = ("https://ok.example".to_owned(), "https://bad.example".to_owned());
        assert!(matches!(evict.arm(50_000, 30_000, 5, &[u_ok.clone(), u_bad.clone()], &[]), crate::reading::ArmOutcome::Emit(_)));
        assert!(evict.merge_outcomes(5, vec![
            crate::reading::EvictOutcome { epoch: 1, carrier_url: u_ok, ok: true, token: Some(super::GenToken::test_dummy()) },
            crate::reading::EvictOutcome { epoch: 2, carrier_url: u_bad.clone(), ok: false, token: None },
        ], &[u_bad], 50_010));
        evict.pull_done(5);
        evict.arm_retry_backoff(50_010, None);
        assert!(evict.next_wakeup().is_some_and(|w| w < 55_000));
        shutdown_all([alice, bob]).await;
    }

    // 2. Outer pre-pull timeout leaves breaker clean (Closed & HalfOpen) + blackholed `run_evict_pull` select timeout.
    {
        let net = TestNet::new();
        let url = "https://v0285-prepull.example".to_owned();
        let mock = MockCarrier::new();
        let cursors = Arc::new(Mutex::new(Vec::<u64>::new()));
        let hang_imm = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let page1_item: Arc<Mutex<Option<PulledItem>>> = Arc::new(Mutex::new(None));
        let scripted = Arc::new(AtomicBool::new(false));
        {
            let (sc, cur, hi, dr, p1) = (scripted.clone(), cursors.clone(), hang_imm.clone(), dropped.clone(), page1_item.clone());
            mock.set_async_pull_hook(Some(Arc::new(move |_tag, cursor, _limit| {
                let (sc, cur, hi, dr, p1) = (sc.load(Ordering::SeqCst), cur.clone(), hi.load(Ordering::SeqCst), dr.clone(), p1.clone());
                Box::pin(async move {
                    if !sc { return None; }
                    let idx = { let mut v = cur.lock().unwrap(); let i = v.len(); v.push(cursor.as_u64().unwrap_or(0)); i };
                    if !hi && idx == 0 {
                        let item = p1.lock().unwrap().clone().unwrap();
                        return Some(Ok(PullPage { items: vec![item], next_cursor: Cursor::from_u64(10), has_more: true, store_epoch: Some("stable".into()) }));
                    }
                    let _g = crate::Defer::new(move || dr.store(true, Ordering::SeqCst));
                    std::future::pending::<()>().await;
                    unreachable!()
                })
            })));
        }
        let alice = net.start_cfg(net.config_single_mock(1, &url, mock)).await.0;
        let gid = alice.create(net.mailbox_settings(&url)).unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        alice.inner.block_spawns.store(true, Ordering::SeqCst);
        alice.inner.carrier.block_spawns.store(true, Ordering::SeqCst);
        stop_node_tasks(&alice).await;
        alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);

        let ep = alice.epoch(&gid.0).unwrap();
        let ec = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep].clone();
        alice.inner.lock().provider.delete(&cursor_key(&gid.0, ep, &url)).unwrap();
        let tok = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
        let _ = alice.inner.carrier.complete_carrier_success(&alice.inner, &url, Some("stable".into()), tok);
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_HELD_INLINE, b"p1").unwrap();
        *page1_item.lock().unwrap() = Some(PulledItem { cursor: Cursor::from_u64(10), wire });
        scripted.store(true, Ordering::SeqCst);

        assert!(timeout(Duration::from_millis(80), alice.inner.carrier.pull_current(&alice.inner, &gid.0, lmk_carrier::PULL_TIMEOUT)).await.is_err());
        assert!(dropped.load(Ordering::SeqCst) && *cursors.lock().unwrap() == vec![0, 10]);
        assert_eq!(alice.inner.carrier.breaker_failures(&url), Some(0));

        // HalfOpen probe cancelled without escalating trips.
        dropped.store(false, Ordering::SeqCst);
        hang_imm.store(true, Ordering::SeqCst);
        let t0 = alice.inner.mono.ms();
        alice.inner.carrier.registry.force_open_for_test(&url, 1, t0, t0);
        assert!(timeout(Duration::from_millis(80), alice.inner.carrier.pull_current(&alice.inner, &gid.0, lmk_carrier::PULL_TIMEOUT)).await.is_err());
        assert!(dropped.load(Ordering::SeqCst) && alice.inner.carrier.breaker_trips(&url) == Some(1));
        assert!(alice.inner.carrier.try_acquire_attempt(&url).is_some());

        // Blackholed `run_evict_pull` times out via `tokio::select!` without `record_error` and records `catchup_since`.
        alice.inner.carrier.registry.force_closed_for_test(&url, 0);
        let pos = alice.inner.read_state().group(&gid.0).unwrap().rec.position + 1;
        let now_m = alice.inner.mono.ms();
        assert!(matches!(alice.inner.lock().group_mut(&gid.0).unwrap().evict.arm(now_m, 60, pos, std::slice::from_ref(&url), &[]), crate::reading::ArmOutcome::Emit(_)));
        alice.inner.carrier.run_evict_pull(&alice.inner, gid.0.clone(), pos, vec![super::sweep::EvictTarget {
            epoch: ep, tag: ec.keys.tag, outer_aead_key: ec.keys.outer_aead_key, carrier_url: url.clone(),
        }], now_m + 60).await;
        assert_eq!(alice.inner.carrier.breaker_failures(&url), Some(0));
        assert!(alice.inner.read_state().group(&gid.0).unwrap().evict.has_failed_url(&url));
        alice.shutdown().await.unwrap();
    }

    // 3. Paginated `EvictPull` (1 item/page) + transient pull blip delivers all retiring-epoch messages with zero `Lost`.
    {
        let net = TestNet::new();
        let url = "https://paged-evict.example".to_owned();
        let shared = MemoryCarrier::new();
        let bob_mock = MockCarrier::wrap(shared.clone());
        bob_mock.pull_page_cap.store(1, Ordering::SeqCst);
        bob_mock.fail_pulls.store(1, Ordering::SeqCst);
        let dir = tempfile::tempdir().unwrap();
        let bob_db = dir.path().join("bob.db");
        let alice = net.start_cfg(net.config_single_mock(1, &url, MockCarrier::wrap(shared.clone()))).await.0;
        let bob = net.start_db_cfg(&bob_db, net.config_single_mock(2, &url, MockCarrier::wrap(shared.clone()))).await.0;
        let gid = net.open_group(&alice, net.mailbox_settings(&url), &[&bob]).await;
        bob.shutdown().await.unwrap();

        let b0 = shared.item_count();
        let id1 = alice.send(&gid.0, &msg("m1"), None).await.unwrap();
        let id2 = alice.send(&gid.0, &msg("m2"), None).await.unwrap();
        eventually("2 msgs uploaded", Duration::from_secs(5), || shared.item_count() >= b0 + 2).await;
        for seed in [71u8, 72u8] { admit_dev(&alice, &gid.0, seed).await; }
        let (bob, mut bob_ev) = net.start_db_cfg(&bob_db, net.config_single_mock(2, &url, bob_mock)).await;
        bob.caught_up(&gid.0).await.unwrap();
        let ids: Vec<Bytes> = bob.messages(&gid.0).unwrap().into_iter().map(|m| m.id).collect();
        assert!(ids.contains(&id1) && ids.contains(&id2));
        while let Ok(ev) = bob_ev.try_recv() { assert!(!matches!(ev, Event::Lost(_)), "transient EvictPull failure emitted Lost"); }
        let st = bob.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(g.rec.lost.is_empty() && g.rec.authors.iter().all(|a| a.lost.is_empty()));
        drop(st);
        shutdown_all([alice, bob]).await;
    }
}

/// Unjudged garbage entry never destroys valid `e - 1` outbox row; permanent 400 on blocking own-outbox row wakes
/// waiting EvictPull; restarted node gates subscriptions & pre-startup outbox on `initial_head_checked` while
/// brand-new sends upload during P1 outage.
#[tokio::test(flavor = "multi_thread")]
async fn startup_heads_gate_unjudged_outbox_p1_outage_and_fail_wakes_evict() {
    // 1. Unjudged garbage entry preserves `e - 1` outbox row; semantic 400 wakes waiting `EvictPull`.
    {
        let net = TestNet::new();
        let url = net.default_url();
        let mock = MockCarrier::new();
        let (alice, mut a_ev) = net.start_mock(1, mock.clone()).await;
        let bob = net.start_mock(2, MockCarrier::wrap(mock.inner.clone())).await.0;
        let gid = net.join_pair(&bob, &alice).await;

        mock.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("hold".into())))));
        let m_prev = alice.send(&gid.0, &msg("survive-unjudged"), None).await.unwrap();
        admit_dev(&bob, &gid.0, 103).await;
        alice.caught_up(&gid.0).await.unwrap();
        let e_cur = alice.epoch(&gid.0).unwrap();

        let (cap, svc) = {
            let st = alice.inner.read_state();
            let g = st.group(&gid.0).unwrap();
            (st.capability(&g.rec.log.0).unwrap(), g.mls.settings().membership)
        };
        alice.inner.clients.client(&svc).unwrap().append(&cap, &[b"not-a-valid-commit".to_vec()]).await.unwrap();
        alice.inner.check_group_head_once(&gid.0).await;
        alice.caught_up(&gid.0).await.unwrap();
        assert_eq!(alice.epoch(&gid.0).unwrap(), e_cur);
        assert!(alice.only_here(&gid.0).unwrap().iter().any(|(id, _)| *id == m_prev));

        mock.set_put_hook(None);
        alice.inner.carrier.registry.force_closed_for_test(&url, 0);
        alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
        eventually("m_prev uploaded", Duration::from_secs(10), || outbox_empty(&alice, &gid.0)).await;
        while let Ok(ev) = a_ev.try_recv() {
            assert!(!matches!(ev, Event::SendFailed { id, .. } if id == m_prev));
        }

        // Semantic 400 on blocking own-outbox row wakes waiting EvictPull immediately.
        let rej = Arc::new(AtomicBool::new(false));
        let rf = rej.clone();
        mock.set_put_hook(Some(Arc::new(move |_, _| {
            if rf.load(Ordering::SeqCst) { Some(CarrierError::Rejected(400, "reject".into())) } else { Some(CarrierError::Transport("hold".into())) }
        })));
        let _ = alice.send(&gid.0, &msg("block-400"), None).await.unwrap();
        for seed in [104u8, 105u8] {
            admit_dev(&bob, &gid.0, seed).await;
            if seed == 104 { alice.caught_up(&gid.0).await.unwrap(); }
        }
        let _ = alice.inner.read_group(&gid.0).await;
        eventually("evict waiting", Duration::from_secs(5), || alice.inner.read_state().group(&gid.0).unwrap().evict.is_waiting()).await;
        rej.store(true, Ordering::SeqCst);
        alice.inner.carrier.registry.force_closed_for_test(&url, 0);
        alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
        timeout(Duration::from_secs(5), alice.caught_up(&gid.0)).await.unwrap().unwrap();
        assert_eq!(alice.epoch(&gid.0).unwrap(), e_cur + 2);
        shutdown_all([alice, bob]).await;
    }

    // 2. Startup `!initial_head_checked` holds pre-startup outbox + gates subscriptions while brand-new same-gid send uploads!
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("alice.db");
        let net = TestNet::new();
        let url = net.default_url();
        let mock = MockCarrier::new();
        mock.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("offline".into())))));
        let (gid, pre_id) = {
            let a = net.start_db_mock(&db, 1, mock.clone()).await.0;
            let gid = a.create(net.settings()).unwrap();
            let pre_id = a.send(&gid.0, &msg("pre-startup"), None).await.unwrap();
            a.shutdown().await.unwrap();
            (gid, pre_id)
        };

        mock.set_put_hook(None);
        let p1_down = Arc::new(AtomicBool::new(true));
        let mut cfg = net.config_with_mock(1, mock);
        cfg.post = net.post_gated(p1_down.clone());
        let alice2 = net.start_db_cfg(&db, cfg).await.0;
        sleep(Duration::from_millis(120)).await;
        assert!(!alice2.inner.read_state().group(&gid.0).unwrap().initial_head_checked);
        alice2.inner.carrier.sync_subscriptions(&alice2.inner);
        assert!(alice2.inner.carrier.subscriptions.lock().unwrap().get(&url).is_none_or(|m| m.is_empty()));

        // Fresh post-startup send in same `(gid, url)` uploads past held pre-startup row during P1 outage!
        let fresh_id = {
            let mut st = alice2.inner.lock();
            alice2.inner.send(&mut st, &gid.0, &msg("fresh-same-gid"), None, None).unwrap()
        };
        eventually("fresh uploaded", Duration::from_secs(5), || !alice2.only_here(&gid.0).unwrap().iter().any(|(id, _)| *id == fresh_id)).await;
        assert!(alice2.only_here(&gid.0).unwrap().iter().any(|(id, _)| *id == pre_id));

        // Restore P1 -> fast initial `/heads` retry verifies head, enables subscriptions, and drains pre-startup row!
        p1_down.store(false, Ordering::SeqCst);
        eventually("pre-startup drained", Duration::from_secs(10), || outbox_empty(&alice2, &gid.0)).await;
        assert!(alice2.inner.read_state().group(&gid.0).unwrap().initial_head_checked);
        alice2.inner.carrier.sync_subscriptions(&alice2.inner);
        assert!(alice2.inner.carrier.subscriptions.lock().unwrap().get(&url).is_some_and(|m| !m.is_empty()));
        alice2.shutdown().await.unwrap();
    }
}

/// `set_carrier(Directory)` resolves split-host/rotated URLs; stale `dir_carriers` never reverts carrier-neutral edits;
/// live directory rollback `A -> B -> A` re-adopts; demoted admin fails `NOT_ADMIN`; dead old carrier fails closed via `MonoClock`.
#[tokio::test(flavor = "multi_thread")]
async fn carrier_rotation_anti_flapping_demoted_admin_and_dead_old_carrier_mono() {
    let net = TestNet::new();
    let (url_a, url_b, url_c) = ("https://sf-a.rot.example".to_owned(), "https://sf-b.rot.example".to_owned(), "https://sf-c.rot.example".to_owned());
    let ca = net.add_carrier(&url_a);
    let (_cb, cc) = (net.add_carrier(&url_b), net.add_carrier(&url_c));
    let svc_key = net.public;
    net.directories.lock().unwrap().insert(net.domain.clone(), lmk_proto::directory::Directory { key: svc_key, carriers: vec![url_a.clone()] });

    let (alice, mut a_ev) = net.start_mem(1).await;
    alice.inner.wait_resumed().await;
    let (bob, mut b_ev) = net.start_mem(2).await;
    bob.inner.wait_resumed().await;

    let gid = net.open_group(&alice, net.mailbox_settings(&url_a), &[&bob]).await;
    alice.change_settings(&gid.0, |s| s.admins.push(bob.key())).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Unreachable & uncached Mailbox -> Directory fails clearly without mutating carrier.
    let saved = net.directories.lock().unwrap().remove(&net.domain).unwrap();
    assert!(alice.set_carrier(&gid.0, Carrier::Directory).await.is_err());
    assert_eq!(alice.carrier(&gid.0).unwrap(), url_a);

    // Restored directory advertising `url_b` -> adopts `url_b`; stale cached `url_a` (`verified_mono = 0`) never reverts!
    net.directories.lock().unwrap().insert(net.domain.clone(), lmk_proto::directory::Directory { key: svc_key, carriers: vec![url_b.clone()] });
    assert!(alice.set_carrier(&gid.0, Carrier::Directory).await.unwrap());
    assert_eq!(alice.carrier(&gid.0).unwrap(), url_b);
    alice.inner.lock().dir_carriers.insert((net.domain.clone(), svc_key), DirCarrier { url: url_a.clone(), verified_at: 1, service_key: Some(svc_key), verified_mono: 0 });
    admit_dev(&alice, &gid.0, 91).await;
    assert_eq!(alice.carrier(&gid.0).unwrap(), url_b);

    // Live rollback `B -> A` (`verified_mono > last_carrier_change_mono`) re-adopts `url_a`!
    net.directories.lock().unwrap().insert(net.domain.clone(), saved);
    alice.inner.refresh_directories().await;
    eventually("live rollback to url_a", Duration::from_secs(5), || alice.carrier(&gid.0).unwrap() == url_a).await;

    // Concurrently demoted admin calling `set_carrier(Directory)` fails with `no admin`!
    bob.caught_up(&gid.0).await.unwrap();
    let bob_key = bob.key();
    alice.change_settings(&gid.0, |s| s.admins.retain(|k| *k != bob_key)).await.unwrap();
    net.directories.lock().unwrap().insert(net.domain.clone(), lmk_proto::directory::Directory { key: svc_key, carriers: vec![url_c.clone()] });
    let err = timeout(Duration::from_secs(10), bob.set_carrier(&gid.0, Carrier::Directory)).await.unwrap().unwrap_err();
    assert!(format!("{err:#}").contains("no admin"), "{err:#}");

    // Dead carrier `url_a` failover to `url_c` delivers new messages to Bob within 10 s; then dead `url_c`
    // breaker `open_since` advances via `MonoClock` -> outbox row fails closed with `"failover"` after `EVICT_WAIT_MS`!
    ca.set_offline(true);
    alice.set_evict_wait_ms(200);
    bob.set_evict_wait_ms(200);
    let started = tokio::time::Instant::now();
    let cfg_c = Carrier::Mailbox { url: url_c.clone(), rest: Default::default() };
    let (changed, bob_res) = tokio::join!(
        alice.set_carrier(&gid.0, cfg_c.clone()),
        async {
            loop {
                bob.caught_up(&gid.0).await?;
                if bob.settings(&gid.0)?.carrier == cfg_c { return Ok::<(), anyhow::Error>(()); }
                sleep(Duration::from_millis(25)).await;
            }
        }
    );
    assert!(changed.unwrap() && bob_res.is_ok() && started.elapsed() < Duration::from_secs(10));
    alice.send(&gid.0, &msg("on-sf3"), None).await.unwrap();
    wait_msg(&mut b_ev, Duration::from_secs(10), "on-sf3").await;
    assert!(cc.inner.item_count() >= 1);

    cc.set_offline(true);
    for _ in 0..CB_FAILURE_THRESHOLD {
        alice.inner.carrier.record_error(&alice.inner, &url_c, None, &CarrierError::Transport("dead".into()));
    }
    let opened = alice.inner.carrier.open_since(&url_c).unwrap();
    assert!(opened > 0 && opened < 1_000_000_000);
    let stuck = alice.send(&gid.0, &msg("dead-old"), None).await.unwrap();
    assert!(alice.set_carrier(&gid.0, Carrier::Mailbox { url: url_b, rest: Default::default() }).await.unwrap());
    alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
    sleep(Duration::from_millis(80)).await;
    assert!(alice.only_here(&gid.0).unwrap().iter().any(|(id, _)| *id == stuck));
    alice.inner.mono.advance(crate::reading::EVICT_WAIT_MS + 1_000);
    alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
    wait_event(&mut a_ev, Duration::from_secs(10), |ev| match ev {
        Event::SendFailed { group, id, reason, .. } if group == gid && id == stuck => { assert!(reason.contains("failover"), "{reason}"); Some(()) }
        _ => None,
    }).await;
    shutdown_all([alice, bob]).await;
}

/// Repeated Leave rejection backoff, `MonoClock` heads timers, and `EpochMoved` surviving immediate `ForgetGroup`.
#[tokio::test(flavor = "multi_thread")]
async fn leave_reject_backoff_mono_heads_timers_and_epoch_moved_survives_forget() {
    // 1. Repeated Leave semantic rejection persists `leave_reject_streak` + backoff on `G` and clears on success.
    {
        let net = TestNet::new();
        let mock = MockCarrier::new();
        let rej = Arc::new(AtomicBool::new(false));
        let rf = rej.clone();
        mock.set_put_hook(Some(Arc::new(move |_, _| rf.load(Ordering::SeqCst).then(|| CarrierError::Rejected(400, "reject".into())))));
        let (alice, bob) = (net.start_mock(1, mock.clone()).await.0, net.start_mock(2, mock.clone()).await.0);
        let gid = net.join_pair(&alice, &bob).await;
        stop_node_tasks(&alice).await;

        rej.store(true, Ordering::SeqCst);
        bob.leave(&gid.0).unwrap();
        eventually("leave backoff armed", Duration::from_secs(5), || {
            let st = bob.inner.read_state();
            let g = st.group(&gid.0).unwrap();
            g.leave_reject_streak >= 2 && g.leave_retry_after > bob.inner.mono.ms()
        })
        .await;
        let seq0 = bob.inner.read_state().group(&gid.0).unwrap().rec.own_last.as_ref().unwrap().0;
        sleep(Duration::from_millis(120)).await;
        assert_eq!(bob.inner.read_state().group(&gid.0).unwrap().rec.own_last.as_ref().unwrap().0, seq0);

        rej.store(false, Ordering::SeqCst);
        {
            let mut st = bob.inner.lock();
            st.group_mut(&gid.0).unwrap().leave_retry_after = 0;
            bob.inner.work.send(crate::Work::Duties(gid.0.clone())).ok();
        }
        let bk = bob.key();
        eventually("leave succeeded & reset streak", Duration::from_secs(5), || {
            let st = bob.inner.read_state();
            let g = st.group(&gid.0).unwrap();
            g.leave_reject_streak == 0 && g.leave_retry_after == 0 && g.left(&bk.0).is_some()
        })
        .await;
        shutdown_all([alice, bob]).await;
    }

    // 2. `heads_safety_loop` timers, offline clamp, and wipe rearm operate strictly on `MonoClock`.
    {
        let net = TestNet::new();
        let url = net.default_url();
        let alice = net.start_mem(1).await.0;
        let gid = alice.create(net.settings()).unwrap();
        stop_node_tasks(&alice).await;
        alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);

        {
            let mut st = alice.inner.lock();
            st.group_mut(&gid.0).unwrap().carrier_healthy = true;
            let t0 = st.mono_ms();
            st.reset_heads_timer(&gid.0);
            let d = st.group(&gid.0).unwrap().next_heads_check_at - t0;
            assert!((HEADS_WATCHING_MS * 80 / 100..=HEADS_WATCHING_MS * 120 / 100).contains(&d));
            let g = st.group_mut(&gid.0).unwrap();
            g.initial_head_checked = true;
            g.at_log_head = true;
            g.next_heads_check_at = 0;
            assert!(st.take_due_head_checks().is_empty());
            let armed = st.group(&gid.0).unwrap().next_heads_check_at;
            st.advance_mono_ms(armed);
            assert_eq!(st.take_due_head_checks().len(), 1);
        }
        for _ in 0..CB_FAILURE_THRESHOLD {
            alice.inner.carrier.record_error(&alice.inner, &url, None, &CarrierError::Transport("offline".into()));
        }
        {
            let mut st = alice.inner.lock();
            assert!(!st.group(&gid.0).unwrap().carrier_healthy);
            let delta = st.group(&gid.0).unwrap().next_heads_check_at.saturating_sub(st.mono_ms());
            assert!(delta <= HEADS_OFFLINE_MS * 120 / 100 + 50);
            let m = st.mono_ms();
            st.group_mut(&gid.0).unwrap().next_heads_check_at = m + 900_000;
            let _ = st.rearm_for_url(&gid.0, &url, Rearm::StoreEpochWipe, false);
            assert_eq!(st.take_due_head_checks().len(), 1);
            st.group_mut(&gid.0).unwrap().mark_log_catchup();
            assert_eq!(st.take_due_head_checks().len(), 1);
            assert!(st.take_due_head_checks().is_empty());
            st.advance_mono_ms(7_000);
            assert_eq!(st.take_due_head_checks().len(), 1);
        }
        alice.shutdown().await.unwrap();
    }

    // 3. Node-scoped `EpochMoved` PUT survives immediate `ForgetGroup` (`leave --end`) and wakes peer!
    {
        let net = TestNet::new();
        let url = "https://leave-end.example".to_owned();
        let shared = MemoryCarrier::new();
        let alice_mock = MockCarrier::wrap(shared.clone());
        type HoldKey = Arc<Mutex<Option<([u8; 32], [u8; 32])>>>;
        let hold_key: HoldKey = Arc::new(Mutex::new(None));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let started = Arc::new(Mutex::new(Some(started_tx)));
        let (rel_tx, rel_rx) = tokio::sync::watch::channel(false);
        let (completed, aborted) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        {
            let (hk, stx, comp, ab) = (hold_key.clone(), started.clone(), completed.clone(), aborted.clone());
            alice_mock.set_async_put_hook(Some(Arc::new(move |tag, body| {
                let should_hold = hk.lock().unwrap().is_some_and(|(t, k)| t == tag && sf::open_v1(&tag, &k, &body).is_ok_and(|(kind, _)| kind == sf::SF_KIND_EPOCH_MOVED));
                let (stx, mut r, comp, ab) = (stx.clone(), rel_rx.clone(), comp.clone(), ab.clone());
                Box::pin(async move {
                    if !should_hold { return None; }
                    let comp_d = comp.clone();
                    let _g = crate::Defer::new(move || if !comp_d.load(Ordering::SeqCst) { ab.store(true, Ordering::SeqCst); });
                    if let Some(tx) = stx.lock().unwrap().take() { let _ = tx.send(()); }
                    let _ = r.wait_for(|v| *v).await;
                    comp.store(true, Ordering::SeqCst);
                    None
                })
            })));
        }

        let alice = net.start_cfg(net.config_single_mock(1, &url, alice_mock)).await.0;
        let (bob, mut bob_ev) = net.start_cfg(net.config_single_mock(2, &url, MockCarrier::wrap(shared))).await;
        let gid = net.open_group(&alice, net.mailbox_settings(&url), &[&bob]).await;
        eventually("bob healthy", Duration::from_secs(5), || bob.inner.read_state().group(&gid.0).is_ok_and(|g| g.carrier_healthy && g.initial_head_checked)).await;

        let ep = alice.epoch(&gid.0).unwrap();
        let (ending_tag, ending_aead) = {
            let st = alice.inner.read_state();
            let k = &st.group(&gid.0).unwrap().epochs[&ep].keys;
            (k.tag, k.outer_aead_key)
        };
        *hold_key.lock().unwrap() = Some((ending_tag, ending_aead));
        alice.remove_others(&gid.0).await.unwrap();
        timeout(Duration::from_secs(5), started_rx).await.unwrap().unwrap();
        assert!(alice.leave(&gid.0).unwrap().is_none());
        sleep(Duration::from_millis(40)).await;
        assert!(!aborted.load(Ordering::SeqCst), "ForgetGroup must not abort EpochMoved");
        let _ = rel_tx.send(true);
        wait_event(&mut bob_ev, Duration::from_secs(10), |ev| matches!(ev, Event::Removed { group, .. } if group == gid).then_some(())).await;
        assert!(completed.load(Ordering::SeqCst));
        shutdown_all([alice, bob]).await;
    }
}

#[tokio::test]
async fn pull_page_deduplicates_superseded_intros_beyond_window_limit() {
    let net = TestNet::new();
    let url = "https://intro-dedup.example".to_owned();
    let shared = MemoryCarrier::new();
    let alice = net.start_cfg(net.config_single_mock(1, &url, MockCarrier::wrap(shared.clone()))).await.0;
    let bob_db = tempfile::tempdir().unwrap();
    let bob_path = bob_db.path().join("bob.db");
    let bob_cfg = || net.config_single_mock(2, &url, MockCarrier::wrap(shared.clone()));
    let bob = crate::Node::start(lmk_core::provider::SqliteProvider::open(&bob_path).unwrap(), bob_cfg()).await.unwrap().0;
    let gid = net.open_group(&alice, net.mailbox_settings(&url), &[&bob]).await;
    eventually("bob healthy", Duration::from_secs(5), || {
        bob.inner.read_state().group(&gid.0).is_ok_and(|g| g.carrier_healthy && g.initial_head_checked)
    })
    .await;

    // Take Bob offline while Alice publishes more than `MAX_INTROS_PER_WINDOW` route updates.
    bob.shutdown().await.unwrap();
    let before = shared.item_count();
    let total = crate::carrier::peer::MAX_INTROS_PER_WINDOW + 5;
    for i in 0..total {
        alice
            .edit_routes(&gid.0, |routes| {
                routes.clear();
                routes.insert(format!("{i:016x}"), format!("route-{i}"));
            })
            .unwrap();
    }
    let latest_id = format!("{:016x}", total - 1);
    let latest_label = format!("route-{}", total - 1);
    eventually("all intros uploaded", Duration::from_secs(5), || shared.item_count() >= before + total).await;

    let bob2 = crate::Node::start(lmk_core::provider::SqliteProvider::open(&bob_path).unwrap(), bob_cfg()).await.unwrap().0;
    let alice_key = alice.key();
    eventually("bob receives latest deduplicated intro", Duration::from_secs(5), || {
        bob2.routes(&gid.0)
            .ok()
            .and_then(|mut map| map.remove(&alice_key))
            .and_then(|routes| routes.get(&latest_id).cloned())
            .as_deref()
            == Some(latest_label.as_str())
    })
    .await;
    shutdown_all([alice, bob2]).await;
}
