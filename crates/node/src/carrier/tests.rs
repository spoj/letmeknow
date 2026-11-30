use super::breaker::Breaker;
use super::downlink::{IngestOutcome, TagRole};
use super::keys::cursor_key;
use super::store_epoch::{StoreEpochGen, WatchCursors};
use super::*;
use std::sync::atomic::AtomicUsize;

use crate::admission::{PendingAdmission, PendingJoin, admitting_key, joining_key};
use crate::held::{AuthorEpochQuota, Bucket, MAX_UNOPENED_PER_AUTHOR_BYTES};
use crate::reading::commit_key;
use crate::test_support::TestNet;
use crate::{Config, INVITE_VALID, Node, State, get, now, put};
use ed25519_dalek::SigningKey;
use lmk_carrier::{BoxFuture, Cursor, MemoryCarrier, PullPage, PulledItem, WatchResult};
use lmk_core::provider::SqliteProvider;
use lmk_proto::Bytes;
use lmk_proto::clock::corrected;
use lmk_proto::group::Carrier;
use lmk_proto::head::Head;
use lmk_proto::held::Header;
use lmk_proto::peer::{Admitted, INTRO, Intro, SUMMARY, Shown, Signed, Summary};
use lmk_proto::sf;
use sha2::{Digest, Sha256};
use tokio::time::{Instant, sleep, timeout};

/// Fault-injecting wrapper around `MemoryCarrier` for deterministic `CarrierManager` unit tests.
#[derive(Clone)]
struct FaultCarrier {
    inner: MemoryCarrier,
    fail_puts: Arc<AtomicUsize>,
    fail_pulls: Arc<AtomicUsize>,
    fail_watches: Arc<AtomicUsize>,
    error_kind: Arc<Mutex<CarrierError>>,
    put_delay: Arc<Mutex<Duration>>,
    pull_delay: Arc<Mutex<Duration>>,
    put_count: Arc<AtomicUsize>,
    pull_count: Arc<AtomicUsize>,
    watch_timeouts: Arc<Mutex<Vec<Duration>>>,
}

impl FaultCarrier {
    fn new() -> Self {
        Self {
            inner: MemoryCarrier::new(),
            fail_puts: Arc::new(AtomicUsize::new(0)),
            fail_pulls: Arc::new(AtomicUsize::new(0)),
            fail_watches: Arc::new(AtomicUsize::new(0)),
            error_kind: Arc::new(Mutex::new(CarrierError::Transport("injected fault".into()))),
            put_delay: Arc::new(Mutex::new(Duration::ZERO)),
            pull_delay: Arc::new(Mutex::new(Duration::ZERO)),
            put_count: Arc::new(AtomicUsize::new(0)),
            pull_count: Arc::new(AtomicUsize::new(0)),
            watch_timeouts: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn set_error(&self, err: CarrierError) {
        *self.error_kind.lock().unwrap() = err;
    }

    fn consume_fault(counter: &AtomicUsize) -> bool {
        let mut cur = counter.load(Ordering::SeqCst);
        while cur > 0 {
            match counter.compare_exchange(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
        false
    }
}

impl EnvelopeCarrier for FaultCarrier {
    fn put<'a>(
        &'a self,
        tag: &'a [u8; 32],
        auth: &'a SigningKey,
        wire: Vec<u8>,
    ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
        Box::pin(async move {
            self.put_count.fetch_add(1, Ordering::SeqCst);
            let delay = *self.put_delay.lock().unwrap();
            if !delay.is_zero() {
                sleep(delay).await;
            }
            if Self::consume_fault(&self.fail_puts) {
                return Err(self.error_kind.lock().unwrap().clone());
            }
            self.inner.put(tag, auth, wire).await
        })
    }

    fn pull<'a>(
        &'a self,
        tag: &'a [u8; 32],
        cursor: &'a Cursor,
        limit: usize,
    ) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
        Box::pin(async move {
            self.pull_count.fetch_add(1, Ordering::SeqCst);
            let delay = *self.pull_delay.lock().unwrap();
            if !delay.is_zero() {
                sleep(delay).await;
            }
            if Self::consume_fault(&self.fail_pulls) {
                return Err(self.error_kind.lock().unwrap().clone());
            }
            self.inner.pull(tag, cursor, limit).await
        })
    }

    fn watch<'a>(
        &'a self,
        tags: &'a [([u8; 32], Cursor)],
        timeout_dur: Duration,
    ) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
        Box::pin(async move {
            self.watch_timeouts.lock().unwrap().push(timeout_dur);
            if Self::consume_fault(&self.fail_watches) {
                return Err(self.error_kind.lock().unwrap().clone());
            }
            self.inner.watch(tags, timeout_dur).await
        })
    }
}

async fn stop_node_tasks(node: &Node) {
    node.inner.carrier.shutdown();
    let tasks: Vec<_> = node.inner.tasks.lock().unwrap().drain(..).collect();
    for task in &tasks {
        task.abort();
    }
    for task in tasks {
        let _ = task.await;
    }
}

fn fault_factory(map: Arc<Mutex<HashMap<String, FaultCarrier>>>) -> CarrierFactory {
    Arc::new(move |url: &str| {
        let found = map.lock().unwrap().get(url).cloned();
        match found {
            Some(c) => Ok(Arc::new(c) as Arc<dyn EnvelopeCarrier>),
            None => anyhow::bail!("egress blocked for {url}"),
        }
    })
}

/// F08: Forged-signature `Summary` flood claiming honest Bob's `(member, joined)` must NOT consume Bob's
/// `summary_verify_times` bucket; Bob's genuine Summary still ingests, while >20 valid summaries rate-limit.
#[tokio::test(flavor = "multi_thread")]
async fn f08_forged_summary_flood_does_not_blind_honest_peer() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    stop_node_tasks(&alice).await;
    stop_node_tasks(&bob).await;

    let bob_key = bob.key();
    let (epoch, bob_joined) = {
        let st = alice.inner.lock();
        let g = st.group(&gid.0).unwrap();
        (g.mls.epoch(), g.mls.joined(&bob_key.0).unwrap())
    };

    // Flood 25 distinct forged-sig summaries claiming Bob's identity with version = u64::MAX - i.
    {
        let mut st = alice.inner.lock();
        for i in 0..25u64 {
            let fake = Summary {
                group: gid.clone(),
                member: bob_key.clone(),
                joined: bob_joined,
                version: u64::MAX - i,
                time: now(),
                epoch,
                held: Vec::new(),
                sealed: Vec::new(),
            };
            let body = serde_json::to_vec(&fake).unwrap();
            let signed = Signed { body: Bytes(body), sig: Bytes(vec![0xAA; 64]) };
            assert!(!st.ingest_summary(&gid.0, epoch, signed).unwrap());
        }
        let g = st.group(&gid.0).unwrap();
        assert!(
            g.summary_verify_times.count(&(bob_key.clone(), bob_joined)) == 0,
            "forged signatures must never charge summary_verify_times"
        );
    }

    // Bob's real signed Summary MUST be accepted!
    let make_valid = |ver: u64| {
        let st = bob.inner.lock();
        let s = Summary {
            group: gid.clone(),
            member: bob_key.clone(),
            joined: bob_joined,
            version: ver,
            time: now(),
            epoch,
            held: Vec::new(),
            sealed: Vec::new(),
        };
        let body = serde_json::to_vec(&s).unwrap();
        let sig = st.session.sign(&[SUMMARY, &body].concat());
        Signed { body: Bytes(body), sig: Bytes(sig) }
    };

    {
        let mut st = alice.inner.lock();
        for ver in 1..=(SUMMARY_VERIFY_PER_MIN as u64) {
            assert!(
                st.ingest_summary(&gid.0, epoch, make_valid(ver)).unwrap(),
                "valid summary #{ver} must succeed"
            );
        }
        assert!(
            !st.ingest_summary(&gid.0, epoch, make_valid((SUMMARY_VERIFY_PER_MIN + 1) as u64)).unwrap(),
            "21st valid summary within 60 s must be rate-limited"
        );
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// F09: `maybe_publish_summary` must NOT commit `summary_published` before `put_multi` succeeds; failed
/// `UploadSummary` and `UploadIntro` re-arm with backoff and recover immediately on `on_url_recovered()`.
#[tokio::test(flavor = "multi_thread")]
async fn f09_summary_and_intro_commit_only_after_put_and_recover_on_url_recovery() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = |seed| Config { carriers: fault_factory(carriers.clone()), ..net.config(seed) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Bob sends a message and Alice receives it cleanly.
    let msg_id = bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": "hi" }), None).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while alice.message(&gid.0, &msg_id.0).unwrap().is_none() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Now fail ALL PUTs on the carrier, reset Alice's summary state, and trigger both Summary + Intro uploads.
    fault.fail_puts.store(100, Ordering::SeqCst);
    let ops = {
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        g.rec.summary_published = false;
        g.summary.reset_dirty_for_test(0);
        g.intro.reset_clean_for_test();
        let t = st.tick();
        st.maybe_publish_summary(&gid.0, t + 10_000).unwrap();
        st.enqueue_own_intro(&gid.0).unwrap();
        let g = st.group(&gid.0).unwrap();
        assert!(!g.rec.summary_published, "summary_published must remain false before PUT succeeds");
        assert!(g.summary.is_in_flight(), "summary_in_flight must be true while PUT is pending");
        std::mem::take(&mut st.carrier_out)
    };
    for op in ops {
        alice.inner.carrier.dispatch(&alice.inner, op);
    }

    // Wait for failed PUTs to complete and re-arm dirty + backoff state.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let done = {
                let st = alice.inner.lock();
                let g = st.group(&gid.0).unwrap();
                !g.summary.is_in_flight()
                    && !g.intro.is_in_flight()
                    && g.summary.retry_at().is_some()
                    && g.intro.is_dirty()
            };
            if done {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(!alice.inner.lock().group(&gid.0).unwrap().rec.summary_published);

    // Clear PUT faults and invoke `on_url_recovered()` -> BOTH Summary and Intro re-arm and succeed!
    fault.fail_puts.store(0, Ordering::SeqCst);
    alice.inner.carrier.on_url_recovered(&alice.inner, &url);

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let ok = {
                let st = alice.inner.lock();
                let g = st.group(&gid.0).unwrap();
                g.rec.summary_published && !g.intro.is_dirty() && !g.intro.is_in_flight()
            };
            if ok {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// F10: `watch_url_loop` probing from `HalfOpen` passes `Duration::ZERO` to `carrier.watch` and closes
/// `HalfOpen -> Closed` in 1 RTT without blocking concurrent `put_multi` for 25 s.
#[tokio::test(flavor = "multi_thread")]
async fn f10_half_open_probe_uses_zero_watch_timeout_and_closes_in_one_rtt() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
    let _gid = alice.create(net.settings()).unwrap();

    // Wait until watcher has performed initial pull and entered watch at least once.
    tokio::time::timeout(Duration::from_secs(5), async {
        while fault.watch_timeouts.lock().unwrap().is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Force breaker into Open with probe_at ready NOW, clear recorded timeouts, and wake watcher via sub_notify.
    fault.watch_timeouts.lock().unwrap().clear();
    alice.inner.carrier.registry.set_breaker_for_test(&url, Breaker::Open { trips: 1, probe_at: now() });
    alice.inner.carrier.sub_notify.notify_waiters();

    // Breaker MUST close in << 25 s (1 RTT) and record `Duration::ZERO` on the probe watch call!
    let started = Instant::now();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if alice.inner.carrier.registry.is_closed_clean_for_test(&url) {
                break;
            }
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(started.elapsed() < Duration::from_secs(3), "HalfOpen probe took too long: {:?}", started.elapsed());
    assert!(
        fault.watch_timeouts.lock().unwrap().contains(&Duration::ZERO),
        "HalfOpen probe must pass Duration::ZERO to carrier.watch: {:?}",
        *fault.watch_timeouts.lock().unwrap()
    );

    alice.shutdown().await.unwrap();
}

/// F11: `pending_epoch_moved`, committed `node/admitting/*`, and unexpired `pending_joins` schedule bounded
/// in-process retries after `put_multi` failure and re-enqueue immediately on `on_url_recovered()` /
/// `on_store_epoch_changed()`.
#[tokio::test(flavor = "multi_thread")]
async fn f11_outbox_items_retry_in_process_and_on_recovery() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let ep = alice.epoch(&gid.0).unwrap();

    // Fail PUTs while staging all three durable outbox records.
    fault.fail_puts.store(100, Ordering::SeqCst);
    let secret = [0x55u8; 16];
    let secret_hash: [u8; 32] = Sha256::digest(secret).into();
    let (inv_sk, inv_pk) = sf::x25519_keypair();
    let (eph_sk, eph_pk) = sf::x25519_keypair();
    let fake_head = Head::sign(
        &SigningKey::from_bytes(&[9; 32]),
        &[1; 32],
        1,
        [2; 32],
        now(),
    );
    {
        let mut st = alice.inner.lock();
        // 1. pending_epoch_moved
        st.group_mut(&gid.0).unwrap().rec.pending_epoch_moved = Some((ep, fake_head));
        st.save(&gid.0).unwrap();
        st.enqueue_pending_epoch_moved(&gid.0).unwrap();

        // 2. committed PendingAdmission
        let admitted = Admitted {
            commit: Bytes(vec![1, 2, 3]),
            welcome: Bytes(vec![4, 5, 6]),
            cut: Vec::new(),
            sig: Bytes(vec![0; 64]),
        };
        put(&st.provider, &commit_key(&gid.0, ep), &admitted).unwrap();
        let resp_ch = sf::join_resp_keys(&gid.0.as_slice().try_into().unwrap(), &[7; 32], &eph_pk);
        let pa = PendingAdmission {
            epoch: ep,
            key_package_ref: [3; 32],
            joiner_eph_pk: eph_pk,
            invite_sk: *inv_sk,
            join_resp_tag: resp_ch.tag,
            join_resp_write_sk: resp_ch.write_sk.to_bytes(),
            carrier_urls: vec![url.clone()],
            committed: true,
            created_at: now(),
            expires: corrected() + 60_000,
        };
        put(&st.provider, &admitting_key(&gid.0, ep), &pa).unwrap();
        st.resume_committed_admissions().unwrap();

        // 3. unexpired PendingJoin (for another group id)
        let other_gid = [0x99u8; 16];
        let req_ch = sf::join_req_keys(&other_gid, &[8; 32]);
        let pj = PendingJoin {
            secret,
            domain: net.domain.clone(),
            service_key: [1; 32],
            group: other_gid,
            by: [2; 32],
            joined: 0,
            invite_pk: inv_pk,
            carrier_urls: vec![url.clone()],
            key_package: Bytes(vec![7, 8, 9]),
            key_package_ref: [4; 32],
            joiner_eph_sk: *eph_sk,
            joiner_eph_pk: eph_pk,
            join_req_tag: req_ch.tag,
            join_resp_tag: resp_ch.tag,
            leave: None,
            expires: corrected() + 60_000,
        };
        put(&st.provider, &joining_key(&secret_hash), &pj).unwrap();
        st.pending_joins.insert(secret_hash, pj.clone());
        st.enqueue_join_request(secret_hash, &pj).unwrap();
    }

    // Wait until all 3 initial PUTs fail and record retry backoff.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let all_armed = {
                let st = alice.inner.lock();
                let g = st.group(&gid.0).unwrap();
                !g.epoch_moved.is_in_flight()
                    && g.epoch_moved.retry_at().is_some()
                    && st
                        .admitting_retry
                        .get(&(gid.0.clone(), ep))
                        .is_some_and(|r| !r.is_in_flight() && r.retry_at().is_some())
                    && st
                        .joining_retry
                        .get(&secret_hash)
                        .is_some_and(|r| !r.is_in_flight() && r.retry_at().is_some())
            };
            if all_armed {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Clear faults, close breaker (simulating HalfOpen -> Closed recovery), and invoke `on_url_recovered()`!
    let before_items = fault.inner.item_count();
    fault.fail_puts.store(0, Ordering::SeqCst);
    let (recovered, _) = alice.inner.carrier.record_success(&alice.inner, &url, None);
    assert!(recovered || !alice.inner.carrier.is_open(&url));
    alice.inner.carrier.on_url_recovered(&alice.inner, &url);

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let done = {
                let st = alice.inner.lock();
                let g = st.group(&gid.0).unwrap();
                g.rec.pending_epoch_moved.is_none()
                    && get::<PendingAdmission>(&st.provider, &admitting_key(&gid.0, ep)).unwrap().is_none()
                    && fault.inner.item_count() >= before_items + 3
            };
            if done {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();

    alice.shutdown().await.unwrap();
}

/// F12: `CarrierOp::PullCurrent` single-flight + retry cooldown prevents 1/sec `/pull` storms.
#[tokio::test(flavor = "multi_thread")]
async fn f12_pull_current_single_flight_and_cooldown_prevents_storm() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    *fault.pull_delay.lock().unwrap() = Duration::from_millis(120);
    fault.fail_pulls.store(100, Ordering::SeqCst);
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    // Stop background tasks and watchers so only our explicit `PullCurrent` dispatches hit `pull_count`.
    for task in alice.inner.tasks.lock().unwrap().drain(..) {
        task.abort();
    }
    for (_, h) in alice.inner.carrier.watchers.lock().unwrap().drain() {
        h.abort();
    }
    sleep(Duration::from_millis(20)).await;
    fault.pull_count.store(0, Ordering::SeqCst);

    // Fire 10 PullCurrent dispatches concurrently -> single-flight allows ONLY 1!
    for _ in 0..10 {
        alice.inner.carrier.dispatch(&alice.inner, CarrierOp::PullCurrent { gid: gid.0.clone() });
    }
    sleep(Duration::from_millis(220)).await;
    assert_eq!(fault.pull_count.load(Ordering::SeqCst), 1, "single-flight must cap concurrent pulls to 1");

    // Immediately dispatch again within the 2 s failure cooldown -> still suppressed!
    alice.inner.carrier.dispatch(&alice.inner, CarrierOp::PullCurrent { gid: gid.0.clone() });
    sleep(Duration::from_millis(50)).await;
    assert_eq!(fault.pull_count.load(Ordering::SeqCst), 1, "cooldown must suppress immediate retry");

    alice.shutdown().await.unwrap();
}

/// F13: HTTP `404` and persistent `get_carrier()` egress rejections trip the circuit breaker to `Open`,
/// allowing healthy peer URLs in a multi-URL group to advance `sweep_gen`.
#[tokio::test(flavor = "multi_thread")]
async fn f13_404_and_get_carrier_errors_trip_breaker_and_advance_sweep_gen() {
    let net = TestNet::new();
    let bad_404_url = "https://retired-404.example".to_owned();
    let egress_blocked_url = "https://egress-blocked.example".to_owned();
    let good_url = "https://healthy.example".to_owned();

    let bad_404 = FaultCarrier::new();
    bad_404.set_error(CarrierError::Rejected(404, "not found".into()));
    bad_404.fail_puts.store(100, Ordering::SeqCst);
    bad_404.fail_pulls.store(100, Ordering::SeqCst);
    bad_404.fail_watches.store(100, Ordering::SeqCst);
    let good = FaultCarrier::new();

    let mut map = HashMap::new();
    map.insert(bad_404_url.clone(), bad_404.clone());
    map.insert(good_url.clone(), good.clone());
    // `egress_blocked_url` intentionally absent so `get_carrier` returns `Err("egress blocked")`!
    let carriers = Arc::new(Mutex::new(map));
    let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
    let mut settings = net.settings();
    settings.carrier = Some(Carrier::Mailbox {
        urls: vec![bad_404_url.clone(), egress_blocked_url.clone(), good_url.clone()],
        rest: Default::default(),
    });
    let gid = alice.create(settings).unwrap();
    for (_, h) in alice.inner.carrier.watchers.lock().unwrap().drain() {
        h.abort();
    }
    alice.inner.lock().group_mut(&gid.0).unwrap().sweep_gen = 0;

    // 3 `pull_current` calls trip BOTH `bad_404_url` and `egress_blocked_url` to `Open`!
    for _ in 0..CB_FAILURE_THRESHOLD {
        let _ = alice.inner.carrier.pull_current(&alice.inner, &gid.0, Duration::from_secs(2)).await;
    }
    assert!(alice.inner.carrier.is_open(&bad_404_url), "404 must trip breaker to Open");
    assert!(alice.inner.carrier.is_open(&egress_blocked_url), "get_carrier() errors must trip breaker to Open");
    assert!(!alice.inner.carrier.is_open(&good_url));

    // 4th `pull_current` skips both Open URLs, pulls `good_url`, and advances `sweep_gen`!
    assert!(alice.inner.carrier.pull_current(&alice.inner, &gid.0, Duration::from_secs(2)).await);
    let st = alice.inner.lock();
    let g = st.group(&gid.0).unwrap();
    assert!(g.sweep_gen >= 1, "healthy peer must advance sweep_gen once dead URLs are Open");
    assert_eq!(g.active_healthy_servers, 1);
    assert!(g.carrier_degraded);
    drop(st);

    alice.shutdown().await.unwrap();
}

/// F15 (backpressure cursor): When local receive bucket is exhausted AND `unopened` is full (`32 MiB`),
/// `ingest_pull_page` must NOT advance `durable_cursor` past the in-window valid message!
#[tokio::test(flavor = "multi_thread")]
async fn f15_backpressure_does_not_advance_durable_cursor() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    stop_node_tasks(&alice).await;
    stop_node_tasks(&bob).await;
    bob.inner.carrier.shutdown.store(false, Ordering::SeqCst);

    let url = format!("https://{}", net.domain);
    let (epoch, ec, alice_key, alice_joined, next_seq, prev_ref) = {
        let st_a = alice.inner.lock();
        let g_a = st_a.group(&gid.0).unwrap();
        let alice_key = Bytes(st_a.me().to_vec());
        let alice_joined = g_a.mls.joined(&alice_key.0).unwrap();
        let author_a = g_a.author(&alice_key.0, alice_joined).unwrap();
        let next_seq = author_a.last() + 1;
        let prev_ref = if next_seq > 1 {
            st_a.record_at(&gid.0, &alice_key.0, alice_joined, next_seq - 1)
                .unwrap()
                .map(|r| (r.id, r.header.epoch))
        } else {
            None
        };
        drop(st_a);
        let st = bob.inner.lock();
        let g = st.group(&gid.0).unwrap();
        let ep = g.mls.epoch();
        (ep, g.epochs[&ep].clone(), alice_key, alice_joined, next_seq, prev_ref)
    };

    // Seal a valid next-seq message from Alice.
    let header = Header {
        group: gid.clone(),
        author: alice_key.clone(),
        joined: alice_joined,
        seq: next_seq,
        epoch,
        prev: prev_ref,
        deps: vec![],
        reply_to: None,
        payload: serde_json::json!({ "type": "message", "content": "must-not-skip" }),
    };
    let pt = header.encode();
    let ct = {
        let mut st = alice.inner.lock();
        let State { provider, session, groups, .. } = &mut *st;
        groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &pt).unwrap()
    };
    let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_HELD_INLINE, &ct).unwrap();

    // Exhaust Bob's receive bucket for Alice AND fill Alice's unopened quota to `MAX_UNOPENED_PER_AUTHOR_BYTES`!
    {
        let mut st = bob.inner.lock();
        st.time = now() + 60_000;
        let t = st.time;
        let b = st.group_mut(&gid.0).unwrap().buckets.entry((alice_key.clone(), alice_joined)).or_default();
        while b.take(1 << 20, 2.0, t) {}
        while b.take(0, 2.0, t) {}
        assert!(st.put_unopened(&gid.0, alice_key.clone(), alice_joined, 999, epoch, vec![0u8; MAX_UNOPENED_PER_AUTHOR_BYTES]).unwrap());
        put(&st.provider, &cursor_key(&gid.0, epoch, &url), &0u64).unwrap();
    }

    let page = PullPage {
        items: vec![PulledItem { cursor: Cursor::from_u64(5), wire }],
        next_cursor: Cursor::from_u64(5),
        has_more: false,
        store_epoch: None,
    };
    let roles = vec![TagRole::GroupEpoch { gid: gid.0.clone(), epoch, outer_aead_key: ec.keys.outer_aead_key }];
    let mut eph = WatchCursors::default();
    let epoch_gen = StoreEpochGen::default();
    let token = epoch_gen.token().unwrap();
    let outcome = bob.inner.carrier.ingest_pull_page(&bob.inner, &url, ec.keys.tag, &roles, &page, 5, &mut eph, &epoch_gen, token);
    assert_eq!(outcome, IngestOutcome::Backpressure);
    let saved_cursor = get::<u64>(&bob.inner.lock().provider, &cursor_key(&gid.0, epoch, &url)).unwrap().unwrap_or(0);
    assert!(saved_cursor < 5, "durable_cursor must NOT advance to 5 past backpressured item (got {saved_cursor})");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// F15 (3× 10 MiB offline catch-up): Alice sends three 10 MiB attachments while Bob is offline; Bob wakes,
/// opens the first two (draining his 32 MiB receive bucket), buffers the third (`~10 MiB > old 4 MiB cap`) in
/// SQLite `unopened` (`MAX_UNOPENED_PER_AUTHOR_BYTES = 32 MiB`), and delivers all three cleanly once refilled!
#[tokio::test(flavor = "multi_thread")]
async fn f15_three_times_10mib_offline_catchup_buffers_and_delivers_all_three() {
    let net = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    bob.shutdown().await.unwrap();

    // Send 3 × ~11.5 MiB payloads (each > 11 MiB so 2× = 23 MiB drains Bob's 32 MiB bucket leaving < 9 MiB,
    // forcing the 3rd attachment through `put_unopened()`!).
    let big = "a".repeat(11_500_000);
    let mut ids = Vec::new();
    for idx in 0..3 {
        // Reset Alice's local sending bucket so the test doesn't sleep 3 minutes for 64 KiB/s refill.
        alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
        let before = net.carrier.item_count();
        let id = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "idx": idx, "blob": big }), None)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            while net.carrier.item_count() <= before {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        ids.push(id);
    }

    // Bob wakes offline-to-offline -> opens first 2 immediately, buffers 3rd (> 4 MiB) in `unopened_meta`!
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let ready = {
                let st = bob.inner.lock();
                let delivered_2 = st.message(&gid.0, &ids[0].0).unwrap().is_some()
                    && st.message(&gid.0, &ids[1].0).unwrap().is_some();
                let third_buffered_or_delivered = st.message(&gid.0, &ids[2].0).unwrap().is_some()
                    || !st.group(&gid.0).unwrap().unopened_meta.is_empty();
                delivered_2 && third_buffered_or_delivered
            };
            if ready {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();

    // Advance Bob's receive bucket (simulating bucket refill) and open buffered 3rd 11.5 MiB attachment!
    {
        let mut st = bob.inner.lock();
        st.group_mut(&gid.0).unwrap().buckets.clear();
        bob.inner.open_unopened(&mut st, &gid.0).unwrap();
        bob.inner.deliver_ready(&mut st, &gid.0).unwrap();
    }
    for (i, id) in ids.iter().enumerate() {
        assert!(bob.message(&gid.0, &id.0).unwrap().is_some(), "11.5 MiB attachment #{i} must be delivered");
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// F16: Multi-carrier `run_evict_pull` must NOT mark an epoch drained when `url1` succeeds and `url2` fails
/// transiently; retry skips already-drained `url1`, drains `url2`, and recovers the message with zero loss.
#[tokio::test(flavor = "multi_thread")]
async fn f16_evict_pull_requires_all_non_open_urls_and_skips_drained_urls_on_retry() {
    let net = TestNet::new();
    let url1 = "https://carrier-one.example".to_owned();
    let url2 = "https://carrier-two.example".to_owned();
    let c1 = FaultCarrier::new();
    let c2 = FaultCarrier::new();
    let mut map = HashMap::new();
    map.insert(url1.clone(), c1.clone());
    map.insert(url2.clone(), c2.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = |seed| Config { carriers: fault_factory(carriers.clone()), ..net.config(seed) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(2)).await.unwrap().0;
    let mut settings = net.settings();
    settings.carrier = Some(Carrier::Mailbox { urls: vec![url1.clone(), url2.clone()], rest: Default::default() });
    let gid = alice.create(settings).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Stop both nodes' background tasks so neither can commit another epoch or pull Alice's
    // message before EvictPull, then sync both directly against the membership log so they
    // share the exact same epoch.
    stop_node_tasks(&alice).await;
    stop_node_tasks(&bob).await;
    for node in [&alice, &bob] {
        loop {
            node.read_group(&gid.0).await.unwrap();
            let mut st = node.inner.lock();
            let before = st.group(&gid.0).unwrap().mls.epoch();
            node.inner.advance(&mut st, &gid.0).unwrap();
            let after = st.group(&gid.0).unwrap().mls.epoch();
            if after == before {
                if !st.at_head(&gid.0) {
                    // Unblock an EvictPull gate on an earlier epoch (e-1 / e) now that background tasks are stopped.
                    let g = st.group_mut(&gid.0).unwrap();
                    g.evict.mark_drained(before.saturating_sub(1));
                    g.evict.mark_drained(before);
                    node.inner.advance(&mut st, &gid.0).unwrap();
                    if st.group(&gid.0).unwrap().mls.epoch() > before {
                        continue;
                    }
                }
                break;
            }
        }
    }
    bob.inner.carrier.shutdown.store(false, Ordering::SeqCst);

    let (ep, ec, pos) = {
        let st = bob.inner.lock();
        let g = st.group(&gid.0).unwrap();
        let ep = g.mls.epoch();
        (ep, g.epochs[&ep].clone(), g.rec.position + 1)
    };

    // Alice seals a message at the shared epoch and publishes it ONLY to `url2` (never `url1`).
    let (msg_id, ct) = {
        let mut st = alice.inner.lock();
        let msg_id = alice
            .inner
            .send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "only-on-url2" }), None, None)
            .unwrap();
        let (sealed_ep, ct) = st.record(&gid.0, &msg_id.0).unwrap().unwrap().sealing.unwrap();
        assert_eq!(sealed_ep, ep, "alice and bob must share the same epoch");
        (msg_id, ct.0)
    };
    let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_HELD_INLINE, &ct).unwrap();
    c2.put(&ec.keys.tag, &ec.keys.write_sk, wire).await.unwrap();

    // Reset counters and make `url2` fail 1 pull transiently during EvictPull!
    c1.pull_count.store(0, Ordering::SeqCst);
    c2.pull_count.store(0, Ordering::SeqCst);
    c2.fail_pulls.store(1, Ordering::SeqCst);

    let target = EvictTarget {
        epoch: ep,
        tag: ec.keys.tag,
        outer_aead_key: ec.keys.outer_aead_key,
        carrier_urls: vec![url1.clone(), url2.clone()],
    };

    // Attempt 1: `url1` succeeds (empty), `url2` fails transiently -> epoch MUST NOT be marked `evict_pulled`!
    bob.inner.carrier.run_evict_pull(&bob.inner, gid.0.clone(), pos, vec![target]).await;
    {
        let st = bob.inner.lock();
        let g = st.group(&gid.0).unwrap();
        assert!(!g.evict.is_drained(ep), "epoch must NOT be marked drained while url2 failed");
        assert!(g.evict.drained_urls_for(ep).is_some_and(|s| s.contains(&url1) && !s.contains(&url2)));
    }
    assert_eq!(c1.pull_count.load(Ordering::SeqCst), 1);
    assert_eq!(c2.pull_count.load(Ordering::SeqCst), 1);

    // Attempt 2: only remaining `url2` is passed (skipping already-drained `url1`) -> succeeds and delivers msg!
    let target2 = EvictTarget {
        epoch: ep,
        tag: ec.keys.tag,
        outer_aead_key: ec.keys.outer_aead_key,
        carrier_urls: vec![url2.clone()],
    };
    bob.inner.carrier.run_evict_pull(&bob.inner, gid.0.clone(), pos, vec![target2]).await;
    {
        let st = bob.inner.lock();
        let g = st.group(&gid.0).unwrap();
        assert!(g.evict.is_drained(ep), "epoch marked drained once all non-Open URLs succeeded");
        assert!(st.message(&gid.0, &msg_id.0).unwrap().is_some(), "message from url2 must be delivered");
    }
    assert_eq!(c1.pull_count.load(Ordering::SeqCst), 1, "url1 must not be re-pulled");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// F30: Oversized raw payloads are rejected pre-deserialization outside lock, and `Intro` enforces per-member
/// rate limits (`20/min`) charged only after verify.
#[tokio::test(flavor = "multi_thread")]
async fn f30_oversized_raw_payloads_rejected_and_intro_rate_limited() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    stop_node_tasks(&alice).await;
    stop_node_tasks(&bob).await;

    let bob_key = bob.key();
    let (bob_joined, epoch, cap) = {
        let st = bob.inner.lock();
        let g = st.group(&gid.0).unwrap();
        (g.mls.joined(&bob_key.0).unwrap(), g.mls.epoch(), g.mls.capability(&st.provider).unwrap())
    };
    let make_intro = |ver: u64, valid_sig: bool| {
        let st = bob.inner.lock();
        let intro = Intro {
            group: gid.clone(),
            member: bob_key.clone(),
            joined: bob_joined,
            version: ver,
            shown: Shown { epoch, capability: cap },
            text: Some(format!("v{ver}")),
        };
        let body = serde_json::to_vec(&intro).unwrap();
        let sig = if valid_sig { st.session.sign(&[INTRO, &body].concat()) } else { vec![0xBB; 64] };
        Signed { body: Bytes(body), sig: Bytes(sig) }
    };

    let mut st = alice.inner.lock();
    st.group_mut(&gid.0).unwrap().intro_verify_times.clear();
    // 25 forged intros must NOT charge Bob's intro rate limit.
    for i in 0..25u64 {
        assert!(!st.ingest_intro(&gid.0, make_intro(u64::MAX - i, false)).unwrap());
    }
    // 20 valid intros succeed, 21st is rate-limited.
    let base_ver = now() + 1_000_000;
    for i in 0..(INTRO_VERIFY_PER_MIN as u64) {
        assert!(st.ingest_intro(&gid.0, make_intro(base_ver + i, true)).unwrap());
    }
    assert!(!st.ingest_intro(&gid.0, make_intro(base_ver + 100, true)).unwrap());
    drop(st);

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// F31: `ingest_pull_page` must never regress durable SQLite cursors backwards and must never resurrect cursor
/// rows for already-evicted epochs.
#[tokio::test(flavor = "multi_thread")]
async fn f31_cursor_monotonic_and_never_resurrects_evicted_epoch() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    stop_node_tasks(&alice).await;
    alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);

    let url = format!("https://{}", net.domain);
    let (ep, ec) = {
        let st = alice.inner.lock();
        let ep = st.group(&gid.0).unwrap().mls.epoch();
        let ec = st.group(&gid.0).unwrap().epochs[&ep].clone();
        put(&st.provider, &cursor_key(&gid.0, ep, &url), &10u64).unwrap();
        (ep, ec)
    };

    let empty_page = PullPage {
        items: Vec::new(),
        next_cursor: Cursor::from_u64(3),
        has_more: false,
        store_epoch: None,
    };
    let roles = vec![TagRole::GroupEpoch { gid: gid.0.clone(), epoch: ep, outer_aead_key: ec.keys.outer_aead_key }];
    let mut eph = WatchCursors::default();
    let epoch_gen = StoreEpochGen::default();
    let token = epoch_gen.token().unwrap();
    alice.inner.carrier.ingest_pull_page(&alice.inner, &url, ec.keys.tag, &roles, &empty_page, 3, &mut eph, &epoch_gen, token);

    assert_eq!(
        get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(),
        Some(10),
        "stale concurrent pull must not regress durable cursor"
    );

    // Evict an older epoch (999 not in `g.epochs`) and verify cursor row is NOT resurrected.
    let evicted_ep = ep + 99;
    let evicted_roles = vec![TagRole::GroupEpoch {
        gid: gid.0.clone(),
        epoch: evicted_ep,
        outer_aead_key: ec.keys.outer_aead_key,
    }];
    alice.inner.carrier.ingest_pull_page(&alice.inner, &url, ec.keys.tag, &evicted_roles, &empty_page, 7, &mut eph, &epoch_gen, token);
    assert_eq!(
        get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, evicted_ep, &url)).unwrap(),
        None,
        "evicted epoch cursor row must never be resurrected"
    );

    alice.shutdown().await.unwrap();
}

/// F32: When `put_multi` handles a store-epoch wipe before `watch_url_loop`, `gen_arc` advances and
/// `watch_url_loop` clears `ephemeral_cursors` + `pulled_once` so post-wipe items at seq 1 are delivered.
#[tokio::test(flavor = "multi_thread")]
async fn f32_watch_url_loop_resets_ephemeral_cursors_when_put_handles_wipe() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let invite = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();

    let invite_hash: [u8; 32] = lmk_core::group::Invited::new(Bytes(invite.by.to_vec()), invite.joined, &invite.secret)
        .hash(&invite.group)
        .0
        .try_into()
        .unwrap();
    let req_ch = sf::join_req_keys(&invite.group, &invite_hash);

    // Put a valid-bucket-size undecryptable v2 frame on `join_req_tag` so Alice's watcher advances
    // `ephemeral_cursors[tag] = 1`.
    let (dummy, _) = sf::seal_v2(&req_ch.tag, &invite.invite_pk, 99, b"dummy").unwrap();
    net.carrier.put(&req_ch.tag, &req_ch.write_sk, dummy).await.unwrap();
    sleep(Duration::from_millis(150)).await;

    // Now wipe the carrier AND trigger `put_multi` on Alice FIRST so `put_multi` (NOT `watch_url_loop`) processes
    // `on_store_epoch_changed()` and increments `gen_arc`!
    let _new_epoch = net.carrier.wipe();
    let ep = alice.epoch(&gid.0).unwrap();
    let ec = alice.inner.lock().group(&gid.0).unwrap().epochs[&ep].clone();
    let dummy_wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, 99, b"probe").unwrap();
    assert!(alice.inner.carrier.put_multi(&alice.inner, std::slice::from_ref(&url), &ec.keys.tag, &ec.keys.write_sk, dummy_wire).await);

    // Now Bob joins -> his `SfJoinRequest` lands at post-wipe seq 1 (same numeric seq as pre-wipe cursor 1!).
    // Alice's `watch_url_loop` MUST have cleared `ephemeral_cursors` on `gen_arc` advance and admit Bob cleanly!
    assert_eq!(bob.join(&invite, None).await.unwrap(), gid);

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// F33: Terminal `UploadTerminal` (`Control::Leave`) survives same-step `ForgetGroup`, while non-terminal tasks
/// tracked in `group_tasks[gid]` are aborted immediately on `ForgetGroup`.
#[tokio::test(flavor = "multi_thread")]
async fn f33_terminal_leave_survives_same_step_forget_and_group_tasks_abort() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let ep = alice.epoch(&gid.0).unwrap();
    let ec = alice.inner.lock().group(&gid.0).unwrap().epochs[&ep].clone();

    // Spawn a long-running group task and verify ForgetGroup aborts it.
    let aborted = Arc::new(AtomicBool::new(false));
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let flag = DropFlag(aborted.clone());
    alice.inner.carrier.spawn_group_task(gid.0.clone(), async move {
        let _flag = flag;
        sleep(Duration::from_secs(60)).await;
    });

    let leave_wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_HELD_INLINE, b"leave").unwrap();
    let before = net.carrier.tag_item_count(&ec.keys.tag);
    alice.inner.carrier.dispatch(
        &alice.inner,
        CarrierOp::Upload {
            upload: Upload {
                tag: ec.keys.tag,
                write_sk: ec.keys.write_sk.clone(),
                wire: leave_wire,
                carrier_urls: vec![url],
            },
            then: UploadCompletion::Terminal,
        },
    );
    alice.inner.carrier.dispatch(&alice.inner, CarrierOp::ForgetGroup(gid.0.clone()));

    tokio::time::timeout(Duration::from_secs(5), async {
        while net.carrier.tag_item_count(&ec.keys.tag) <= before || !aborted.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    alice.shutdown().await.unwrap();
}

/// F34: `CarrierManager::shutdown()` aborts in-flight `put_multi` child tasks (`JoinSet`) immediately, and
/// `record_success`/`record_error`/`handle_post_call_transitions` are no-ops after shutdown.
#[tokio::test(flavor = "multi_thread")]
async fn f34_shutdown_aborts_put_multi_children_and_guards_callbacks() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    *fault.put_delay.lock().unwrap() = Duration::from_secs(10);
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let ep = alice.epoch(&gid.0).unwrap();
    let ec = alice.inner.lock().group(&gid.0).unwrap().epochs[&ep].clone();
    let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_HELD_INLINE, b"slow").unwrap();

    let mgr = alice.inner.carrier.clone();
    let inner = alice.inner.clone();
    let put_url = url.clone();
    let parent = tokio::spawn(async move {
        mgr.put_multi(&inner, std::slice::from_ref(&put_url), &ec.keys.tag, &ec.keys.write_sk, wire).await
    });
    // Wait for child task to enter `put()`.
    tokio::time::timeout(Duration::from_secs(2), async {
        while fault.put_count.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let before_items = fault.inner.item_count();
    parent.abort();
    let _ = parent.await;
    alice.shutdown().await.unwrap();

    // Callbacks after shutdown MUST no-op without touching the closed provider!
    assert_eq!(alice.inner.carrier.record_success(&alice.inner, &url, Some("abcdef0123456789".into())), (false, None));
    alice.inner.carrier.record_error(&alice.inner, &url, &CarrierError::Timeout);
    assert!(!alice.inner.carrier.handle_post_call_transitions(&alice.inner, &url, true, Some("abcdef0123456789".into())));
    assert_eq!(fault.inner.item_count(), before_items, "aborted put_multi child must not finish writing");
}

/// F49: `ensure_epoch_keys()` prunes stale `epoch_quotas` entries older than `epoch - 1`, and read-only
/// maintenance steps (`check_group_head_once`, `refresh_directories`) set `st.quiet = true`.
#[tokio::test(flavor = "multi_thread")]
async fn f49_epoch_quotas_pruned_and_quiet_steps_do_not_wake_poll() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    // Advance to epoch >= 2 so epoch 0 is evicted.
    let d1 = Bytes(SigningKey::from_bytes(&[11; 32]).verifying_key().to_bytes().to_vec());
    let d2 = Bytes(SigningKey::from_bytes(&[12; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap();
    alice.change_settings(&gid.0, |s| s.admitted.push(d2.clone())).await.unwrap();

    {
        let mut st = alice.inner.lock();
        let cur = st.group(&gid.0).unwrap().mls.epoch();
        assert!(cur >= 2);
        let g = st.group_mut(&gid.0).unwrap();
        g.epoch_quotas.insert((Bytes(vec![1; 32]), 0, 0), AuthorEpochQuota { msgs: 5, bytes: 100 });
        g.epoch_quotas.insert((Bytes(vec![1; 32]), 0, cur), AuthorEpochQuota { msgs: 2, bytes: 50 });
        // Remove `cur` from `g.epochs` to force `ensure_epoch_keys` to re-run pruning.
        g.epochs.remove(&cur);
        st.ensure_epoch_keys(&gid.0).unwrap();
        let g = st.group(&gid.0).unwrap();
        assert!(!g.epoch_quotas.contains_key(&(Bytes(vec![1; 32]), 0, 0)), "old epoch_quotas must be pruned");
        assert!(g.epoch_quotas.contains_key(&(Bytes(vec![1; 32]), 0, cur)), "current epoch_quotas must be kept");
    }

    // Prime dir_carriers once, stop tasks, drain any stored `poke` permit, then verify a no-op
    // `refresh_directories` does NOT poke `polling()`.
    alice.inner.refresh_directories().await;
    stop_node_tasks(&alice).await;
    let _ = timeout(Duration::from_millis(1), alice.inner.poke.notified()).await;
    let poked = alice.inner.poke.notified();
    tokio::pin!(poked);
    poked.as_mut().enable();
    alice.inner.refresh_directories().await;
    assert!(
        timeout(Duration::from_millis(50), poked).await.is_err(),
        "no-op refresh_directories must set st.quiet = true and not wake poke"
    );

    alice.shutdown().await.unwrap();
}

/// M1: HTTP 503 (`CarrierError::Overloaded`) must NOT open the per-URL circuit breaker (even after
/// `>= CB_FAILURE_THRESHOLD` failures) and must honor `Retry-After` backoff on `record_error`,
/// `put_multi`, and `pull_current`.
#[tokio::test(flavor = "multi_thread")]
async fn m1_overloaded_503_does_not_open_breaker_and_honors_retry_after() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    fault.set_error(CarrierError::Overloaded { retry_after: Some(Duration::from_secs(7)) });
    fault.fail_pulls.store(10, Ordering::SeqCst);
    fault.fail_puts.store(10, Ordering::SeqCst);

    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    stop_node_tasks(&alice).await;
    alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);

    let ep = alice.epoch(&gid.0).unwrap();
    let ec = alice.inner.lock().group(&gid.0).unwrap().epochs[&ep].clone();
    let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_HELD_INLINE, b"hi").unwrap();

    // Repeated 503 Overloaded failures (well past CB_FAILURE_THRESHOLD = 3) must NOT open the breaker.
    for _ in 0..(CB_FAILURE_THRESHOLD + 2) {
        alice.inner.carrier.record_error(
            &alice.inner,
            &url,
            &CarrierError::Overloaded { retry_after: Some(Duration::from_secs(7)) },
        );
    }
    assert!(!alice.inner.carrier.is_open(&url), "503 Overloaded must not open the circuit breaker");
    let now_ms = now();
    assert!(alice.inner.carrier.is_backed_off(&url, now_ms), "503 Overloaded must set Retry-After backoff");
    assert!(alice.inner.carrier.try_acquire_attempt(&url, now_ms).is_none());
    let wait_ms = alice.inner.carrier.next_open_wait(&url, now_ms).expect("expected Retry-After wait");
    assert!((5_000..=7_500).contains(&wait_ms), "expected ~7s Retry-After wait, got {wait_ms} ms");
    assert!(
        alice.inner.carrier.try_acquire_attempt(&url, now_ms + 8_000).is_some(),
        "URL must become usable again once Retry-After elapses without HalfOpen probe"
    );

    // Clear backoff and verify `pull_current` + `put_multi` hitting 503 do not open the breaker.
    alice.inner.carrier.registry.clear_rate_limit_for_test(&url);
    assert!(!alice.inner.carrier.pull_current(&alice.inner, &gid.0, Duration::from_secs(2)).await);
    assert!(!alice.inner.carrier.is_open(&url), "pull_current 503 must not open breaker");
    assert!(alice.inner.carrier.is_backed_off(&url, now()));

    alice.inner.carrier.registry.clear_rate_limit_for_test(&url);
    assert!(!alice.inner.carrier.put_multi(&alice.inner, std::slice::from_ref(&url), &ec.keys.tag, &ec.keys.write_sk, wire).await);
    assert!(!alice.inner.carrier.is_open(&url), "put_multi 503 must not open breaker");
    assert!(alice.inner.carrier.is_backed_off(&url, now()));

    // `Overloaded { retry_after: None }` also backs off with default without opening the breaker.
    alice.inner.carrier.registry.clear_rate_limit_for_test(&url);
    alice.inner.carrier.record_error(&alice.inner, &url, &CarrierError::Overloaded { retry_after: None });
    assert!(!alice.inner.carrier.is_open(&url));
    assert!(alice.inner.carrier.is_backed_off(&url, now()));

    alice.shutdown().await.unwrap();
}

/// M2: When inbound join requests saturate `join_handler_sem` (>8 concurrent) OR hit `MAX_JOIN_REQUESTS_PER_MIN`,
/// `ingest_pull_page` must cap `ephemeral_cursors[tag]` BEFORE the first undelivered request, return
/// `IngestOutcome::Backpressure`, and process the deferred requests on retry without losing them.
#[tokio::test(flavor = "multi_thread")]
async fn m2_join_request_backpressure_caps_ephemeral_cursor_and_retries() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let invite = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();

    let invite_hash: [u8; 32] = lmk_core::group::Invited::new(Bytes(invite.by.to_vec()), invite.joined, &invite.secret)
        .hash(&invite.group)
        .0
        .try_into()
        .unwrap();
    let req_ch = sf::join_req_keys(&invite.group, &invite_hash);
    let invite_sk = alice.inner.lock().invite_sks[&(gid.0.clone(), invite_hash)].sk;

    // Part A: Direct `ingest_pull_page` test for both semaphore saturation (>8) and per-invite rate limit.
    stop_node_tasks(&alice).await;
    alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);

    let make_join_item = |seq: u64| {
        let join = lmk_proto::peer::Join {
            group: gid.clone(),
            by: Bytes(invite.by.to_vec()),
            joined: invite.joined,
            secret: Bytes(invite.secret.to_vec()),
            key_package: Bytes(vec![seq as u8; 32]),
            leave: None,
        };
        let payload = serde_json::to_vec(&join).unwrap();
        let (wire, _) = sf::seal_v2(&req_ch.tag, &invite.invite_pk, sf::SF_KIND_JOIN_REQUEST, &payload).unwrap();
        PulledItem { cursor: Cursor::from_u64(seq), wire }
    };

    // Hold 6 of 8 permits -> only 2 slots free; page has 10 requests at seqs 1..=10.
    let held_permits: Vec<_> = (0..(MAX_CONCURRENT_JOIN_HANDLERS - 2))
        .map(|_| alice.inner.carrier.join_handler_sem.clone().try_acquire_owned().unwrap())
        .collect();
    let page = PullPage {
        items: (1..=10).map(make_join_item).collect(),
        next_cursor: Cursor::from_u64(10),
        has_more: false,
        store_epoch: None,
    };
    let roles = vec![TagRole::InviteReq { gid: gid.0.clone(), invite_hash, invite_sk }];
    let mut eph = WatchCursors::default();
    let epoch_gen = StoreEpochGen::default();
    let token = epoch_gen.token().unwrap();
    let outcome = alice.inner.carrier.ingest_pull_page(
        &alice.inner,
        &url,
        req_ch.tag,
        &roles,
        &page,
        10,
        &mut eph,
        &epoch_gen,
        token,
    );
    assert_eq!(outcome, IngestOutcome::Backpressure, "semaphore saturation must report Backpressure");
    assert_eq!(
        eph.ephemeral_for(&req_ch.tag),
        Some(2),
        "ephemeral cursor must stop BEFORE seq 3 (the first deferred join request)"
    );
    let reserved_after_first = alice
        .inner
        .join_req_times
        .lock()
        .unwrap()
        .count(&(gid.0.clone(), invite_hash));
    assert_eq!(reserved_after_first, 2, "deferred join requests must not consume rate-limit slots");
    drop(held_permits);
    // Wait for the 2 spawned invalid-KP handlers to finish and release their permits.
    tokio::time::timeout(Duration::from_secs(5), async {
        while alice.inner.carrier.join_handler_sem.available_permits() < MAX_CONCURRENT_JOIN_HANDLERS {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // Retry with remaining seqs 3..=10 -> all 8 fit now!
    let retry_page = PullPage {
        items: (3..=10).map(make_join_item).collect(),
        next_cursor: Cursor::from_u64(10),
        has_more: false,
        store_epoch: None,
    };
    let outcome2 = alice.inner.carrier.ingest_pull_page(
        &alice.inner,
        &url,
        req_ch.tag,
        &roles,
        &retry_page,
        10,
        &mut eph,
        &epoch_gen,
        token,
    );
    assert_eq!(outcome2, IngestOutcome::Ok);
    assert_eq!(eph.ephemeral_for(&req_ch.tag), Some(10));
    tokio::time::timeout(Duration::from_secs(5), async {
        while alice.inner.carrier.join_handler_sem.available_permits() < MAX_CONCURRENT_JOIN_HANDLERS {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // Now saturate per-invite rate limit (`MAX_JOIN_REQUESTS_PER_MIN`) and verify cursor caps before seq 11
    // without leaking semaphore permits!
    alice
        .inner
        .join_req_times
        .lock()
        .unwrap()
        .fill_for_test((gid.0.clone(), invite_hash), now());
    let rl_page = PullPage {
        items: vec![make_join_item(11), make_join_item(12)],
        next_cursor: Cursor::from_u64(12),
        has_more: false,
        store_epoch: None,
    };
    let outcome3 = alice.inner.carrier.ingest_pull_page(
        &alice.inner,
        &url,
        req_ch.tag,
        &roles,
        &rl_page,
        12,
        &mut eph,
        &epoch_gen,
        token,
    );
    assert_eq!(outcome3, IngestOutcome::Backpressure, "rate-limited join request must report Backpressure");
    assert_eq!(eph.ephemeral_for(&req_ch.tag), Some(10), "ephemeral cursor must stay at 10 before rate-limited seq 11");
    assert_eq!(
        alice.inner.carrier.join_handler_sem.available_permits(),
        MAX_CONCURRENT_JOIN_HANDLERS,
        "rate-limited join request must release its semaphore permit"
    );

    // Part B: End-to-end live watcher test — saturate ALL 8 permits on a fresh inviter while Bob joins,
    // wait until the watcher pulls and hits backpressure, then release permits and verify Bob's join succeeds!
    alice.shutdown().await.unwrap();
    let alice2 = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;
    let gid2 = alice2.create(net.settings()).unwrap();
    let invite2 = alice2.invite(&gid2.0, INVITE_VALID, None).await.unwrap();
    let all_permits: Vec<_> = (0..MAX_CONCURRENT_JOIN_HANDLERS)
        .map(|_| alice2.inner.carrier.join_handler_sem.clone().try_acquire_owned().unwrap())
        .collect();
    let bob_join = tokio::spawn({
        let invite2 = invite2.clone();
        async move {
            let res = bob.join(&invite2, None).await;
            let _ = bob.shutdown().await;
            res
        }
    });
    // Give Bob time to upload SfJoinRequest and Alice2's watcher time to pull it while semaphore is full.
    sleep(Duration::from_millis(300)).await;
    assert!(!bob_join.is_finished(), "Bob must still be waiting while all join permits are held");
    // Releasing the permits lets Alice2's watcher retry from the capped ephemeral cursor and admit Bob!
    drop(all_permits);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), bob_join).await.unwrap().unwrap().unwrap(),
        gid2,
        "deferred join request must succeed on retry once permits free up"
    );

    alice2.shutdown().await.unwrap();
}

/// L1: An empty pull page (`items = []`) must NEVER persist a durable SQLite cursor advance (even with
/// `next_seq = u64::MAX` or a large valid jump), while an expired/evicted tag's in-memory skip prevents
/// `/sf/1/watch` from spinning and still delivers subsequent real items.
#[tokio::test(flavor = "multi_thread")]
async fn l1_empty_page_never_persists_durable_cursor_and_expired_tag_does_not_spin() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    stop_node_tasks(&alice).await;
    alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);

    let (ep, ec) = {
        let st = alice.inner.lock();
        let ep = st.group(&gid.0).unwrap().mls.epoch();
        let ec = st.group(&gid.0).unwrap().epochs[&ep].clone();
        put(&st.provider, &cursor_key(&gid.0, ep, &url), &10u64).unwrap();
        (ep, ec)
    };
    let roles = vec![TagRole::GroupEpoch { gid: gid.0.clone(), epoch: ep, outer_aead_key: ec.keys.outer_aead_key }];
    let mut eph = WatchCursors::default();
    let epoch_gen = StoreEpochGen::default();
    let token = epoch_gen.token().unwrap();

    // 1. Empty page with `next_seq = u64::MAX` must NOT advance durable SQLite cursor OR in-memory skip.
    let poison_page = PullPage {
        items: Vec::new(),
        next_cursor: Cursor::from_u64(u64::MAX),
        has_more: false,
        store_epoch: None,
    };
    alice.inner.carrier.ingest_pull_page(
        &alice.inner,
        &url,
        ec.keys.tag,
        &roles,
        &poison_page,
        u64::MAX,
        &mut eph,
        &epoch_gen,
        token,
    );
    assert_eq!(
        get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(),
        Some(10),
        "empty page with u64::MAX must never pin durable SQLite cursor"
    );
    assert_eq!(eph.ephemeral_for(&ec.keys.tag), None, "u64::MAX must not enter in-memory skip map");

    // 2. Empty page with valid `next_seq = 500_000` (e.g. TTL-expired tag) must NOT persist to SQLite,
    //    but updates in-memory skip so `/sf/1/watch` won't spin.
    let expired_page = PullPage {
        items: Vec::new(),
        next_cursor: Cursor::from_u64(500_000),
        has_more: false,
        store_epoch: None,
    };
    alice.inner.carrier.ingest_pull_page(
        &alice.inner,
        &url,
        ec.keys.tag,
        &roles,
        &expired_page,
        500_000,
        &mut eph,
        &epoch_gen,
        token,
    );
    assert_eq!(
        get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(),
        Some(10),
        "empty page must never persist durable SQLite cursor advance"
    );
    assert_eq!(eph.ephemeral_for(&ec.keys.tag), Some(500_000));

    // 3. Live watcher with an evicted/expired tag (`items = []`) must NOT spin pulls
    //    and must keep durable SQLite cursor at 0 until a real post-eviction item arrives.
    put(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url), &0u64).unwrap();
    // Clear any initial Intro Alice may have uploaded before `stop_node_tasks`, then seed 2 items and evict them.
    let _ = fault.inner.evict_tag(&ec.keys.tag);
    let dummy1 = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, 99, b"old1").unwrap();
    let dummy2 = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, 99, b"old2").unwrap();
    fault.inner.put(&ec.keys.tag, &ec.keys.write_sk, dummy1).await.unwrap();
    fault.inner.put(&ec.keys.tag, &ec.keys.write_sk, dummy2).await.unwrap();
    assert_eq!(fault.inner.evict_tag(&ec.keys.tag), 2);
    let evicted_head = fault
        .inner
        .pull(&ec.keys.tag, &Cursor::default(), 1)
        .await
        .unwrap()
        .next_cursor
        .as_u64()
        .unwrap();

    fault.pull_count.store(0, Ordering::SeqCst);
    alice.inner.carrier.sync_subscriptions(&alice.inner);
    sleep(Duration::from_millis(350)).await;
    let pulls_after_evict = fault.pull_count.load(Ordering::SeqCst);
    assert!(
        (1..=3).contains(&pulls_after_evict),
        "watcher must not spin on expired/evicted tag (saw {pulls_after_evict} pulls in 350 ms)"
    );
    assert_eq!(
        get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(),
        Some(0),
        "durable SQLite cursor must stay 0 across empty evicted-tag pull"
    );

    // Now upload a real item after `evicted_head` -> watcher wakes, pulls it, and persists durable cursor!
    let real3 = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, 99, b"new3").unwrap();
    fault.inner.put(&ec.keys.tag, &ec.keys.write_sk, real3).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let c = get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap().unwrap_or(0);
            if c > evicted_head {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("real post-eviction item must advance durable SQLite cursor");

    alice.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn trigger_wakeup_records_pending_hint_and_bounds_noop_rerun() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    let ep1 = bob.epoch(&gid.0).unwrap();

    // Shut down only Alice's carrier manager so Alice won't push an `EpochMoved` hint to Bob, while keeping both
    // nodes' log-advance tasks running so commits and `trigger_wakeup`'s `read_group` apply cleanly. Retain only
    // Alice's current epoch (`ep1`) in `g.epochs` so advancing to `ep2` does not wait 60s on the EvictPull gate.
    alice.inner.lock().group_mut(&gid.0).unwrap().epochs.retain(|&e, _| e == ep1);
    alice.inner.carrier.shutdown();

    // 1. A hint arriving while a wakeup is in flight sets `pending` instead of being dropped.
    {
        let mut w = bob.inner.carrier.wakeup.lock().unwrap();
        w.in_flight.insert(gid.0.clone());
    }
    bob.inner.carrier.trigger_wakeup(&bob.inner, gid.0.clone(), ep1);
    assert!(bob.inner.carrier.wakeup.lock().unwrap().pending.contains(&gid.0));
    {
        let mut w = bob.inner.carrier.wakeup.lock().unwrap();
        w.in_flight.clear();
        w.pending.clear();
    }

    // 2. When Alice commits a new epoch while Bob has a wakeup in flight + pending hint, Bob drains it and advances.
    let bob_key = bob.key();
    alice.change_settings(&gid.0, |s| s.admins.push(bob_key.clone())).await.unwrap();
    let ep2 = alice.epoch(&gid.0).unwrap();
    assert!(ep2 > ep1);
    bob.inner.carrier.trigger_wakeup(&bob.inner, gid.0.clone(), ep1);
    bob.inner.carrier.trigger_wakeup(&bob.inner, gid.0.clone(), ep1);
    timeout(Duration::from_secs(5), async {
        loop {
            let done = {
                let w = bob.inner.carrier.wakeup.lock().unwrap();
                !w.in_flight.contains(&gid.0) && !w.pending.contains(&gid.0)
            };
            if done && bob.epoch(&gid.0).unwrap() == ep2 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("wakeup should advance epoch and clear in_flight + pending");
    assert!(
        !bob.inner.carrier.wakeup.lock().unwrap().cooldowns.contains_key(&(gid.0.clone(), ep1)),
        "advancing from ep1 must clear ep1 cooldowns"
    );

    // 3. Clear any ep2 cooldown left if the mid-flight pending hint re-ran at ep2, then verify a no-op wakeup with a
    //    mid-flight duplicate hint re-runs at most once, applies ep2 backoff, and stops.
    bob.inner.carrier.wakeup.lock().unwrap().cooldowns.clear();
    bob.inner.carrier.trigger_wakeup(&bob.inner, gid.0.clone(), ep2);
    bob.inner.carrier.trigger_wakeup(&bob.inner, gid.0.clone(), ep2);
    timeout(Duration::from_secs(5), async {
        loop {
            let done = {
                let w = bob.inner.carrier.wakeup.lock().unwrap();
                !w.in_flight.contains(&gid.0) && !w.pending.contains(&gid.0)
            };
            if done {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("no-op wakeup must terminate and apply cooldown");
    assert!(bob.inner.carrier.wakeup.lock().unwrap().cooldowns.contains_key(&(gid.0.clone(), ep2)));

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}
