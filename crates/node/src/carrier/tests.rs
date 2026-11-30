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

type PutHook = Arc<dyn Fn(&[u8; 32], &[u8]) -> Option<CarrierError> + Send + Sync>;
type PutLog = Arc<Mutex<Vec<([u8; 32], Vec<u8>)>>>;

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
    watch_hold_nonzero: Arc<AtomicBool>,
    watch_release: Arc<Notify>,
    put_hook: Arc<Mutex<Option<PutHook>>>,
    put_log: PutLog,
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
            watch_hold_nonzero: Arc::new(AtomicBool::new(false)),
            watch_release: Arc::new(Notify::new()),
            put_hook: Arc::new(Mutex::new(None)),
            put_log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn set_error(&self, err: CarrierError) {
        *self.error_kind.lock().unwrap() = err;
    }

    fn set_put_hook(&self, hook: Option<PutHook>) {
        *self.put_hook.lock().unwrap() = hook;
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
            if let Some(hook) = self.put_hook.lock().unwrap().clone()
                && let Some(err) = hook(tag, &wire)
            {
                return Err(err);
            }
            if Self::consume_fault(&self.fail_puts) {
                return Err(self.error_kind.lock().unwrap().clone());
            }
            self.put_log.lock().unwrap().push((*tag, wire.clone()));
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
            if !timeout_dur.is_zero() && self.watch_hold_nonzero.load(Ordering::SeqCst) {
                self.watch_release.notified().await;
            }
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
    // Park non-zero long-poll watches deterministically so a pre-Open `watch()` cannot race back `Ok`
    // and close the breaker before `sub_notify` cancels it and triggers the `Duration::ZERO` HalfOpen probe.
    fault.watch_hold_nonzero.store(true, Ordering::SeqCst);
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();

    // Wait until initial Intro PUT finishes and watcher has performed initial pull and entered watch at least once.
    tokio::time::timeout(Duration::from_secs(5), async {
        while fault.watch_timeouts.lock().unwrap().is_empty()
            || alice.inner.read_state().group(&gid.0).unwrap().intro.is_in_flight()
        {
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

    fault.watch_hold_nonzero.store(false, Ordering::SeqCst);
    fault.watch_release.notify_waiters();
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
        CarrierOp::UploadTerminal {
            gid: gid.0.clone(),
            epoch: ep,
            upload: Upload {
                tag: ec.keys.tag,
                write_sk: ec.keys.write_sk.clone(),
                wire: leave_wire,
                carrier_urls: vec![url],
            },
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

/// Helper: seeds `count` synthetic un-cut own records (`base + 1..=base + count`) on `author_node` (and optionally
/// marks them held on `peer_node`) in the current epoch so large-U tests run deterministically without waiting on flood
/// buckets. Returns the starting `base` seq before seeding.
fn seed_uncut_records(
    author_node: &Node,
    peer_node: Option<&Node>,
    gid: &Bytes,
    count: u64,
) -> u64 {
    seed_uncut_records_sized(author_node, peer_node, gid, count, 0)
}

fn seed_uncut_records_sized(
    author_node: &Node,
    peer_node: Option<&Node>,
    gid: &Bytes,
    count: u64,
    pad_bytes: usize,
) -> u64 {
    let author_key = author_node.key();
    let (epoch, author_joined, base, mut prev) = {
        let st = author_node.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        let j = g.mls.joined(&author_key.0).unwrap();
        let base = g.author(&author_key.0, j).unwrap().last();
        let prev = if base == 0 {
            None
        } else if let Some(r) = st.record_at(&gid.0, &author_key.0, j, base).unwrap() {
            Some((r.id, r.header.epoch))
        } else {
            let cut = g.mls.cut().iter().find(|c| c.key == author_key && c.joined == j).unwrap();
            assert_eq!(cut.seq, base);
            Some((cut.id.clone(), cut.epoch))
        };
        (g.mls.epoch(), j, base, prev)
    };
    let pad = (pad_bytes > 0).then(|| "x".repeat(pad_bytes));
    let mut records = Vec::with_capacity(count as usize);
    for seq in (base + 1)..=(base + count) {
        let content = match &pad {
            Some(p) => p.clone(),
            None => format!("seed-{seq}"),
        };
        let header = Header {
            group: gid.clone(),
            author: author_key.clone(),
            joined: author_joined,
            seq,
            epoch,
            prev: prev.clone(),
            deps: Vec::new(),
            reply_to: None,
            payload: serde_json::json!({ "type": "message", "content": content }),
        };
        let pt = header.encode();
        let id = Bytes(lmk_proto::held::id(&pt).to_vec());
        prev = Some((id.clone(), epoch));
        records.push(crate::held::Record {
            id,
            header,
            plaintext: Some(Bytes(pt)),
            sealing: Some((epoch, Bytes(vec![0u8; 64]))),
            opened: now(),
            opened_sweep_gen: 0,
            released: false,
            delivered: None,
        });
    }
    {
        let mut st = author_node.inner.lock();
        for rec in &records {
            st.store(&gid.0, rec).unwrap();
        }
        let g = st.group_mut(&gid.0).unwrap();
        let a = g.author_mut(&author_key.0, author_joined).unwrap();
        for seq in (base + 1)..=(base + count) {
            a.held.insert(seq);
            a.delivered.insert(seq);
            a.servable.insert(seq);
            a.sealed.insert(seq, epoch);
        }
        a.known = a.known.max(base + count);
        st.save(&gid.0).unwrap();
    }
    if let Some(peer) = peer_node {
        let mut st = peer.inner.lock();
        for rec in &records {
            let mut peer_rec = rec.clone();
            peer_rec.plaintext = None;
            st.store(&gid.0, &peer_rec).unwrap();
        }
        let g = st.group_mut(&gid.0).unwrap();
        let a = g.author_mut(&author_key.0, author_joined).unwrap();
        for seq in (base + 1)..=(base + count) {
            a.held.insert(seq);
            a.delivered.insert(seq);
            a.servable.insert(seq);
            a.sealed.insert(seq, epoch);
        }
        a.known = a.known.max(base + count);
        st.save(&gid.0).unwrap();
    }
    base
}

/// Path B Gate 1: Targeted 429 + `Retry-After` on Alice's `HeldInline` PUT (never consumed by Intro/Summary) keeps the
/// FIFO head, sleeps for `Retry-After`, retries exact bytes, and delivers all messages well under 5 min; permanent 4xx
/// drops only the rejected head item and advances the FIFO without wedging.
#[tokio::test(flavor = "multi_thread")]
async fn path_b_gate1_shared_ip_429_recovery_and_permanent_4xx_drop() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = |seed| Config { carriers: fault_factory(carriers.clone()), ..net.config(seed) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap().0;
    let (bob, mut bob_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(2)).await.unwrap();
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    // Let initial Intro PUTs settle before arming targeted HeldInline faults.
    sleep(Duration::from_millis(150)).await;

    let (ep, ec) = {
        let st = alice.inner.read_state();
        let ep = st.group(&gid.0).unwrap().mls.epoch();
        (ep, st.group(&gid.0).unwrap().epochs[&ep].clone())
    };

    // Part A: Targeted 429 ONLY on `SF_KIND_HELD_INLINE` PUTs (Intro/Summary pass untouched).
    let remaining_429 = Arc::new(AtomicUsize::new(2));
    let held_429_hits = Arc::new(AtomicUsize::new(0));
    {
        let tag_match = ec.keys.tag;
        let aead_key = ec.keys.outer_aead_key;
        let rem = remaining_429.clone();
        let hits = held_429_hits.clone();
        fault.set_put_hook(Some(Arc::new(move |tag, wire| {
            if *tag == tag_match
                && let Ok((sf::SF_KIND_HELD_INLINE, _)) = sf::open_v1(tag, &aead_key, wire)
                && FaultCarrier::consume_fault(&rem)
            {
                hits.fetch_add(1, Ordering::SeqCst);
                return Some(CarrierError::RateLimited { retry_after: Some(Duration::from_secs(1)) });
            }
            None
        })));
    }

    let started = Instant::now();
    let mut ids = Vec::new();
    for i in 1..=3 {
        let id = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("rl-{i}") }), None)
            .await
            .unwrap();
        ids.push(id);
    }

    let mut received = Vec::new();
    timeout(Duration::from_secs(15), async {
        while received.len() < 3 {
            if let Some(crate::Event::Message(m)) = bob_events.recv().await {
                received.push(m.id);
            }
        }
    })
    .await
    .expect("all 3 messages must recover after targeted 429 Retry-After");

    let elapsed = started.elapsed();
    assert_eq!(held_429_hits.load(Ordering::SeqCst), 2, "429 fault must hit HeldInline PUTs twice");
    assert_eq!(received, ids, "FIFO must preserve exact send order across 429 retries");
    assert!(
        elapsed >= Duration::from_millis(1_800) && elapsed < Duration::from_secs(12),
        "worker must honor ~1 s Retry-After twice without falling into 5 m timer (elapsed={elapsed:?})"
    );
    assert!(!alice.inner.carrier.is_open(&url), "429 must never trip circuit breaker");
    assert!(alice.inner.carrier.held_queue_empty(&gid.0, ep));

    // Part B: Permanent 4xx (`Rejected(400, ...)`) drops ONLY the rejected head item and advances FIFO.
    let perm_hits = Arc::new(AtomicUsize::new(0));
    let perm_once = Arc::new(AtomicUsize::new(1));
    {
        let tag_match = ec.keys.tag;
        let aead_key = ec.keys.outer_aead_key;
        let once = perm_once.clone();
        let hits = perm_hits.clone();
        fault.set_put_hook(Some(Arc::new(move |tag, wire| {
            if *tag == tag_match
                && let Ok((sf::SF_KIND_HELD_INLINE, _)) = sf::open_v1(tag, &aead_key, wire)
                && FaultCarrier::consume_fault(&once)
            {
                hits.fetch_add(1, Ordering::SeqCst);
                return Some(CarrierError::Rejected(400, "permanent reject".into()));
            }
            None
        })));
    }

    let bad_id = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "perm-dropped" }), None)
        .await
        .unwrap();
    let ok_id = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "after-perm" }), None)
        .await
        .unwrap();

    // Even though `bad_id` was dropped by 400, `ok_id` MUST upload (FIFO not wedged!) and appear on carrier.
    let bad_seq = alice.message(&gid.0, &bad_id.0).unwrap().unwrap().seq;
    let ok_seq = alice.message(&gid.0, &ok_id.0).unwrap().unwrap().seq;
    timeout(Duration::from_secs(5), async {
        loop {
            let found_ok = fault.put_log.lock().unwrap().iter().any(|(t, w)| {
                *t == ec.keys.tag
                    && sf::open_v1(t, &ec.keys.outer_aead_key, w)
                        .ok()
                        .filter(|(k, _)| *k == sf::SF_KIND_HELD_INLINE)
                        .and_then(|(_, ct)| lmk_core::group::claim_unverified(&ct).ok())
                        .is_some_and(|(r, _)| r.seq == ok_seq)
            });
            if found_ok && alice.inner.carrier.held_queue_empty(&gid.0, ep) {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("FIFO must drop permanent-4xx item and upload subsequent item without wedging");
    assert_eq!(perm_hits.load(Ordering::SeqCst), 1, "permanent 4xx must drop immediately after 1 attempt");
    let bad_uploaded = fault.put_log.lock().unwrap().iter().any(|(t, w)| {
        *t == ec.keys.tag
            && sf::open_v1(t, &ec.keys.outer_aead_key, w)
                .ok()
                .filter(|(k, _)| *k == sf::SF_KIND_HELD_INLINE)
                .and_then(|(_, ct)| lmk_core::group::claim_unverified(&ct).ok())
                .is_some_and(|(r, _)| r.seq == bad_seq)
    });
    assert!(!bad_uploaded, "rejected item must not be retried");

    fault.set_put_hook(None);
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Path B Gate 2 (DETa scenario): With 200+ un-cut messages and an offline member within `carry`, 5 rapid epoch
/// advances + 1 fresh boundary send emit only ~1 `HeldInline` PUT (NOT `200 * 5`), 0 `Summary` PUTs on empty epoch
/// advances, and deliver the fresh send immediately.
#[tokio::test(flavor = "multi_thread")]
async fn path_b_gate2_five_commit_burst_no_reseal_storm_and_fresh_boundary_send() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = |seed| Config { carriers: fault_factory(carriers.clone()), ..net.config(seed) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap().0;
    let (bob, mut bob_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(2)).await.unwrap();
    let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(3)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    // Carol goes offline within 7d carry so Alice's 200+ messages stay un-cut.
    carol.shutdown().await.unwrap();

    // Seed 200 un-cut messages held by both Alice and Bob, then send 1 real message so Bob publishes Summary.
    let base = seed_uncut_records(&alice, Some(&bob), &gid, 200);
    let m201 = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "msg-201" }), None)
        .await
        .unwrap();
    let seq201 = alice.message(&gid.0, &m201.0).unwrap().unwrap().seq;
    assert_eq!(seq201, base + 201);
    timeout(Duration::from_secs(10), async {
        while bob.message(&gid.0, &m201.0).unwrap().is_none() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    // Wait until Bob's Summary confirming 1..=201 is published and ingested by Alice.
    let alice_key = alice.key();
    let bob_key = bob.key();
    timeout(Duration::from_secs(10), async {
        loop {
            let ok = {
                let st_a = alice.inner.read_state();
                let g_a = st_a.group(&gid.0).unwrap();
                let bob_j = g_a.mls.joined(&bob_key.0).unwrap();
                let alice_j = g_a.mls.joined(&alice_key.0).unwrap();
                let a_has = g_a.summaries.get(&(bob_key.clone(), bob_j)).is_some_and(|cs| {
                    cs.summary.held.iter().any(|s| s.key == alice_key && s.joined == alice_j && s.seqs.contains(seq201))
                });
                let b_pub = bob.inner.read_state().group(&gid.0).unwrap().rec.summary_published;
                a_has && b_pub
            };
            if ok {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    while bob_events.try_recv().is_ok() {}

    // Clear PUT log, then run 5 rapid epoch advances (with 0 messages in epochs +1..+4, 1 fresh send in +5).
    fault.put_log.lock().unwrap().clear();
    let mut epoch_keys: HashMap<[u8; 32], (u64, [u8; 32])> = HashMap::new();
    let mut record_epoch_key = || {
        let st = alice.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        let ep = g.mls.epoch();
        let ec = &g.epochs[&ep];
        epoch_keys.insert(ec.keys.tag, (ep, ec.keys.outer_aead_key));
        ep
    };

    let mut empty_epochs = Vec::new();
    for step in 1..=5u8 {
        let dev = Bytes(SigningKey::from_bytes(&[40 + step; 32]).verifying_key().to_bytes().to_vec());
        alice.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap();
        let ep = record_epoch_key();
        if step < 5 {
            empty_epochs.push(ep);
        }
    }
    let fresh_epoch = alice.epoch(&gid.0).unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Pause briefly after the 4 empty epoch advances to confirm 0 Summary PUTs fire on empty epochs!
    sleep(Duration::from_millis(2_200)).await;
    let empty_summary_puts = fault
        .put_log
        .lock()
        .unwrap()
        .iter()
        .filter(|(tag, wire)| {
            epoch_keys.get(tag).is_some_and(|(ep, key)| {
                (empty_epochs.contains(ep) || *ep == fresh_epoch)
                    && matches!(sf::open_v1(tag, key, wire), Ok((sf::SF_KIND_SUMMARY, _)))
            })
        })
        .count();
    assert_eq!(empty_summary_puts, 0, "empty epoch advances must publish 0 Summaries");

    // Now send 1 fresh message on top of the 201 un-cut backlog -> must land immediately with 1 HeldInline PUT!
    let send_started = Instant::now();
    let fresh_id = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "fresh-after-burst" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(crate::Event::Message(m)) = bob_events.recv().await
                && m.id == fresh_id
            {
                break;
            }
        }
    })
    .await
    .expect("fresh boundary send must deliver immediately");
    assert!(send_started.elapsed() < Duration::from_secs(3), "fresh send latency too high: {:?}", send_started.elapsed());

    let held_puts = fault
        .put_log
        .lock()
        .unwrap()
        .iter()
        .filter(|(tag, wire)| {
            epoch_keys.get(tag).is_some_and(|(_, key)| {
                matches!(sf::open_v1(tag, key, wire), Ok((sf::SF_KIND_HELD_INLINE, _)))
            })
        })
        .count();
    assert_eq!(
        held_puts, 1,
        "expected exactly 1 HeldInline PUT across 5 commits + 1 fresh send (NOT 201 * 5), got {held_puts}"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Path B Gate 3: Offline Bob returns 2 epochs later, drains `E0` via `EvictPull`, opens Alice's `1..=5` sealed in
/// `E0`, publishes Summary with `held: 1..=5` (empty `sealed` in `E2`) -> Alice's `reseal_tip` reseals ONLY `seq 5`
/// in `E2` (1 PUT, NOT 5!), and commit cuts `1..=5` cleanly (also verified against `0.27.7`-format Summaries).
#[tokio::test(flavor = "multi_thread")]
async fn path_b_gate3_cross_epoch_r1_cut_reseal_tip_and_evict_pull() {
    let net = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = |seed| Config { carriers: fault_factory(carriers.clone()), ..net.config(seed) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), cfg(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Bob goes offline in E0.
    let bob_key = bob.key();
    let alice_key = alice.key();
    bob.shutdown().await.unwrap();

    // Alice sends 5 messages in E0 and waits for all 5 to land on carrier.
    let e0 = alice.epoch(&gid.0).unwrap();
    let e0_ec = alice.inner.read_state().group(&gid.0).unwrap().epochs[&e0].clone();
    let before = fault.inner.tag_item_count(&e0_ec.keys.tag);
    let mut sent_seqs = Vec::new();
    for i in 1..=5 {
        let id = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("e0-{i}") }), None)
            .await
            .unwrap();
        sent_seqs.push(alice.message(&gid.0, &id.0).unwrap().unwrap().seq);
    }
    let tip_seq = *sent_seqs.last().unwrap();
    timeout(Duration::from_secs(5), async {
        while fault.inner.tag_item_count(&e0_ec.keys.tag) < before + 5 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Advance E0 -> E1 -> E2 while Bob is still offline!
    for s in 1..=2u8 {
        let dev = Bytes(SigningKey::from_bytes(&[60 + s; 32]).verifying_key().to_bytes().to_vec());
        alice.change_settings(&gid.0, |st| st.admitted.push(dev.clone())).await.unwrap();
    }
    let e2 = alice.epoch(&gid.0).unwrap();
    assert_eq!(e2, e0 + 2);
    let e2_ec = alice.inner.read_state().group(&gid.0).unwrap().epochs[&e2].clone();
    sleep(Duration::from_millis(150)).await;
    fault.put_log.lock().unwrap().clear();

    // Bob wakes -> catches up E0 -> E1 -> E2 draining E0 via EvictPull, opens Alice's 5 msgs (sealed in E0),
    // publishes Summary with held covering `tip_seq` (even though sealed in E2 is empty!) -> Alice reseals ONLY `tip_seq` in E2!
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), cfg(1)).await.unwrap();
    timeout(Duration::from_secs(15), async {
        loop {
            let tip_sealed_on_bob = {
                let st = bob.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                let alice_j = g.mls.joined(&alice_key.0).unwrap();
                g.mls.epoch() == e2
                    && g.author(&alice_key.0, alice_j)
                        .is_some_and(|a| a.held.contains(tip_seq) && a.sealed.get(&tip_seq) == Some(&e2))
            };
            if tip_sealed_on_bob {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Bob must drain E0, publish R1 Summary, and receive Alice's single-record reseal_tip in E2");

    // Inspect E2 PUTs: Alice must have uploaded ONLY `tip_seq` as HeldInline (1 PUT, NOT 5!), and Bob's first Summary
    // in E2 must have held covering `tip_seq` with empty sealed!
    let mut e2_held_seqs = Vec::new();
    let mut saw_r1_empty_sealed_summary = false;
    for (tag, wire) in fault.put_log.lock().unwrap().iter() {
        if *tag != e2_ec.keys.tag {
            continue;
        }
        if let Ok((kind, payload)) = sf::open_v1(tag, &e2_ec.keys.outer_aead_key, wire) {
            match kind {
                sf::SF_KIND_HELD_INLINE => {
                    if let Ok((r, _)) = lmk_core::group::claim_unverified(&payload)
                        && r.key == alice_key
                    {
                        e2_held_seqs.push(r.seq);
                    }
                }
                sf::SF_KIND_SUMMARY => {
                    if let Ok(signed) = serde_json::from_slice::<Signed>(&payload)
                        && let Ok(summary) = serde_json::from_slice::<Summary>(&signed.body.0)
                        && summary.member == bob_key
                        && summary.sealed.is_empty()
                        && summary.held.iter().any(|s| s.key == alice_key && s.seqs.contains(tip_seq))
                    {
                        saw_r1_empty_sealed_summary = true;
                    }
                }
                _ => {}
            }
        }
    }
    assert_eq!(e2_held_seqs.last(), Some(&tip_seq), "reseal_tip must seal tip_seq in E2");
    assert!(
        e2_held_seqs.len() < 5 && e2_held_seqs.windows(2).all(|w| w[0] < w[1]),
        "reseal_tip must upload only incremental tip(s) in E2 (NOT bulk-reseal all 5), got {e2_held_seqs:?}"
    );
    assert!(saw_r1_empty_sealed_summary, "Bob's catch-up Summary in E2 must trigger on held even with empty sealed");

    // Bob (non-author committer!) commits in E2 -> R1 cut_for walks interior (sealed in E0) + tip (sealed in E2)
    // and advances Alice's cut to `tip_seq` cleanly!
    let d3 = Bytes(SigningKey::from_bytes(&[63; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid.0, |st| st.admitted.push(d3.clone())).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    {
        let st_a = alice.inner.read_state();
        let st_b = bob.inner.read_state();
        let cut_a = st_a.group(&gid.0).unwrap().current(&alice_key.0).unwrap().cut;
        let cut_b = st_b.group(&gid.0).unwrap().current(&alice_key.0).unwrap().cut;
        assert_eq!(cut_a, tip_seq, "Alice's cut must advance to tip_seq");
        assert_eq!(cut_b, tip_seq, "Bob's cut must advance to tip_seq");
    }
    assert!(alice.only_here(&gid.0).unwrap().is_empty());

    // Part B: Explicitly test 0.27.7-format Summary from an earlier epoch (both `held` and `sealed` populated at e_prev)
    // enables `reseal_tip` + `cut_for` in `e_cur`.
    stop_node_tasks(&alice).await;
    stop_node_tasks(&bob).await;
    let e_prev = alice.epoch(&gid.0).unwrap();
    let m6 = alice
        .inner
        .send(&mut alice.inner.lock(), &gid.0, &serde_json::json!({ "type": "message", "content": "v0277-compat" }), None, None)
        .unwrap();
    let seq6 = alice.message(&gid.0, &m6.0).unwrap().unwrap().seq;
    assert_eq!(seq6, tip_seq + 1);
    // Advance Alice's epoch once without cutting seq6 (Bob hasn't confirmed yet).
    {
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        g.evict.mark_drained(e_prev.saturating_sub(1));
        g.evict.mark_drained(e_prev);
    }
    let d4 = Bytes(SigningKey::from_bytes(&[64; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |st| st.admitted.push(d4.clone())).await.unwrap();
    let e_cur = alice.epoch(&gid.0).unwrap();
    assert_eq!(e_cur, e_prev + 1);
    assert_eq!(alice.inner.read_state().group(&gid.0).unwrap().current(&alice_key.0).unwrap().cut, tip_seq);

    // Bob signs a 0.27.7-format Summary at `e_prev` (listing seq 6 in both `held` and `sealed`).
    let alice_joined = alice.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();
    let bob_joined = alice.inner.read_state().group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();
    let compat_summary = {
        let st = bob.inner.read_state();
        let entry = vec![Seqs {
            key: alice_key.clone(),
            joined: alice_joined,
            seqs: lmk_proto::ranges::Ranges::range(1, seq6),
        }];
        let s = Summary {
            group: gid.clone(),
            member: bob_key.clone(),
            joined: bob_joined,
            version: now() + 10_000_000,
            time: now(),
            epoch: e_prev,
            held: entry.clone(),
            sealed: entry,
        };
        let body = serde_json::to_vec(&s).unwrap();
        let sig = st.session.sign(&[SUMMARY, &body].concat());
        Signed { body: Bytes(body), sig: Bytes(sig) }
    };
    {
        let mut st = alice.inner.lock();
        assert!(st.ingest_summary(&gid.0, e_prev, compat_summary).unwrap());
        assert!(st.reseal_tip(&gid.0).unwrap(), "0.27.7-format Summary from e_prev must trigger reseal_tip in e_cur");
        let cut = st.cut_for(&gid.0, &[]).unwrap();
        let alice_cut = cut.iter().find(|c| c.key == alice_key && c.joined == alice_joined).unwrap();
        assert_eq!(alice_cut.seq, seq6);
        assert_eq!(alice_cut.sealed, e_cur);
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Path B Gate 4: `U = 2,000` muting cliff regression — with 2,000 un-cut messages across epochs, advancing the epoch
/// and sending a fresh message delivers cleanly instead of tripping `MAX_AUTHOR_EPOCH_MSGS = 2,000`.
#[tokio::test(flavor = "multi_thread")]
async fn path_b_gate4_u_2000_no_muting_cliff() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let (bob, mut bob_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap();
    let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();
    carol.shutdown().await.unwrap();

    // Seed 2,000 un-cut messages from Alice in the current epoch (and mark Bob's prior-epoch quota full at 2,000).
    let prev_ep = alice.epoch(&gid.0).unwrap();
    let alice_key = alice.key();
    let alice_joined = alice.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();
    let base = seed_uncut_records(&alice, Some(&bob), &gid, crate::held::MAX_AUTHOR_EPOCH_MSGS as u64);
    {
        let mut st = bob.inner.lock();
        st.group_mut(&gid.0).unwrap().epoch_quotas.insert(
            (alice_key.clone(), alice_joined, prev_ep),
            AuthorEpochQuota { msgs: crate::held::MAX_AUTHOR_EPOCH_MSGS, bytes: 0 },
        );
    }

    // Advance epoch: under v0.27.7 bulk reseal would burn all 2,000 quota slots in the new epoch and mute the fresh send!
    let dev = Bytes(SigningKey::from_bytes(&[71; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    let next_ep = alice.epoch(&gid.0).unwrap();
    assert_eq!(next_ep, prev_ep + 1);

    // Fresh send MUST be accepted and delivered by Bob!
    let fresh = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "fresh-2001" }), None)
        .await
        .unwrap();
    assert_eq!(alice.message(&gid.0, &fresh.0).unwrap().unwrap().seq, base + 2_001);
    timeout(Duration::from_secs(10), async {
        loop {
            if let Some(crate::Event::Message(m)) = bob_events.recv().await
                && m.id == fresh
            {
                break;
            }
        }
    })
    .await
    .expect("fresh message 2,001 must not be muted by MAX_AUTHOR_EPOCH_MSGS");

    let next_quota = bob
        .inner
        .read_state()
        .group(&gid.0)
        .unwrap()
        .epoch_quotas
        .get(&(alice_key, alice_joined, next_ep))
        .map_or(0, |q| q.msgs);
    assert_eq!(next_quota, 1, "only fresh message should consume new-epoch quota (got {next_quota})");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Path B Gate 5 (Invariant I1): Upload order through the real FIFO worker onto the carrier tag strictly equals MLS
/// seal order — even across non-monotonic seqs (fresh send, tip reseal, refresh step) queued behind a 429 delay!
#[tokio::test(flavor = "multi_thread")]
async fn path_b_gate5_fifo_equals_mls_ratchet_order_i1() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = |seed| Config { carriers: fault_factory(carriers.clone()), ..net.config(seed) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(3)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    // Wait for Bob to confirm Alice's invite control message and cut it before Carol goes offline so `mine.cut` is clean.
    let alice_key = alice.key();
    timeout(Duration::from_secs(10), async {
        loop {
            let cut_ready = {
                let st = alice.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                let mine = g.current(&alice_key.0).unwrap();
                let last = mine.last();
                last == mine.cut
                    || st
                        .record_at(&gid.0, &alice_key.0, mine.joined, last)
                        .unwrap()
                        .is_some_and(|r| !st.unheld(&gid.0, &r, &[]).unwrap())
            };
            if cut_ready {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let d_cut = Bytes(SigningKey::from_bytes(&[74; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(d_cut.clone())).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    // Carol offline so seqs s1..=s3 remain un-cut; Bob confirms s1 & s2, NOT s3.
    let carol_key = carol.key();
    let bob_key = bob.key();
    carol.shutdown().await.unwrap();

    // Send 3 un-cut messages in E0 (`s1, s2, s3`).
    let mut e0_seqs = Vec::new();
    let mut e0_ids = Vec::new();
    for i in 1..=3 {
        let id = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("i1-{i}") }), None)
            .await
            .unwrap();
        e0_seqs.push(alice.message(&gid.0, &id.0).unwrap().unwrap().seq);
        e0_ids.push(id);
    }
    let [s1, s2, _s3] = [e0_seqs[0], e0_seqs[1], e0_seqs[2]];
    timeout(Duration::from_secs(10), async {
        while bob.message(&gid.0, &e0_ids[2].0).unwrap().is_none() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Advance to E1 (`s1..=s3` remain un-cut because Carol is offline).
    let dev = Bytes(SigningKey::from_bytes(&[75; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Pause Bob's background tasks so we can inspect tag order & open sequentially in Bob's MLS ratchet.
    stop_node_tasks(&bob).await;
    let ep1 = alice.epoch(&gid.0).unwrap();
    let ec1 = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep1].clone();
    let carol_idx = alice
        .inner
        .read_state()
        .group(&gid.0)
        .unwrap()
        .mls
        .members()
        .into_iter()
        .find(|m| m.key == carol_key.0)
        .unwrap()
        .index;

    // Seed Bob's Summary confirming `1..=s2` so `reseal_tip_for(..., &[carol_idx])` picks `s2`, while refresh picks `s1`!
    let alice_joined = alice.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();
    let bob_joined = alice.inner.read_state().group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();
    let bob_sum = {
        let st = bob.inner.read_state();
        let s = Summary {
            group: gid.clone(),
            member: bob_key.clone(),
            joined: bob_joined,
            version: now() + 20_000_000,
            time: now(),
            epoch: ep1,
            held: vec![Seqs {
                key: alice_key.clone(),
                joined: alice_joined,
                seqs: lmk_proto::ranges::Ranges::range(1, s2),
            }],
            sealed: Vec::new(),
        };
        let body = serde_json::to_vec(&s).unwrap();
        let sig = st.session.sign(&[SUMMARY, &body].concat());
        Signed { body: Bytes(body), sig: Bytes(sig) }
    };

    // Delay PUTs by 120 ms so all 3 items sit in the real FIFO queue simultaneously before draining!
    fault.put_log.lock().unwrap().clear();
    *fault.put_delay.lock().unwrap() = Duration::from_millis(120);

    // Produce 3 sealings in ONE epoch in deliberate NON-MONOTONIC seq order:
    //   1. fresh send -> s4 (MLS gen 0)
    //   2. reseal_tip_for -> s2 (MLS gen 1)
    //   3. refresh step -> s1 (MLS gen 2)
    // Old seq-sorted insert would have uploaded [s1, s2, s4]; I1 FIFO MUST upload [s4, s2, s1]!
    let (s4, expected_cts): (u64, Vec<(u64, Vec<u8>)>) = {
        let mut st = alice.inner.lock();
        assert!(st.ingest_summary(&gid.0, ep1, bob_sum).unwrap());
        let id4 = alice
            .inner
            .send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "fresh-4" }), None, None)
            .unwrap();
        let rec4 = st.record(&gid.0, &id4.0).unwrap().unwrap();
        let s4 = rec4.header.seq;
        let ct4 = rec4.sealing.unwrap().1.0;

        assert!(st.reseal_tip_for(&gid.0, &[carol_idx]).unwrap());
        let ct2 = st.record_at(&gid.0, &alice_key.0, alice_joined, s2).unwrap().unwrap().sealing.unwrap().1.0;

        let t = st.tick();
        assert!(st.start_refresh_rotation(&gid.0, t).unwrap());
        assert!(st.step_refresh_rotation(&gid.0, t, true).unwrap());
        // Stop further background refresh steps so poller cannot add a 4th item if the test thread stalls.
        let g = st.group_mut(&gid.0).unwrap();
        g.refresh_active = false;
        g.refresh_next_at = None;
        let ct1 = st.record_at(&gid.0, &alice_key.0, alice_joined, s1).unwrap().unwrap().sealing.unwrap().1.0;

        (s4, vec![(s4, ct4), (s2, ct2), (s1, ct1)])
    };

    // Wait for `send_out` + real FIFO worker to drain all 3 HeldInline items onto the carrier tag.
    let extract_uploaded = || -> Vec<(u64, Vec<u8>)> {
        fault
            .put_log
            .lock()
            .unwrap()
            .iter()
            .filter(|(t, _)| *t == ec1.keys.tag)
            .filter_map(|(t, w)| {
                let (sf::SF_KIND_HELD_INLINE, ct) = sf::open_v1(t, &ec1.keys.outer_aead_key, w).ok()? else {
                    return None;
                };
                let (r, _) = lmk_core::group::claim_unverified(&ct).ok()?;
                (r.key == alice_key).then_some((r.seq, ct))
            })
            .collect()
    };
    timeout(Duration::from_secs(10), async {
        while extract_uploaded().len() < 3 || !alice.inner.carrier.held_queue_empty(&gid.0, ep1) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    *fault.put_delay.lock().unwrap() = Duration::ZERO;

    let uploaded = extract_uploaded();
    assert_eq!(
        uploaded.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
        vec![s4, s2, s1],
        "FIFO must preserve exact seal order [{s4}, {s2}, {s1}] rather than seq-sorting"
    );
    assert_eq!(uploaded, expected_cts, "uploaded ciphertexts must match exact MLS seal order byte-for-byte");

    // Verify Bob opens all 3 in exact relay order cleanly.
    {
        let mut st = bob.inner.lock();
        for (_, ct) in uploaded {
            assert!(bob.inner.open_one(&mut st, &gid.0, ct).unwrap().is_some());
        }
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Path B Gate 6: Refresh rotation persists `Rec.refresh` cursor across epoch advances and restarts without starving
/// the tail, defers while FIFO is non-empty, recovers an offline peer after silent tag eviction, and enforces
/// `REFRESH_MAX_PER_EPOCH = 500` with automatic resume on the next epoch.
#[tokio::test(flavor = "multi_thread")]
async fn path_b_gate6_refresh_rotation_cursor_eviction_and_500_cap() {
    let net = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");

    // Part A: Persisted cursor across epochs & restarts + non-empty FIFO deferral + tail non-starvation.
    let alice = Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    bob.shutdown().await.unwrap();

    // Send 6 un-cut messages while Bob is offline (`rot_seqs[0..6]`).
    let mut rot_seqs = Vec::new();
    let mut rot_ids = Vec::new();
    for i in 1..=6 {
        let id = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("rot-{i}") }), None)
            .await
            .unwrap();
        rot_seqs.push(alice.message(&gid.0, &id.0).unwrap().unwrap().seq);
        rot_ids.push(id);
    }
    let e0 = alice.epoch(&gid.0).unwrap();
    let e0_tag = alice.inner.read_state().group(&gid.0).unwrap().epochs[&e0].keys.tag;
    timeout(Duration::from_secs(5), async {
        while net.carrier.tag_item_count(&e0_tag) < 6 || !alice.inner.carrier.held_queue_empty(&gid.0, e0) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Stop Alice's background tasks to drive rotation deterministically for the first 2 messages.
    stop_node_tasks(&alice).await;
    {
        let mut st = alice.inner.lock();
        let mut t = st.tick();
        assert!(st.start_refresh_rotation(&gid.0, t).unwrap());
        // Non-empty FIFO must postpone by REFRESH_INTERVAL_MS without resealing!
        assert!(!st.step_refresh_rotation(&gid.0, t, false).unwrap());
        assert_eq!(st.group(&gid.0).unwrap().rec.refresh, None);
        assert_eq!(st.group(&gid.0).unwrap().refresh_next_at, Some(t + REFRESH_INTERVAL_MS));

        t += REFRESH_INTERVAL_MS;
        assert!(st.step_refresh_rotation(&gid.0, t, true).unwrap());
        assert_eq!(st.group(&gid.0).unwrap().rec.refresh, Some(rot_seqs[0]));
        t += REFRESH_INTERVAL_MS;
        assert!(st.step_refresh_rotation(&gid.0, t, true).unwrap());
        assert_eq!(st.group(&gid.0).unwrap().rec.refresh, Some(rot_seqs[1]));
    }

    // Silently evict ALL items on E0's tag (no store-epoch wipe!) and advance epoch E0 -> E1, then RESTART Alice!
    assert!(net.carrier.evict_tag(&e0_tag) >= 6);
    {
        let mut st = alice.inner.lock();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e0.saturating_sub(1));
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e0);
    }
    let dev = Bytes(SigningKey::from_bytes(&[81; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap();
    alice.shutdown().await.unwrap();

    // Restart Alice -> persisted `rec.refresh == Some(rot_seqs[1])` must resume at rot_seqs[2..6], then wrap to [0..2]!
    let alice = Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap().0;
    let e1 = alice.epoch(&gid.0).unwrap();
    let e1_tag = alice.inner.read_state().group(&gid.0).unwrap().epochs[&e1].keys.tag;
    // Wait for startup resume() to start rotation (it may already have stepped rot_seqs[2]); if it did, wait for
    // `send_out` + FIFO to land that upload on E1 before aborting background tasks!
    timeout(Duration::from_secs(5), async {
        loop {
            let (active, cursor) = {
                let st = alice.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                (g.refresh_active, g.rec.refresh)
            };
            if (active || cursor != Some(rot_seqs[1]))
                && (cursor == Some(rot_seqs[1])
                    || (net.carrier.tag_item_count(&e1_tag) >= 1 && alice.inner.carrier.held_queue_empty(&gid.0, e1)))
            {
                break;
            }
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    // Abort background tasks and dispatch remaining refreshed `carrier_out` explicitly so order is 100% deterministic.
    for task in alice.inner.tasks.lock().unwrap().drain(..) {
        task.abort();
    }
    let mut refreshed_order = Vec::new();
    let ops = {
        let mut st = alice.inner.lock();
        let cur_cursor = st.group(&gid.0).unwrap().rec.refresh.unwrap();
        assert!(
            cur_cursor == rot_seqs[1] || cur_cursor == rot_seqs[2],
            "cursor must survive restart without resetting (got {cur_cursor})"
        );
        if cur_cursor == rot_seqs[2] {
            refreshed_order.push(rot_seqs[2]);
        }
        let mut t = st.tick() + REFRESH_INTERVAL_MS * 2;
        while st.group(&gid.0).unwrap().refresh_active {
            if st.step_refresh_rotation(&gid.0, t, true).unwrap() {
                refreshed_order.push(st.group(&gid.0).unwrap().rec.refresh.unwrap());
            }
            t += REFRESH_INTERVAL_MS;
        }
        assert!(st.group(&gid.0).unwrap().reupload.next_at().is_some(), "completed rotation must arm/advance ladder");
        std::mem::take(&mut st.carrier_out)
    };
    for op in ops {
        alice.inner.carrier.dispatch(&alice.inner, op);
    }
    assert_eq!(
        refreshed_order,
        vec![rot_seqs[2], rot_seqs[3], rot_seqs[4], rot_seqs[5], rot_seqs[0], rot_seqs[1]],
        "rotation must cover tail before wrapping to head"
    );

    // Part B: Silent eviction recovery — Bob wakes in E0, catches up to E1, and delivers all 6 refreshed messages!
    let e1 = alice.epoch(&gid.0).unwrap();
    let e1_tag = alice.inner.read_state().group(&gid.0).unwrap().epochs[&e1].keys.tag;
    timeout(Duration::from_secs(5), async {
        while net.carrier.tag_item_count(&e1_tag) < 6 || !alice.inner.carrier.held_queue_empty(&gid.0, e1) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    timeout(Duration::from_secs(15), async {
        while rot_ids.iter().any(|id| bob.message(&gid.0, &id.0).unwrap().is_none()) {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("offline Bob must recover all 6 silently-evicted messages via refresh rotation");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();

    // Part C: 500/author/epoch cap (`REFRESH_MAX_PER_EPOCH = 500`) + automatic resume on next epoch.
    let net2 = TestNet::new();
    let alice2 = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net2.config(1)).await.unwrap().0;
    let bob2 = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net2.config(2)).await.unwrap().0;
    let gid2 = alice2.create(net2.settings()).unwrap();
    bob2.join(&alice2.invite(&gid2.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice2.caught_up(&gid2.0).await.unwrap();
    bob2.caught_up(&gid2.0).await.unwrap();
    stop_node_tasks(&alice2).await;
    bob2.shutdown().await.unwrap();

    let base2 = seed_uncut_records(&alice2, None, &gid2, (REFRESH_MAX_PER_EPOCH + 5) as u64);
    {
        let mut st = alice2.inner.lock();
        let mut t = st.tick();
        assert!(st.start_refresh_rotation(&gid2.0, t).unwrap());
        let mut done = 0u32;
        for _ in 0..(REFRESH_MAX_PER_EPOCH + 10) {
            if st.step_refresh_rotation(&gid2.0, t, true).unwrap() {
                done += 1;
                t += REFRESH_INTERVAL_MS;
            } else {
                break;
            }
        }
        assert_eq!(done, REFRESH_MAX_PER_EPOCH, "must cap refresh sealings at 500/author/epoch");
        let g = st.group(&gid2.0).unwrap();
        assert!(g.refresh_active, "rotation stays active while paused for remainder of epoch");
        assert_eq!(g.refresh_next_at, None, "paused rotation must clear refresh_next_at so next_poll does not spin");
        assert_eq!(g.rec.refresh, Some(base2 + REFRESH_MAX_PER_EPOCH as u64));
    }

    // Advance epoch -> apply() re-arms `refresh_next_at`, resets count, and finishes remaining 5 tail records!
    {
        let mut st = alice2.inner.lock();
        let ep = st.group(&gid2.0).unwrap().mls.epoch();
        st.group_mut(&gid2.0).unwrap().evict.mark_drained(ep.saturating_sub(1));
        st.group_mut(&gid2.0).unwrap().evict.mark_drained(ep);
    }
    let dev2 = Bytes(SigningKey::from_bytes(&[82; 32]).verifying_key().to_bytes().to_vec());
    alice2.change_settings(&gid2.0, |s| s.admitted.push(dev2.clone())).await.unwrap();
    {
        let mut st = alice2.inner.lock();
        assert!(
            st.group(&gid2.0).unwrap().refresh_next_at.is_some(),
            "epoch advance must re-arm paused refresh rotation"
        );
        let mut tail = Vec::new();
        let mut t = st.tick() + REFRESH_INTERVAL_MS;
        while st.group(&gid2.0).unwrap().refresh_active {
            if st.step_refresh_rotation(&gid2.0, t, true).unwrap() {
                tail.push(st.group(&gid2.0).unwrap().rec.refresh.unwrap());
            }
            t += REFRESH_INTERVAL_MS;
        }
        let expected_tail: Vec<u64> = ((base2 + 501)..=(base2 + 505)).collect();
        assert_eq!(tail, expected_tail, "new epoch must finish remaining 5 tail records");
        assert!(!st.group(&gid2.0).unwrap().refresh_active);
    }

    alice2.shutdown().await.unwrap();
}

/// Astra High 1: `UploadTerminal` drains any queued `(gid, epoch)` FIFO predecessor in order and retries both the
/// predecessor and `Control::Leave` with bounded backoff across `ForgetGroup`, arriving at the staying member in exact
/// order; if a predecessor permanently exhausts retries, `Control::Leave` is NOT uploaded out of order.
#[tokio::test(flavor = "multi_thread")]
async fn astra_high1_terminal_leave_preserves_429_predecessor_and_retries_in_order() {
    use lmk_proto::group::{Settings, Subgroup};

    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = |seed| Config { carriers: fault_factory(carriers.clone()), ..net.config(seed) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(2)).await.unwrap().0;
    let alice_key = alice.key();

    let parent_gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&parent_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&parent_gid.0).await.unwrap();
    bob.caught_up(&parent_gid.0).await.unwrap();

    let mut members = vec![alice_key.clone(), bob.key()];
    members.sort();
    let sub_settings = Settings {
        carrier: None,
        subgroup: Some(Subgroup { parent: parent_gid.clone(), members }),
        ..net.settings()
    };
    let sub_gid = alice.create(sub_settings).unwrap();
    let sub_inv = alice.invite(&sub_gid.0, INVITE_VALID, None).await.unwrap();
    bob.join(&sub_inv, None).await.unwrap();
    alice.caught_up(&sub_gid.0).await.unwrap();
    bob.caught_up(&sub_gid.0).await.unwrap();
    sleep(Duration::from_millis(150)).await;

    let (sub_ep, sub_ec) = {
        let st = alice.inner.read_state();
        let ep = st.group(&sub_gid.0).unwrap().mls.epoch();
        (ep, st.group(&sub_gid.0).unwrap().epochs[&ep].clone())
    };

    // Part A: Inject 1 targeted 429 on EACH distinct HeldInline payload (both predecessor AND terminal Leave!).
    let seen_429_payloads: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let pred_hit_429 = Arc::new(AtomicUsize::new(0));
    {
        let tag_match = sub_ec.keys.tag;
        let aead_key = sub_ec.keys.outer_aead_key;
        let seen = seen_429_payloads.clone();
        let hits = pred_hit_429.clone();
        fault.set_put_hook(Some(Arc::new(move |tag, wire| {
            if *tag == tag_match
                && let Ok((sf::SF_KIND_HELD_INLINE, ct)) = sf::open_v1(tag, &aead_key, wire)
            {
                let mut guard = seen.lock().unwrap();
                if !guard.iter().any(|prev| prev == &ct) {
                    guard.push(ct);
                    hits.fetch_add(1, Ordering::SeqCst);
                    return Some(CarrierError::RateLimited {
                        retry_after: Some(Duration::from_millis(600)),
                    });
                }
            }
            None
        })));
    }
    fault.put_log.lock().unwrap().clear();

    // Send a normal predecessor message on `sub_gid`; it hits 429 and stays at the head of `(sub_gid, sub_ep)` FIFO!
    let pred_id = alice
        .send(&sub_gid.0, &serde_json::json!({ "type": "message", "content": "pred-before-leave" }), None)
        .await
        .unwrap();
    let pred_seq = alice.message(&sub_gid.0, &pred_id.0).unwrap().unwrap().seq;
    timeout(Duration::from_secs(5), async {
        while pred_hit_429.load(Ordering::SeqCst) < 1 {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("predecessor must hit 429 and sit in held FIFO");
    assert!(
        !alice.inner.carrier.held_queue_empty(&sub_gid.0, sub_ep),
        "predecessor must still be queued in held FIFO when subgroup exit fires"
    );

    // Trigger subgroup local_exit while predecessor is stuck on 429 -> UploadTerminal drains predecessor + appends
    // Leave, then ForgetGroup forgets `sub_gid` and aborts group tasks!
    {
        let mut st = alice.inner.lock();
        alice.inner.forget(&mut st, &parent_gid.0).unwrap();
    }
    alice.inner.duties(&sub_gid.0);
    timeout(Duration::from_secs(5), async {
        while alice.groups().contains(&sub_gid) {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("subgroup must be forgotten after terminal Leave is queued");

    // Both predecessor AND terminal Leave must survive ForgetGroup, retry after 429, and arrive at Bob in order!
    timeout(Duration::from_secs(12), async {
        loop {
            let has_pred = bob.message(&sub_gid.0, &pred_id.0).unwrap().is_some();
            let saw_leave = bob.left(&sub_gid.0, &alice_key.0).unwrap_or(false)
                || !bob.members(&sub_gid.0).unwrap().iter().any(|m| m.key == alice_key);
            if has_pred && saw_leave {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Bob must receive both the 429-delayed predecessor AND terminal Control::Leave");
    assert!(pred_hit_429.load(Ordering::SeqCst) >= 2, "both predecessor and Leave must have hit and recovered from 429");

    // Verify wire upload order on the subgroup tag: predecessor strictly preceded Leave!
    let uploaded_seqs: Vec<u64> = fault
        .put_log
        .lock()
        .unwrap()
        .iter()
        .filter(|(t, _)| *t == sub_ec.keys.tag)
        .filter_map(|(t, w)| {
            let (sf::SF_KIND_HELD_INLINE, ct) = sf::open_v1(t, &sub_ec.keys.outer_aead_key, w).ok()? else {
                return None;
            };
            let (r, _) = lmk_core::group::claim_unverified(&ct).ok()?;
            (r.key == alice_key).then_some(r.seq)
        })
        .collect();
    assert_eq!(
        uploaded_seqs,
        vec![pred_seq, pred_seq + 1],
        "predecessor must upload strictly before terminal Leave"
    );

    // Part B: If a queued predecessor exhausts all `TERMINAL_UPLOAD_ATTEMPTS` retries, Leave is NEVER uploaded!
    let pred_attempts = Arc::new(AtomicUsize::new(0));
    let leave_attempts = Arc::new(AtomicUsize::new(0));
    let pred_wire = b"pred-always-429".to_vec();
    let leave_wire = b"leave-must-not-upload".to_vec();
    {
        let pw = pred_wire.clone();
        let lw = leave_wire.clone();
        let pa = pred_attempts.clone();
        let la = leave_attempts.clone();
        fault.set_put_hook(Some(Arc::new(move |_, wire| {
            if wire == pw.as_slice() {
                pa.fetch_add(1, Ordering::SeqCst);
                return Some(CarrierError::RateLimited {
                    retry_after: Some(Duration::from_millis(100)),
                });
            }
            if wire == lw.as_slice() {
                la.fetch_add(1, Ordering::SeqCst);
            }
            None
        })));
    }
    let dummy_gid = b"exhaust-gid".to_vec();
    let dummy_tag = [0xAA; 32];
    let dummy_sk = SigningKey::from_bytes(&[77; 32]);
    // Queue predecessor directly into `held_queues` (holding `held_queues` briefly without spawning a competing worker),
    // then dispatch `UploadTerminal` so all 8 attempts belong cleanly to the terminal task.
    alice.inner.carrier.dispatch(
        &alice.inner,
        CarrierOp::UploadHeld {
            gid: dummy_gid.clone(),
            epoch: 1,
            seq: 1,
            upload: Upload {
                tag: dummy_tag,
                write_sk: dummy_sk.clone(),
                wire: pred_wire,
                carrier_urls: vec![url.clone()],
            },
        },
    );
    alice.inner.carrier.dispatch(
        &alice.inner,
        CarrierOp::UploadTerminal {
            gid: dummy_gid.clone(),
            epoch: 1,
            upload: Upload {
                tag: dummy_tag,
                write_sk: dummy_sk,
                wire: leave_wire,
                carrier_urls: vec![url],
            },
        },
    );
    alice.inner.carrier.dispatch(&alice.inner, CarrierOp::ForgetGroup(dummy_gid));
    timeout(Duration::from_secs(8), async {
        while pred_attempts.load(Ordering::SeqCst) < 8 {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("terminal task must retry predecessor up to TERMINAL_UPLOAD_ATTEMPTS");
    sleep(Duration::from_millis(350)).await;
    assert_eq!(leave_attempts.load(Ordering::SeqCst), 0, "Leave must NOT upload when predecessor exhausts retries");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Astra High 2: Once `Rec.epoch_seal_count >= REFRESH_MAX_EPOCH_SEALS` (`900 < 1,000` OpenMLS out-of-order
/// tolerance), refresh pauses until the next epoch so an offline receiver missing `1..=500` with a buffered `gen 0`
/// fresh ciphertext (`seq 501`) never loses `seq 501` to out-of-order ratchet eviction; on the next epoch, refresh
/// resumes cleanly and Bob opens `seq 501` once the sequence window slides!
#[tokio::test(flavor = "multi_thread")]
async fn astra_high2_epoch_seal_budget_protects_buffered_gen0_ciphertext() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let alice_key = alice.key();

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Seed 500 prior-epoch un-cut records on Alice ONLY (Bob lacks `base+1..=base+500`).
    let base = seed_uncut_records(&alice, None, &gid, 500);
    let alice_joined = alice.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();

    // Advance epoch E0 -> E1 on both Alice and Bob.
    {
        let mut st = alice.inner.lock();
        let e0 = st.group(&gid.0).unwrap().mls.epoch();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e0.saturating_sub(1));
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e0);
    }
    let dev1 = Bytes(SigningKey::from_bytes(&[91; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(dev1.clone())).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Pause background carrier uploads/tasks on Alice so our 900 fresh sends advance Alice's real MLS ratchet
    // without flooding the relay; keep Bob paused from auto-pulling while we drive `take` deterministically.
    stop_node_tasks(&alice).await;
    stop_node_tasks(&bob).await;

    // Fresh send #1 in E1 -> `seq = base + 501`, MLS `gen 0`!
    let (fresh_id, fresh_seq, fresh_ct) = {
        let mut st = alice.inner.lock();
        st.group_mut(&gid.0).unwrap().sending = Bucket::default();
        let id = alice
            .inner
            .send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "fresh-gen0" }), None, None)
            .unwrap();
        let rec = st.record(&gid.0, &id.0).unwrap().unwrap();
        let seq = rec.header.seq;
        let ct = rec.sealing.unwrap().1.0;
        st.carrier_out.clear();
        (id, seq, ct)
    };
    assert_eq!(fresh_seq, base + 501);

    // Feed `fresh_ct` (`gen 0` in E1) to Bob: since Bob lacks `base+1..=base+500`, `fresh_seq` is past WINDOW=500
    // and gets buffered in `unopened`!
    {
        let mut st = bob.inner.lock();
        bob.inner.take(&mut st, &gid.0, vec![fresh_ct]).unwrap();
        assert!(
            st.record(&gid.0, &fresh_id.0).unwrap().is_none(),
            "seq base+501 must be buffered unopened while base+1..=base+500 are missing"
        );
        assert!(
            st.group(&gid.0).unwrap().unopened_meta.contains_key(&(alice_key.clone(), alice_joined, fresh_seq)),
            "Bob must buffer gen 0 fresh ciphertext in unopened"
        );
    }

    // Seal `REFRESH_MAX_EPOCH_SEALS` (900) more fresh messages on Alice in E1 (real OpenMLS ratchet + durable count).
    {
        let mut st = alice.inner.lock();
        for i in 0..REFRESH_MAX_EPOCH_SEALS {
            st.group_mut(&gid.0).unwrap().sending = Bucket::default();
            alice
                .inner
                .send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": format!("f-{i}") }), None, None)
                .unwrap();
            st.carrier_out.clear();
        }
        assert!(
            st.group(&gid.0).unwrap().rec.epoch_seal_count >= REFRESH_MAX_EPOCH_SEALS,
            "epoch_seal_count must track all own seals"
        );

        // Refresh MUST pause for remainder of E1 instead of sealing `base+1` at gen >= 900!
        let t = st.tick();
        assert!(st.start_refresh_rotation(&gid.0, t).unwrap());
        assert!(
            !st.step_refresh_rotation(&gid.0, t, true).unwrap(),
            "refresh must pause once epoch_seal_count >= REFRESH_MAX_EPOCH_SEALS"
        );
        let g = st.group(&gid.0).unwrap();
        assert!(g.refresh_active, "rotation stays active so next epoch resumes automatically");
        assert_eq!(g.refresh_next_at, None, "paused rotation clears deadline");
    }

    // Advance epoch E1 -> E2 on Alice and Bob: `epoch_seal_count` resets to 0 and refresh auto-resumes in E2!
    {
        let mut st = alice.inner.lock();
        let e1 = st.group(&gid.0).unwrap().mls.epoch();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e1.saturating_sub(1));
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e1);
    }
    let dev2 = Bytes(SigningKey::from_bytes(&[92; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(dev2.clone())).await.unwrap();
    {
        let mut st = bob.inner.lock();
        let e1 = st.group(&gid.0).unwrap().mls.epoch();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e1.saturating_sub(1));
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e1);
    }
    bob.caught_up(&gid.0).await.unwrap();

    // Refresh `base+1` in E2 (gen 0 of E2, leaving E1's ratchet untouched!) and feed it to Bob:
    // Bob opens `base+1`, slides WINDOW by 1, and decrypts the buffered E1 `gen 0` `fresh_seq` cleanly!
    let refreshed_first_ct = {
        let mut st = alice.inner.lock();
        assert_eq!(st.group(&gid.0).unwrap().rec.epoch_seal_count, 0);
        assert!(st.group(&gid.0).unwrap().refresh_next_at.is_some());
        let t = st.tick() + REFRESH_INTERVAL_MS;
        assert!(st.step_refresh_rotation(&gid.0, t, true).unwrap());
        let first_seq = base + 1;
        assert_eq!(st.group(&gid.0).unwrap().rec.refresh, Some(first_seq));
        st.record_at(&gid.0, &alice_key.0, alice_joined, first_seq).unwrap().unwrap().sealing.unwrap().1.0
    };
    {
        let mut st = bob.inner.lock();
        bob.inner.take(&mut st, &gid.0, vec![refreshed_first_ct]).unwrap();
        assert!(
            st.record_at(&gid.0, &alice_key.0, alice_joined, base + 1).unwrap().is_some(),
            "Bob must open E2-refreshed base+1"
        );
        bob.inner.open_unopened(&mut st, &gid.0).unwrap();
        assert!(
            st.record(&gid.0, &fresh_id.0).unwrap().is_some(),
            "buffered E1 gen 0 ciphertext for seq base+501 must open cleanly without OpenMLS eviction!"
        );
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Astra High 3: Durable `(refresh_epoch, refresh_count)` on `Rec` preserves the `REFRESH_MAX_PER_EPOCH = 500` cap
/// across a same-epoch restart (0 additional refreshes until the epoch advances).
#[tokio::test(flavor = "multi_thread")]
async fn astra_high3_durable_refresh_cap_survives_same_epoch_restart() {
    let net = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");

    let alice = Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    stop_node_tasks(&alice).await;
    bob.shutdown().await.unwrap();

    let base = seed_uncut_records(&alice, None, &gid, (REFRESH_MAX_PER_EPOCH + 5) as u64);
    let e0 = alice.epoch(&gid.0).unwrap();
    {
        let mut st = alice.inner.lock();
        let mut t = st.tick();
        assert!(st.start_refresh_rotation(&gid.0, t).unwrap());
        let mut done = 0u32;
        for _ in 0..(REFRESH_MAX_PER_EPOCH + 10) {
            if st.step_refresh_rotation(&gid.0, t, true).unwrap() {
                done += 1;
                t += REFRESH_INTERVAL_MS;
            } else {
                break;
            }
        }
        assert_eq!(done, REFRESH_MAX_PER_EPOCH);
        let g = st.group(&gid.0).unwrap();
        assert_eq!(g.rec.refresh_epoch, e0);
        assert_eq!(g.rec.refresh_count, REFRESH_MAX_PER_EPOCH);
        assert_eq!(g.rec.refresh, Some(base + REFRESH_MAX_PER_EPOCH as u64));
    }
    alice.shutdown().await.unwrap();

    // Restart Alice in the SAME epoch `e0`: durable cap MUST hold (0 extra refreshes in `e0`)!
    let alice = Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap().0;
    sleep(Duration::from_millis(200)).await;
    stop_node_tasks(&alice).await;
    {
        let mut st = alice.inner.lock();
        let g = st.group(&gid.0).unwrap();
        assert_eq!(g.mls.epoch(), e0);
        assert_eq!(g.rec.refresh_epoch, e0);
        assert_eq!(g.rec.refresh_count, REFRESH_MAX_PER_EPOCH);
        assert_eq!(g.rec.refresh, Some(base + REFRESH_MAX_PER_EPOCH as u64), "startup must not bypass 500/epoch cap");

        let t = st.tick() + REFRESH_INTERVAL_MS;
        assert!(st.start_refresh_rotation(&gid.0, t).unwrap());
        assert!(!st.step_refresh_rotation(&gid.0, t, true).unwrap(), "same-epoch restart must emit 0 extra refreshes");
        assert_eq!(st.group(&gid.0).unwrap().refresh_next_at, None);
        assert_eq!(st.group(&gid.0).unwrap().rec.refresh_count, REFRESH_MAX_PER_EPOCH);
    }

    // Advance epoch `e0 -> e1` -> durable counters reset and the remaining 5 tail records (`base+501..=base+505`) run FIRST!
    {
        let mut st = alice.inner.lock();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e0.saturating_sub(1));
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e0);
    }
    let dev = Bytes(SigningKey::from_bytes(&[93; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap();
    {
        let mut st = alice.inner.lock();
        let mut tail = Vec::new();
        let mut t = st.tick() + REFRESH_INTERVAL_MS;
        for _ in 0..5 {
            assert!(st.step_refresh_rotation(&gid.0, t, true).unwrap());
            tail.push(st.group(&gid.0).unwrap().rec.refresh.unwrap());
            t += REFRESH_INTERVAL_MS;
        }
        assert_eq!(tail, ((base + 501)..=(base + 505)).collect::<Vec<_>>());
    }

    alice.shutdown().await.unwrap();
}

/// Astra High 4: Refresh pauses at `REFRESH_MAX_BYTES_PER_EPOCH = 16 MiB` (while still allowing a single large
/// attachment when `refresh_bytes == 0`), leaving >= 48 MiB of the 64 MiB `MAX_AUTHOR_EPOCH_BYTES` receiver quota so
/// subsequent fresh attachments deliver cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn astra_high4_refresh_byte_budget_preserves_fresh_attachment_quota() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;
    let alice_key = alice.key();

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();
    carol.shutdown().await.unwrap(); // Offline Carol keeps Alice's prior-epoch attachments R1-unheld.

    // Seed 3 x 10 MiB prior-epoch attachments held by Bob (from E0) so Bob charges refreshed E1 copies against
    // `MAX_AUTHOR_EPOCH_BYTES = 64 MiB`.
    let base = seed_uncut_records_sized(&alice, Some(&bob), &gid, 3, 10 << 20);
    let alice_joined = alice.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();

    // Advance E0 -> E1 on Alice and Bob.
    {
        let mut st = alice.inner.lock();
        let e0 = st.group(&gid.0).unwrap().mls.epoch();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e0.saturating_sub(1));
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e0);
    }
    let dev1 = Bytes(SigningKey::from_bytes(&[94; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(dev1.clone())).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    stop_node_tasks(&alice).await;
    stop_node_tasks(&bob).await;

    // Part A: In E1, refresh seals ONLY 1 x 10 MiB (~10 MiB <= 16 MiB) and pauses BEFORE the 2nd 10 MiB (20 > 16 MiB)!
    let refreshed_ct = {
        let mut st = alice.inner.lock();
        let mut t = st.tick();
        assert!(st.start_refresh_rotation(&gid.0, t).unwrap());
        assert!(st.step_refresh_rotation(&gid.0, t, true).unwrap(), "first 10 MiB attachment must refresh");
        assert_eq!(st.group(&gid.0).unwrap().rec.refresh, Some(base + 1));
        assert!(st.group(&gid.0).unwrap().rec.refresh_bytes >= (10 << 20));

        t += REFRESH_INTERVAL_MS;
        assert!(
            !st.step_refresh_rotation(&gid.0, t, true).unwrap(),
            "second 10 MiB attachment must pause at 16 MiB refresh byte budget"
        );
        let g = st.group(&gid.0).unwrap();
        assert!(g.refresh_active);
        assert_eq!(g.refresh_next_at, None);
        st.carrier_out.clear();
        st.record_at(&gid.0, &alice_key.0, alice_joined, base + 1).unwrap().unwrap().sealing.unwrap().1.0
    };

    // Feed refreshed copy + a fresh 10 MiB attachment to Bob: Bob's E1 quota is ~20 MiB << 64 MiB, so fresh delivers!
    let (fresh_id, fresh_ct) = {
        let mut st = alice.inner.lock();
        st.group_mut(&gid.0).unwrap().sending = Bucket::default();
        let big = serde_json::json!({ "type": "message", "content": "a".repeat(10 << 20) });
        let id = alice.inner.send(&mut st, &gid.0, &big, None, None).unwrap();
        let ct = st.record(&gid.0, &id.0).unwrap().unwrap().sealing.unwrap().1.0;
        st.carrier_out.clear();
        (id, ct)
    };
    {
        let mut st = bob.inner.lock();
        bob.inner.take(&mut st, &gid.0, vec![refreshed_ct, fresh_ct]).unwrap();
        assert!(
            st.record(&gid.0, &fresh_id.0).unwrap().is_some_and(|r| r.delivered.is_some()),
            "fresh 10 MiB attachment must NOT be muted by refresh byte budget"
        );
    }

    // Part B: Single 15 MiB record when `refresh_bytes == 0` must NOT starve, then next 2 MiB record pauses!
    let base_big = seed_uncut_records_sized(&alice, None, &gid, 1, 15 << 20);
    let _base_small = seed_uncut_records_sized(&alice, None, &gid, 1, 2 << 20);
    {
        let mut st = alice.inner.lock();
        let e1 = st.group(&gid.0).unwrap().mls.epoch();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e1.saturating_sub(1));
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e1);
    }
    let dev2 = Bytes(SigningKey::from_bytes(&[95; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(dev2.clone())).await.unwrap();
    {
        let mut st = alice.inner.lock();
        let mut t = st.tick() + REFRESH_INTERVAL_MS;
        assert!(st.start_refresh_rotation_from(&gid.0, t, Some(base_big + 1)).unwrap());
        assert!(
            st.step_refresh_rotation(&gid.0, t, true).unwrap(),
            "single 15 MiB attachment must refresh when refresh_bytes == 0"
        );
        assert_eq!(st.group(&gid.0).unwrap().rec.refresh, Some(base_big + 1));
        t += REFRESH_INTERVAL_MS;
        assert!(
            !st.step_refresh_rotation(&gid.0, t, true).unwrap(),
            "following 2 MiB attachment must pause (15 + 2 > 16 MiB)"
        );
        assert_eq!(st.group(&gid.0).unwrap().refresh_next_at, None);
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Astra Medium 1–4:
/// - Medium 1: Crash/restart or relay wipe after sealing tip locally before peer receives it -> `reseal_tip` freshly
///   re-uploads the tip so peer can cut it, then skips once confirmed in current-epoch `Summary.sealed`.
/// - Medium 2: `start_refresh_rotation` freezes `refresh_end_seq` (new sends cannot starve pre-cursor records) and
///   preserves 2 s spacing when re-triggered while active.
/// - Medium 3: `tip_dirty` clears after `reseal_tip` so steady-state polls don't re-walk the prefix.
/// - Medium 4: Storage error inside `step_refresh_rotation` still advances `refresh_next_at` by `REFRESH_INTERVAL_MS`.
#[tokio::test(flavor = "multi_thread")]
async fn astra_medium1_to_4_tip_recovery_frozen_bound_tip_dirty_and_error_backoff() {
    let net = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");

    let alice = Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    let alice_key = alice.key();
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Send 3 messages in E0; wait for Bob to hold all 3, capture Bob's signed E0 Summary, and shut down Bob BEFORE
    // Alice commits E0 -> E1 (so E0 -> E1 does not cut them yet; E1 will need `reseal_tip` once Bob's E0 Summary lands!).
    let mut tip_seq = 0;
    for i in 1..=3 {
        let id = alice.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("m1-{i}") }), None).await.unwrap();
        tip_seq = alice.message(&gid.0, &id.0).unwrap().unwrap().seq;
    }
    let e0 = alice.epoch(&gid.0).unwrap();
    timeout(Duration::from_secs(10), async {
        loop {
            let bob_holds_tip = {
                let st = bob.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                let aj = g.mls.joined(&alice_key.0).unwrap();
                g.author(&alice_key.0, aj).is_some_and(|a| a.held.contains(tip_seq))
            };
            if bob_holds_tip {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let bob_key = bob.key();
    let bob_e0_summary = {
        let st = bob.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        let aj = g.mls.joined(&alice_key.0).unwrap();
        let bj = g.mls.joined(&bob_key.0).unwrap();
        let s = Summary {
            group: gid.clone(),
            epoch: e0,
            member: bob_key.clone(),
            joined: bj,
            version: 1,
            time: now(),
            held: vec![Seqs {
                key: alice_key.clone(),
                joined: aj,
                seqs: g.author(&alice_key.0, aj).unwrap().held.clone(),
            }],
            sealed: vec![],
        };
        let body = serde_json::to_vec(&s).unwrap();
        let sig = st.session.sign(&[SUMMARY, &body].concat());
        Signed { body: Bytes(body), sig: Bytes(sig) }
    };
    bob.shutdown().await.unwrap();

    // Advance E0 -> E1 on Alice (removing any E0 Bob Summary first so E0->E1 does not cut `1..=tip_seq` yet!).
    stop_node_tasks(&alice).await;
    {
        let mut st = alice.inner.lock();
        st.group_mut(&gid.0).unwrap().summaries.clear();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e0.saturating_sub(1));
        st.group_mut(&gid.0).unwrap().evict.mark_drained(e0);
    }
    let dev1 = Bytes(SigningKey::from_bytes(&[96; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(dev1.clone())).await.unwrap();
    let e1 = alice.epoch(&gid.0).unwrap();
    {
        let mut st = alice.inner.lock();
        assert!(st.ingest_summary(&gid.0, e0, bob_e0_summary).unwrap());
        assert!(st.group(&gid.0).unwrap().tip_dirty, "Medium 3: ingest_summary must set tip_dirty");
        assert!(st.reseal_tip(&gid.0).unwrap(), "reseal_tip must seal tip_seq in E1 locally");
        let g = st.group(&gid.0).unwrap();
        assert!(!g.tip_dirty, "Medium 3: tip_dirty must be false after reseal_tip");
        assert_eq!(g.tip_uploaded, Some((e1, tip_seq)));
        // Drop `carrier_out` without uploading so relay never received the E1 tip sealing!
        st.carrier_out.clear();
        // Idempotent in same process while `tip_uploaded == Some((e1, tip_seq))`.
        assert!(!st.reseal_tip(&gid.0).unwrap());
    }
    alice.shutdown().await.unwrap();

    // Restart Alice: `tip_uploaded` is None, Bob's Summary is still from E0 (no E1 `sealed`), so startup/reseal_tip
    // MUST freshly re-upload `tip_seq` in E1 (even though `record.sealing` is already `(e1, _)`!)!
    let alice = Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap().0;
    let e1_tag = alice.inner.read_state().group(&gid.0).unwrap().epochs[&e1].keys.tag;
    timeout(Duration::from_secs(5), async {
        while net.carrier.tag_item_count(&e1_tag) == 0 || !alice.inner.carrier.held_queue_empty(&gid.0, e1) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Medium 1: restart must re-upload stranded E1 cut tip even though record.sealing is already E1");
    assert_eq!(alice.inner.read_state().group(&gid.0).unwrap().tip_uploaded, Some((e1, tip_seq)));

    // Medium 1 (relay wipe): `StoreEpochWipe` clears `tip_uploaded` and sets `tip_dirty = true`, triggering re-upload!
    {
        let mut st = alice.inner.lock();
        let now_ms = st.tick();
        let url = format!("https://{}", net.domain);
        st.rearm_for_url(&gid.0, &url, crate::carrier::store_epoch::Rearm::StoreEpochWipe, now_ms);
        let g = st.group(&gid.0).unwrap();
        assert_eq!(g.tip_uploaded, None, "StoreEpochWipe must clear tip_uploaded");
        assert!(g.tip_dirty, "StoreEpochWipe must set tip_dirty");
        assert!(st.reseal_tip(&gid.0).unwrap(), "reseal_tip must re-upload tip after StoreEpochWipe");
        assert!(!st.group(&gid.0).unwrap().tip_dirty);
        assert_eq!(st.group(&gid.0).unwrap().tip_uploaded, Some((e1, tip_seq)));
    }

    // Wake Bob: Bob receives E1 tip, publishes E1 Summary with `tip_seq` in `sealed`, then restarts Alice -> NO re-upload!
    let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
    timeout(Duration::from_secs(10), async {
        loop {
            let sealed_confirmed = {
                let st = alice.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                let aj = g.mls.joined(&alice_key.0).unwrap();
                g.summaries.values().any(|cs| {
                    cs.summary.epoch == e1
                        && cs.summary.sealed.iter().any(|s| s.key == alice_key && s.joined == aj && s.seqs.contains(tip_seq))
                })
            };
            if sealed_confirmed {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Bob must confirm tip_seq in E1 Summary.sealed");
    bob.shutdown().await.unwrap();
    alice.shutdown().await.unwrap();

    // Restart Alice after Bob confirmed `tip_seq` in E1 `Summary.sealed`: `reseal_tip` MUST skip (no redundant PUT)!
    let alice = Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap().0;
    stop_node_tasks(&alice).await;
    {
        let mut st = alice.inner.lock();
        assert!(
            !st.reseal_tip(&gid.0).unwrap(),
            "reseal_tip must skip once all staying entitled members confirm tip_seq in current-epoch Summary.sealed"
        );
    }

    // Medium 2: Frozen `refresh_end_seq` prevents new sends from starving pre-cursor records, AND re-triggering
    // `start_refresh_rotation` while active preserves 2 s spacing!
    let base_m2 = seed_uncut_records(&alice, None, &gid, 4);
    let (s1, s2, s3, s4) = (base_m2 + 1, base_m2 + 2, base_m2 + 3, base_m2 + 4);
    {
        let mut st = alice.inner.lock();
        st.group_mut(&gid.0).unwrap().rec.refresh = Some(s2);
        let t0 = st.tick();
        assert!(st.start_refresh_rotation(&gid.0, t0).unwrap());
        assert_eq!(st.group(&gid.0).unwrap().refresh_end_seq, s4);
        assert!(st.step_refresh_rotation(&gid.0, t0, true).unwrap());
        assert_eq!(st.group(&gid.0).unwrap().rec.refresh, Some(s3));
        let spaced = Some(t0 + REFRESH_INTERVAL_MS);
        assert_eq!(st.group(&gid.0).unwrap().refresh_next_at, spaced);

        // Re-trigger while active must preserve `refresh_next_at` (2 s spacing) and `refresh_end_seq == s4`!
        assert!(st.start_refresh_rotation(&gid.0, t0 + 100).unwrap());
        assert_eq!(st.group(&gid.0).unwrap().refresh_next_at, spaced, "Medium 2: must preserve 2 s pacing on re-trigger");
        assert_eq!(st.group(&gid.0).unwrap().refresh_end_seq, s4, "Medium 2: must preserve frozen refresh_end_seq");

        // Send 2 brand-new unheld messages (s5, s6) while rotation is active -> rotation finishes s4, then WRAPS
        // to s1 and s2 instead of chasing s5/s6 forever!
        alice.inner.send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "new-5" }), None, None).unwrap();
        alice.inner.send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "new-6" }), None, None).unwrap();

        let mut order = Vec::new();
        let mut t = t0 + REFRESH_INTERVAL_MS;
        while st.group(&gid.0).unwrap().refresh_active {
            if st.step_refresh_rotation(&gid.0, t, true).unwrap() {
                order.push(st.group(&gid.0).unwrap().rec.refresh.unwrap());
            }
            t += REFRESH_INTERVAL_MS;
        }
        assert_eq!(order, vec![s4, s1, s2], "Medium 2: frozen end_seq must wrap to pre-cursor [s1, s2] despite new sends");
    }

    // Medium 4: Storage error inside `step_refresh_rotation` still advances `refresh_next_at` by `REFRESH_INTERVAL_MS`!
    let trigger_conn = rusqlite::Connection::open(&alice_db).unwrap();
    trigger_conn
        .execute_batch(
            "CREATE TRIGGER fail_refresh_rec_write
             BEFORE INSERT ON lmk
             BEGIN
                 SELECT RAISE(ABORT, 'injected refresh storage error');
             END;",
        )
        .unwrap();
    {
        let mut st = alice.inner.lock();
        let t_err = st.tick() + 50_000;
        assert!(st.start_refresh_rotation(&gid.0, t_err).unwrap());
        assert!(st.step_refresh_rotation(&gid.0, t_err, true).is_err());
        assert_eq!(
            st.group(&gid.0).unwrap().refresh_next_at,
            Some(t_err + REFRESH_INTERVAL_MS),
            "Medium 4: storage error must advance refresh_next_at by 2 s instead of spinning at 10 ms"
        );
    }
    trigger_conn.execute_batch("DROP TRIGGER fail_refresh_rec_write;").unwrap();

    alice.shutdown().await.unwrap();
}

/// Opus H1: When a 429 holds an epoch-`E0` fresh send in `(gid, E0)` FIFO across two commits (`E0 -> E2`), reaching
/// head at `E2` detects `min_stale_held_seq(gid, E2)` and immediately arms refresh rotation at that stuck seq so
/// at-head Bob receives it promptly once 429 clears (instead of waiting up to 12 h).
#[tokio::test(flavor = "multi_thread")]
async fn opus_h1_stale_fifo_429_across_two_commits_recovers_promptly() {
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
    sleep(Duration::from_millis(150)).await;

    let (e0, e0_ec) = {
        let st = alice.inner.read_state();
        let e0 = st.group(&gid.0).unwrap().mls.epoch();
        (e0, st.group(&gid.0).unwrap().epochs[&e0].clone())
    };
    // Simulate a mature group whose reupload ladder is sitting at the 12 h rung!
    {
        let mut st = alice.inner.lock();
        let now_ms = st.tick();
        for _ in 0..4 {
            st.group_mut(&gid.0).unwrap().reupload.advance_jittered(now_ms, &REUPLOAD_BACKOFF_MS, 7);
        }
        assert!(st.group(&gid.0).unwrap().reupload.next_at().unwrap() > now_ms + 3_600_000);
    }

    // Hold E0 HeldInline PUTs on 429 (`Retry-After: 2 s`) while 2 commits advance the group `E0 -> E2`!
    let block_e0 = Arc::new(AtomicBool::new(true));
    let e0_429_hits = Arc::new(AtomicUsize::new(0));
    {
        let tag_match = e0_ec.keys.tag;
        let aead_key = e0_ec.keys.outer_aead_key;
        let block = block_e0.clone();
        let hits = e0_429_hits.clone();
        fault.set_put_hook(Some(Arc::new(move |tag, wire| {
            if *tag == tag_match
                && block.load(Ordering::SeqCst)
                && let Ok((sf::SF_KIND_HELD_INLINE, _)) = sf::open_v1(tag, &aead_key, wire)
            {
                hits.fetch_add(1, Ordering::SeqCst);
                return Some(CarrierError::RateLimited {
                    retry_after: Some(Duration::from_secs(2)),
                });
            }
            None
        })));
    }

    let stuck_id = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "stuck-on-429-in-e0" }), None)
        .await
        .unwrap();
    let stuck_seq = alice.message(&gid.0, &stuck_id.0).unwrap().unwrap().seq;
    timeout(Duration::from_secs(5), async {
        while e0_429_hits.load(Ordering::SeqCst) < 1 {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("E0 fresh send must hit 429 and remain queued in E0 FIFO");

    // Two commits advance the group `E0 -> E1 -> E2` while `stuck_seq` is still stuck in `(gid, E0)` FIFO!
    for s in 1..=2u8 {
        let dev = Bytes(SigningKey::from_bytes(&[100 + s; 32]).verifying_key().to_bytes().to_vec());
        alice.change_settings(&gid.0, |st| st.admitted.push(dev.clone())).await.unwrap();
    }
    assert_eq!(alice.epoch(&gid.0).unwrap(), e0 + 2);
    bob.caught_up(&gid.0).await.unwrap();
    assert_eq!(bob.epoch(&gid.0).unwrap(), e0 + 2);

    // Clear the 429 hook so once the 2 s `Retry-After` expires, E2's refresh upload lands cleanly!
    block_e0.store(false, Ordering::SeqCst);
    fault.set_put_hook(None);

    // At-head Bob (at E2, where E0 is past `PAST_EPOCHS = 1`!) must receive `stuck_id` promptly via E2 refresh!
    timeout(Duration::from_secs(10), async {
        while bob.message(&gid.0, &stuck_id.0).unwrap().is_none() {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Opus H1: stale-FIFO refresh trigger must deliver stuck E0 message in E2 promptly (not after 12 h)");
    assert_eq!(
        bob.message(&gid.0, &stuck_id.0).unwrap().unwrap().seq,
        stuck_seq
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Opus M1: In a 2-URL group where URL A's breaker is `Open` and URL B returns permanent `400 Bad Request` on item 1,
/// `put_multi_outcome` treats every *attempted* URL returning permanent 4xx as `PutOutcome::Permanent`, dropping item 1
/// and uploading item 2 immediately without wedging the FIFO.
#[tokio::test(flavor = "multi_thread")]
async fn opus_m1_multi_url_open_sibling_and_permanent_4xx_does_not_wedge_fifo() {
    let net = TestNet::new();
    let url_a = "https://a.example".to_string();
    let url_b = "https://b.example".to_string();
    let fault_a = FaultCarrier::new();
    let fault_b = FaultCarrier::new();
    let mut map = HashMap::new();
    map.insert(url_a.clone(), fault_a.clone());
    map.insert(url_b.clone(), fault_b.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();

    // Trip URL A's circuit breaker to `Open` so `put_multi_outcome` skips URL A and attempts ONLY URL B!
    for _ in 0..CB_FAILURE_THRESHOLD {
        alice.inner.carrier.record_error(&alice.inner, &url_a, &CarrierError::Transport("url A down".into()));
    }
    assert!(alice.inner.carrier.next_open_wait(&url_a, now()).is_some(), "URL A must be Open");

    let keys = sf::CarrierKeys::from_ikm(&[105; 32]);
    let bad_wire = sf::seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, 1, b"oversized-for-b-400").unwrap();
    let good_wire = sf::seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, 1, b"good-item-2").unwrap();
    let bad_clone = bad_wire.clone();
    fault_b.set_put_hook(Some(Arc::new(move |_, wire| {
        if wire == bad_clone.as_slice() {
            return Some(CarrierError::Rejected(400, "tag_bytes exceeded".into()));
        }
        None
    })));

    let tag = keys.tag;
    let sk = keys.write_sk.clone();
    let urls = vec![url_a, url_b];
    alice.inner.carrier.dispatch(
        &alice.inner,
        CarrierOp::UploadHeld {
            gid: gid.0.clone(),
            epoch: 0,
            seq: 1,
            upload: Upload { tag, write_sk: sk.clone(), wire: bad_wire, carrier_urls: urls.clone() },
        },
    );
    alice.inner.carrier.dispatch(
        &alice.inner,
        CarrierOp::UploadHeld {
            gid: gid.0.clone(),
            epoch: 0,
            seq: 2,
            upload: Upload { tag, write_sk: sk, wire: good_wire.clone(), carrier_urls: urls },
        },
    );

    timeout(Duration::from_secs(5), async {
        while !alice.inner.carrier.held_queue_empty(&gid.0, 0) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Opus M1: permanent 400 on only attempted URL must drop item 1 and advance FIFO instead of wedging");
    let uploaded: Vec<Vec<u8>> = fault_b.put_log.lock().unwrap().iter().map(|(_, w)| w.clone()).collect();
    assert_eq!(uploaded, vec![good_wire], "item 2 must upload cleanly after item 1 is dropped");

    alice.shutdown().await.unwrap();
}

/// Opus M3: On startup with older unheld backlog from earlier epochs plus newly sent unheld records in the current
/// epoch lost across restart, `startup_refresh_start_seq` aims rotation at the newest records FIRST before wrapping
/// to the older backlog.
#[tokio::test(flavor = "multi_thread")]
async fn opus_m3_startup_recovers_newest_unsent_messages_before_older_backlog() {
    let net = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");

    let alice = Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    stop_node_tasks(&alice).await;
    bob.shutdown().await.unwrap();

    // Seed 6 old unheld records in E0 (`old_base+1..=old_base+6`), then advance 2 epochs `E0 -> E2`.
    let old_base = seed_uncut_records(&alice, None, &gid, 6);
    for s in 1..=2u8 {
        {
            let mut st = alice.inner.lock();
            let ep = st.group(&gid.0).unwrap().mls.epoch();
            st.group_mut(&gid.0).unwrap().evict.mark_drained(ep.saturating_sub(1));
            st.group_mut(&gid.0).unwrap().evict.mark_drained(ep);
        }
        let dev = Bytes(SigningKey::from_bytes(&[110 + s; 32]).verifying_key().to_bytes().to_vec());
        alice.change_settings(&gid.0, |st| st.admitted.push(dev.clone())).await.unwrap();
    }

    // Send 2 brand-new messages in E2 (`new1, new2`), dropping `carrier_out` to simulate losing them in FIFO on crash!
    let (new1, new2) = {
        let mut st = alice.inner.lock();
        let id1 = alice.inner.send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "newest-1" }), None, None).unwrap();
        let id2 = alice.inner.send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "newest-2" }), None, None).unwrap();
        let s1 = st.record(&gid.0, &id1.0).unwrap().unwrap().header.seq;
        let s2 = st.record(&gid.0, &id2.0).unwrap().unwrap().header.seq;
        st.carrier_out.clear();
        (s1, s2)
    };
    alice.shutdown().await.unwrap();

    // Restart Alice in E2: startup priority must recover `new1, new2` FIRST, then wrap to `old_base+1..=old_base+6`!
    let alice = Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap().0;
    stop_node_tasks(&alice).await;
    {
        let mut st = alice.inner.lock();
        // Reset any startup step cursor just in case, or verify startup_refresh_start_seq directly!
        st.group_mut(&gid.0).unwrap().rec.refresh = None;
        st.group_mut(&gid.0).unwrap().refresh_active = false;
        let start = st.startup_refresh_start_seq(&gid.0).unwrap();
        assert_eq!(start, Some(new1), "Opus M3: startup must prioritize newest current-epoch unsent seq {new1}");

        let mut t = st.tick();
        assert!(st.start_refresh_rotation_from(&gid.0, t, start).unwrap());
        let mut order = Vec::new();
        while st.group(&gid.0).unwrap().refresh_active {
            if st.step_refresh_rotation(&gid.0, t, true).unwrap() {
                order.push(st.group(&gid.0).unwrap().rec.refresh.unwrap());
            }
            t += REFRESH_INTERVAL_MS;
        }
        let mut expected = vec![new1, new2];
        expected.extend((old_base + 1)..=(old_base + 6));
        assert_eq!(order, expected, "Opus M3: startup rotation must recover newest records first, then wrap to older backlog");
    }

    alice.shutdown().await.unwrap();
}

/// Astra Pass 2 polish deltas:
/// 1. `UploadTerminal` drains ALL epochs for `gid` in ascending epoch order before `Control::Leave`, and local
///    `AdmissionWait` does not consume `TERMINAL_UPLOAD_ATTEMPTS`.
/// 2. `min_unreceipted_stale_seq` catches an unreceipted `E0` record even if its FIFO already popped before `E0 -> E2`,
///    while ignoring peer-held records.
/// 3. `reseal_tip_for` (when `removing.is_empty()`) enforces the 900-seal and 16 MiB ciphertext budgets, and
///    `sync_epoch_budgets` initializes `epoch_seal_count` from existing current-epoch seals on a `0.27.7 -> 0.27.8`
///    mid-epoch upgrade (`refresh_epoch == 0 && epoch > 0`).
/// 4. `startup_refresh_start_seq` prioritizes zero-receipt records ahead of peer-held records in the same epoch.
#[tokio::test(flavor = "multi_thread")]
async fn astra_pass2_deltas_verified() {
    // 1. Multi-epoch `UploadTerminal` drain in ascending epoch order + AdmissionWait does not burn RPC attempts.
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = |seed| Config { carriers: fault_factory(carriers.clone()), ..net.config(seed) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap().0;
    let keys = sf::CarrierKeys::from_ikm(&[121; 32]);
    let w_ep1 = sf::seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, 1, b"ep1-pred").unwrap();
    let w_ep2 = sf::seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, 1, b"ep2-pred").unwrap();
    let w_leave = sf::seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, 1, b"ep2-leave").unwrap();
    // Hold the URL in local breaker Open for 700 ms (multiple AdmissionWait ticks) BEFORE dispatching UploadTerminal!
    alice.inner.carrier.registry.set_breaker_for_test(&url, Breaker::Open { trips: 1, probe_at: now() + 700 });
    fault.put_log.lock().unwrap().clear();
    let term_gid = b"multi-ep-term".to_vec();
    // Enqueue epoch 2 BEFORE epoch 1 to verify ascending epoch sort!
    alice.inner.carrier.dispatch(
        &alice.inner,
        CarrierOp::UploadHeld {
            gid: term_gid.clone(),
            epoch: 2,
            seq: 2,
            upload: Upload { tag: keys.tag, write_sk: keys.write_sk.clone(), wire: w_ep2.clone(), carrier_urls: vec![url.clone()] },
        },
    );
    alice.inner.carrier.dispatch(
        &alice.inner,
        CarrierOp::UploadHeld {
            gid: term_gid.clone(),
            epoch: 1,
            seq: 1,
            upload: Upload { tag: keys.tag, write_sk: keys.write_sk.clone(), wire: w_ep1.clone(), carrier_urls: vec![url.clone()] },
        },
    );
    alice.inner.carrier.dispatch(
        &alice.inner,
        CarrierOp::UploadTerminal {
            gid: term_gid.clone(),
            epoch: 2,
            upload: Upload { tag: keys.tag, write_sk: keys.write_sk.clone(), wire: w_leave.clone(), carrier_urls: vec![url.clone()] },
        },
    );
    alice.inner.carrier.dispatch(&alice.inner, CarrierOp::ForgetGroup(term_gid));
    timeout(Duration::from_secs(5), async {
        while fault.put_log.lock().unwrap().len() < 3 {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("UploadTerminal must survive AdmissionWait and upload all drained epochs + Leave");
    let wires: Vec<Vec<u8>> = fault.put_log.lock().unwrap().iter().map(|(_, w)| w.clone()).collect();
    assert_eq!(wires, vec![w_ep1, w_ep2, w_leave], "must drain all epochs in ascending epoch order before Leave");
    alice.shutdown().await.unwrap();

    // 2, 3, 4 on a 3-member group (Alice, Bob online, Carol offline).
    let net2 = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net2.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net2.config(2)).await.unwrap().0;
    let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net2.config(3)).await.unwrap().0;
    let alice_key = alice.key();
    let bob_key = bob.key();
    let gid = alice.create(net2.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();
    stop_node_tasks(&alice).await;
    carol.shutdown().await.unwrap();

    let e0 = alice.epoch(&gid.0).unwrap();
    let base = seed_uncut_records(&alice, Some(&bob), &gid, 2); // s1 (peer-held by Bob), s2 (unreceipted!)
    let (s1, s2) = (base + 1, base + 2);
    let alice_joined = alice.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();
    let bob_joined = alice.inner.read_state().group(&gid.0).unwrap().mls.joined(&bob_key.0).unwrap();
    let bob_sum_s1 = {
        let st = bob.inner.read_state();
        let s = Summary {
            group: gid.clone(),
            member: bob_key.clone(),
            joined: bob_joined,
            version: 1,
            time: now(),
            epoch: e0,
            held: vec![Seqs {
                key: alice_key.clone(),
                joined: alice_joined,
                seqs: lmk_proto::ranges::Ranges::range(1, s1),
            }],
            sealed: Vec::new(),
        };
        let body = serde_json::to_vec(&s).unwrap();
        let sig = st.session.sign(&[SUMMARY, &body].concat());
        Signed { body: Bytes(body), sig: Bytes(sig) }
    };
    bob.shutdown().await.unwrap();

    {
        let mut st = alice.inner.lock();
        assert!(st.ingest_summary(&gid.0, e0, bob_sum_s1).unwrap());
        // Delta 4: within `e0`, `s1` has a Bob receipt while `s2` has ZERO peer receipts -> startup picks `s2` FIRST!
        assert_eq!(st.startup_refresh_start_seq(&gid.0).unwrap(), Some(s2));

        // Delta 3 (mid-epoch 0.27.7 -> 0.27.8 upgrade init): simulate `refresh_epoch == 0` while `e0 > 0` with
        // existing seals in `e0` -> `sync_epoch_budgets` initializes `epoch_seal_count` from own un-cut `e0` seals!
        let existing_e0_seals = st
            .group(&gid.0)
            .unwrap()
            .current(&alice_key.0)
            .unwrap()
            .sealed
            .iter()
            .filter(|&(&seq, &ep)| seq > 0 && ep == e0)
            .count() as u32;
        assert!(existing_e0_seals >= 2);
        {
            let g = st.group_mut(&gid.0).unwrap();
            g.rec.refresh_epoch = 0;
            g.rec.epoch_seal_count = 0;
            g.sync_epoch_budgets(&alice_key.0);
            assert_eq!(g.rec.refresh_epoch, e0);
            assert_eq!(g.rec.epoch_seal_count, existing_e0_seals);
        }

        // Delta 2: after `e0 -> e0+2` with a delayed pop starting at `s1`, `min_unreceipted_stale_seq_from` skips
        // peer-held `s1` and returns unreceipted `s2`!
        assert_eq!(st.min_unreceipted_stale_seq_from(&gid.0, s1, e0 + 2).unwrap(), Some(s2));

        // Delta 3 (`reseal_tip_for` with `removing = &[]` respects 900-seal budget):
        let g = st.group_mut(&gid.0).unwrap();
        g.rec.epoch_seal_count = REFRESH_MAX_EPOCH_SEALS;
        assert!(!st.reseal_tip_for(&gid.0, &[]).unwrap(), "reseal_tip_for must pause at REFRESH_MAX_EPOCH_SEALS");
    }

    alice.shutdown().await.unwrap();
}
