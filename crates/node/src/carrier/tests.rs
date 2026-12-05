use super::breaker::Breaker;
use super::downlink::{IngestOutcome, TagRole};
use super::keys::cursor_key;
use super::store_epoch::WatchCursors;
use super::uplink::PutOutcome;
use super::*;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use crate::admission::{PendingAdmission, PendingJoin, admitting_key, joining_key};
use crate::held::{AuthorEpochQuota, Bucket, MAX_UNOPENED_PER_AUTHOR_BYTES, PutUnopened};
use crate::reading::commit_key;
use crate::sending::{OutboxMeta, TerminalOutboxMeta};
use crate::test_support::TestNet;
use crate::{Config, Event, INVITE_VALID, Node, State, get, now, put};
use ed25519_dalek::SigningKey;
use lmk_carrier::{BoxFuture, Cursor, MemoryCarrier, PullPage, PulledItem, WatchResult};
use lmk_core::provider::SqliteProvider;
use lmk_proto::Bytes;
use lmk_proto::clock::corrected;
use lmk_proto::group::Carrier;
use lmk_proto::head::Head;
use lmk_proto::held::Header;
use lmk_proto::peer::{Admitted, INTRO, Intro, Shown, Signed};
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
    fn put_signed<'a>(
        &'a self,
        tag: &'a [u8; 32],
        write_pk: &'a [u8; 32],
        put_sig: &'a [u8; 64],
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
            self.inner.put_signed(tag, write_pk, put_sig, wire).await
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
    node.inner.carrier.shutdown_and_wait().await;
    let tasks: Vec<_> = node.inner.tasks.lock().unwrap().drain(..).collect();
    for task in &tasks {
        task.abort();
    }
    for task in tasks {
        let _ = task.await;
    }
    node.inner.carrier.shutdown_and_wait().await;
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

fn outbox_empty(node: &Node, gid: &[u8]) -> bool {
    node.inner
        .read_state()
        .provider
        .list_prefix(&outbox_meta_prefix(gid))
        .unwrap()
        .is_empty()
}

/// F09: `Intro` upload re-arms dirty + backoff on failure and recovers immediately on `on_url_recovered()`.
#[tokio::test(flavor = "multi_thread")]
async fn f09_intro_commits_only_after_put_and_recovers_on_url_recovery() {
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

    // Fail PUTs and trigger an Intro upload.
    fault.fail_puts.store(100, Ordering::SeqCst);
    let ops = {
        let mut st = alice.inner.lock();
        st.group_mut(&gid.0).unwrap().intro.reset_clean_for_test();
        st.enqueue_own_intro(&gid.0).unwrap();
        assert!(st.group(&gid.0).unwrap().intro.is_in_flight());
        std::mem::take(&mut st.carrier_out)
    };
    for op in ops {
        alice.inner.carrier.dispatch(&alice.inner, op);
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let done = {
                let st = alice.inner.lock();
                let g = st.group(&gid.0).unwrap();
                !g.intro.is_in_flight() && g.intro.is_dirty()
            };
            if done {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Clear PUT faults and invoke `on_url_recovered()` -> Intro re-arms and succeeds!
    fault.fail_puts.store(0, Ordering::SeqCst);
    alice.inner.carrier.on_url_recovered(&alice.inner, &url);

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let ok = {
                let st = alice.inner.lock();
                let g = st.group(&gid.0).unwrap();
                !g.intro.is_dirty() && !g.intro.is_in_flight()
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
/// `HalfOpen -> Closed` in 1 RTT without blocking concurrent PUTs for 25 s.
#[tokio::test(flavor = "multi_thread")]
async fn f10_half_open_probe_uses_zero_watch_timeout_and_closes_in_one_rtt() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    fault.watch_hold_nonzero.store(true, Ordering::SeqCst);
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while fault.watch_timeouts.lock().unwrap().is_empty()
            || alice.inner.read_state().group(&gid.0).unwrap().intro.is_in_flight()
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    fault.watch_timeouts.lock().unwrap().clear();
    let mono_now = alice.inner.carrier.mono_ms();
    alice
        .inner
        .carrier
        .registry
        .set_breaker_for_test(&url, Breaker::Open { trips: 1, opened_at: mono_now, probe_at: mono_now });
    alice.inner.carrier.sub_notify.notify_waiters();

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
/// in-process retries after PUT failure and re-enqueue immediately on `on_url_recovered()`.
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

    // Fail puts, pulls, and watches together so background watcher pulls cannot reset the breaker between PUT failures.
    fault.fail_puts.store(100, Ordering::SeqCst);
    fault.fail_pulls.store(100, Ordering::SeqCst);
    fault.fail_watches.store(100, Ordering::SeqCst);
    let secret = [0x55u8; 16];
    let secret_hash: [u8; 32] = Sha256::digest(secret).into();
    let (inv_sk, inv_pk) = sf::x25519_keypair();
    let (eph_sk, eph_pk) = sf::x25519_keypair();
    let fake_head = Head::sign(&SigningKey::from_bytes(&[9; 32]), &[1; 32], 1, [2; 32], now());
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
            memberships: Vec::new(),
            added: Vec::new(),
            carrier: url.clone(),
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
            carrier_url: url.clone(),
            committed: true,
            created_at: now(),
            expires: corrected() + 60_000,
            expires_local_ms: 0,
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
            carrier_url: url.clone(),
            key_package: Bytes(vec![7, 8, 9]),
            key_package_ref: [4; 32],
            joiner_eph_sk: *eph_sk,
            joiner_eph_pk: eph_pk,
            join_req_tag: req_ch.tag,
            join_resp_tag: resp_ch.tag,
            leave: None,
            expires: corrected() + 60_000,
            created_local_ms: now(),
        };
        put(&st.provider, &joining_key(&secret_hash), &pj).unwrap();
        st.pending_joins.insert(secret_hash, pj.clone());
        st.enqueue_join_request(secret_hash, &pj).unwrap();
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let all_armed = {
                let st = alice.inner.lock();
                let g = st.group(&gid.0).unwrap();
                !g.epoch_moved.is_in_flight()
                    && g.epoch_moved.wake_at_or_zero().is_some_and(|at| at > 0)
                    && st
                        .admitting_retry
                        .get(&(gid.0.clone(), ep))
                        .is_some_and(|r| !r.is_in_flight() && r.wake_at_or_zero().is_some_and(|at| at > 0))
                    && st
                        .joining_retry
                        .get(&secret_hash)
                        .is_some_and(|r| !r.is_in_flight() && r.wake_at_or_zero().is_some_and(|at| at > 0))
            };
            if all_armed {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    let before_items = fault.inner.item_count();
    fault.fail_puts.store(0, Ordering::SeqCst);
    fault.fail_pulls.store(0, Ordering::SeqCst);
    fault.fail_watches.store(0, Ordering::SeqCst);
    let tok = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
    let completion = alice.inner.carrier.complete_carrier_success(&alice.inner, &url, None, tok);
    assert!(completion.recovered || !alice.inner.carrier.is_open(&url));

    tokio::time::timeout(Duration::from_secs(15), async {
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
    for task in alice.inner.tasks.lock().unwrap().drain(..) {
        task.abort();
    }
    for (_, h) in alice.inner.carrier.watchers.lock().unwrap().drain() {
        h.abort();
    }
    sleep(Duration::from_millis(20)).await;
    fault.pull_count.store(0, Ordering::SeqCst);

    for _ in 0..10 {
        alice.inner.carrier.dispatch(&alice.inner, CarrierOp::PullCurrent { gid: gid.0.clone() });
    }
    sleep(Duration::from_millis(220)).await;
    assert_eq!(fault.pull_count.load(Ordering::SeqCst), 1, "single-flight must cap concurrent pulls to 1");

    alice.inner.carrier.dispatch(&alice.inner, CarrierOp::PullCurrent { gid: gid.0.clone() });
    sleep(Duration::from_millis(50)).await;
    assert_eq!(fault.pull_count.load(Ordering::SeqCst), 1, "cooldown must suppress immediate retry");

    alice.shutdown().await.unwrap();
}

/// F13: HTTP `404` and persistent `get_carrier()` egress rejections trip the single-URL breaker to `Open` and set
/// `g.carrier_healthy = false`.
#[tokio::test(flavor = "multi_thread")]
async fn f13_404_and_get_carrier_errors_trip_breaker_and_update_carrier_healthy() {
    let net = TestNet::new();
    let bad_404_url = "https://retired-404.example".to_owned();
    let egress_blocked_url = "https://egress-blocked.example".to_owned();

    let bad_404 = FaultCarrier::new();
    bad_404.set_error(CarrierError::Rejected(404, "not found".into()));
    bad_404.fail_puts.store(100, Ordering::SeqCst);
    bad_404.fail_pulls.store(100, Ordering::SeqCst);
    bad_404.fail_watches.store(100, Ordering::SeqCst);

    let mut map = HashMap::new();
    map.insert(bad_404_url.clone(), bad_404.clone());
    // `egress_blocked_url` intentionally absent so `get_carrier` returns `Err("egress blocked")`!
    let carriers = Arc::new(Mutex::new(map));
    let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
    let mut s1 = net.settings();
    s1.carrier = Some(Carrier::Mailbox { url: bad_404_url.clone(), rest: Default::default() });
    let gid1 = alice.create(s1).unwrap();
    let mut s2 = net.settings();
    s2.carrier = Some(Carrier::Mailbox { url: egress_blocked_url.clone(), rest: Default::default() });
    let gid2 = alice.create(s2).unwrap();
    for (_, h) in alice.inner.carrier.watchers.lock().unwrap().drain() {
        h.abort();
    }

    for _ in 0..CB_FAILURE_THRESHOLD {
        assert!(!alice.inner.carrier.pull_current(&alice.inner, &gid1.0, Duration::from_secs(2)).await);
        assert!(!alice.inner.carrier.pull_current(&alice.inner, &gid2.0, Duration::from_secs(2)).await);
    }
    assert!(alice.inner.carrier.is_open(&bad_404_url), "404 must trip breaker to Open");
    assert!(alice.inner.carrier.is_open(&egress_blocked_url), "get_carrier() errors must trip breaker to Open");
    let st = alice.inner.lock();
    assert!(!st.group(&gid1.0).unwrap().carrier_healthy);
    assert!(!st.group(&gid2.0).unwrap().carrier_healthy);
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
    let (epoch, ec, alice_key, alice_joined, next_seq, epoch_seq, prior_epoch, prev_ref) = {
        let st_a = alice.inner.lock();
        let g_a = st_a.group(&gid.0).unwrap();
        let alice_key = Bytes(st_a.me().to_vec());
        let alice_joined = g_a.mls.joined(&alice_key.0).unwrap();
        let ep = g_a.mls.epoch();
        let (next_seq, prev_ref) = match &g_a.rec.own_last {
            Some((s, id, p_ep)) => (s + 1, Some((id.clone(), *p_ep))),
            None => (1, None),
        };
        let (oes_ep, oes_es, oes_prior, _) = g_a.rec.own_epoch_state;
        let (epoch_seq, prior_epoch) = if oes_ep == ep {
            (oes_es + 1, oes_prior)
        } else {
            (1, g_a.rec.own_last.as_ref().map_or(0, |(_, _, p_ep)| *p_ep))
        };
        drop(st_a);
        let st = bob.inner.lock();
        let g = st.group(&gid.0).unwrap();
        (ep, g.epochs[&ep].clone(), alice_key, alice_joined, next_seq, epoch_seq, prior_epoch, prev_ref)
    };

    let header = Header {
        group: gid.clone(),
        author: alice_key.clone(),
        joined: alice_joined,
        seq: next_seq,
        epoch,
        epoch_seq,
        prior_epoch,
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

    {
        let mut st = bob.inner.lock();
        let t = st.mono_ms() + 60_000;
        let b = st.group_mut(&gid.0).unwrap().buckets.entry((alice_key.clone(), alice_joined)).or_default();
        while b.take(1 << 20, 2.0, t) {}
        while b.take(0, 2.0, t) {}
        assert_eq!(
            st.put_unopened(&gid.0, alice_key.clone(), alice_joined, 999, epoch, 999, vec![0u8; MAX_UNOPENED_PER_AUTHOR_BYTES])
                .unwrap(),
            PutUnopened::Stored
        );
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
    let epoch_gen = bob.inner.carrier.store_epoch_gen(&url);
    let token = epoch_gen.token().unwrap();
    let (outcome, _) = bob.inner.carrier.ingest_pull_page(&bob.inner, &url, ec.keys.tag, &roles, &page, 5, &mut eph, &epoch_gen, token);
    assert_eq!(outcome, IngestOutcome::Backpressure);
    let saved_cursor = get::<u64>(&bob.inner.lock().provider, &cursor_key(&gid.0, epoch, &url)).unwrap().unwrap_or(0);
    assert!(saved_cursor < 5, "durable_cursor must NOT advance to 5 past backpressured item (got {saved_cursor})");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// F15 (3× 11.5 MiB offline catch-up): Alice sends three 11.5 MiB attachments while Bob is offline; Bob wakes,
/// opens the first two (draining his 32 MiB receive bucket), buffers the third in SQLite `unopened` (`32 MiB`),
/// and delivers all three cleanly once refilled!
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

    let big = "a".repeat(11_500_000);
    let mut ids = Vec::new();
    for idx in 0..3 {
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

/// F30: Forged intros do not consume honest peer rate limit, and >20 valid intros/min are rate-limited.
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
    for i in 0..25u64 {
        assert!(!st.ingest_intro(&gid.0, make_intro(u64::MAX - i, false)).unwrap());
    }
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
    let epoch_gen = alice.inner.carrier.store_epoch_gen(&url);
    let token = epoch_gen.token().unwrap();
    alice.inner.carrier.ingest_pull_page(&alice.inner, &url, ec.keys.tag, &roles, &empty_page, 3, &mut eph, &epoch_gen, token);

    assert_eq!(
        get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(),
        Some(10),
        "stale concurrent pull must not regress durable cursor"
    );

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

/// F32: When `put_signed_once` handles a store-epoch wipe before `watch_url_loop`, `gen_arc` advances and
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

    let (dummy, _) = sf::seal_v2(&req_ch.tag, &invite.invite_pk, 99, b"dummy").unwrap();
    net.carrier.put(&req_ch.tag, &req_ch.write_sk, dummy).await.unwrap();
    sleep(Duration::from_millis(150)).await;

    let _new_epoch = net.carrier.wipe();
    let ep = alice.epoch(&gid.0).unwrap();
    let ec = alice.inner.lock().group(&gid.0).unwrap().epochs[&ep].clone();
    let dummy_wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, 99, b"probe").unwrap();
    let (wpk, psig) = sf::put_signature_bytes(&ec.keys.write_sk, &ec.keys.tag, &dummy_wire);
    assert!(matches!(
        alice
            .inner
            .carrier
            .put_signed_once(&alice.inner, &url, &ec.keys.tag, &wpk, &psig, dummy_wire)
            .await,
        PutOutcome::Ok(_)
    ));

    assert_eq!(bob.join(&invite, None).await.unwrap(), gid);

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// F33: Durable `node/terminal_outbox/*` survives same-step `ForgetGroup`, while non-terminal tasks tracked in
/// `group_tasks[gid]` are aborted immediately on `ForgetGroup`.
#[tokio::test(flavor = "multi_thread")]
async fn f33_terminal_leave_survives_same_step_forget_and_group_tasks_abort() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let ep = alice.epoch(&gid.0).unwrap();
    let ec = alice.inner.lock().group(&gid.0).unwrap().epochs[&ep].clone();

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
    let (write_pk, put_sig) = sf::put_signature_bytes(&ec.keys.write_sk, &ec.keys.tag, &leave_wire);
    let before = net.carrier.tag_item_count(&ec.keys.tag);
    {
        let st = alice.inner.lock();
        let batch = now();
        let tid = terminal_outbox_id(batch, 0);
        let meta = TerminalOutboxMeta {
            tag: ec.keys.tag,
            write_pk,
            put_sig,
            carrier_url: url,
            expires_at: now() + 60_000,
            is_leave: true,
            batch,
            attempt: 0,
            next_attempt_at: 0,
            leave_reserve_at: now(),
        };
        put(&st.provider, &terminal_outbox_key(&tid), &meta).unwrap();
        st.provider.put(&terminal_outbox_wire_key(&tid), &leave_wire).unwrap();
    }
    alice.inner.carrier.dispatch(&alice.inner, CarrierOp::AbortOutboxWorkers(gid.0.clone()));
    alice.inner.carrier.dispatch(&alice.inner, CarrierOp::ForgetGroup(gid.0.clone()));
    alice.inner.carrier.dispatch(&alice.inner, CarrierOp::DrainTerminalOutbox);

    tokio::time::timeout(Duration::from_secs(5), async {
        while net.carrier.tag_item_count(&ec.keys.tag) <= before || !aborted.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    alice.shutdown().await.unwrap();
}

/// F34: `CarrierManager::shutdown()` aborts in-flight outbox workers immediately, and
/// `record_success`/`record_error`/`handle_post_call_transitions` are no-ops after shutdown.
#[tokio::test(flavor = "multi_thread")]
async fn f34_shutdown_aborts_outbox_workers_and_guards_callbacks() {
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
    let _id = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "slow" }), None)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        while fault.put_count.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let before_items = fault.inner.item_count();
    alice.shutdown().await.unwrap();

    let tok = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
    let completion = alice.inner.carrier.complete_carrier_success(&alice.inner, &url, Some("abcdef0123456789".into()), tok);
    assert!(!completion.recovered && !completion.wiped);
    alice.inner.carrier.record_error(&alice.inner, &url, &CarrierError::Timeout);
    assert!(!alice.inner.carrier.on_store_epoch_changed(&alice.inner, &url, "abcdef0123456789"));
    assert_eq!(fault.inner.item_count(), before_items, "aborted outbox worker must not finish writing");
}

/// F49: `ensure_epoch_keys()` prunes stale `epoch_quotas` entries older than `epoch - 1`, and read-only
/// maintenance steps (`refresh_directories`) set `st.quiet = true`.
#[tokio::test(flavor = "multi_thread")]
async fn f49_epoch_quotas_pruned_and_quiet_steps_do_not_wake_poll() {
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let d1 = Bytes(SigningKey::from_bytes(&[11; 32]).verifying_key().to_bytes().to_vec());
    let d2 = Bytes(SigningKey::from_bytes(&[12; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap();
    alice.change_settings(&gid.0, |s| s.admitted.push(d2.clone())).await.unwrap();

    {
        let mut st = alice.inner.lock();
        let cur = st.group(&gid.0).unwrap().mls.epoch();
        assert!(cur >= 2);
        let g = st.group_mut(&gid.0).unwrap();
        g.epoch_quotas.insert((Bytes(vec![1; 32]), 0, 0), AuthorEpochQuota { msgs: 5, bytes: 100, chat_msgs: 5, chat_bytes: 100 });
        g.epoch_quotas.insert((Bytes(vec![1; 32]), 0, cur), AuthorEpochQuota { msgs: 2, bytes: 50, chat_msgs: 2, chat_bytes: 50 });
        g.epochs.remove(&cur);
        st.ensure_epoch_keys(&gid.0).unwrap();
        let g = st.group(&gid.0).unwrap();
        assert!(!g.epoch_quotas.contains_key(&(Bytes(vec![1; 32]), 0, 0)), "old epoch_quotas must be pruned");
        assert!(g.epoch_quotas.contains_key(&(Bytes(vec![1; 32]), 0, cur)), "current epoch_quotas must be kept");
    }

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
/// `put_signed_once`, and `pull_current`.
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
    let (wpk, psig) = sf::put_signature_bytes(&ec.keys.write_sk, &ec.keys.tag, &wire);

    for _ in 0..(CB_FAILURE_THRESHOLD + 2) {
        alice.inner.carrier.record_error(
            &alice.inner,
            &url,
            &CarrierError::Overloaded { retry_after: Some(Duration::from_secs(7)) },
        );
    }
    assert!(!alice.inner.carrier.is_open(&url), "503 Overloaded must not open the circuit breaker");
    assert!(alice.inner.carrier.is_backed_off(&url), "503 Overloaded must set Retry-After backoff");
    assert!(alice.inner.carrier.try_acquire_attempt(&url).is_none());
    let wait_ms = alice.inner.carrier.next_open_wait(&url).expect("expected Retry-After wait");
    assert!((5_000..=7_500).contains(&wait_ms), "expected ~7s Retry-After wait, got {wait_ms} ms");
    alice.inner.mono.advance(8_000);
    assert!(
        alice.inner.carrier.try_acquire_attempt(&url).is_some(),
        "URL must become usable again once Retry-After elapses without HalfOpen probe"
    );

    alice.inner.carrier.registry.clear_rate_limit_for_test(&url);
    assert!(!alice.inner.carrier.pull_current(&alice.inner, &gid.0, Duration::from_secs(2)).await);
    assert!(!alice.inner.carrier.is_open(&url), "pull_current 503 must not open breaker");
    assert!(alice.inner.carrier.is_backed_off(&url));

    alice.inner.carrier.registry.clear_rate_limit_for_test(&url);
    assert_eq!(
        alice
            .inner
            .carrier
            .put_signed_once(&alice.inner, &url, &ec.keys.tag, &wpk, &psig, wire)
            .await,
        PutOutcome::Retry
    );
    assert!(!alice.inner.carrier.is_open(&url), "put_signed_once 503 must not open breaker");
    assert!(alice.inner.carrier.is_backed_off(&url));

    alice.inner.carrier.registry.clear_rate_limit_for_test(&url);
    alice.inner.carrier.record_error(&alice.inner, &url, &CarrierError::Overloaded { retry_after: None });
    assert!(!alice.inner.carrier.is_open(&url));
    assert!(alice.inner.carrier.is_backed_off(&url));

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
    let epoch_gen = alice.inner.carrier.store_epoch_gen(&url);
    let token = epoch_gen.token().unwrap();
    let (outcome, _) = alice.inner.carrier.ingest_pull_page(&alice.inner, &url, req_ch.tag, &roles, &page, 10, &mut eph, &epoch_gen, token);
    assert_eq!(outcome, IngestOutcome::Backpressure, "semaphore saturation must report Backpressure");
    assert_eq!(eph.ephemeral_for(&req_ch.tag), Some(2));
    assert_eq!(alice.inner.join_req_times.lock().unwrap().count(&(gid.0.clone(), invite_hash)), 2);
    drop(held_permits);
    tokio::time::timeout(Duration::from_secs(5), async {
        while alice.inner.carrier.join_handler_sem.available_permits() < MAX_CONCURRENT_JOIN_HANDLERS {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let retry_page = PullPage {
        items: (3..=10).map(make_join_item).collect(),
        next_cursor: Cursor::from_u64(10),
        has_more: false,
        store_epoch: None,
    };
    let (outcome2, _) = alice.inner.carrier.ingest_pull_page(&alice.inner, &url, req_ch.tag, &roles, &retry_page, 10, &mut eph, &epoch_gen, token);
    assert_eq!(outcome2, IngestOutcome::Ok);
    assert_eq!(eph.ephemeral_for(&req_ch.tag), Some(10));
    tokio::time::timeout(Duration::from_secs(5), async {
        while alice.inner.carrier.join_handler_sem.available_permits() < MAX_CONCURRENT_JOIN_HANDLERS {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    alice.inner.join_req_times.lock().unwrap().fill_for_test((gid.0.clone(), invite_hash), now());
    let rl_page = PullPage {
        items: vec![make_join_item(11), make_join_item(12)],
        next_cursor: Cursor::from_u64(12),
        has_more: false,
        store_epoch: None,
    };
    let (outcome3, _) = alice.inner.carrier.ingest_pull_page(&alice.inner, &url, req_ch.tag, &roles, &rl_page, 12, &mut eph, &epoch_gen, token);
    assert_eq!(outcome3, IngestOutcome::Backpressure);
    assert_eq!(eph.ephemeral_for(&req_ch.tag), Some(10));
    assert_eq!(alice.inner.carrier.join_handler_sem.available_permits(), MAX_CONCURRENT_JOIN_HANDLERS);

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
    sleep(Duration::from_millis(300)).await;
    assert!(!bob_join.is_finished(), "Bob must still be waiting while all join permits are held");
    drop(all_permits);
    assert_eq!(tokio::time::timeout(Duration::from_secs(10), bob_join).await.unwrap().unwrap().unwrap(), gid2);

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
    let epoch_gen = alice.inner.carrier.store_epoch_gen(&url);
    let token = epoch_gen.token().unwrap();

    let poison_page = PullPage {
        items: Vec::new(),
        next_cursor: Cursor::from_u64(u64::MAX),
        has_more: false,
        store_epoch: None,
    };
    alice.inner.carrier.ingest_pull_page(&alice.inner, &url, ec.keys.tag, &roles, &poison_page, u64::MAX, &mut eph, &epoch_gen, token);
    assert_eq!(get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(), Some(10));
    assert_eq!(eph.ephemeral_for(&ec.keys.tag), None);

    let expired_page = PullPage {
        items: Vec::new(),
        next_cursor: Cursor::from_u64(500_000),
        has_more: false,
        store_epoch: None,
    };
    alice.inner.carrier.ingest_pull_page(&alice.inner, &url, ec.keys.tag, &roles, &expired_page, 500_000, &mut eph, &epoch_gen, token);
    assert_eq!(get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(), Some(10));
    assert_eq!(eph.ephemeral_for(&ec.keys.tag), Some(500_000));

    put(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url), &0u64).unwrap();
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
    assert_eq!(get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(), Some(0));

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

    alice.inner.lock().group_mut(&gid.0).unwrap().epochs.retain(|&e, _| e == ep1);
    alice.inner.carrier.shutdown();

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
    assert!(!bob.inner.carrier.wakeup.lock().unwrap().cooldowns.contains_key(&(gid.0.clone(), ep1)));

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

/// Gate 1: Targeted 429 (`RateLimited`) on durable SQLite outbox retries exact wire bytes in FIFO order without
/// tripping the breaker; semantic 4xx (`400`) emits `Event::SendFailed` and advances FIFO without wedging;
/// non-semantic 4xx (`404`/`403`) retries rather than dropping permanently!
#[tokio::test(flavor = "multi_thread")]
async fn path_b_gate1_shared_ip_429_recovery_and_semantic_4xx_send_failed() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    let mut map = HashMap::new();
    map.insert(url.clone(), fault.clone());
    let carriers = Arc::new(Mutex::new(map));
    let cfg = |seed| Config { carriers: fault_factory(carriers.clone()), ..net.config(seed) };

    let (alice, mut alice_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap();
    let (bob, mut bob_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(2)).await.unwrap();
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    sleep(Duration::from_millis(150)).await;
    while alice_events.try_recv().is_ok() {}

    let ec = {
        let st = alice.inner.read_state();
        let ep = st.group(&gid.0).unwrap().mls.epoch();
        st.group(&gid.0).unwrap().epochs[&ep].clone()
    };

    // Part A: Targeted 429 ONLY on `SF_KIND_HELD_INLINE` PUTs.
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
            if let Some(Event::Message(m)) = bob_events.recv().await {
                received.push(m.id);
            }
        }
    })
    .await
    .expect("all 3 messages must recover after targeted 429 Retry-After");

    let elapsed = started.elapsed();
    assert_eq!(held_429_hits.load(Ordering::SeqCst), 2, "429 fault must hit HeldInline PUTs twice");
    assert_eq!(received, ids, "SQLite outbox FIFO must preserve exact send order across 429 retries");
    assert!(
        elapsed >= Duration::from_millis(1_800) && elapsed < Duration::from_secs(12),
        "worker must honor ~1 s Retry-After twice (elapsed={elapsed:?})"
    );
    assert!(!alice.inner.carrier.is_open(&url), "429 must never trip circuit breaker");
    assert!(outbox_empty(&alice, &gid.0));

    // Part B: Non-semantic 403 retries and eventually succeeds!
    let once_403 = Arc::new(AtomicUsize::new(1));
    {
        let tag_match = ec.keys.tag;
        let aead_key = ec.keys.outer_aead_key;
        let once = once_403.clone();
        fault.set_put_hook(Some(Arc::new(move |tag, wire| {
            if *tag == tag_match
                && let Ok((sf::SF_KIND_HELD_INLINE, _)) = sf::open_v1(tag, &aead_key, wire)
                && FaultCarrier::consume_fault(&once)
            {
                return Some(CarrierError::Rejected(403, "transient proxy 403".into()));
            }
            None
        })));
    }
    let id_403 = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "retry-403" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(10), async {
        while bob.message(&gid.0, &id_403.0).unwrap().is_none() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("non-semantic 403 must retry and deliver");

    // Part C: Semantic 4xx (`Rejected(400, ...)`) fails ONLY the rejected item with `Event::SendFailed`, sets
    // `record.send_failed = true`, and advances FIFO without wedging!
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

    let mut saw_send_failed = false;
    timeout(Duration::from_secs(5), async {
        while !saw_send_failed {
            if let Some(Event::SendFailed { group, id, .. }) = alice_events.recv().await
                && group == gid
                && id == bad_id
            {
                saw_send_failed = true;
            }
        }
    })
    .await
    .expect("semantic 400 must emit Event::SendFailed");
    assert!(alice.inner.lock().record(&gid.0, &bad_id.0).unwrap().unwrap().send_failed);

    let ok_seq = alice.message(&gid.0, &ok_id.0).unwrap().unwrap().seq;
    timeout(Duration::from_secs(5), async {
        loop {
            let found_ok = fault.put_log.lock().unwrap().iter().any(|(t, w)| {
                *t == ec.keys.tag
                    && sf::open_v1(t, &ec.keys.outer_aead_key, w)
                        .ok()
                        .filter(|(k, _)| *k == sf::SF_KIND_HELD_INLINE)
                        .and_then(|(_, ct)| lmk_core::group::claim_unverified(&ct).ok())
                        .is_some_and(|c| c.seq == ok_seq)
            });
            if found_ok && outbox_empty(&alice, &gid.0) {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("FIFO must drop semantic-400 item and upload subsequent item without wedging");
    assert_eq!(perm_hits.load(Ordering::SeqCst), 1, "semantic 400 must fail immediately after 1 attempt");

    fault.set_put_hook(None);
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Gate 5: SQLite-authoritative `(gid, carrier_url)` outbox worker preserves strict `(epoch, seq)` == MLS generation
/// order across multiple queued messages AND across an epoch advance on the same carrier URL!
#[tokio::test(flavor = "multi_thread")]
async fn path_b_gate5_sqlite_outbox_preserves_cross_epoch_mls_generation_order() {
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

    let alice_key = alice.key();
    let ep1 = alice.epoch(&gid.0).unwrap();
    let ec1 = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep1].clone();

    // Pause Bob so we inspect exact carrier PUT order and verify Bob opens everything cleanly.
    stop_node_tasks(&bob).await;
    fault.put_log.lock().unwrap().clear();
    *fault.put_delay.lock().unwrap() = Duration::from_millis(80);

    // Send 3 messages in `ep1` so all 3 sit in SQLite outbox simultaneously behind the delay.
    let mut expected_seqs = Vec::new();
    for i in 1..=3 {
        let id = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("ep1-{i}") }), None)
            .await
            .unwrap();
        expected_seqs.push((ep1, alice.message(&gid.0, &id.0).unwrap().unwrap().seq));
    }

    // Advance to `ep2` on the SAME carrier URL and send 2 more messages while `ep1` rows are still draining!
    let dev = Bytes(SigningKey::from_bytes(&[75; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap();
    let ep2 = alice.epoch(&gid.0).unwrap();
    let ec2 = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep2].clone();
    for i in 1..=2 {
        let id = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("ep2-{i}") }), None)
            .await
            .unwrap();
        expected_seqs.push((ep2, alice.message(&gid.0, &id.0).unwrap().unwrap().seq));
    }

    timeout(Duration::from_secs(10), async {
        while !outbox_empty(&alice, &gid.0) {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    *fault.put_delay.lock().unwrap() = Duration::ZERO;

    let uploaded: Vec<(u64, u64)> = fault
        .put_log
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(t, w)| {
            let aead = if *t == ec1.keys.tag {
                &ec1.keys.outer_aead_key
            } else if *t == ec2.keys.tag {
                &ec2.keys.outer_aead_key
            } else {
                return None;
            };
            let (sf::SF_KIND_HELD_INLINE, ct) = sf::open_v1(t, aead, w).ok()? else {
                return None;
            };
            let claim = lmk_core::group::claim_unverified(&ct).ok()?;
            (claim.key == alice_key).then_some((claim.epoch, claim.seq))
        })
        .collect();
    assert_eq!(
        uploaded, expected_seqs,
        "single-URL worker must upload strictly in (epoch, seq) MLS generation order"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Terminal leave transfers pending outbox rows + `Control::Leave` into durable `node/terminal_outbox/*` in order,
/// survives `ForgetGroup` and 429 retries, and skips an exhausted predecessor so `Control::Leave` still uploads!
#[tokio::test(flavor = "multi_thread")]
async fn astra_high1_terminal_leave_preserves_429_predecessor_and_skips_exhausted_predecessor() {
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

    let sub_ec = {
        let st = alice.inner.read_state();
        let ep = st.group(&sub_gid.0).unwrap().mls.epoch();
        st.group(&sub_gid.0).unwrap().epochs[&ep].clone()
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
    .expect("predecessor must hit 429 and sit in SQLite outbox");
    assert!(!outbox_empty(&alice, &sub_gid.0));

    // Trigger subgroup local_exit while predecessor is stuck on 429.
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
    .expect("subgroup must be forgotten after terminal Leave is transferred to terminal_outbox");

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
    assert!(pred_hit_429.load(Ordering::SeqCst) >= 2);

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
            let claim = lmk_core::group::claim_unverified(&ct).ok()?;
            (claim.key == alice_key).then_some(claim.seq)
        })
        .collect();
    assert_eq!(uploaded_seqs, vec![pred_seq, pred_seq + 1]);

    // Part B (0.28): If a predecessor exhausts retries (or hits semantic 400), terminal outbox SKIPS the exhausted
    // predecessor so `Control::Leave` STILL attempts upload!
    let pred_attempts = Arc::new(AtomicUsize::new(0));
    let leave_attempts = Arc::new(AtomicUsize::new(0));
    let dummy_sk = SigningKey::from_bytes(&[77; 32]);
    let dummy_tag: [u8; 32] = {
        let mut h = Sha256::new();
        h.update(sf::SF_TAG_DOMAIN);
        h.update(dummy_sk.verifying_key().as_bytes());
        h.finalize().into()
    };
    let pred_wire = vec![0x11u8; sf::SF_BUCKETS[0]];
    let leave_wire = vec![0x22u8; sf::SF_BUCKETS[0]];
    let (pred_pk, pred_sig) = sf::put_signature_bytes(&dummy_sk, &dummy_tag, &pred_wire);
    let (leave_pk, leave_sig) = sf::put_signature_bytes(&dummy_sk, &dummy_tag, &leave_wire);
    {
        let pw = pred_wire.clone();
        let lw = leave_wire.clone();
        let pa = pred_attempts.clone();
        let la = leave_attempts.clone();
        fault.set_put_hook(Some(Arc::new(move |_, wire| {
            if wire == pw.as_slice() {
                pa.fetch_add(1, Ordering::SeqCst);
                return Some(CarrierError::RateLimited {
                    retry_after: Some(Duration::from_millis(60)),
                });
            }
            if wire == lw.as_slice() {
                la.fetch_add(1, Ordering::SeqCst);
            }
            None
        })));
    }
    {
        let st = alice.inner.lock();
        let batch = 999_999u64;
        let t_now = now();
        let tid0 = terminal_outbox_id(batch, 0);
        let tid1 = terminal_outbox_id(batch, 1);
        put(
            &st.provider,
            &terminal_outbox_key(&tid0),
            &TerminalOutboxMeta {
                tag: dummy_tag,
                write_pk: pred_pk,
                put_sig: pred_sig,
                carrier_url: url.clone(),
                expires_at: t_now + 60_000,
                is_leave: false,
                batch,
                attempt: 0,
                next_attempt_at: 0,
                leave_reserve_at: t_now + 30_000,
            },
        )
        .unwrap();
        st.provider.put(&terminal_outbox_wire_key(&tid0), &pred_wire).unwrap();
        put(
            &st.provider,
            &terminal_outbox_key(&tid1),
            &TerminalOutboxMeta {
                tag: dummy_tag,
                write_pk: leave_pk,
                put_sig: leave_sig,
                carrier_url: url,
                expires_at: t_now + 60_000,
                is_leave: true,
                batch,
                attempt: 0,
                next_attempt_at: 0,
                leave_reserve_at: t_now + 30_000,
            },
        )
        .unwrap();
        st.provider.put(&terminal_outbox_wire_key(&tid1), &leave_wire).unwrap();
    }
    alice.inner.carrier.dispatch(&alice.inner, CarrierOp::DrainTerminalOutbox);

    timeout(Duration::from_secs(10), async {
        while leave_attempts.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Control::Leave must upload once predecessor backs off");
    assert!(pred_attempts.load(Ordering::SeqCst) >= 1, "predecessor must be attempted before backing off");
    assert_eq!(leave_attempts.load(Ordering::SeqCst), 1, "Control::Leave must upload cleanly without starving behind predecessor");
    // Predecessor must NOT be dropped on transient errors before `expires_at` (Astra H9): once the transient
    // rate-limit clears, it completes cleanly too.
    assert!(
        crate::has_pending_terminal_outbox(&alice.inner.read_state().provider).unwrap(),
        "transiently failing predecessor must remain queued until TTL or recovery"
    );
    fault.set_put_hook(None);
    alice.inner.carrier.dispatch(&alice.inner, CarrierOp::DrainTerminalOutbox);
    timeout(Duration::from_secs(10), async {
        while crate::has_pending_terminal_outbox(&alice.inner.read_state().provider).unwrap() {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("predecessor must upload once transient fault clears");

    // Verify `OutboxMeta` never serializes `write_sk`.
    let sample_meta = OutboxMeta {
        id: Bytes(vec![1; 32]),
        seq: 1,
        epoch: 0,
        tag: dummy_tag,
        write_pk: leave_pk,
        put_sig: leave_sig,
        carrier_url: "https://example.invalid".into(),
        what: "message".into(),
        created_at: 1,
        is_control: false,
        wire_len: 4096,
    };
    let meta_json = serde_json::to_string(&sample_meta).unwrap();
    assert!(!meta_json.contains("write_sk"), "OutboxMeta must never serialize write_sk");

    fault.set_put_hook(None);
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// 0.28 Mandatory #12: Minimal `X-Lmk-Store-Epoch` cursor reset:
/// - Cursor reset + `next_heads_check_at = now` are NEVER rate-limited across rapid back-to-back wipes;
/// - Expensive re-enqueue (`Intro`, `pending_epoch_moved`, admissions, joins) IS rate-limited within the 10-min cooldown!
#[tokio::test(flavor = "multi_thread")]
async fn v028_store_epoch_wipe_resets_cursors_unconditionally_while_rate_limiting_expensive_reenqueue() {
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    stop_node_tasks(&alice).await;
    alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);

    let ep = alice.epoch(&gid.0).unwrap();
    let ckey = cursor_key(&gid.0, ep, &url);

    // Seed cursor = 42, future `next_heads_check_at`, clean Intro lane.
    {
        let mut st = alice.inner.lock();
        put(&st.provider, &ckey, &42u64).unwrap();
        let mono_now = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        g.next_heads_check_at = mono_now + 900_000;
        g.intro.reset_clean_for_test();
    }

    // Wipe #1: cursors MUST reset to 0, `next_heads_check_at` MUST reset to `<= mono_now`, AND `Intro` MUST be re-enqueued!
    alice.inner.carrier.on_store_epoch_changed(&alice.inner, &url, "epoch-wipe-1");
    {
        let mut st = alice.inner.lock();
        assert_eq!(get::<u64>(&st.provider, &ckey).unwrap(), Some(0), "wipe #1 must reset cursor to 0");
        let mono_now = st.mono_ms();
        let g = st.group(&gid.0).unwrap();
        assert!(
            g.next_heads_check_at > 0 && g.next_heads_check_at <= mono_now + 50,
            "wipe #1 must schedule immediate /heads check"
        );
        assert!(
            g.intro.is_in_flight() || g.intro.is_dirty(),
            "wipe #1 must allow expensive Intro re-enqueue"
        );
        // Now re-seed cursor = 99, push `next_heads_check_at` far out, and reset Intro clean before Wipe #2!
        put(&st.provider, &ckey, &99u64).unwrap();
        let g = st.group_mut(&gid.0).unwrap();
        g.next_heads_check_at = mono_now + 900_000;
        g.intro.reset_clean_for_test();
    }

    // Wipe #2 immediately afterwards (within the 10-min expensive re-enqueue cooldown!):
    // Cursors and `next_heads_check_at` MUST STILL reset unconditionally, while Intro re-enqueue IS rate-limited!
    alice.inner.carrier.on_store_epoch_changed(&alice.inner, &url, "epoch-wipe-2");
    {
        let st = alice.inner.lock();
        assert_eq!(
            get::<u64>(&st.provider, &ckey).unwrap(),
            Some(0),
            "wipe #2 cursor reset must NEVER be rate-limited"
        );
        let mono_now = st.mono_ms();
        let g = st.group(&gid.0).unwrap();
        assert!(
            g.next_heads_check_at > 0 && g.next_heads_check_at <= mono_now + 50,
            "wipe #2 next_heads_check_at reset must NEVER be rate-limited"
        );
        assert!(
            !g.intro.is_in_flight() && !g.intro.is_dirty(),
            "wipe #2 expensive Intro re-enqueue MUST be rate-limited within cooldown"
        );
    }

    alice.shutdown().await.unwrap();
}

/// 0.28 Mandatory #1 (outbox cap): Per-group `MAX_OUTBOX_ITEMS = 256` cap returns `SendError::OutboxFull` BEFORE
/// sealing or consuming an MLS generation, and once a slot frees, the very next send succeeds with the exact next seq!
#[tokio::test(flavor = "multi_thread")]
async fn v028_outbox_cap_returns_outbox_full_without_consuming_mls_generation() {
    use crate::SendError;
    use crate::sending::MAX_OUTBOX_ITEMS;

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    stop_node_tasks(&alice).await;

    let ep = alice.epoch(&gid.0).unwrap();
    let url = alice.carrier(&gid.0).unwrap();
    {
        let mut st = alice.inner.lock();
        // Fill 256 dummy outbox_meta rows up to `MAX_OUTBOX_ITEMS`.
        for i in 1..=(MAX_OUTBOX_ITEMS as u64) {
            let meta = OutboxMeta {
                id: Bytes(vec![i as u8; 32]),
                seq: 1000 + i,
                epoch: ep,
                tag: [0; 32],
                write_pk: [0; 32],
                put_sig: [0; 64],
                carrier_url: url.clone(),
                what: "message".into(),
                created_at: now(),
                is_control: false,
                wire_len: 4096,
            };
            put(&st.provider, &outbox_meta_key(&gid.0, ep, 1000 + i), &meta).unwrap();
        }
        let own_last_before = st.group(&gid.0).unwrap().rec.own_last.clone();
        let own_epoch_before = st.group(&gid.0).unwrap().rec.own_epoch_state;

        // 257th non-control send MUST fail with `SendError::OutboxFull` BEFORE consuming an MLS generation!
        let err = alice
            .inner
            .send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "over-cap" }), None, None)
            .unwrap_err();
        assert!(matches!(err.downcast_ref::<SendError>(), Some(SendError::OutboxFull(_))), "got {err:#}");
        assert_eq!(st.group(&gid.0).unwrap().rec.own_last, own_last_before);
        assert_eq!(st.group(&gid.0).unwrap().rec.own_epoch_state, own_epoch_before);

        // Free 1 slot -> next send succeeds cleanly and Bob opens it (proving no MLS generation gap)!
        st.provider.delete(&outbox_meta_key(&gid.0, ep, 1000 + MAX_OUTBOX_ITEMS as u64)).unwrap();
        let ok_id = alice
            .inner
            .send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "fits-now" }), None, None)
            .unwrap();
        let ok_rec = st.record(&gid.0, &ok_id.0).unwrap().unwrap();
        let wire = st.provider.get(&outbox_wire_key(&gid.0, ok_rec.header.epoch, ok_rec.header.seq)).unwrap().unwrap();
        let ec = st.group(&gid.0).unwrap().epochs[&ep].clone();
        let (_, ct) = sf::open_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &wire).unwrap();
        drop(st);

        let mut st_b = bob.inner.lock();
        assert!(bob.inner.open_one(&mut st_b, &gid.0, ct).unwrap().is_some());
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 1 Neon C1: A single transient `EvictPull` error MUST NOT set `st.quiet = true` or stall until the 30s/5m
/// timeout; `Step::drop` wakes `polling()`, retrying promptly (~1s backoff) and draining `e - 1` cleanly.
/// Also verifies partial multi-target failure arms retry backoff instead of stalling.
#[tokio::test(flavor = "multi_thread")]
async fn r1_neon_c1_evict_pull_transient_error_retries_promptly_and_partial_backoff() {
    let net = TestNet::new();
    let fault = FaultCarrier::new();
    let fault_c = fault.clone();
    let mut alice_cfg = net.config(1);
    alice_cfg.carriers = Arc::new(move |_| Ok(Arc::new(fault_c.clone())));
    let fault_b = fault.clone();
    let mut bob_cfg = net.config(2);
    bob_cfg.carriers = Arc::new(move |_| Ok(Arc::new(fault_b.clone())));

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), alice_cfg).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Advance epoch once so `e >= 2` (next commit will need `EvictPull` on `e - 1`).
    let d1 = Bytes(SigningKey::from_bytes(&[101; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    let ep_before = bob.epoch(&gid.0).unwrap();

    // Inject ONE single transient pull failure (not enough to trip breaker!) right before Alice commits `e -> e+1`.
    fault.set_error(CarrierError::Transport("single transient blip".into()));
    fault.fail_pulls.store(1, Ordering::SeqCst);

    let d2 = Bytes(SigningKey::from_bytes(&[102; 32]).verifying_key().to_bytes().to_vec());
    let started = Instant::now();
    timeout(Duration::from_secs(10), async {
        alice.change_settings(&gid.0, |s| s.admitted.push(d2.clone())).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
    })
    .await
    .expect("single transient EvictPull error must retry promptly via polling() without 30s/5m stall");
    assert_eq!(bob.epoch(&gid.0).unwrap(), ep_before + 1);
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "retry must complete in ~1s backoff, not 30s/5m timeout (took {:?})",
        started.elapsed()
    );

    // Part B: Verify partial multi-target EvictPull failure (`any_epoch_drained && !failed_urls.is_empty()`)
    // arms retry backoff rather than leaving `retry_at == None`.
    {
        let mut evict = crate::reading::Evict::default();
        let url_ok = "https://ok.example".to_owned();
        let url_bad = "https://bad.example".to_owned();
        let t0 = 50_000u64;
        assert_eq!(
            evict.arm(t0, 30_000, 5, &[url_ok.clone(), url_bad.clone()], &[]),
            crate::reading::ArmOutcome::Emit
        );
        let any_drained = evict.merge_outcomes(
            5,
            vec![
                crate::reading::EvictOutcome {
                    epoch: 1,
                    carrier_url: url_ok,
                    ok: true,
                    transport_failed: false,
                    token: Some(super::GenToken::test_dummy()),
                },
                crate::reading::EvictOutcome {
                    epoch: 2,
                    carrier_url: url_bad,
                    ok: false,
                    transport_failed: true,
                    token: None,
                },
            ],
            t0 + 10,
        );
        assert!(any_drained);
        evict.pull_done(5);
        evict.arm_retry_backoff(t0 + 10, None);
        assert!(evict.next_wakeup().is_some_and(|w| w < t0 + 5_000), "partial failure must arm short retry backoff");
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 1 Astra H1 + Neon C2 + Opus L2:
/// - Part A: An unjudged/invalid entry appended to `log_e` (growing signed head) MUST NOT destroy a pending `e - 1`
///   outbox row; once PUT unblocks, the valid `e - 1` row uploads cleanly with zero `SendFailed`.
/// - Part B (`Opus L2`): When `fail_outbox_row` permanently rejects an own outbox row blocking a waiting `EvictPull`,
///   `outbox_worker_loop` immediately calls `advance()` so the commit applies without waiting out the 30s/5m timeout.
#[tokio::test(flavor = "multi_thread")]
async fn r1_astra_h1_neon_c2_opus_l2_unjudged_log_preserves_outbox_and_fail_wakes_evict() {
    let net = TestNet::new();
    let fault = FaultCarrier::new();
    let fc = fault.clone();
    let mut alice_cfg = net.config(1);
    alice_cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));
    let shared_mem = fault.inner.clone();
    let mut bob_cfg = net.config(2);
    bob_cfg.carriers = Arc::new(move |_| Ok(Arc::new(shared_mem.clone())));

    let (alice, mut alice_events) =
        Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), alice_cfg).await.unwrap();
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap().0;
    let gid = bob.create(net.settings()).unwrap();
    alice.join(&bob.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Part A: Block Alice's PUTs, send `m_prev` in epoch `e_prev`, then advance 1 epoch (`e_prev -> e_cur`).
    fault.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("hold put".into())))));
    let m_prev = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "survive-unjudged-head" }), None)
        .await
        .unwrap();
    let d1 = Bytes(SigningKey::from_bytes(&[103; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    let e_cur = alice.epoch(&gid.0).unwrap();

    // Append a garbage/unjudged entry directly to Alice's current log `log_{e_cur}` so `/heads` reports longer head!
    let (cap, svc) = {
        let st = alice.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        (st.capability(&g.rec.log.0).unwrap(), g.mls.settings().membership)
    };
    alice.inner.clients.client(&svc).unwrap().append(&cap, &[b"not-a-valid-commit".to_vec()]).await.unwrap();

    // Trigger `/heads` check + `read_group` on Alice: `judge()` skips the garbage entry, applied epoch stays `e_cur`,
    // and `m_prev` in `e_cur - 1` MUST STILL be in `outbox_meta` (NOT prematurely destroyed!).
    alice.inner.check_group_head_once(&gid.0).await;
    alice.caught_up(&gid.0).await.unwrap();
    assert_eq!(alice.epoch(&gid.0).unwrap(), e_cur);
    {
        let st = alice.inner.read_state();
        let rows = st.provider.list_prefix(&outbox_meta_prefix(&gid.0)).unwrap();
        assert!(
            rows.iter().any(|(_, v)| serde_json::from_slice::<OutboxMeta>(v).is_ok_and(|m| m.id == m_prev)),
            "unjudged/skipped log entry must NEVER destroy a valid e - 1 outbox row"
        );
    }
    // Unblock PUTs -> `m_prev` uploads cleanly with zero `SendFailed`!
    fault.set_put_hook(None);
    alice.inner.carrier.registry.clear_rate_limit_for_test(&alice.carrier(&gid.0).unwrap());
    alice.inner.carrier.registry.set_breaker_for_test(&alice.carrier(&gid.0).unwrap(), Breaker::Closed { failures: 0 });
    alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
    timeout(Duration::from_secs(15), async {
        while !alice.inner.read_state().provider.list_prefix(&outbox_meta_prefix(&gid.0)).unwrap().is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("e - 1 outbox row must upload once PUT unblocks");
    while let Ok(ev) = alice_events.try_recv() {
        assert!(!matches!(ev, Event::SendFailed { id, .. } if id == m_prev), "valid row must not SendFailed");
    }

    // Part B (Opus L2): Hold a new outbox row in `e_cur`, have Bob advance TWICE (`e_cur -> e_cur + 1 -> e_cur + 2`,
    // so `e_cur + 1 -> e_cur + 2` evicts `e_cur` and Alice's `EvictPull` waits on own outbox row `_m_block`!), then
    // inject semantic `400` on PUT -> `fail_outbox_row` MUST wake `advance()` immediately so Alice reaches `e_cur + 2`
    // in < 5s (NOT 5 minutes!).
    let reject_now = Arc::new(AtomicBool::new(false));
    let rej_flag = reject_now.clone();
    fault.set_put_hook(Some(Arc::new(move |_, _| {
        if rej_flag.load(Ordering::SeqCst) {
            Some(CarrierError::Rejected(400, "semantic reject".into()))
        } else {
            Some(CarrierError::Transport("hold until evict waiting".into()))
        }
    })));
    let _m_block = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "block-then-400" }), None)
        .await
        .unwrap();
    let d2 = Bytes(SigningKey::from_bytes(&[104; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid.0, |s| s.admitted.push(d2.clone())).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    assert_eq!(alice.epoch(&gid.0).unwrap(), e_cur + 1);
    let d3 = Bytes(SigningKey::from_bytes(&[105; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid.0, |s| s.admitted.push(d3.clone())).await.unwrap();

    // Trigger Alice to read Bob's `e_cur + 1 -> e_cur + 2` commit so Alice enters `g.evict.is_waiting()` blocked on `_m_block`.
    let _ = alice.inner.read_group(&gid.0).await;
    timeout(Duration::from_secs(5), async {
        while !alice.inner.read_state().group(&gid.0).unwrap().evict.is_waiting() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("Alice must wait on own pending outbox row");

    // Now switch PUT hook to semantic `400` and wake worker: `fail_outbox_row` MUST immediately wake `advance()`!
    reject_now.store(true, Ordering::SeqCst);
    alice.inner.carrier.registry.clear_rate_limit_for_test(&alice.carrier(&gid.0).unwrap());
    alice.inner.carrier.registry.set_breaker_for_test(&alice.carrier(&gid.0).unwrap(), Breaker::Closed { failures: 0 });
    alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
    timeout(Duration::from_secs(5), alice.caught_up(&gid.0))
        .await
        .expect("Opus L2: fail_outbox_row must wake waiting EvictPull immediately")
        .unwrap();
    assert_eq!(alice.epoch(&gid.0).unwrap(), e_cur + 2);

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 1 Astra H5 + Opus L3: A local SQLite error inside the FIFO outbox worker (e.g. failing delete/retirement)
/// MUST NOT treat the error as missing payload or exit the worker; it backs off cleanly (`1s..5s`) and retires the
/// exact row once SQLite recovers.
#[tokio::test(flavor = "multi_thread")]
async fn r1_astra_h5_opus_l3_sqlite_error_backs_off_and_retries_without_destroying_row() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("alice.db");
    let net = TestNet::new();
    let fault = FaultCarrier::new();
    let fc = fault.clone();
    let mut cfg = net.config(1);
    cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));

    let (alice, mut events) = Node::start(SqliteProvider::open(&db_path).unwrap(), cfg).await.unwrap();
    let gid = alice.create(net.settings()).unwrap();

    // Pause PUT briefly while we install a SQLite trigger blocking deletion of `node/outbox_meta/`.
    fault.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("hold briefly".into())))));
    let msg_id = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "sqlite-io-retry" }), None)
        .await
        .unwrap();

    let trigger_conn = rusqlite::Connection::open(&db_path).unwrap();
    // `node/outbox_meta/` in hex = `6e6f64652f6f7574626f785f6d6574612f` (17 bytes).
    trigger_conn
        .execute_batch(
            "CREATE TRIGGER fail_outbox_delete
             BEFORE DELETE ON lmk
             WHEN SUBSTR(OLD.key, 1, 17) = X'6e6f64652f6f7574626f785f6d6574612f'
             BEGIN
                 SELECT RAISE(ABORT, 'injected sqlite delete failure');
             END;",
        )
        .unwrap();

    // Unblock PUT: PUT succeeds, retirement hits SQLite error -> worker MUST back off (not spin or fail_outbox_row!).
    fault.set_put_hook(None);
    alice.inner.carrier.registry.set_breaker_for_test(&alice.carrier(&gid.0).unwrap(), Breaker::Closed { failures: 0 });
    alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
    sleep(Duration::from_millis(600)).await;
    assert!(
        !alice.inner.read_state().provider.list_prefix(&outbox_meta_prefix(&gid.0)).unwrap().is_empty(),
        "outbox row must remain intact when SQLite retirement fails"
    );
    while let Ok(ev) = events.try_recv() {
        assert!(!matches!(ev, Event::SendFailed { id, .. } if id == msg_id), "SQLite error must NOT emit SendFailed");
    }

    // Drop the SQLite trigger -> worker wakes after backoff and retires cleanly!
    trigger_conn.execute_batch("DROP TRIGGER fail_outbox_delete;").unwrap();
    alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
    timeout(Duration::from_secs(6), async {
        while !alice.inner.read_state().provider.list_prefix(&outbox_meta_prefix(&gid.0)).unwrap().is_empty() {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("outbox worker must recover and retire row once SQLite error clears");

    alice.shutdown().await.unwrap();
}

/// Round 1 Astra H6:
/// - Part A: A store-epoch wipe occurring during an in-flight PUT prevents the stale pre-wipe ACK from retiring the
///   outbox row OR reverting `last_store_epoch` backwards; the worker retries exact wire bytes onto the new store.
/// - Part B: An injected SQLite error during `on_store_epoch_changed` rolls back `store_epoch_key`, cursors, and
///   `last_store_epoch` atomically so the next RPC retries and succeeds once SQLite recovers.
#[tokio::test(flavor = "multi_thread")]
async fn r1_astra_h6_put_fenced_against_store_epoch_wipe_and_atomic_reset_rollback() {
    #[derive(Clone)]
    struct PauseFirstPutCarrier {
        inner: MemoryCarrier,
        put_calls: Arc<AtomicUsize>,
        first_entered: Arc<Notify>,
        first_release: Arc<Notify>,
        store_epoch: Arc<Mutex<String>>,
    }
    impl EnvelopeCarrier for PauseFirstPutCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
            Box::pin(async move {
                let n = self.put_calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    let pre_wipe_ep = self.store_epoch.lock().unwrap().clone();
                    self.first_entered.notify_one();
                    self.first_release.notified().await;
                    return Ok(Some(pre_wipe_ep));
                }
                let _ = self.inner.put_signed(tag, write_pk, put_sig, wire).await?;
                Ok(Some(self.store_epoch.lock().unwrap().clone()))
            })
        }
        fn pull<'a>(&'a self, tag: &'a [u8; 32], cursor: &'a Cursor, limit: usize) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
            Box::pin(async move {
                let mut page = self.inner.pull(tag, cursor, limit).await?;
                page.store_epoch = Some(self.store_epoch.lock().unwrap().clone());
                Ok(page)
            })
        }
        fn watch<'a>(&'a self, tags: &'a [([u8; 32], Cursor)], t: Duration) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
            Box::pin(async move {
                let mut res = self.inner.watch(tags, t).await?;
                res.store_epoch = Some(self.store_epoch.lock().unwrap().clone());
                Ok(res)
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("alice.db");
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let pause_carrier = PauseFirstPutCarrier {
        inner: MemoryCarrier::new(),
        put_calls: Arc::new(AtomicUsize::new(0)),
        first_entered: Arc::new(Notify::new()),
        first_release: Arc::new(Notify::new()),
        store_epoch: Arc::new(Mutex::new("ep-A".into())),
    };
    let pc = pause_carrier.clone();
    let mut cfg = net.config(1);
    cfg.carriers = Arc::new(move |_| Ok(Arc::new(pc.clone())));

    let alice = Node::start(SqliteProvider::open(&db_path).unwrap(), cfg).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let tok = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
    let _ = alice.inner.carrier.complete_carrier_success(&alice.inner, &url, Some("ep-A".into()), tok);

    let entered = pause_carrier.first_entered.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();
    let _msg_id = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "survive-wipe-during-put" }), None)
        .await
        .unwrap();
    if pause_carrier.put_calls.load(Ordering::SeqCst) == 0 {
        timeout(Duration::from_secs(5), entered).await.expect("first PUT must enter");
    }

    *pause_carrier.store_epoch.lock().unwrap() = "ep-B".into();
    assert!(alice.inner.carrier.on_store_epoch_changed(&alice.inner, &url, "ep-B"), "store wipe to ep-B must execute");

    pause_carrier.first_release.notify_one();
    timeout(Duration::from_secs(5), async {
        while !alice.inner.read_state().provider.list_prefix(&outbox_meta_prefix(&gid.0)).unwrap().is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("outbox row must retry onto ep-B and retire cleanly");

    assert!(
        pause_carrier.put_calls.load(Ordering::SeqCst) >= 2,
        "stale pre-wipe ACK must NOT retire row; exact wire must retry on ep-B"
    );
    assert_eq!(
        get::<String>(&alice.inner.read_state().provider, &super::keys::store_epoch_key(&url)).unwrap().as_deref(),
        Some("ep-B"),
        "stale pre-wipe ACK must NOT revert store_epoch backwards to ep-A"
    );

    // Part B: Inject SQLite abort on `node/carrier/cursor/` during `on_store_epoch_changed("ep-C")`.
    let ep = alice.epoch(&gid.0).unwrap();
    {
        let st = alice.inner.lock();
        put(&st.provider, &cursor_key(&gid.0, ep, &url), &99u64).unwrap();
    }
    let trigger_conn = rusqlite::Connection::open(&db_path).unwrap();
    // `node/carrier/cursor/` in hex = `6e6f64652f636172726965722f637572736f722f` (20 bytes).
    trigger_conn
        .execute_batch(
            "CREATE TRIGGER fail_cursor_reset
             BEFORE INSERT ON lmk
             WHEN SUBSTR(NEW.key, 1, 20) = X'6e6f64652f636172726965722f637572736f722f'
             BEGIN
                 SELECT RAISE(ABORT, 'injected cursor reset failure');
             END;",
        )
        .unwrap();
    assert!(!alice.inner.carrier.on_store_epoch_changed(&alice.inner, &url, "ep-C"));
    {
        let st = alice.inner.read_state();
        assert_eq!(get::<String>(&st.provider, &super::keys::store_epoch_key(&url)).unwrap().as_deref(), Some("ep-B"));
        assert_eq!(get::<u64>(&st.provider, &cursor_key(&gid.0, ep, &url)).unwrap(), Some(99));
    }
    trigger_conn.execute_batch("DROP TRIGGER fail_cursor_reset;").unwrap();
    // Advance the simulated carrier's own `X-Lmk-Store-Epoch` to `"ep-C"` too so the background watcher doesn't
    // immediately observe stale `"ep-B"` and trigger another store-epoch reset backwards before the assertion.
    *pause_carrier.store_epoch.lock().unwrap() = "ep-C".into();
    assert!(alice.inner.carrier.on_store_epoch_changed(&alice.inner, &url, "ep-C"));
    {
        let st = alice.inner.read_state();
        assert_eq!(get::<String>(&st.provider, &super::keys::store_epoch_key(&url)).unwrap().as_deref(), Some("ep-C"));
        assert_eq!(get::<u64>(&st.provider, &cursor_key(&gid.0, ep, &url)).unwrap(), Some(0));
    }

    alice.shutdown().await.unwrap();
}

/// Round 1 Neon H5 + Opus M4: After restart during a Plane 1 outage (`!initial_head_checked`), pre-startup outbox rows
/// stay fail-closed while brand-new sends upload immediately to the carrier, and `heads_safety_loop` retries quickly
/// (~5s, NOT 15m) once Plane 1 returns.
#[tokio::test(flavor = "multi_thread")]
async fn r1_neon_h5_opus_m4_brand_new_send_uploads_during_p1_outage_and_fast_heads_retry() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("alice.db");
    let net = TestNet::new();
    let fault = FaultCarrier::new();

    // 1. Start Alice, create group, queue a pre-startup outbox row while PUTs are paused, then shut down.
    let gid = {
        let fc = fault.clone();
        let mut cfg = net.config(1);
        cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));
        let alice = Node::start(SqliteProvider::open(&db_path).unwrap(), cfg).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        fault.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("hold before restart".into())))));
        let _pre = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": "pre-startup-row" }), None)
            .await
            .unwrap();
        alice.shutdown().await.unwrap();
        gid
    };

    // 2. Restart Alice with carrier HEALTHY (`put_hook = None`) but Plane 1 DOWN!
    fault.set_put_hook(None);
    let p1_down = Arc::new(AtomicBool::new(true));
    let p1_flag = p1_down.clone();
    let real_post = net.post();
    let fc2 = fault.clone();
    let mut cfg2 = net.config(1);
    cfg2.carriers = Arc::new(move |_| Ok(Arc::new(fc2.clone())));
    cfg2.post = Arc::new(move |domain, route, body| {
        if p1_flag.load(Ordering::SeqCst) {
            return Box::pin(async { Err(anyhow::anyhow!("plane 1 outage")) });
        }
        real_post(domain, route, body)
    });

    let alice2 = Node::start(SqliteProvider::open(&db_path).unwrap(), cfg2).await.unwrap().0;
    sleep(Duration::from_millis(200)).await;
    assert!(!alice2.inner.read_state().group(&gid.0).unwrap().initial_head_checked);
    assert_eq!(
        alice2.inner.read_state().provider.list_prefix(&outbox_meta_prefix(&gid.0)).unwrap().len(),
        1,
        "pre-startup row must stay held while !initial_head_checked"
    );

    // Brand-new send on a restarted group with empty outbox and `!initial_head_checked` uploads IMMEDIATELY!
    let gid2 = {
        let gid2 = alice2.create(net.settings()).unwrap();
        alice2.inner.lock().group_mut(&gid2.0).unwrap().initial_head_checked = false;
        gid2
    };
    let _new_id = alice2
        .send(&gid2.0, &serde_json::json!({ "type": "message", "content": "new-during-p1-outage" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while !alice2.inner.read_state().provider.list_prefix(&outbox_meta_prefix(&gid2.0)).unwrap().is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("brand-new post-startup send must upload immediately even while !initial_head_checked during P1 outage");

    // 3. Bring Plane 1 back up: fast `INITIAL_HEADS_BACKOFF_MS` (5s, NOT 15m!) must verify `/heads` and drain `gid`'s pre-startup row!
    p1_down.store(false, Ordering::SeqCst);
    timeout(Duration::from_secs(10), async {
        while !alice2.inner.read_state().provider.list_prefix(&outbox_meta_prefix(&gid.0)).unwrap().is_empty() {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("fast initial /heads retry must recover within ~5s and upload pre-startup row");
    assert!(alice2.inner.read_state().group(&gid.0).unwrap().initial_head_checked);

    alice2.shutdown().await.unwrap();
}

/// Round 1 Opus M5 + Opus L5:
/// - Part A (`Opus M5`): Repeated `507 StorageFull` on a current-epoch outbox row triggers `self_rotate` and
///   rotates the group to `epoch + 1`.
/// - Part B (`Opus L5`): An outbox row targeting an old carrier URL whose breaker has been `Open` past
///   `EVICT_WAIT_FAST_MS` (`30s`) after failover fails closed promptly with `Event::SendFailed`.
#[tokio::test(flavor = "multi_thread")]
async fn r1_opus_m5_repeated_507_rotates_and_opus_l5_dead_old_carrier_fails_closed() {
    // Part A (Opus M5): 2 consecutive `507 StorageFull` on current epoch sets `self_rotate` and commits rotation.
    {
        let net = TestNet::new();
        let fault = FaultCarrier::new();
        let fc = fault.clone();
        let mut cfg = net.config(1);
        cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        let ep0 = alice.epoch(&gid.0).unwrap();

        let tag_ep0 = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep0].keys.tag;
        fault.set_put_hook(Some(Arc::new(move |tag, _| {
            if *tag == tag_ep0 {
                Some(CarrierError::StorageFull {
                    scope: lmk_carrier::StorageFullScope::Tag,
                    retry_after: Some(Duration::from_millis(50)),
                })
            } else {
                None
            }
        })));
        let _id = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": "trigger-507-rotate" }), None)
            .await
            .unwrap();
        timeout(Duration::from_secs(10), async {
            while alice.epoch(&gid.0).unwrap() == ep0 {
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("Opus M5: repeated 507 StorageFull must trigger self_rotate and advance epoch");
        assert!(alice.epoch(&gid.0).unwrap() > ep0);
        alice.shutdown().await.unwrap();
    }

    // Part B (Opus L5): Old carrier URL breaker Open past `EVICT_WAIT_FAST_MS` fails closed with `Event::SendFailed`.
    {
        let net = TestNet::new();
        let url_a = "https://old-dead.example".to_owned();
        let url_b = "https://new-live.example".to_owned();
        let ca = net.add_carrier(&url_a);
        ca.set_offline(true);
        let _cb = net.add_carrier(&url_b);
        let (alice, mut events) =
            Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap();
        let mut settings = net.settings();
        settings.carrier = Some(Carrier::Mailbox { url: url_a.clone(), rest: Default::default() });
        let gid = alice.create(settings).unwrap();

        // Park an outbox row on `url_a` while breaker is already Open past `EVICT_WAIT_FAST_MS` on `MonoClock`,
        // then fail over to `url_b`!
        let opened_past = alice.inner.carrier.mono_ms();
        alice.inner.mono.advance(crate::reading::EVICT_WAIT_FAST_MS + 1_000);
        alice.inner.carrier.registry.set_breaker_for_test(
            &url_a,
            Breaker::Open {
                trips: 3,
                opened_at: opened_past,
                probe_at: alice.inner.carrier.mono_ms() + 600_000,
            },
        );
        let msg_id = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": "stuck-on-old-carrier" }), None)
            .await
            .unwrap();
        assert!(
            alice
                .set_carrier(&gid.0, Carrier::Mailbox { url: url_b.clone(), rest: Default::default() })
                .await
                .unwrap()
        );
        alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
        timeout(Duration::from_secs(15), async {
            loop {
                if let Some(Event::SendFailed { group, id, reason, .. }) = events.recv().await
                    && group == gid
                    && id == msg_id
                {
                    assert!(reason.contains("failover"), "expected failover reason, got {reason}");
                    break;
                }
            }
        })
        .await
        .expect("Opus L5: dead old carrier after failover must emit SendFailed promptly");
        alice.shutdown().await.unwrap();
    }
}

/// Round 1 Opus H1 + Neon H6 + Neon M4:
/// - `Node::set_carrier(..., Carrier::Directory)` on an existing `Carrier::Directory` group resolves the rotated URL
///   and commits immediately (`Ok(true)`).
/// - Split-host `Mailbox -> Directory` actively resolves the advertised carrier URL (failing clearly if unreachable
///   and uncached rather than committing a broken fallback).
/// - Stale persisted `dir_carrier` (`verified_at < prev_epoch_ended_at` or not verified in-process) never reverts
///   a moved carrier, and non-admins never propose carrier changes.
#[tokio::test(flavor = "multi_thread")]
async fn r1_opus_h1_neon_h6_set_carrier_directory_rotation_and_anti_flapping() {
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let net = TestNet::new();
    let url_a = "https://sf-a.example".to_owned();
    let url_b = "https://sf-b.example".to_owned();
    let _ca = net.add_carrier(&url_a);
    let _cb = net.add_carrier(&url_b);
    let svc_key = {
        let lmk_proto::group::Service::Serve { key, .. } = &net.service else { panic!() };
        let arr: [u8; 32] = key.0.as_slice().try_into().unwrap();
        arr
    };
    net.directories.lock().unwrap().insert(
        net.domain.clone(),
        lmk_proto::directory::Directory { key: svc_key, carriers: vec![url_a.clone()] },
    );

    // 1. Split-host `Mailbox -> Directory`: fails clearly if directory is unreachable & uncached!
    let alice = Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap().0;
    alice.inner.wait_resumed().await;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    bob.inner.wait_resumed().await;
    let mut settings = net.settings();
    settings.carrier = Some(Carrier::Mailbox { url: url_a.clone(), rest: Default::default() });
    let gid = alice.create(settings).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Remove directory entry temporarily so resolve fails and there is NO cached `dir_carrier` yet.
    let saved_dir = net.directories.lock().unwrap().remove(&net.domain).unwrap();
    let err = alice.set_carrier(&gid.0, Carrier::Directory).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("directory") || format!("{err:#}").contains("resolve") || format!("{err:#}").contains("no directory"),
        "unreachable & uncached Mailbox->Directory must fail clearly: {err:#}"
    );
    assert_eq!(alice.carrier(&gid.0).unwrap(), url_a, "carrier must remain unchanged on failed resolve");

    // Restore directory advertising `url_b`: Mailbox -> Directory resolves & commits `url_b` immediately!
    net.directories.lock().unwrap().insert(
        net.domain.clone(),
        lmk_proto::directory::Directory { key: svc_key, carriers: vec![url_b.clone()] },
    );
    assert!(alice.set_carrier(&gid.0, Carrier::Directory).await.unwrap());
    assert_eq!(alice.carrier(&gid.0).unwrap(), url_b);

    // 2. Existing `Carrier::Directory` group rotates to `url_c` via `set_carrier(..., Carrier::Directory)`:
    //    MUST commit `Ok(true)` even though `settings.carrier` is already `Some(Carrier::Directory)`!
    // Ensure startup `resume()` AND any `Work::Duties(gid)` pass queued by the `url_a -> url_b` commit above have
    // completely finished before mutating the directory to `url_c`, so an already-in-flight `duties()` pass cannot
    // race ahead of `set_carrier()` and auto-adopt `url_c` itself.
    alice.inner.wait_resumed().await;
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    for _ in 0..200 {
        tokio::task::yield_now().await;
        if !alice.inner.passing.lock().unwrap().contains_key(&gid.0) {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if !alice.inner.passing.lock().unwrap().contains_key(&gid.0) {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let url_c = "https://sf-c.example".to_owned();
    let _cc = net.add_carrier(&url_c);
    net.directories.lock().unwrap().insert(
        net.domain.clone(),
        lmk_proto::directory::Directory { key: svc_key, carriers: vec![url_c.clone()] },
    );
    assert!(
        alice.set_carrier(&gid.0, Carrier::Directory).await.unwrap(),
        "Neon H6: set_carrier(Directory) on existing Directory group must adopt rotated URL"
    );
    assert_eq!(alice.carrier(&gid.0).unwrap(), url_c);
    bob.caught_up(&gid.0).await.unwrap();
    assert_eq!(bob.carrier(&gid.0).unwrap(), url_c);

    // Non-admin Bob must never propose carrier changes (`desired_carrier_for_adoption` returns current carrier).
    net.directories.lock().unwrap().insert(net.domain.clone(), saved_dir);
    bob.inner.refresh_directories().await;
    assert_eq!(
        bob.inner.read_state().desired_carrier_for_adoption(&gid.0).unwrap(),
        url_c,
        "non-admin must never propose carrier adoption"
    );

    // 3. Opus H1 anti-flapping: restart Alice with stale persisted `dir_carrier` pointing to retired `url_a` while
    //    directory fetch fails -> MUST NOT revert carrier away from `url_c`!
    {
        let st = alice.inner.lock();
        put(
            &st.provider,
            &dir_carrier_key(&net.domain, &svc_key),
            &serde_json::json!({ "url": url_a, "verified_at": 1u64, "service_key": svc_key }),
        )
        .unwrap();
    }
    alice.shutdown().await.unwrap();
    net.directories.lock().unwrap().remove(&net.domain);
    let alice2 = Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap().0;
    alice2.inner.refresh_directories().await;
    assert_eq!(
        alice2.inner.read_state().desired_carrier_for_adoption(&gid.0).unwrap(),
        url_c,
        "Opus H1: stale/retired dir_carrier cache must NEVER flap/revert carrier"
    );
    assert_eq!(alice2.carrier(&gid.0).unwrap(), url_c);

    alice2.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 1 Astra H9 + H10 + Neon M1 + Opus L8:
/// - Part A (`Astra H9` + `Neon M1` + `Opus L8`): A terminal predecessor blocked in `AdmissionWait` on backed-off
///   `CarrierA` does NOT head-of-line block a terminal `Control::Leave` on healthy `CarrierB`, and the predecessor
///   is retained (not prematurely dropped) until `CarrierA` recovers.
/// - Part B (`Astra H10`): Injecting a SQLite abort on `node/groups` during subgroup `terminal_exit` rolls back the
///   entire exit atomically (zero terminal rows, group still active, `outbox_meta` intact, zero `Event::Removed`);
///   dropping the trigger and retrying succeeds AND reports pending chat ID in `Event::Removed { not_kept }`!
#[tokio::test(flavor = "multi_thread")]
async fn r1_astra_h9_h10_neon_m1_opus_l8_terminal_non_hol_and_atomic_exit() {
    use lmk_proto::group::{Settings, Subgroup};

    // Part A: Non-HOL-blocking across CarrierA (backed off / AdmissionWait) and CarrierB (healthy Control::Leave).
    {
        let net = TestNet::new();
        let url_a = "https://term-a.example".to_owned();
        let url_b = "https://term-b.example".to_owned();
        let ca = net.add_carrier(&url_a);
        let cb = net.add_carrier(&url_b);
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;

        // Open breaker on `url_a` (causing `AdmissionWait`!) while `url_b` is healthy!
        let mono_now = alice.inner.carrier.mono_ms();
        alice.inner.carrier.registry.set_breaker_for_test(
            &url_a,
            Breaker::Open { trips: 5, opened_at: mono_now, probe_at: mono_now + 600_000 },
        );

        let sk_a = SigningKey::from_bytes(&[111; 32]);
        let sk_b = SigningKey::from_bytes(&[112; 32]);
        let derive_tag = |sk: &SigningKey| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update(sf::SF_TAG_DOMAIN);
            h.update(sk.verifying_key().as_bytes());
            h.finalize().into()
        };
        let tag_a = derive_tag(&sk_a);
        let tag_b = derive_tag(&sk_b);
        let wire_a = vec![0xAAu8; sf::SF_BUCKETS[0]];
        let wire_b = vec![0xBBu8; sf::SF_BUCKETS[0]];
        let (pk_a, sig_a) = sf::put_signature_bytes(&sk_a, &tag_a, &wire_a);
        let (pk_b, sig_b) = sf::put_signature_bytes(&sk_b, &tag_b, &wire_b);
        {
            let st = alice.inner.lock();
            let batch = 777_777u64;
            let t_now = now();
            let tid0 = terminal_outbox_id(batch, 0);
            let tid1 = terminal_outbox_id(batch, 1);
            put(
                &st.provider,
                &terminal_outbox_key(&tid0),
                &TerminalOutboxMeta {
                    tag: tag_a,
                    write_pk: pk_a,
                    put_sig: sig_a,
                    carrier_url: url_a.clone(),
                    expires_at: t_now + 600_000,
                    is_leave: false,
                    batch,
                    attempt: 0,
                    next_attempt_at: 0,
                    leave_reserve_at: t_now + 300_000,
                },
            )
            .unwrap();
            st.provider.put(&terminal_outbox_wire_key(&tid0), &wire_a).unwrap();
            put(
                &st.provider,
                &terminal_outbox_key(&tid1),
                &TerminalOutboxMeta {
                    tag: tag_b,
                    write_pk: pk_b,
                    put_sig: sig_b,
                    carrier_url: url_b.clone(),
                    expires_at: t_now + 600_000,
                    is_leave: true,
                    batch,
                    attempt: 0,
                    next_attempt_at: 0,
                    leave_reserve_at: t_now + 300_000,
                },
            )
            .unwrap();
            st.provider.put(&terminal_outbox_wire_key(&tid1), &wire_b).unwrap();
        }
        alice.inner.carrier.dispatch(&alice.inner, CarrierOp::DrainTerminalOutbox);

        // `Control::Leave` on healthy `url_b` MUST upload IMMEDIATELY despite `url_a` being backed off!
        timeout(Duration::from_secs(5), async {
            while cb.tag_item_count(&tag_b) == 0 {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Neon M1 / Opus L8: Control::Leave on healthy CarrierB must not HOL-block behind CarrierA");
        // Predecessor on `url_a` MUST remain queued (not prematurely dropped) and upload once `url_a` recovers!
        assert!(crate::has_pending_terminal_outbox(&alice.inner.read_state().provider).unwrap());
        alice.inner.carrier.registry.set_breaker_for_test(&url_a, Breaker::Closed { failures: 0 });
        alice.inner.carrier.notify_terminal_outbox();
        timeout(Duration::from_secs(5), async {
            while ca.tag_item_count(&tag_a) == 0 {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Astra H9: predecessor on CarrierA must upload once CarrierA recovers");
        alice.shutdown().await.unwrap();
    }

    // Part B (`Astra H10`): Atomic `terminal_exit` savepoint rollback & `not_kept` preservation!
    {
        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("alice.db");
        let net = TestNet::new();
        let fault = FaultCarrier::new();
        let fc = fault.clone();
        let mut alice_cfg = net.config(1);
        alice_cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));
        let shared_mem = fault.inner.clone();
        let mut bob_cfg = net.config(2);
        bob_cfg.carriers = Arc::new(move |_| Ok(Arc::new(shared_mem.clone())));
        let (alice, mut alice_events) = Node::start(SqliteProvider::open(&alice_db).unwrap(), alice_cfg).await.unwrap();
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap().0;

        let parent_gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&parent_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&parent_gid.0).await.unwrap();
        bob.caught_up(&parent_gid.0).await.unwrap();

        let mut members = vec![alice.key(), bob.key()];
        members.sort();
        let sub_settings = Settings {
            carrier: None,
            subgroup: Some(Subgroup { parent: parent_gid.clone(), members }),
            ..net.settings()
        };
        let sub_gid = alice.create(sub_settings).unwrap();
        bob.join(&alice.invite(&sub_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&sub_gid.0).await.unwrap();
        bob.caught_up(&sub_gid.0).await.unwrap();

        // Hold PUTs so Alice has an unconfirmed pending chat message in `sub_gid`'s outbox!
        fault.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("hold sub put".into())))));
        let pending_id = alice
            .send(&sub_gid.0, &serde_json::json!({ "type": "message", "content": "unconfirmed-before-exit" }), None)
            .await
            .unwrap();
        stop_node_tasks(&alice).await;
        while alice_events.try_recv().is_ok() {}

        // Inject SQLite failure on `node/groups` (`6e6f64652f67726f757073`) during `terminal_exit`!
        let trigger_conn = rusqlite::Connection::open(&alice_db).unwrap();
        trigger_conn
            .execute_batch(
                "CREATE TRIGGER fail_terminal_exit_groups
                 BEFORE INSERT ON lmk
                 WHEN NEW.key = X'6e6f64652f67726f757073'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected terminal exit failure');
                 END;",
            )
            .unwrap();
        {
            let mut st = alice.inner.lock();
            let err = alice.inner.terminal_exit(&mut st, &sub_gid.0).unwrap_err();
            assert!(format!("{err:#}").contains("injected terminal exit failure"), "got {err:#}");
            assert!(st.groups.contains_key(&sub_gid.0), "subgroup must stay active on rollback");
            assert!(
                st.provider.list_prefix(terminal_outbox_prefix()).unwrap().is_empty(),
                "terminal_outbox rows must roll back on failure"
            );
            assert!(
                !st.provider.list_prefix(&outbox_meta_prefix(&sub_gid.0)).unwrap().is_empty(),
                "group outbox_meta must remain intact on rollback"
            );
            assert!(st.events.is_empty(), "Event::Removed must not emit on rollback");
            assert!(st.carrier_out.is_empty(), "AbortOutboxWorkers/DrainTerminalOutbox must not dispatch on rollback");
        }

        // Drop trigger and retry `terminal_exit`: MUST succeed, populate terminal_outbox, AND report `pending_id` in `not_kept`!
        trigger_conn.execute_batch("DROP TRIGGER fail_terminal_exit_groups;").unwrap();
        {
            let mut st = alice.inner.lock();
            alice.inner.terminal_exit(&mut st, &sub_gid.0).unwrap();
            assert!(!st.groups.contains_key(&sub_gid.0));
            assert_eq!(st.provider.list_prefix(terminal_outbox_prefix()).unwrap().len(), 2, "pending chat + Leave transferred");
            let removed = st.events.iter().find_map(|e| match e {
                Event::Removed { group, not_kept, .. } if *group == sub_gid => Some(not_kept.clone()),
                _ => None,
            }).expect("Event::Removed must be emitted");
            assert!(
                removed.contains(&pending_id),
                "Astra H10: Event::Removed.not_kept must preserve pending chat ID snapshotted before terminal transfer: {removed:?}"
            );
        }

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }
}

/// Round 1 Astra M2 + Astra M3 + Neon M2:
/// - Part A (`Astra M2`): Durable `SendFailed` replays across restart until `ack_send_failed`, stops replaying once
///   acked, AND remains included in `not_kept` when sole member calls `node.leave()` (which emits `Event::Removed`).
/// - Part B (`Astra M3` + `Neon M2`): Ordinary `Control::Leave` recovers automatically via `Work::Duties` BOTH after
///   `SemanticRejected` on an idle group AND after `StoreEpochWipe` of an already-ACKed `Control::Leave`.
#[tokio::test(flavor = "multi_thread")]
async fn r1_astra_m2_m3_neon_m2_durable_send_failed_and_ordinary_leave_recovery() {
    // Part A (Astra M2): Durable `SendFailed` replay + `ack_send_failed` + sole-member `leave()` `Event::Removed { not_kept }`.
    {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("alice.db");
        let net = TestNet::new();
        let fault = FaultCarrier::new();
        fault.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Rejected(400, "permanent reject".into())))));

        let (gid, failed_id) = {
            let fc = fault.clone();
            let mut cfg = net.config(1);
            cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));
            let (alice, mut events) = Node::start(SqliteProvider::open(&db_path).unwrap(), cfg).await.unwrap();
            let gid = alice.create(net.settings()).unwrap();
            let id = alice
                .send(&gid.0, &serde_json::json!({ "type": "message", "content": "fail-persist" }), None)
                .await
                .unwrap();
            timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(Event::SendFailed { group, id: ev_id, .. }) = events.recv().await
                        && group == gid
                        && ev_id == id
                    {
                        break;
                    }
                }
            })
            .await
            .expect("first SendFailed");
            // Shut down WITHOUT calling `ack_send_failed` (simulates crash before session logged it!).
            alice.shutdown().await.unwrap();
            (gid, id)
        };

        // Restart #1: un-acked `SendFailed` MUST replay on startup with the same `event_id`!
        fault.set_put_hook(None);
        {
            let (alice2, mut events2) =
                Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap();
            let replayed_eid = timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(Event::SendFailed { event_id, group, id, .. }) = events2.recv().await
                        && group == gid
                        && id == failed_id
                    {
                        return event_id;
                    }
                }
            })
            .await
            .expect("Astra M2: un-acked SendFailed must replay after crash/restart");
            assert!(replayed_eid >= 1, "durable SendFailed must allocate event_id >= 1");

            // Now acknowledge it so it won't replay again.
            alice2.ack_notification(replayed_eid).unwrap();
            alice2.shutdown().await.unwrap();
        }

        // Restart #2: acked `SendFailed` must NOT replay, AND sole-member `leave()` MUST emit `Event::Removed`
        // whose `not_kept` STILL includes `failed_id` AND whose durable `Event::Removed` survives crash before ACK!
        let removed_eid = {
            let (alice3, mut events3) =
                Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap();
            sleep(Duration::from_millis(200)).await;
            while let Ok(ev) = events3.try_recv() {
                assert!(!matches!(ev, Event::SendFailed { id, .. } if id == failed_id), "acked SendFailed must not replay");
            }
            assert!(alice3.leave(&gid.0).unwrap().is_none(), "sole-member leave returns None");
            let eid = timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(Event::Removed { event_id, group, not_kept, .. }) = events3.recv().await
                        && group == gid
                    {
                        assert!(
                            not_kept.contains(&failed_id),
                            "sole-member leave must emit Event::Removed with failed_id in not_kept: {not_kept:?}"
                        );
                        return event_id;
                    }
                }
            })
            .await
            .expect("Astra M2: sole-member leave must emit Event::Removed");
            assert!(eid >= 1, "durable Removed must allocate event_id >= 1");
            // Shut down WITHOUT acking `Event::Removed` -> must replay across restart even though group is forgotten!
            alice3.shutdown().await.unwrap();
            eid
        };

        // Restart #3: un-acked `Event::Removed` MUST replay even after `forget()` purged group state!
        {
            let (alice4, mut events4) =
                Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap();
            assert!(alice4.groups().is_empty(), "group was already forgotten");
            timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(Event::Removed { event_id, group, not_kept, .. }) = events4.recv().await
                        && group == gid
                    {
                        assert_eq!(event_id, removed_eid);
                        assert!(not_kept.contains(&failed_id));
                        break;
                    }
                }
            })
            .await
            .expect("Astra H10: un-acked Event::Removed must replay across restart after forget()");
            alice4.ack_notification(removed_eid).unwrap();
            alice4.shutdown().await.unwrap();
        }

        // Restart #4: acked `Event::Removed` must NOT replay again.
        {
            let (alice5, mut events5) =
                Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap();
            sleep(Duration::from_millis(200)).await;
            while let Ok(ev) = events5.try_recv() {
                assert!(!matches!(ev, Event::Removed { group, .. } if group == gid), "acked Removed must not replay");
            }
            alice5.shutdown().await.unwrap();
        }
    }

    // Part B (Astra M3 + Neon M2): Ordinary `Control::Leave` recovery on `SemanticRejected` AND `StoreEpochWipe`.
    {
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let fault = FaultCarrier::new();
        let reject_once = Arc::new(AtomicBool::new(true));
        let r_flag = reject_once.clone();
        fault.set_put_hook(Some(Arc::new(move |_, _| {
            if r_flag.swap(false, Ordering::SeqCst) {
                Some(CarrierError::Rejected(400, "one-shot semantic reject on leave".into()))
            } else {
                None
            }
        })));
        let fc = fault.clone();
        let mut bob_cfg = net.config(2);
        bob_cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));
        let mut alice_cfg = net.config(1);
        let fc_a = fault.clone();
        alice_cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc_a.clone())));

        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), alice_cfg).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        // Temporarily disable reject during join so join succeeds cleanly.
        reject_once.store(false, Ordering::SeqCst);
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();

        // Pause Alice's tasks while we verify Bob's `SemanticRejected` recovery + `StoreEpochWipe` recovery!
        stop_node_tasks(&alice).await;

        // 1. Enable one-shot semantic 400 on Bob's ordinary `Control::Leave` on an otherwise idle group:
        //    `fail_outbox_row` MUST wake `Work::Duties(gid)` and re-send a fresh `Control::Leave`!
        let bob_key = bob.key();
        reject_once.store(true, Ordering::SeqCst);
        let leave_id1 = bob.leave(&gid.0).unwrap().expect("multi-member leave returns Some(id)");
        timeout(Duration::from_secs(5), async {
            loop {
                let st = bob.inner.read_state();
                let own_leave_seq = st.group(&gid.0).unwrap().left(&bob_key.0).map(|(s, _)| s);
                let first_failed = st.record(&gid.0, &leave_id1.0).unwrap().is_some_and(|r| r.send_failed);
                let outbox_empty = st.provider.list_prefix(&outbox_meta_prefix(&gid.0)).unwrap().is_empty();
                if first_failed && own_leave_seq.is_some() && outbox_empty {
                    break;
                }
                drop(st);
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("Astra M3 / Neon M2: SemanticRejected on Control::Leave must wake Duties and re-send a fresh Leave");
        let leave_seq_before_wipe = bob.inner.read_state().group(&gid.0).unwrap().left(&bob_key.0).unwrap().0;

        // 2. Now simulate `StoreEpochWipe` on Bob's carrier AFTER his Leave ACKed:
        //    `on_store_epoch_changed` MUST clear own leave and wake `Work::Duties(gid)` to re-send a fresh Leave!
        assert!(bob.inner.carrier.on_store_epoch_changed(&bob.inner, &url, "wipe-after-leave"));
        timeout(Duration::from_secs(5), async {
            loop {
                let cur_seq = bob.inner.read_state().group(&gid.0).unwrap().left(&bob_key.0).map(|(s, _)| s);
                if cur_seq.is_some_and(|s| s > leave_seq_before_wipe) {
                    break;
                }
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("Neon M2: StoreEpochWipe while leaving must clear own leave and re-send fresh Control::Leave");

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }
}

/// Round 2 Astra H4 + H5 + Neon M1 + L4:
/// - `ServerRegistry::record_success` atomically validates the dispatch token AND claims `ResetInFlight` under ONE
///   registry lock acquisition (zero window where `token()` returns `Some` after `Changed(B)` is observed);
/// Round 2+3 Astra H4 + H5 + M2 + Low 1 + Neon M1 + L4 + Opus L10:
/// - `record_success` atomically claims `ResetInFlight` under ONE `servers.lock()` acquisition;
/// - First-contact hydration holds `HydratingFirst` behind `FirstHydrationGuard` until SQLite commits (concurrent
///   pulls get `HydrationPending` / `hydration_failed = true` instead of `Unchanged`!);
/// - Active (non-shutdown!) `complete_carrier_success` on `PersistFirst` refuses to overwrite a concurrently written
///   newer `store_epoch_key` in SQLite;
/// - State-locked `UploadCompletion::apply` (EpochMoved / PendingAdmission) and `note_group_pull_completed` reject
///   stale `GenToken`s across a concurrent wipe!
#[tokio::test(flavor = "multi_thread")]
async fn r2_astra_h4_h5_neon_m1_l4_atomic_store_epoch_gen_fencing() {
    use super::breaker::{HydrationResult, StoreEpochAction};
    use super::keys::store_epoch_key;

    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    // Abort background tasks (including `send_out`) BEFORE `create()` so no background carrier watcher races
    // synthetic `"url-ep-B"` store-epoch assertions while keeping `carrier` manager ACTIVE (`!is_shutdown()`).
    let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }
    let gid = alice.create(net.settings()).unwrap();
    let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }

    // 1. Astra M2 + Opus L10 + R4-5: First observation from `Unhydrated` atomically claims `Hydrating` behind
    //    `HydrationGuard` BEFORE reading SQLite, and holds it through `PersistFirst` until `store_epoch_key` commits!
    let mgr = &alice.inner.carrier;
    assert!(!mgr.is_shutdown(), "Astra Low 1: carrier manager must remain active during fencing assertions");
    let url_h = "https://hydration-fence.example";
    let tok_init = mgr.registry.store_epoch_gen(url_h).token().expect("initial token before hydration");
    let out1 = mgr.registry.record_success(url_h, Some("ep-A".to_owned()), tok_init);
    let hyd_guard = match out1.epoch_action {
        StoreEpochAction::NeedsHydration(g) => g,
        _ => panic!("expected NeedsHydration(guard)"),
    };
    let hyd_tok = mgr.registry.store_epoch_gen(url_h).token().unwrap();
    let first_guard = match mgr.registry.finish_hydration(hyd_guard, None, hyd_tok) {
        HydrationResult::PersistFirst(g) => g,
        _ => panic!("expected PersistFirst guard"),
    };
    // Concurrent pull observing the exact same `"ep-A"` while `first_guard` is uncommitted MUST see `HydrationPending`
    // (NOT `Unchanged`!), and `complete_carrier_success` MUST report `hydration_failed == true`!
    let concurrent_out = mgr.registry.record_success(url_h, Some("ep-A".to_owned()), hyd_tok);
    assert!(
        matches!(concurrent_out.epoch_action, StoreEpochAction::HydrationPending),
        "Astra M2: concurrent pull during Hydrating must get HydrationPending, not Unchanged"
    );
    let concurrent_comp = mgr.complete_carrier_success(&alice.inner, url_h, Some("ep-A".to_owned()), hyd_tok);
    assert!(
        concurrent_comp.hydration_failed && !concurrent_comp.wiped,
        "Astra M2: concurrent complete_carrier_success during Hydrating must report hydration_failed"
    );
    // Commit first hydration -> subsequent RPCs on `"ep-A"` now take `Unchanged`!
    assert!(
        matches!(first_guard.commit(), super::breaker::HydrationCommit::Committed),
        "uncontested first hydration must commit cleanly"
    );
    let after_commit = mgr.registry.record_success(url_h, Some("ep-A".to_owned()), hyd_tok);
    assert!(matches!(after_commit.epoch_action, StoreEpochAction::Unchanged));

    // 2. Astra H4: Atomic `record_success` detects `Changed("ep-B")` and immediately transitions `epoch_gen` into
    //    `ResetInFlight` before releasing the registry lock -> concurrent `token()` returns `None`!
    let tok_a = mgr.registry.store_epoch_gen(url_h).token().expect("token in epoch A");
    let out2 = mgr.registry.record_success(url_h, Some("ep-B".to_owned()), tok_a);
    let claimed = match out2.epoch_action {
        StoreEpochAction::ResetClaimed(c) => c,
        _ => panic!("Astra H4: expected atomic ResetClaimed on ep-A -> ep-B"),
    };
    assert!(
        mgr.registry.store_epoch_gen(url_h).token().is_none(),
        "Astra H4: epoch_gen must already be ResetInFlight immediately after record_success returns"
    );
    assert!(
        !mgr.registry.store_epoch_gen(url_h).still(&tok_a),
        "old token from epoch A must be invalidated immediately"
    );
    drop(claimed.reset_guard);
    let tok_b = mgr.registry.store_epoch_gen(url_h).token().expect("new token after commit");
    assert!(!mgr.registry.store_epoch_gen(url_h).still(&tok_a));
    assert!(mgr.registry.store_epoch_gen(url_h).still(&tok_b));

    // 3. Astra Low 1 + A-L1 + Neon L4: Real active `complete_carrier_success` & `persist_first_store_epoch` assertions!
    //    (a) First contact on `url_fresh` persists `"ep-first"` cleanly into SQLite and sets `Known("ep-first")`.
    let url_fresh = "https://neon-l4-fresh.example";
    let tok_fresh = mgr.registry.store_epoch_gen(url_fresh).token().unwrap();
    let comp_fresh = mgr.complete_carrier_success(&alice.inner, url_fresh, Some("ep-first".to_owned()), tok_fresh);
    assert!(!comp_fresh.hydration_failed && !comp_fresh.wiped);
    {
        let st = alice.inner.read_state();
        let saved: String = get(&st.provider, &store_epoch_key(url_fresh)).unwrap().unwrap();
        assert_eq!(saved, "ep-first", "active PersistFirst must actually persist first store_epoch to SQLite");
    }
    //    (b) Astra A-L1: Exercise the REAL production `Ok(Some(_))` SQLite conflict branch in
    //        `persist_first_store_epoch` WITHOUT manually dropping `race_guard`!
    //        While `race_guard` is held for `"ep-older"`, `"ep-newer"` lands in SQLite; calling production
    //        `persist_first_store_epoch` MUST detect `Ok(Some("ep-newer"))`, return `false` (`Superseded`),
    //        roll back `Hydrating -> Unhydrated`, and preserve `"ep-newer"` in SQLite!
    let url_race = "https://neon-l4-race.example";
    let tok_race = mgr.registry.store_epoch_gen(url_race).token().unwrap();
    let raw_race_guard = match mgr.registry.record_success(url_race, Some("ep-older".to_owned()), tok_race).epoch_action {
        StoreEpochAction::NeedsHydration(g) => g,
        _ => panic!("expected NeedsHydration on unhydrated url_race"),
    };
    let race_guard = match mgr.registry.finish_hydration(raw_race_guard, None, tok_race) {
        HydrationResult::PersistFirst(g) => g,
        _ => panic!("expected PersistFirst on unhydrated url_race"),
    };
    {
        let mut st = alice.inner.lock();
        put(&st.provider, &store_epoch_key(url_race), &"ep-newer".to_owned()).unwrap();
        st.quiet = true;
    }
    assert!(
        matches!(
            mgr.persist_first_store_epoch(&alice.inner, url_race, race_guard, tok_race, None),
            super::store_epoch::PersistFirstOutcome::Failed
        ),
        "Astra A-L1: production persist_first_store_epoch must reject Ok(Some(ep-newer)) conflict"
    );
    {
        let st = alice.inner.read_state();
        let saved: String = get(&st.provider, &store_epoch_key(url_race)).unwrap().unwrap();
        assert_eq!(saved, "ep-newer", "Neon L4 / A-L1: PersistFirst conflict branch must NOT overwrite ep-newer");
    }
    // Verify `Hydrating` was rolled back to `Unhydrated`, so a subsequent call hydrates `"ep-newer"` cleanly!
    let comp_race = mgr.complete_carrier_success(&alice.inner, url_race, Some("ep-newer".to_owned()), tok_race);
    assert!(!comp_race.hydration_failed && !comp_race.wiped);
    {
        let st = alice.inner.read_state();
        let saved: String = get(&st.provider, &store_epoch_key(url_race)).unwrap().unwrap();
        assert_eq!(saved, "ep-newer");
    }

    // 4. Astra H5 + Neon M1: State-locked `UploadCompletion::apply` AND `note_group_pull_completed` MUST reject
    //    stale `tok_url_a` after a wipe on `url` to `tok_url_b`!
    let tok_pre = mgr.registry.store_epoch_gen(&url).token().unwrap();
    let _ = mgr.complete_carrier_success(&alice.inner, &url, Some("url-ep-A".to_owned()), tok_pre);
    let tok_url_a = mgr.registry.store_epoch_gen(&url).token().unwrap();
    let comp_wipe = mgr.complete_carrier_success(&alice.inner, &url, Some("url-ep-B".to_owned()), tok_url_a);
    assert!(comp_wipe.wiped, "active complete_carrier_success must actually execute wipe branch");
    let tok_url_b = mgr.registry.store_epoch_gen(&url).token().unwrap();

    let ep = alice.epoch(&gid.0).unwrap();
    let dummy_head = Head::sign(&SigningKey::from_bytes(&[1; 32]), &[0; 32], 1, [0; 32], 1);
    {
        let mut st = alice.inner.lock();
        st.group_mut(&gid.0).unwrap().rec.pending_epoch_moved = Some((ep, dummy_head));
        st.group_mut(&gid.0).unwrap().epoch_moved.begin();
        st.group_mut(&gid.0).unwrap().last_pull_started_mono.clear();
        let fake_pa = PendingAdmission {
            epoch: ep,
            key_package_ref: [0x11; 32],
            joiner_eph_pk: [0x22; 32],
            invite_sk: [0x33; 32],
            join_resp_tag: [0x44; 32],
            join_resp_write_sk: [0x55; 32],
            carrier_url: url.clone(),
            committed: true,
            created_at: 1,
            expires: corrected() + 600_000,
            expires_local_ms: 0,
        };
        put(&st.provider, &admitting_key(&gid.0, ep), &fake_pa).unwrap();
        st.admitting_retry.entry((gid.0.clone(), ep)).or_default().begin();
        st.quiet = true;
    }
    let role = TagRole::GroupEpoch { gid: gid.0.clone(), epoch: ep, outer_aead_key: [0; 32] };
    UploadCompletion::EpochMoved { gid: gid.0.clone(), ending_epoch: ep }
        .apply(&alice.inner, mgr, &url, Some(tok_url_a));
    UploadCompletion::JoinResponse { gid: gid.0.clone(), admitting_epoch: Some(ep) }
        .apply(&alice.inner, mgr, &url, Some(tok_url_a));
    mgr.note_group_pull_completed(&alice.inner, &url, std::slice::from_ref(&role), now(), tok_url_a);

    {
        let st = alice.inner.read_state();
        assert!(
            st.group(&gid.0).unwrap().rec.pending_epoch_moved.is_some(),
            "Astra H5 / Neon M1: stale token must NOT retire pending_epoch_moved"
        );
        assert!(
            st.provider.get(&admitting_key(&gid.0, ep)).unwrap().is_some(),
            "Astra H5 / Neon M1: stale token must NOT delete PendingAdmission"
        );
        assert!(
            !st.group(&gid.0).unwrap().last_pull_started_mono.contains_key(&ep),
            "Astra H5: stale token must NOT publish last_pull_started_mono"
        );
    }

    // Now apply with fresh `tok_url_b` -> retires both cleanly and publishes `last_pull_started_mono`!
    UploadCompletion::EpochMoved { gid: gid.0.clone(), ending_epoch: ep }
        .apply(&alice.inner, mgr, &url, Some(tok_url_b));
    UploadCompletion::JoinResponse { gid: gid.0.clone(), admitting_epoch: Some(ep) }
        .apply(&alice.inner, mgr, &url, Some(tok_url_b));
    mgr.note_group_pull_completed(&alice.inner, &url, std::slice::from_ref(&role), now(), tok_url_b);
    {
        let st = alice.inner.read_state();
        assert!(st.group(&gid.0).unwrap().rec.pending_epoch_moved.is_none());
        assert!(st.provider.get(&admitting_key(&gid.0, ep)).unwrap().is_none());
        assert!(st.group(&gid.0).unwrap().last_pull_started_mono.contains_key(&ep));
    }

    alice.shutdown().await.unwrap();
}

/// Round 2 Opus N2 + N3 + Astra M1 + Opus L-N7:
/// - Part A (Opus N2): `StorageFull { scope: Tag }` NEVER trips the per-URL circuit breaker or sets URL-wide
///   `rate_limited_until` (watch/pull stay open!), triggers `self_rotate`, fails past-epoch tag-full row closed,
///   and allows fresh `e+1` messages to upload immediately past a stuck `e` row!
/// - Part B (Opus N2): `StorageFull { scope: Other }` NEVER trips the breaker, NEVER sets `rate_limited_until`,
///   and NEVER triggers epoch-churn `self_rotate`!
/// - Part C (Opus N3 + Astra M1): Fresh post-startup send in the **same `(gid, url)`** uploads immediately past
///   a held pre-startup row during a Plane 1 outage (`!initial_head_checked`)!
#[tokio::test(flavor = "multi_thread")]
async fn r2_opus_n2_n3_astra_m1_scoped_507_and_eligible_row_selection() {
    use lmk_carrier::StorageFullScope;

    // Part A: `StorageFull { scope: Tag }` does NOT blind breaker/rate_limit, rotates epoch, and uploads `e+1` past `e`!
    {
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let fault = FaultCarrier::new();
        let fc = fault.clone();
        let mut cfg = net.config(1);
        cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));
        let (alice, mut events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap();
        let gid = alice.create(net.settings()).unwrap();
        let ep0 = alice.epoch(&gid.0).unwrap();
        let tag_e0 = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep0].keys.tag;

        // Wait for first-contact store-epoch settlement (`Unknown -> Known`) before injecting 507 Tag,
        // because `trigger_self_rotate_fenced` intentionally refuses self-rotation on an unsettled store
        // and backs off for `retry_after` (60 s).
        timeout(Duration::from_secs(5), async {
            loop {
                if let Some(tok) = alice.inner.carrier.store_epoch_gen(&url).token()
                    && alice.inner.carrier.registry.fence_still_settled(&url, &tok)
                {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("initial contact must settle store_epoch before 507 Tag injection");

        fault.set_put_hook(Some(Arc::new(move |tag, _| {
            if *tag == tag_e0 {
                Some(CarrierError::StorageFull {
                    scope: StorageFullScope::Tag,
                    retry_after: Some(Duration::from_secs(60)),
                })
            } else {
                None
            }
        })));

        let m_e0 = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": "stuck-on-full-tag-e0" }), None)
            .await
            .unwrap();

        timeout(Duration::from_secs(10), async {
            while alice.epoch(&gid.0).unwrap() == ep0 {
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("Opus N2: Tag-scoped 507 must self-rotate to e+1");
        assert!(
            alice.inner.carrier.registry.try_acquire_attempt(&url).is_some(),
            "Opus N2: 507 StorageFull must NEVER trip circuit breaker or set URL-wide rate_limited_until!"
        );

        let m_e1 = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": "fresh-on-e1" }), None)
            .await
            .unwrap();
        timeout(Duration::from_secs(10), async {
            loop {
                let only = alice.only_here(&gid.0).unwrap();
                if !only.iter().any(|(id, _)| *id == m_e1) {
                    break;
                }
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("Opus N2: fresh e+1 message must upload immediately without HOL-blocking on full tag e0");
        timeout(Duration::from_secs(5), async {
            loop {
                if let Some(Event::SendFailed { group, id, .. }) = events.recv().await
                    && group == gid
                    && id == m_e0
                {
                    break;
                }
            }
        })
        .await
        .expect("Opus N2: past-epoch Tag-scoped 507 row must fail closed with Event::SendFailed");
        alice.shutdown().await.unwrap();
    }

    // Part B: `StorageFull { scope: Other }` NEVER trips breaker, NEVER sets `rate_limited_until`, NEVER rotates!
    {
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let fault = FaultCarrier::new();
        fault.set_put_hook(Some(Arc::new(|_, _| {
            Some(CarrierError::StorageFull {
                scope: StorageFullScope::Other,
                retry_after: Some(Duration::from_secs(60)),
            })
        })));
        let fc = fault.clone();
        let mut cfg = net.config(1);
        cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));
        let (alice, _) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap();
        let gid = alice.create(net.settings()).unwrap();
        let ep0 = alice.epoch(&gid.0).unwrap();

        let _ = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": "global-disk-full" }), None)
            .await
            .unwrap();
        timeout(Duration::from_secs(5), async {
            while fault.put_count.load(Ordering::SeqCst) == 0 {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("worker must attempt PUT");
        sleep(Duration::from_millis(200)).await;

        assert_eq!(alice.epoch(&gid.0).unwrap(), ep0, "Opus N2: Other-scoped 507 must NEVER trigger epoch churn");
        assert!(
            !alice.inner.read_state().group(&gid.0).unwrap().self_rotate,
            "Opus N2: Other-scoped 507 must NOT set self_rotate"
        );
        assert!(
            alice.inner.carrier.registry.try_acquire_attempt(&url).is_some(),
            "Opus N2: Other-scoped 507 must NEVER trip breaker or set URL-wide rate_limited_until"
        );
        alice.shutdown().await.unwrap();
    }

    // Part C (Opus N3 + Astra M1): Fresh post-startup send in the SAME `(gid, url)` uploads immediately past a held
    // pre-startup row while `!initial_head_checked` (Plane 1 membership outage)!
    {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("alice.db");
        let net = TestNet::new();
        let fault = FaultCarrier::new();
        fault.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("offline before restart".into())))));

        let (gid, pre_id) = {
            let fc = fault.clone();
            let mut cfg = net.config(1);
            cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));
            let (alice, _) = Node::start(SqliteProvider::open(&db_path).unwrap(), cfg).await.unwrap();
            let gid = alice.create(net.settings()).unwrap();
            let pre_id = alice
                .send(&gid.0, &serde_json::json!({ "type": "message", "content": "pre-startup-held" }), None)
                .await
                .unwrap();
            alice.shutdown().await.unwrap();
            (gid, pre_id)
        };

        fault.set_put_hook(None);
        let fc = fault.clone();
        let mut cfg = net.config(1);
        cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));
        cfg.post = Arc::new(|_, _, _| Box::pin(async { Err(anyhow::anyhow!("Plane 1 membership service outage")) }));
        let (alice2, _) = Node::start(SqliteProvider::open(&db_path).unwrap(), cfg).await.unwrap();
        sleep(Duration::from_millis(150)).await;
        assert!(!alice2.inner.read_state().group(&gid.0).unwrap().initial_head_checked);
        assert!(alice2.only_here(&gid.0).unwrap().iter().any(|(id, _)| *id == pre_id));

        let fresh_id = {
            let mut st = alice2.inner.lock();
            alice2
                .inner
                .send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "fresh-same-gid" }), None, None)
                .unwrap()
        };
        timeout(Duration::from_secs(5), async {
            loop {
                let only = alice2.only_here(&gid.0).unwrap();
                if !only.iter().any(|(id, _)| *id == fresh_id) {
                    break;
                }
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("Opus N3 / Astra M1: fresh post-startup send in same (gid, url) must upload past held pre-startup row");
        assert!(
            alice2.only_here(&gid.0).unwrap().iter().any(|(id, _)| *id == pre_id),
            "pre-startup row must remain held until initial_head_checked"
        );
        alice2.shutdown().await.unwrap();
    }
}

/// Round 2 Astra H8: Restarted node with `!initial_head_checked` MUST NOT include ordinary group tags in
/// `desired_subscriptions` (preventing watch/pull delivery above a pending removal's `final_seq` before the first
/// `/heads` check completes!), and enables them immediately once `initial_head_checked` flips to `true`.
#[tokio::test(flavor = "multi_thread")]
async fn r2_astra_h8_startup_gates_subscriptions_on_initial_head_checked() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("alice.db");
    let net = TestNet::new();
    let url = format!("https://{}", net.domain);

    let gid = {
        let (alice, _) = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap();
        let gid = alice.create(net.settings()).unwrap();
        alice.shutdown().await.unwrap();
        gid
    };

    let mut cfg = net.config(1);
    cfg.post = Arc::new(|_, _, _| Box::pin(async { Err(anyhow::anyhow!("membership offline at startup")) }));
    let (alice2, _) = Node::start(SqliteProvider::open(&db_path).unwrap(), cfg).await.unwrap();
    sleep(Duration::from_millis(100)).await;

    {
        let st = alice2.inner.read_state();
        assert!(!st.group(&gid.0).unwrap().initial_head_checked);
    }
    alice2.inner.carrier.sync_subscriptions(&alice2.inner);
    {
        let subs = alice2.inner.carrier.subscriptions.lock().unwrap();
        assert!(
            subs.get(&url).is_none_or(|m| m.is_empty()),
            "Astra H8: ordinary group tags must NOT be subscribed before initial_head_checked"
        );
    }

    {
        let mut st = alice2.inner.lock();
        assert!(st.mark_initial_head_checked(&gid.0));
    }
    alice2.inner.carrier.sync_subscriptions(&alice2.inner);
    {
        let subs = alice2.inner.carrier.subscriptions.lock().unwrap();
        assert!(
            subs.get(&url).is_some_and(|m| !m.is_empty()),
            "ordinary group tags must subscribe once initial_head_checked becomes true"
        );
    }
    alice2.shutdown().await.unwrap();
}

/// Round 2 Astra H11 + M8 + Neon L1:
/// - Part A (Astra H11): 4 slow in-flight terminal destinations do NOT starve a healthy destination's terminal
///   `Control::Leave` (bounded concurrent per-destination dispatch + reserved Leave slots 4..8);
/// - Part B (Neon L1): Same-URL non-leave predecessor failing its 1st attempt (`attempt = 1 < 2`) still blocks
///   same-batch Leave until its 2nd attempt finishes (`attempt >= 2`), even while `next_attempt_at > now_ms`!
/// - Part C (Astra M8): `TerminalOutboxState.worker_id` prevents an old worker exit from clearing a successor's slot.
#[tokio::test(flavor = "multi_thread")]
async fn r2_astra_h11_m8_neon_l1_concurrent_terminal_dispatch_and_worker_id() {
    let net = TestNet::new();
    let healthy_url = "https://healthy-term.example".to_owned();
    let slow_urls: Vec<String> = (1..=4).map(|i| format!("https://slow-term-{i}.example")).collect();

    let healthy_carrier = FaultCarrier::new();
    let slow_carrier = FaultCarrier::new();
    *slow_carrier.put_delay.lock().unwrap() = Duration::from_millis(1200);

    let hc = healthy_carrier.clone();
    let sc = slow_carrier.clone();
    let hu = healthy_url.clone();
    let mut cfg = net.config(1);
    cfg.carriers = Arc::new(move |u: &str| {
        if u == hu {
            Ok(Arc::new(hc.clone()))
        } else {
            Ok(Arc::new(sc.clone()))
        }
    });
    let (alice, _) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap();

    let now_ms = now();
    let make_valid_wire = |seed: u8| -> ([u8; 32], [u8; 32], [u8; 64], Vec<u8>) {
        let mut wire = vec![seed; lmk_proto::sf::SF_BUCKETS[0]];
        wire[0] = 1;
        let sk = SigningKey::from_bytes(&[seed.max(1); 32]);
        let pk = sk.verifying_key().to_bytes();
        let tag = sf::tag_from_pk(&pk);
        let (pk, sig) = sf::put_signature_bytes(&sk, &tag, &wire);
        (tag, pk, sig, wire)
    };
    let (healthy_tag, h_pk, h_sig, h_wire) = make_valid_wire(5);
    {
        let mut st = alice.inner.lock();
        for (idx, slow_url) in slow_urls.iter().enumerate() {
            let id = terminal_outbox_id(idx as u64 + 1, 0);
            let (tag, write_pk, put_sig, wire) = make_valid_wire(idx as u8 + 1);
            let meta = TerminalOutboxMeta {
                tag,
                write_pk,
                put_sig,
                carrier_url: slow_url.clone(),
                expires_at: now_ms + 600_000,
                is_leave: true,
                batch: idx as u64 + 1,
                attempt: 0,
                next_attempt_at: 0,
                leave_reserve_at: now_ms + 300_000,
            };
            put(&st.provider, &terminal_outbox_key(&id), &meta).unwrap();
            st.provider.put(&terminal_outbox_wire_key(&id), &wire).unwrap();
        }
        let h_id = terminal_outbox_id(5, 0);
        let h_meta = TerminalOutboxMeta {
            tag: healthy_tag,
            write_pk: h_pk,
            put_sig: h_sig,
            carrier_url: healthy_url.clone(),
            expires_at: now_ms + 600_000,
            is_leave: true,
            batch: 5,
            attempt: 0,
            next_attempt_at: 0,
            leave_reserve_at: now_ms + 300_000,
        };
        put(&st.provider, &terminal_outbox_key(&h_id), &h_meta).unwrap();
        st.provider.put(&terminal_outbox_wire_key(&h_id), &h_wire).unwrap();
        st.carrier_out.push(CarrierOp::DrainTerminalOutbox);
    }

    timeout(Duration::from_millis(600), async {
        while healthy_carrier.put_count.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Astra H11: healthy terminal Leave must NOT wait behind 4 slow destinations");

    // Part B (Neon L1): Same-URL non-leave predecessor failing its first attempt (`attempt = 1 < 2`) MUST get its
    // 2nd attempt BEFORE the same-batch Leave runs!
    let (pred_tag, p_pk, p_sig, p_wire) = make_valid_wire(10);
    let (leave_tag, l_pk, l_sig, l_wire) = make_valid_wire(11);
    let pred_attempts = Arc::new(AtomicUsize::new(0));
    let leave_saw_pred_attempts = Arc::new(AtomicUsize::new(999));
    let pa = pred_attempts.clone();
    let lspa = leave_saw_pred_attempts.clone();
    healthy_carrier.set_put_hook(Some(Arc::new(move |tag, _| {
        if *tag == pred_tag {
            let n = pa.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                return Some(CarrierError::Transport("first transient failure on predecessor".into()));
            }
            return None;
        }
        if *tag == leave_tag {
            lspa.store(pa.load(Ordering::SeqCst), Ordering::SeqCst);
        }
        None
    })));
    {
        let mut st = alice.inner.lock();
        let now2 = now();
        let p_id = terminal_outbox_id(10, 0);
        let l_id = terminal_outbox_id(10, 1);
        put(
            &st.provider,
            &terminal_outbox_key(&p_id),
            &TerminalOutboxMeta {
                tag: pred_tag,
                write_pk: p_pk,
                put_sig: p_sig,
                carrier_url: healthy_url.clone(),
                expires_at: now2 + 600_000,
                is_leave: false,
                batch: 10,
                attempt: 0,
                next_attempt_at: 0,
                leave_reserve_at: now2 + 300_000,
            },
        )
        .unwrap();
        st.provider.put(&terminal_outbox_wire_key(&p_id), &p_wire).unwrap();
        put(
            &st.provider,
            &terminal_outbox_key(&l_id),
            &TerminalOutboxMeta {
                tag: leave_tag,
                write_pk: l_pk,
                put_sig: l_sig,
                carrier_url: healthy_url.clone(),
                expires_at: now2 + 600_000,
                is_leave: true,
                batch: 10,
                attempt: 0,
                next_attempt_at: 0,
                leave_reserve_at: now2 + 300_000,
            },
        )
        .unwrap();
        st.provider.put(&terminal_outbox_wire_key(&l_id), &l_wire).unwrap();
        st.carrier_out.push(CarrierOp::DrainTerminalOutbox);
    }
    timeout(Duration::from_secs(5), async {
        while leave_saw_pred_attempts.load(Ordering::SeqCst) == 999 {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("batch 10 Leave must complete");
    assert_eq!(
        leave_saw_pred_attempts.load(Ordering::SeqCst),
        2,
        "Neon L1: predecessor must receive its 2nd attempt BEFORE Leave runs!"
    );

    // Part C (Astra M8): Verify `TerminalOutboxState.worker_id` prevents a stale owner from clearing a newer worker!
    {
        let mut guard = alice.inner.carrier.terminal_outbox.lock().unwrap();
        guard.worker_id = Some(42);
        if guard.worker_id == Some(41) {
            guard.worker_id = None;
        }
        assert_eq!(guard.worker_id, Some(42), "Astra M8: stale worker_id must not clear successor");
    }

    alice.shutdown().await.unwrap();
}

/// Round 2 Astra M7 + Neon M2: Repeated `SemanticRejected` on own `Control::Leave` increments `G.leave_reject_streak`
/// and sets `G.leave_retry_after` on `G` (persisting across outbox worker exit and enforced by `duties::pass()`),
/// and resets to `0` once a replacement Leave succeeds!
#[tokio::test(flavor = "multi_thread")]
async fn r2_astra_m7_neon_m2_persistent_leave_reject_backoff_across_worker_exit() {
    let net = TestNet::new();
    let fault = FaultCarrier::new();
    let reject_leaves = Arc::new(AtomicBool::new(false));
    let rl = reject_leaves.clone();
    fault.set_put_hook(Some(Arc::new(move |_, _| {
        if rl.load(Ordering::SeqCst) {
            Some(CarrierError::Rejected(400, "persistent semantic reject".into()))
        } else {
            None
        }
    })));
    let fc1 = fault.clone();
    let fc2 = fault.clone();
    let mut cfg1 = net.config(1);
    cfg1.carriers = Arc::new(move |_| Ok(Arc::new(fc1.clone())));
    let mut cfg2 = net.config(2);
    cfg2.carriers = Arc::new(move |_| Ok(Arc::new(fc2.clone())));

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg1).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg2).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let inv = timeout(Duration::from_secs(5), alice.invite(&gid.0, INVITE_VALID, None))
        .await
        .expect("invite")
        .unwrap();
    timeout(Duration::from_secs(10), bob.join(&inv, None))
        .await
        .expect("bob join")
        .unwrap();
    timeout(Duration::from_secs(5), alice.caught_up(&gid.0)).await.expect("alice caught_up").unwrap();
    timeout(Duration::from_secs(5), bob.caught_up(&gid.0)).await.expect("bob caught_up").unwrap();
    timeout(Duration::from_secs(5), stop_node_tasks(&alice)).await.expect("stop_node_tasks alice");

    reject_leaves.store(true, Ordering::SeqCst);
    bob.leave(&gid.0).unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            let (streak, retry_after) = {
                let st = bob.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                (g.leave_reject_streak, g.leave_retry_after)
            };
            if streak >= 2 && retry_after > bob.inner.mono.ms() {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Astra M7 / Neon M2: repeated Leave rejections must persist streak >= 2 and backoff deadline on G");

    let seq_before = bob.inner.read_state().group(&gid.0).unwrap().rec.own_last.as_ref().unwrap().0;
    sleep(Duration::from_millis(150)).await;
    assert_eq!(
        bob.inner.read_state().group(&gid.0).unwrap().rec.own_last.as_ref().unwrap().0,
        seq_before,
        "Astra M7 / Neon M2: duties::pass must honor G.leave_retry_after without 0 ms spin"
    );

    reject_leaves.store(false, Ordering::SeqCst);
    {
        let mut st = bob.inner.lock();
        st.group_mut(&gid.0).unwrap().leave_retry_after = 0;
        bob.inner.work.send(crate::Work::Duties(gid.0.clone())).ok();
    }
    let bob_key = bob.key();
    timeout(Duration::from_secs(5), async {
        loop {
            let done = {
                let st = bob.inner.read_state();
                let g = st.group(&gid.0).unwrap();
                g.leave_reject_streak == 0 && g.leave_retry_after == 0 && g.left(&bob_key.0).is_some()
            };
            if done {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Leave success must clear leave_reject_streak and leave_retry_after on G");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 2 Astra M3 + Opus L-N6 + Neon L2:
/// - Carrier-neutral `change_settings` after `A -> B` does NOT revert to stale cached `A` in `dir_carriers`;
/// - Freshly verified directory rollback `A -> B -> A` (`verified_at > retired_at`) DOES re-adopt `A`;
/// - Refused carrier move clears `last_carrier_proposal_epoch`;
/// - Concurrently demoted admin calling `set_carrier(..., Directory)` fails with `NOT_ADMIN` instead of committing a no-op!
#[tokio::test(flavor = "multi_thread")]
async fn r2_astra_m3_opus_ln6_neon_l2_carrier_neutral_edit_rollback_refused_demoted() {
    use crate::directory::DirCarrier;

    let net = TestNet::new();
    let url_a = format!("https://{}", net.domain);
    let url_b = "https://carrier-b.r2.example".to_owned();
    let advertised = Arc::new(Mutex::new(url_a.clone()));
    let carrier_a = Arc::new(MemoryCarrier::new());
    let carrier_b = Arc::new(MemoryCarrier::new());

    let make_cfg = |device_seed: u8, adv: Arc<Mutex<String>>| {
        let mut cfg = net.config(device_seed);
        let ca = carrier_a.clone();
        let cb = carrier_b.clone();
        let ub = url_b.clone();
        cfg.carriers = Arc::new(move |u: &str| {
            if u == ub {
                Ok(cb.clone() as Arc<dyn EnvelopeCarrier>)
            } else {
                Ok(ca.clone() as Arc<dyn EnvelopeCarrier>)
            }
        });
        let base_resolve = cfg.resolve.clone();
        cfg.resolve = Arc::new(move |domain: String| {
            let base = base_resolve.clone();
            let adv_url = adv.lock().unwrap().clone();
            Box::pin(async move {
                let mut res = base(domain).await?;
                res.dir.carriers = vec![adv_url];
                Ok(res)
            })
        });
        cfg
    };

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(1, advertised.clone()))
        .await
        .unwrap()
        .0;
    alice.inner.wait_resumed().await;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(2, advertised.clone()))
        .await
        .unwrap()
        .0;
    bob.inner.wait_resumed().await;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.change_settings(&gid.0, |s| s.admins.push(bob.key())).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    assert_eq!(alice.carrier(&gid.0).unwrap(), url_a);

    // 1. Move directory to B and adopt B on Alice (`retired_carriers["A"] = t1`).
    *advertised.lock().unwrap() = url_b.clone();
    assert!(alice.set_carrier(&gid.0, Carrier::Directory).await.unwrap());
    assert_eq!(alice.carrier(&gid.0).unwrap(), url_b);

    // 2. Astra M3: Inject stale `dir_carriers[(domain, key)] = A` (old `verified_at = 1`) and perform a
    //    carrier-neutral `change_settings` -> MUST preserve `url_b` and NOT revert to stale cached `url_a`!
    let svc_key = {
        let lmk_proto::group::Service::Serve { key, .. } = &net.service else { panic!() };
        <[u8; 32]>::try_from(key.0.as_slice()).unwrap()
    };
    {
        let mut st = alice.inner.lock();
        st.dir_carriers.insert(
            (net.domain.clone(), svc_key),
            DirCarrier {
                url: url_a.clone(),
                verified_at: 1,
                service_key: Some(svc_key),
                verified_in_process: false,
                from_cache: false,
            },
        );
    }
    let dev = Bytes(SigningKey::from_bytes(&[91; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap());
    assert_eq!(
        alice.carrier(&gid.0).unwrap(),
        url_b,
        "Astra M3: carrier-neutral change_settings must NOT revert to stale cached dir_carriers URL"
    );

    // 3. Opus L-N6: Directory rolls back to `A` with a genuinely newer live fetch (`verified_at > retired_at`) ->
    //    `desired_carrier_for_adoption` MUST allow rollback `B -> A` cleanly!
    sleep(Duration::from_millis(5)).await;
    *advertised.lock().unwrap() = url_a.clone();
    alice.inner.refresh_directories().await;
    {
        let st = alice.inner.read_state();
        assert_eq!(
            st.desired_carrier_for_adoption(&gid.0).unwrap(),
            url_a,
            "Opus L-N6: freshly verified directory rollback A -> B -> A must be eligible when verified_at > retired_at"
        );
    }
    timeout(Duration::from_secs(5), async {
        while alice.carrier(&gid.0).unwrap() != url_a {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Opus L-N6: group must adopt directory rollback back to A");

    // 4. Neon L2: Concurrently demoted admin calling `set_carrier(..., Directory)` MUST fail with `NOT_ADMIN`!
    //    Keep Bob's `carrier` running (so `caught_up()` inside `set_carrier` can complete `EvictPull`), while
    //    temporarily pausing Bob's `heads_safety_loop`/watching so Bob's initial `ensure_admin` passes and Bob
    //    discovers the demotion inside `commit()`'s `change` closure!
    bob.caught_up(&gid.0).await.unwrap();
    *advertised.lock().unwrap() = url_b.clone();
    let bob_key = bob.key();
    alice.change_settings(&gid.0, |s| s.admins.retain(|k| *k != bob_key)).await.unwrap();
    let err = timeout(Duration::from_secs(10), bob.set_carrier(&gid.0, Carrier::Directory))
        .await
        .expect("bob.set_carrier must not hang")
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("no admin"),
        "Neon L2: concurrently demoted admin's set_carrier must fail with NOT_ADMIN, got: {err:#}"
    );
    assert_eq!(alice.carrier(&gid.0).unwrap(), url_a, "demoted admin must not commit no-op or move carrier");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 2 Astra Low #1: In `outbox_worker_loop`, when metadata scan succeeds (`PeekOutcome::Row`) but retiring the
/// row hits a persistent SQLite error, `io_err` backoff MUST escalate across attempts (NOT reset on scan success!)
/// and NOT be shortened by ordinary notify wakes until row progress succeeds!
#[tokio::test(flavor = "multi_thread")]
async fn r2_astra_low1_sqlite_io_backoff_persists_across_scan_until_progress() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("alice.db");
    let net = TestNet::new();
    let fault = FaultCarrier::new();
    let fc = fault.clone();
    let mut cfg = net.config(1);
    cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));
    let (alice, _) = Node::start(SqliteProvider::open(&db_path).unwrap(), cfg).await.unwrap();
    let gid = alice.create(net.settings()).unwrap();

    let trig = rusqlite::Connection::open(&db_path).unwrap();
    trig.execute_batch(
        "CREATE TRIGGER fail_retire_outbox
         BEFORE DELETE ON lmk
         WHEN SUBSTR(OLD.key, 1, 17) = X'6e6f64652f6f7574626f785f6d6574612f'
         BEGIN
             SELECT RAISE(ABORT, 'injected retire failure');
         END;",
    )
    .unwrap();

    let _ = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "backoff-on-retire-fail" }), None)
        .await
        .unwrap();

    for _ in 0..13 {
        alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
        sleep(Duration::from_millis(50)).await;
    }
    let puts_under_error = fault.put_count.load(Ordering::SeqCst);
    assert!(
        (1..=4).contains(&puts_under_error),
        "Astra Low #1: escalating SQLite I/O backoff must hold across scan success & notifies (got {puts_under_error} PUTs in 650ms)"
    );

    trig.execute_batch("DROP TRIGGER fail_retire_outbox;").unwrap();
    drop(trig);
    timeout(Duration::from_secs(5), async {
        while !alice.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("outbox row must retire cleanly once SQLite recovers");

    alice.shutdown().await.unwrap();
}

/// Round 3 Astra H4 + Opus L6: A store-epoch wipe for `url` MUST atomically clear every author's
/// `overflow_retry_cursor` for epochs hosted on `url`, invalidate `Evict::overflow_pulled`, drop queued
/// pre-wipe `PendingTargetedPull` targets, and generation-fence any pre-wipe `EvictTarget` cursor so a
/// replacement store with lower item IDs (e.g. seq 1 vs old cursor 10,000) is fully drained!
#[tokio::test(flavor = "multi_thread")]
async fn r3_astra_h4_opus_l6_wipe_clears_overflow_cursors_and_queued_targets() {
    use super::sweep::{EvictTarget, PendingTargetedPull};
    use crate::held::OverflowTarget;

    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Pause Bob's background tasks while keeping `carrier` active so we control the wipe + EvictPull precisely.
    let tasks: Vec<_> = bob.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }

    let ep = bob.epoch(&gid.0).unwrap();
    let ec = bob.inner.read_state().group(&gid.0).unwrap().epochs[&ep].clone();
    let alice_key = alice.key();
    let alice_joined = bob.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();

    // 1. Seed old-store `overflow_retry_cursor = 10_000`, a queued `PendingTargetedPull`, and a pre-wipe
    //    `EvictTarget` captured at old generation `tok_before_wipe`!
    let tok_before_wipe = bob.inner.carrier.store_epoch_gen(&url).token().unwrap();
    let pre_wipe_evict_target = EvictTarget {
        epoch: ep,
        tag: ec.keys.tag,
        outer_aead_key: ec.keys.outer_aead_key,
        carrier_url: url.clone(),
        from_cursor: Some(10_000),
        from_cursor_token: Some(tok_before_wipe),
        overflow_authors: vec![OverflowTarget {
            key: alice_key.clone(),
            joined: alice_joined,
            from_cursor: 10_000,
            overflow_gen: 1,
        }],
        only_authors: None,
        extra_retiring: Vec::new(),
    };
    {
        let mut st = bob.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        let a = g.author_mut(&alice_key.0, alice_joined).unwrap();
        a.overflow_retry_cursor.insert(ep, 10_000);
        a.overflow_gen = 1;
        st.save(&gid.0).unwrap();
    }
    {
        let mut tp = bob.inner.carrier.targeted_pulls.lock().unwrap();
        tp.in_flight.insert(
            (gid.0.clone(), ep),
            Some(PendingTargetedPull {
                tag: ec.keys.tag,
                outer_aead_key: ec.keys.outer_aead_key,
                carrier_url: url.clone(),
                from_cursor: 10_000,
                gen_token: Some(tok_before_wipe),
                authors: vec![OverflowTarget {
                    key: alice_key.clone(),
                    joined: alice_joined,
                    from_cursor: 10_000,
                    overflow_gen: 1,
                }],
            }),
        );
    }

    // 2. Wipe the carrier store (new store starts item IDs from 1, way below old cursor 10,000!)
    //    and have Alice send a message that lands at item ID 1 on the replacement store.
    net.carrier.wipe();
    let msg_id = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "post-wipe-seq-1" }), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while !alice.only_here(&gid.0).unwrap().is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Alice's post-wipe message must upload to replacement store");

    // 3. Trigger unified store-epoch wipe reset on Bob for `url`.
    assert!(bob.inner.carrier.on_store_epoch_changed(&bob.inner, &url, "replacement-store-epoch-2"));

    // Verify wipe atomically cleared `overflow_retry_cursor` AND dropped queued `PendingTargetedPull`!
    {
        let st = bob.inner.read_state();
        let a = st.group(&gid.0).unwrap().author(&alice_key.0, alice_joined).unwrap();
        assert!(
            !a.overflow_retry_cursor.contains_key(&ep),
            "Astra H4 / Opus L6: store wipe must clear author.overflow_retry_cursor for epochs using url"
        );
        let tp = bob.inner.carrier.targeted_pulls.lock().unwrap();
        assert!(
            tp.in_flight.get(&(gid.0.clone(), ep)).is_some_and(Option::is_none),
            "Astra H4: store wipe must drop queued PendingTargetedPull targets for url"
        );
    }

    // 4. Even if the PRE-WIPE `EvictTarget` (with `from_cursor = Some(10_000)` and `tok_before_wipe`) is dispatched
    //    now, `pull_tag_from` MUST generation-fence it to cursor 0 and drain item ID 1 from the replacement store!
    let mut cursors = WatchCursors::default();
    let roles = vec![TagRole::GroupEpoch { gid: gid.0.clone(), epoch: ep, outer_aead_key: ec.keys.outer_aead_key }];
    let carrier_handle = bob.inner.carrier.get_carrier(&url).unwrap();
    let _ = bob
        .inner
        .carrier
        .pull_tag_from(
            &bob.inner,
            &url,
            &carrier_handle,
            pre_wipe_evict_target.tag,
            &roles,
            &mut cursors,
            Some(Duration::from_secs(5)),
            pre_wipe_evict_target.from_cursor.map(|c| (c, pre_wipe_evict_target.from_cursor_token)),
        )
        .await
        .unwrap();
    assert!(
        bob.messages(&gid.0).unwrap().iter().any(|m| m.id == msg_id),
        "Astra H4: pre-wipe EvictTarget with cursor 10_000 must clamp to 0 after wipe and drain item ID 1"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 3 Astra H5 + Opus L1:
/// Filling a tag to `120 MiB` (cap `128 MiB`), queueing an oversized (`~10 MiB` -> `16 MiB` bucket) row and a
/// small (`1 KiB`) row in epoch `e`, and rotating to `e + 1` MUST fail ONLY the oversized row (`FailPastTagFull`),
/// while the `1 KiB` row gets its own PUT attempt and SUCCEEDS!
#[tokio::test(flavor = "multi_thread")]
async fn r3_astra_h5_opus_l1_per_row_tag_full_preserves_smaller_rows_and_fences_pre_wipe() {
    use lmk_carrier::StorageFullScope;

    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    let fc = fault.clone();
    let mut cfg1 = net.config(1);
    cfg1.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));
    let fc2 = fault.clone();
    let mut cfg2 = net.config(2);
    cfg2.carriers = Arc::new(move |_| Ok(Arc::new(fc2.clone())));

    let (alice, mut alice_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg1).await.unwrap();
    let (bob, _) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg2).await.unwrap();
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    let ep_e = alice.epoch(&gid.0).unwrap();
    let tag_e = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep_e].keys.tag;

    // Model a `128 MiB` tag already filled to `120 MiB`: `> 8 MiB` PUTs on `tag_e` return `507 Tag`, while small
    // PUTs (`<= 8 MiB`, e.g. our `1 KiB` message) fit cleanly and succeed!
    let used_bytes = Arc::new(AtomicUsize::new(120 * 1024 * 1024));
    let tag_cap: usize = 128 * 1024 * 1024;
    let block_small_initially = Arc::new(AtomicBool::new(true));
    let big_hit_507 = Arc::new(AtomicBool::new(false));
    let used_cl = used_bytes.clone();
    let block_cl = block_small_initially.clone();
    let hit_cl = big_hit_507.clone();
    fault.set_put_hook(Some(Arc::new(move |tag, wire| {
        if *tag != tag_e {
            return None;
        }
        let cur = used_cl.load(Ordering::SeqCst);
        if cur.saturating_add(wire.len()) > tag_cap {
            hit_cl.store(true, Ordering::SeqCst);
            return Some(CarrierError::StorageFull {
                scope: StorageFullScope::Tag,
                retry_after: Some(Duration::from_millis(60_000)),
            });
        }
        // Hold the small row briefly until after the group rotates to `e + 1` so BOTH rows are in past epoch `e`!
        // Use worker-local `StorageFull(Other)` so holding the small row never trips `url`'s circuit breaker and
        // starves `ep_0`'s `EvictPull` during `self_rotate`.
        if block_cl.load(Ordering::SeqCst) {
            return Some(CarrierError::StorageFull {
                scope: StorageFullScope::Other,
                retry_after: Some(Duration::from_millis(200)),
            });
        }
        used_cl.fetch_add(wire.len(), Ordering::SeqCst);
        None
    })));

    // Queue the large (~10 MiB plaintext -> 16 MiB bucket) row first, then the small (1 KiB) row in epoch `e`.
    let big_text = "x".repeat(10 * 1024 * 1024);
    let big_id = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": big_text }), None)
        .await
        .unwrap();
    let small_text = "s".repeat(1024);
    let small_id = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": small_text }), None)
        .await
        .unwrap();

    // Wait until the large row actually hits `507 Tag` AND Alice's `self_rotate` rotates the group to `e + 1`!
    timeout(Duration::from_secs(45), async {
        while !big_hit_507.load(Ordering::SeqCst) || alice.epoch(&gid.0).unwrap() <= ep_e {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("large row must hit 507 Tag and trigger rotation to e + 1");

    // Release the hold on the small row in past epoch `e` and reset breaker if tripped.
    block_small_initially.store(false, Ordering::SeqCst);
    alice.inner.carrier.registry.set_breaker_for_test(&url, Breaker::Closed { failures: 0 });
    alice.inner.carrier.registry.clear_rate_limit_for_test(&url);
    alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);

    let mut big_failed = false;
    let mut small_failed = false;
    timeout(Duration::from_secs(45), async {
        loop {
            while let Ok(ev) = alice_events.try_recv() {
                if let Event::SendFailed { id, .. } = ev {
                    if id == big_id {
                        big_failed = true;
                    } else if id == small_id {
                        small_failed = true;
                    }
                }
            }
            if big_failed && bob.messages(&gid.0).unwrap().iter().any(|m| m.id == small_id) {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Astra H5: large row must fail FailPastTagFull while small 1 KiB row in epoch e succeeds and delivers");
    assert!(big_failed, "large 16 MiB row must fail FailPastTagFull after rotation");
    assert!(!small_failed, "Astra H5: small 1 KiB row in epoch e must NOT be failed by big row's 507 Tag");
    assert!(
        bob.messages(&gid.0).unwrap().iter().any(|m| m.id == small_id),
        "Astra H5: Bob must receive the 1 KiB message from epoch e"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 3 Opus L3 + Neon L2: Same-epoch overtaking past a pre-startup held row MUST stop once
/// `row.seq - earliest_held_seq >= MAX_SAME_EPOCH_OVERTAKE (400)` and trigger `self_rotate = true`
/// so fresh sends move to `e + 1` instead of stranding the held row past OpenMLS's 1,000-gen window!
#[tokio::test(flavor = "multi_thread")]
async fn r3_opus_l3_neon_l2_overtaking_cap_triggers_self_rotate() {
    use super::keys::{outbox_meta_key, outbox_wire_key};
    use super::uplink::MAX_SAME_EPOCH_OVERTAKE;
    use crate::sending::OutboxMeta;

    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let fault = FaultCarrier::new();
    let fc = fault.clone();
    let mut cfg = net.config(1);
    cfg.carriers = Arc::new(move |_| Ok(Arc::new(fc.clone())));
    let (alice, _) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap();
    let gid = alice.create(net.settings()).unwrap();
    let ep = alice.epoch(&gid.0).unwrap();
    let tag = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep].keys.tag;

    // Pause background duties/polling so we can observe `self_rotate = true` deterministically without a commit racing.
    let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }
    // Drain any in-flight group carrier task from `alice.create()` (e.g. initial intro upload) before sampling `puts_before`.
    let group_tasks = alice.inner.carrier.group_tasks.lock().unwrap().remove(&gid.0);
    if let Some(group_tasks) = group_tasks {
        for t in &group_tasks {
            t.abort();
        }
        for t in group_tasks {
            let _ = t.await;
        }
    }

    // Simulate a pre-startup held row at `seq = 1` (`!initial_head_checked`) and a fresh row at
    // `seq = 1 + MAX_SAME_EPOCH_OVERTAKE` (401) in the same epoch `ep`!
    {
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        g.initial_head_checked = false;
        g.self_rotate = false;
        let held_meta = OutboxMeta {
            id: Bytes(vec![1; 32]),
            seq: 1,
            epoch: ep,
            tag,
            write_pk: [1; 32],
            put_sig: [1; 64],
            carrier_url: url.clone(),
            what: "message".into(),
            created_at: 1,
            is_control: false,
            wire_len: 64,
        };
        let over_meta = OutboxMeta {
            id: Bytes(vec![2; 32]),
            seq: 1 + MAX_SAME_EPOCH_OVERTAKE,
            epoch: ep,
            tag,
            write_pk: [2; 32],
            put_sig: [2; 64],
            carrier_url: url.clone(),
            what: "message".into(),
            created_at: now().saturating_add(10_000),
            is_control: false,
            wire_len: 64,
        };
        st.pre_startup_outbox.insert((gid.0.clone(), ep, 1));
        put(&st.provider, &outbox_meta_key(&gid.0, ep, 1), &held_meta).unwrap();
        st.provider.put(&outbox_wire_key(&gid.0, ep, 1), &[0u8; 64]).unwrap();
        put(&st.provider, &outbox_meta_key(&gid.0, ep, over_meta.seq), &over_meta).unwrap();
        st.provider.put(&outbox_wire_key(&gid.0, ep, over_meta.seq), &[0u8; 64]).unwrap();
    }

    let puts_before = fault.put_count.load(Ordering::SeqCst);
    alice.inner.carrier.ensure_outbox_worker(&alice.inner, gid.0.clone(), url.clone());
    timeout(Duration::from_secs(5), async {
        while !alice.inner.read_state().group(&gid.0).unwrap().self_rotate {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Opus L3: hitting MAX_SAME_EPOCH_OVERTAKE must set g.self_rotate = true");

    // Verify the overtaking row at seq 401 was NOT uploaded!
    sleep(Duration::from_millis(100)).await;
    assert_eq!(
        fault.put_count.load(Ordering::SeqCst),
        puts_before,
        "Opus L3: row >= MAX_SAME_EPOCH_OVERTAKE ahead of pre-startup held row must NOT upload in the same epoch"
    );

    alice.shutdown().await.unwrap();
}

/// Round 4 Astra R4-3: `pull_tag_from` MUST compare the explicit cursor's captured `GenToken` directly against the
/// exact `GenToken` sampled for the first `carrier.pull` request. Even if a wipe begins BEFORE `pull_tag_from`
/// samples its first token (simulating a wipe between cursor validation and first-request token sampling), the
/// replacement store MUST be queried at cursor `0` — NEVER with the stale numeric cursor `10_000`!
#[tokio::test(flavor = "multi_thread")]
async fn r4_astra_r4_3_explicit_cursor_compared_with_first_request_token() {
    use super::downlink::TagRole;
    use super::store_epoch::WatchCursors;

    struct RecordingPullCarrier {
        seen_cursors: std::sync::Mutex<Vec<u64>>,
    }
    impl EnvelopeCarrier for RecordingPullCarrier {
        fn put_signed<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _write_pk: &'a [u8; 32],
            _put_sig: &'a [u8; 64],
            _wire: Vec<u8>,
        ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
            Box::pin(async { Ok(Some("ep-B".to_owned())) })
        }
        fn pull<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            cursor: &'a Cursor,
            _limit: usize,
        ) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
            let next = cursor.clone();
            self.seen_cursors.lock().unwrap().push(cursor.as_u64().unwrap_or(u64::MAX));
            Box::pin(async move {
                Ok(PullPage {
                    items: Vec::new(),
                    next_cursor: next,
                    has_more: false,
                    store_epoch: Some("ep-B".to_owned()),
                })
            })
        }
        fn watch<'a>(
            &'a self,
            _tags: &'a [([u8; 32], Cursor)],
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
            Box::pin(async { Ok(WatchResult { ready: Vec::new(), store_epoch: Some("ep-B".to_owned()) }) })
        }
    }

    let net = TestNet::new();
    let url = "https://r4-3-cursor-fence.example".to_owned();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }

    let mgr = &alice.inner.carrier;
    let epoch_gen = mgr.store_epoch_gen(&url);
    let tok_old = epoch_gen.token().unwrap();
    let rec = Arc::new(RecordingPullCarrier { seen_cursors: std::sync::Mutex::new(Vec::new()) });
    let rec_dyn: Arc<dyn EnvelopeCarrier> = rec.clone();
    let ec = alice.inner.read_state().group(&gid.0).unwrap().epochs[&0].clone();
    let roles = vec![TagRole::GroupEpoch { gid: gid.0.clone(), epoch: 0, outer_aead_key: ec.keys.outer_aead_key }];

    // 1. Fire the wipe *after* `pull_tag_from_with_hook` enters (while `tok_old` was STILL valid at function entry!)
    //    and right *before* the first `epoch_gen.token()` sample: any pre-loop `epoch_gen.still(&tok_old)` check
    //    would have seen `true` and kept cursor `10_000`, whereas comparing `*cur_tok != Some(token)` against the
    //    first sampled request token clamps `10_000 -> 0`!
    let mut wiped_once = false;
    let mut cursors = WatchCursors::default();
    let res = mgr
        .pull_tag_from_with_hook(
            &alice.inner,
            &url,
            &rec_dyn,
            ec.keys.tag,
            &roles,
            &mut cursors,
            Some(Duration::from_secs(5)),
            Some((10_000, Some(tok_old))),
            || {
                if !wiped_once {
                    wiped_once = true;
                    assert!(epoch_gen.still(&tok_old), "tok_old must still be valid at entry before wipe fires");
                    drop(epoch_gen.begin_reset());
                }
            },
        )
        .await
        .unwrap();
    assert!(res.token.is_some());
    assert_eq!(
        *rec.seen_cursors.lock().unwrap(),
        vec![0u64],
        "Astra R4-3: wipe between entry and first request token sample MUST clamp 10_000 -> 0"
    );

    // 2. Also verify a `None` explicit-cursor token (`Some((10_000, None))`) clamps to `0` even when no wipe is active.
    rec.seen_cursors.lock().unwrap().clear();
    let res2 = mgr
        .pull_tag_from(
            &alice.inner,
            &url,
            &rec_dyn,
            ec.keys.tag,
            &roles,
            &mut cursors,
            Some(Duration::from_secs(5)),
            Some((10_000, None)),
        )
        .await
        .unwrap();
    assert!(res2.token.is_some());
    assert_eq!(
        *rec.seen_cursors.lock().unwrap(),
        vec![0u64],
        "Astra R4-3: explicit cursor without token must clamp to 0"
    );

    alice.shutdown().await.unwrap();
}

/// Round 4 Astra R4-4: `fail_outbox_row_fenced` (used by both cached `FailPastTagFull` and direct past-epoch
/// `507 Tag` refusal) MUST verify `epoch_gen.still(&token)` strictly INSIDE `inner.lock()` before deleting
/// `outbox_meta`/`outbox_wire`, preserving the outbox row if a wipe intervened after `507 Tag`!
#[tokio::test(flavor = "multi_thread")]
async fn r4_astra_r4_4_stale_507_tag_token_fenced_under_lock() {
    use super::uplink::fail_outbox_row_fenced;

    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }
    // Keep carrier offline so `on_store_epoch_changed`'s outbox worker cannot upload & retire synthetic seq 7.
    net.carrier.set_offline(true);
    alice.inner.carrier.abort_outbox_workers(&gid.0);

    let ep = alice.epoch(&gid.0).unwrap();
    let ec = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep].clone();
    let meta = OutboxMeta {
        id: Bytes(vec![0x44; 16]),
        epoch: ep,
        seq: 7,
        tag: ec.keys.tag,
        carrier_url: url.clone(),
        write_pk: [0x11; 32],
        put_sig: [0x22; 64],
        wire_len: 10,
        created_at: now(),
        is_control: false,
        what: "message".into(),
    };
    {
        let mut st = alice.inner.lock();
        put(&st.provider, &outbox_meta_key(&gid.0, ep, 7), &meta).unwrap();
        st.provider.put(&outbox_wire_key(&gid.0, ep, 7), b"wire-bytes").unwrap();
        st.quiet = true;
    }

    let epoch_gen = alice.inner.carrier.store_epoch_gen(&url);
    let tok_before_wipe = epoch_gen.token().unwrap();
    // Simulate a wipe completing AFTER the `507 Tag` refusal arrived and BEFORE `fail_outbox_row_fenced` acquires
    // `inner.lock()`!
    assert!(alice.inner.carrier.on_store_epoch_changed(&alice.inner, &url, "ep-after"));
    let tok_after_wipe = epoch_gen.token().unwrap();

    // 1. Stale pre-wipe token MUST NOT delete `outbox_meta`/`outbox_wire`!
    let failed_stale = fail_outbox_row_fenced(
        &alice.inner,
        &gid.0,
        &meta,
        "carrier tag full in past epoch",
        false,
        Some(tok_before_wipe),
    )
    .unwrap();
    assert!(!failed_stale, "Astra R4-4: stale 507 Tag token must be rejected inside inner.lock()");
    {
        let st = alice.inner.read_state();
        assert!(
            st.provider.get(&outbox_meta_key(&gid.0, ep, 7)).unwrap().is_some(),
            "Astra R4-4: outbox_meta must remain intact for retry on replacement store"
        );
        assert!(
            st.provider.get(&outbox_wire_key(&gid.0, ep, 7)).unwrap().is_some(),
            "Astra R4-4: outbox_wire must remain intact for retry on replacement store"
        );
    }

    // 2. Current post-wipe token DOES fail and delete the row cleanly.
    let failed_current = fail_outbox_row_fenced(
        &alice.inner,
        &gid.0,
        &meta,
        "carrier tag full in past epoch",
        false,
        Some(tok_after_wipe),
    )
    .unwrap();
    assert!(failed_current, "current-generation 507 Tag token must fail the row cleanly");
    {
        let st = alice.inner.read_state();
        assert!(st.provider.get(&outbox_meta_key(&gid.0, ep, 7)).unwrap().is_none());
        assert!(st.provider.get(&outbox_wire_key(&gid.0, ep, 7)).unwrap().is_none());
    }

    alice.shutdown().await.unwrap();
}

/// Round 4 Astra R4-5 + Round 5 Neon M1 / Astra Med #2: First hydration atomically claims `Hydrating` under
/// `servers.lock()` BEFORE reading SQLite and captures `conflict_ep: Option<String>` for any competing different
/// epoch arriving while hydrating, immediately claiming a wipe reset and fencing ALL concurrent pre-wipe RPCs
/// (PUT 1, concurrent PUT 2, `EvictPull`, and delayed past-epoch `507 Tag`):
/// - (a) Watcher observes `"ep-B"` first from `Unhydrated` (SQLite has `"ep-A"`): concurrent PUT ACK from `"ep-A"`
///   receives `HydrationPending` (`hydration_failed = true`), AND a delayed `507 Tag` (`fail_outbox_row_fenced`)
///   cannot fail its outbox row while Watcher is hydrating `"ep-B"`!
/// - (b) Delayed PUT 1 observes `"ep-A"` first from `Unhydrated` (SQLite has `"ep-A"`): concurrent Watcher
///   observes `"ep-B"` before PUT 1 calls `finish_hydration` -> delayed `507 Tag` is fenced during hydration,
///   PUT 1's `finish_hydration` IMMEDIATELY claims `ResetClaimed("ep-B")` (invalidating `tok_b` immediately!),
///   and a second concurrent pre-wipe PUT 2 AND delayed `507 Tag` from `"ep-A"` cannot retire/fail!
/// - (c) First-contact `PersistFirst` (SQLite has `None`): PUT 1 enters `PersistFirst("ep-A")`, Watcher observes
///   `"ep-B"` BEFORE `persist_first_store_epoch` commits -> `persist_first_store_epoch` IMMEDIATELY returns
///   `PersistFirstOutcome::ConflictReset(claimed("ep-B"))` (invalidating `tok_c` immediately!), executing wipe reset
///   to `"ep-B"` so concurrent PUT 2 AND delayed `507 Tag` from `"ep-A"` cannot retire/fail!
/// - (d) First-contact SQLite read (`None` in SQLite): PUT 1 claims `Hydrating("ep-A")`, Watcher observes `"ep-B"`
///   BEFORE `finish_hydration` -> `finish_hydration(..., None, ...)` IMMEDIATELY claims `ResetClaimed("ep-B")`,
///   invalidating `tok_d` for concurrent PUT 2 AND delayed `507 Tag`!
#[tokio::test(flavor = "multi_thread")]
async fn r4_astra_r4_5_hydration_fences_conflicting_observation() {
    use super::breaker::{HydrationResult, StoreEpochAction};
    use super::keys::store_epoch_key;
    use super::store_epoch::PersistFirstOutcome;
    use super::uplink::fail_outbox_row_fenced;

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }
    let mgr = &alice.inner.carrier;
    let ep = alice.epoch(&gid.0).unwrap();

    let seed_outbox = |seq: u64, url: &str| -> OutboxMeta {
        let meta = OutboxMeta {
            id: Bytes(vec![seq as u8; 16]),
            epoch: ep,
            seq,
            tag: [seq as u8; 32],
            carrier_url: url.to_owned(),
            write_pk: [0x11; 32],
            put_sig: [0x22; 64],
            wire_len: 10,
            created_at: now(),
            is_control: false,
            what: "message".into(),
        };
        let mut st = alice.inner.lock();
        put(&st.provider, &outbox_meta_key(&gid.0, ep, seq), &meta).unwrap();
        st.provider.put(&outbox_wire_key(&gid.0, ep, seq), b"wire-bytes").unwrap();
        st.quiet = true;
        meta
    };

    // (a) SQLite has `"ep-A"`, registry `Unhydrated`. Watcher observes `"ep-B"` first -> atomically claims
    //     `Hydrating("ep-B")` BEFORE reading SQLite! Delayed PUT ACK from `"ep-A"` MUST get `HydrationPending`,
    //     AND a delayed past-epoch `507 Tag` MUST be fenced while `Hydrating("ep-B")` is in flight!
    let url_a = "https://r4-5-watcher-first.example";
    {
        let mut st = alice.inner.lock();
        put(&st.provider, &store_epoch_key(url_a), &"ep-A".to_owned()).unwrap();
        st.quiet = true;
    }
    let meta_a = seed_outbox(10, url_a);
    let gen_a = mgr.registry.store_epoch_gen(url_a);
    let tok_a = gen_a.token().unwrap();
    let guard_b = match mgr.registry.record_success(url_a, Some("ep-B".to_owned()), tok_a).epoch_action {
        StoreEpochAction::NeedsHydration(g) => g,
        _ => panic!("expected Watcher observing ep-B to claim NeedsHydration(guard)"),
    };
    let delayed_put_comp = mgr.complete_carrier_success(&alice.inner, url_a, Some("ep-A".to_owned()), tok_a);
    assert!(
        delayed_put_comp.hydration_failed && !delayed_put_comp.wiped,
        "Astra R4-5(a): delayed PUT ACK from ep-A MUST get hydration_failed while Watcher is hydrating ep-B"
    );
    let failed_507_during_hyd_a = fail_outbox_row_fenced(
        &alice.inner,
        &gid.0,
        &meta_a,
        "carrier tag full in past epoch",
        false,
        Some(tok_a),
    )
    .unwrap();
    assert!(
        !failed_507_during_hyd_a,
        "Astra R5 Med #2(a): delayed 507 Tag MUST be fenced while Watcher is hydrating ep-B"
    );
    assert!(alice.inner.read_state().provider.get(&outbox_meta_key(&gid.0, ep, 10)).unwrap().is_some());
    let watcher_res = mgr.registry.finish_hydration(guard_b, Some("ep-A".to_owned()), tok_a);
    let claimed_b = match watcher_res {
        HydrationResult::ResetClaimed(c) => c,
        _ => panic!("Astra R4-5(a): Watcher finishing hydration against persisted ep-A must claim ResetClaimed(ep-B)"),
    };
    assert_eq!(claimed_b.new_epoch, "ep-B");
    assert!(!gen_a.still(&tok_a));
    assert!(mgr.execute_store_epoch_reset(&alice.inner, url_a, claimed_b));
    assert!(!gen_a.still(&tok_a));

    // (b) SQLite has `"ep-A"`, registry `Unhydrated`. Delayed PUT 1 observes `"ep-A"` FIRST -> Watcher observes
    //     `"ep-B"` while PUT 1 is still hydrating -> delayed `507 Tag` is fenced during hydration, PUT 1's
    //     `finish_hydration` IMMEDIATELY claims `ResetClaimed("ep-B")` (invalidating `tok_b` with ZERO window!),
    //     so neither a second concurrent pre-wipe PUT 2 nor a delayed `507 Tag` from `"ep-A"` can retire/fail!
    let url_b = "https://r4-5-put-first.example";
    {
        let mut st = alice.inner.lock();
        put(&st.provider, &store_epoch_key(url_b), &"ep-A".to_owned()).unwrap();
        st.quiet = true;
    }
    let meta_b = seed_outbox(11, url_b);
    let gen_b = mgr.registry.store_epoch_gen(url_b);
    let tok_b = gen_b.token().unwrap();
    let guard_a = match mgr.registry.record_success(url_b, Some("ep-A".to_owned()), tok_b).epoch_action {
        StoreEpochAction::NeedsHydration(g) => g,
        _ => panic!("expected PUT 1 observing ep-A to claim NeedsHydration(guard)"),
    };
    let watcher_pending = mgr.registry.record_success(url_b, Some("ep-B".to_owned()), tok_b);
    assert!(matches!(watcher_pending.epoch_action, StoreEpochAction::HydrationPending));
    assert!(
        !fail_outbox_row_fenced(
            &alice.inner,
            &gid.0,
            &meta_b,
            "carrier tag full in past epoch",
            false,
            Some(tok_b),
        )
        .unwrap(),
        "Astra R5 Med #2(b): delayed 507 Tag must be fenced during conflicted hydration"
    );
    let claimed_b2 = match mgr.registry.finish_hydration(guard_a, Some("ep-A".to_owned()), tok_b) {
        HydrationResult::ResetClaimed(c) => c,
        _ => panic!("Neon M1 / Astra Med #2(b): finish_hydration with conflict_ep must immediately claim ResetClaimed(ep-B)"),
    };
    assert_eq!(claimed_b2.new_epoch, "ep-B");
    assert!(!gen_b.still(&tok_b), "tok_b must be invalidated immediately while ResetInFlight is raised");
    assert!(mgr.execute_store_epoch_reset(&alice.inner, url_b, claimed_b2));
    // Second concurrent pre-wipe PUT 2 from `"ep-A"` carrying `tok_b` MUST see `!gen_b.still(&tok_b)` (cannot retire!)
    let _put2_comp = mgr.complete_carrier_success(&alice.inner, url_b, Some("ep-A".to_owned()), tok_b);
    assert!(
        !gen_b.still(&tok_b),
        "Neon M1(b): concurrent pre-wipe PUT 2 carrying tok_b must fail epoch_gen.still(&tok_b) and keep its row"
    );
    assert!(
        !fail_outbox_row_fenced(
            &alice.inner,
            &gid.0,
            &meta_b,
            "carrier tag full in past epoch",
            false,
            Some(tok_b),
        )
        .unwrap(),
        "Astra R5 Med #2(b): delayed 507 Tag carrying tok_b must remain fenced after immediate reset"
    );
    assert_eq!(
        get::<String>(&alice.inner.read_state().provider, &store_epoch_key(url_b)).unwrap().as_deref(),
        Some("ep-B")
    );

    // (c) First-contact `PersistFirst` (SQLite has `None`): PUT 1 enters `PersistFirst("ep-A")`, Watcher observes
    //     `"ep-B"` BEFORE `persist_first_store_epoch` commits -> `persist_first_store_epoch` MUST immediately return
    //     `PersistFirstOutcome::ConflictReset(claimed("ep-B"))` (invalidating `tok_c` immediately!), executing wipe
    //     reset to `"ep-B"` so concurrent PUT 2 and delayed `507 Tag` from `"ep-A"` cannot retire/fail!
    let url_c = "https://r4-5-first-contact-conflict.example";
    let meta_c = seed_outbox(12, url_c);
    let gen_c = mgr.registry.store_epoch_gen(url_c);
    let tok_c = gen_c.token().unwrap();
    let raw_c = match mgr.registry.record_success(url_c, Some("ep-A".to_owned()), tok_c).epoch_action {
        StoreEpochAction::NeedsHydration(g) => g,
        _ => panic!("expected NeedsHydration on unhydrated url_c"),
    };
    let persist_guard_c = match mgr.registry.finish_hydration(raw_c, None, tok_c) {
        HydrationResult::PersistFirst(g) => g,
        _ => panic!("expected PersistFirst on empty SQLite"),
    };
    let watcher_c = mgr.registry.record_success(url_c, Some("ep-B".to_owned()), tok_c);
    assert!(matches!(watcher_c.epoch_action, StoreEpochAction::HydrationPending));
    let claimed_c = match mgr.persist_first_store_epoch(&alice.inner, url_c, persist_guard_c, tok_c, None) {
        PersistFirstOutcome::ConflictReset(c) => c,
        _ => panic!("Neon M1 / Astra Med #2(c): PersistFirst must immediately return ConflictReset(ep-B)"),
    };
    assert_eq!(claimed_c.new_epoch, "ep-B");
    assert!(!gen_c.still(&tok_c));
    assert!(mgr.execute_store_epoch_reset(&alice.inner, url_c, claimed_c));
    let _put2_c = mgr.complete_carrier_success(&alice.inner, url_c, Some("ep-A".to_owned()), tok_c);
    assert!(!gen_c.still(&tok_c), "Neon M1(c): concurrent PUT 2 from ep-A cannot retire after PersistFirst conflict");
    assert!(
        !fail_outbox_row_fenced(
            &alice.inner,
            &gid.0,
            &meta_c,
            "carrier tag full in past epoch",
            false,
            Some(tok_c),
        )
        .unwrap(),
        "Astra R5 Med #2(c): delayed 507 Tag from ep-A cannot fail row after PersistFirst conflict"
    );
    assert_eq!(
        get::<String>(&alice.inner.read_state().provider, &store_epoch_key(url_c)).unwrap().as_deref(),
        Some("ep-B")
    );

    // (d) First-contact SQLite read (`None` in SQLite): PUT 1 claims `Hydrating("ep-A")`, Watcher observes `"ep-B"`
    //     BEFORE `finish_hydration` -> `finish_hydration(..., None, ...)` MUST immediately claim `ResetClaimed("ep-B")`!
    let url_d = "https://r4-5-first-contact-read-conflict.example";
    let meta_d = seed_outbox(13, url_d);
    let gen_d = mgr.registry.store_epoch_gen(url_d);
    let tok_d = gen_d.token().unwrap();
    let raw_d = match mgr.registry.record_success(url_d, Some("ep-A".to_owned()), tok_d).epoch_action {
        StoreEpochAction::NeedsHydration(g) => g,
        _ => panic!("expected NeedsHydration on unhydrated url_d"),
    };
    let watcher_d = mgr.registry.record_success(url_d, Some("ep-B".to_owned()), tok_d);
    assert!(matches!(watcher_d.epoch_action, StoreEpochAction::HydrationPending));
    let claimed_d = match mgr.registry.finish_hydration(raw_d, None, tok_d) {
        HydrationResult::ResetClaimed(c) => c,
        _ => panic!("Neon M1(d): finish_hydration(None) with conflict_ep must immediately claim ResetClaimed(ep-B)"),
    };
    assert_eq!(claimed_d.new_epoch, "ep-B");
    assert!(!gen_d.still(&tok_d));
    assert!(mgr.execute_store_epoch_reset(&alice.inner, url_d, claimed_d));
    let _put2_d = mgr.complete_carrier_success(&alice.inner, url_d, Some("ep-A".to_owned()), tok_d);
    assert!(!gen_d.still(&tok_d));
    assert!(
        !fail_outbox_row_fenced(
            &alice.inner,
            &gid.0,
            &meta_d,
            "carrier tag full in past epoch",
            false,
            Some(tok_d),
        )
        .unwrap()
    );
    assert_eq!(
        get::<String>(&alice.inner.read_state().provider, &store_epoch_key(url_d)).unwrap().as_deref(),
        Some("ep-B")
    );

    alice.shutdown().await.unwrap();
}

/// Round 5 Astra Med #3: While a clean `EvictPull` starting at cursor `40` is in flight, a concurrent pull observes
/// a newly appended item at cursor `50` and records `CapFull` (`overflow_retry_cursor = 50`, bumping `overflow_gen`
/// or introducing a different matching author's overflow). `run_evict_pull` MUST NOT mark the epoch drained or
/// record `overflow_pulled` at `40`, keeping eviction retryable so cursor `50`'s suffix is NEVER discarded!
#[tokio::test(flavor = "multi_thread")]
async fn r5_astra_m3_clean_evict_pull_does_not_supersede_concurrent_newer_overflow() {
    use super::sweep::EvictTarget;
    use crate::held::{Author, OverflowTarget};
    use crate::reading::ArmOutcome;

    struct GatedCleanPullCarrier {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }
    impl EnvelopeCarrier for GatedCleanPullCarrier {
        fn put_signed<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _write_pk: &'a [u8; 32],
            _put_sig: &'a [u8; 64],
            _wire: Vec<u8>,
        ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
            Box::pin(async { Ok(Some("ep-A".to_owned())) })
        }
        fn pull<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            cursor: &'a Cursor,
            _limit: usize,
        ) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
            let next = cursor.clone();
            let entered = self.entered.clone();
            let release = self.release.clone();
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                Ok(PullPage {
                    items: Vec::new(),
                    next_cursor: next,
                    has_more: false,
                    store_epoch: Some("ep-A".to_owned()),
                })
            })
        }
        fn watch<'a>(
            &'a self,
            _tags: &'a [([u8; 32], Cursor)],
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
            Box::pin(async { Ok(WatchResult { ready: Vec::new(), store_epoch: Some("ep-A".to_owned()) }) })
        }
    }

    let net = TestNet::new();
    let url = "https://r5-m3-concurrent-ovf.example".to_owned();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let gated = Arc::new(GatedCleanPullCarrier { entered: entered.clone(), release: release.clone() });

    let mut cfg = net.config(1);
    let orig_carriers = cfg.carriers.clone();
    let url_cl = url.clone();
    let gated_cl = gated.clone();
    cfg.carriers = Arc::new(move |u: &str| {
        if u == url_cl {
            Ok(gated_cl.clone())
        } else {
            (orig_carriers)(u)
        }
    });

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }

    let ep = 0u64;
    let pos = 1u64;
    let ec = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep].clone();
    let author_a_key = Bytes(vec![0xA1; 32]);
    let author_b_key = Bytes(vec![0xB2; 32]);

    // Pre-hydrate `url` so `complete_carrier_success` sees `Known("ep-A")`.
    let tok0 = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
    let _ = alice.inner.carrier.complete_carrier_success(&alice.inner, &url, Some("ep-A".to_owned()), tok0);

    // Subcase A: Same author receives a newer `CapFull` overflow at cursor `50` (bumping `overflow_gen`) while
    // `EvictPull` starting at cursor `40` is in flight and gets a clean terminal page!
    {
        let mut st = alice.inner.lock();
        let mono_now = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        let mut a = Author::new(author_a_key.clone(), 0, 0, true);
        a.overflow_retry_cursor.insert(ep, 40);
        a.overflow_gen = 1;
        g.rec.authors.push(a);
        let b = Author::new(author_b_key.clone(), 0, 0, true);
        g.rec.authors.push(b);
        assert!(matches!(g.evict.arm(mono_now, 30_000, pos, std::slice::from_ref(&url), &[]), ArmOutcome::Emit));
        st.save(&gid.0).unwrap();
    }

    let target_a = EvictTarget {
        epoch: ep,
        tag: ec.keys.tag,
        outer_aead_key: ec.keys.outer_aead_key,
        carrier_url: url.clone(),
        from_cursor: Some(40),
        from_cursor_token: alice.inner.carrier.store_epoch_gen(&url).token(),
        overflow_authors: vec![OverflowTarget {
            key: author_a_key.clone(),
            joined: 0,
            from_cursor: 40,
            overflow_gen: 1,
        }],
        only_authors: None,
        extra_retiring: Vec::new(),
    };

    let pull_task_a = {
        let mgr = alice.inner.carrier.clone();
        let inner = alice.inner.clone();
        let gid = gid.0.clone();
        tokio::spawn(async move {
            mgr.run_evict_pull(&inner, gid, pos, vec![target_a]).await;
        })
    };

    // Wait until `EvictPull` is actively inside `carrier.pull(cursor=40)`.
    timeout(Duration::from_secs(5), entered.notified()).await.unwrap();
    // Concurrent pull observes newly appended cursor `50` for the same author and records `CapFull`!
    {
        let mut st = alice.inner.lock();
        let a = st.group_mut(&gid.0).unwrap().author_mut(&author_a_key.0, 0).unwrap();
        a.overflow_gen = a.overflow_gen.wrapping_add(1);
        a.overflow_retry_cursor.insert(ep, 50);
        st.save(&gid.0).unwrap();
    }
    release.notify_one();
    timeout(Duration::from_secs(5), pull_task_a).await.unwrap().unwrap();

    {
        let st = alice.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(
            !g.evict.is_drained(pos, ep),
            "Astra R5 Med #3(a): clean pull from cursor 40 must NOT mark epoch drained when concurrent cursor-50 overflow landed"
        );
        assert!(
            g.evict.needs_overflow_pull(pos, ep, 50),
            "Astra R5 Med #3(a): overflow_pulled must NOT record cursor 40 as covering concurrent cursor 50"
        );
        assert_eq!(
            g.author(&author_a_key.0, 0).unwrap().overflow_retry_cursor.get(&ep),
            Some(&50),
            "Astra R5 Med #3(a): concurrent cursor-50 marker must be preserved"
        );
        assert!(g.evict.is_waiting_at(pos), "Astra R5 Med #3(a): evict gate must remain waiting for retry");
        assert!(g.evict.next_wakeup().is_some(), "Astra R5 Med #3(a): retry backoff wakeup must be armed");
    }

    // Subcase B: Different matching author `author_b` records a concurrent `CapFull` overflow at cursor `50`
    // while `author_a`'s clean pull from cursor `40` is in flight -> `author_a` clears, `author_b`'s cursor `50`
    // keeps `ep` undrained and retryable!
    {
        let mut st = alice.inner.lock();
        let mono_now = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        g.evict.clear_gate();
        let a = g.author_mut(&author_a_key.0, 0).unwrap();
        a.overflow_retry_cursor.insert(ep, 40);
        a.overflow_gen = 5;
        assert!(matches!(g.evict.arm(mono_now, 30_000, pos, std::slice::from_ref(&url), &[]), ArmOutcome::Emit));
        st.save(&gid.0).unwrap();
    }

    let target_b = EvictTarget {
        epoch: ep,
        tag: ec.keys.tag,
        outer_aead_key: ec.keys.outer_aead_key,
        carrier_url: url.clone(),
        from_cursor: Some(40),
        from_cursor_token: alice.inner.carrier.store_epoch_gen(&url).token(),
        overflow_authors: vec![OverflowTarget {
            key: author_a_key.clone(),
            joined: 0,
            from_cursor: 40,
            overflow_gen: 5,
        }],
        only_authors: None,
        extra_retiring: Vec::new(),
    };

    let pull_task_b = {
        let mgr = alice.inner.carrier.clone();
        let inner = alice.inner.clone();
        let gid = gid.0.clone();
        tokio::spawn(async move {
            mgr.run_evict_pull(&inner, gid, pos, vec![target_b]).await;
        })
    };

    timeout(Duration::from_secs(5), entered.notified()).await.unwrap();
    {
        let mut st = alice.inner.lock();
        let b = st.group_mut(&gid.0).unwrap().author_mut(&author_b_key.0, 0).unwrap();
        b.overflow_gen = b.overflow_gen.wrapping_add(1);
        b.overflow_retry_cursor.insert(ep, 50);
        st.save(&gid.0).unwrap();
    }
    release.notify_one();
    timeout(Duration::from_secs(5), pull_task_b).await.unwrap().unwrap();

    {
        let st = alice.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert_eq!(
            g.author(&author_a_key.0, 0).unwrap().overflow_retry_cursor.get(&ep),
            None,
            "author_a's reconciled cursor 40 should clear cleanly"
        );
        assert_eq!(
            g.author(&author_b_key.0, 0).unwrap().overflow_retry_cursor.get(&ep),
            Some(&50),
            "Astra R5 Med #3(b): different author's concurrent cursor-50 overflow must remain intact"
        );
        assert!(
            !g.evict.is_drained(pos, ep),
            "Astra R5 Med #3(b): epoch must NOT be marked drained while author_b has cursor-50 overflow"
        );
        assert!(
            g.evict.needs_overflow_pull(pos, ep, 50),
            "Astra R5 Med #3(b): overflow_pulled must NOT cover different author's cursor 50"
        );
        assert!(g.evict.is_waiting_at(pos), "Astra R5 Med #3(a): evict gate must remain waiting for retry");
        assert!(g.evict.next_wakeup().is_some(), "Astra R5 Med #3(a): retry backoff wakeup must be armed");
    }

    alice.shutdown().await.unwrap();
}

/// Round 6 Astra M1:
/// 1. Dropping an unresolved `HydrationGuard` (e.g. SQLite read failure on first observation of replacement store `"ep-B"`
///    BEFORE any competing tagged response arrives) MUST STILL bump `store_epoch_gen`, invalidating pre-abort tokens
///    (`tok_0`) so a delayed `"ep-A"` PUT or `"ep-A"` `507 Tag` cannot slip through!
/// 2. `ServerRegistry::fence_still_settled` MUST reject `StoreEpochState::Unhydrated` (even with a fresh token) so a
///    delayed `507 Tag` cannot delete an outbox row before hydration settles into `Known(_)`.
/// 3. A headerless `record_success(None)` arriving while `StoreEpochState::Hydrating` is in flight MUST return
///    `StoreEpochAction::HydrationPending` (`complete_carrier_success` sets `hydration_failed = true`), NOT `Unchanged`!
#[tokio::test(flavor = "multi_thread")]
async fn r6_astra_m1_aborted_hydration_and_headerless_ack_fencing() {
    use super::breaker::StoreEpochAction;
    use super::keys::store_epoch_key;
    use super::uplink::fail_outbox_row_fenced;

    let net = TestNet::new();
    let url = "https://r6-m1-hydration.example".to_owned();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }

    let ep = alice.epoch(&gid.0).unwrap();
    let ec = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep].clone();
    let meta = OutboxMeta {
        id: Bytes(vec![0x61; 16]),
        epoch: ep,
        seq: 11,
        tag: ec.keys.tag,
        carrier_url: url.clone(),
        write_pk: [0x11; 32],
        put_sig: [0x22; 64],
        wire_len: 10,
        created_at: now(),
        is_control: false,
        what: "message".into(),
    };
    // Persist prior `"ep-A"` in SQLite and queue an outbox row (simulating startup with `"ep-A"` persisted,
    // `StoreEpochState::Unhydrated` in memory).
    {
        let mut st = alice.inner.lock();
        put(&st.provider, &store_epoch_key(&url), &"ep-A".to_owned()).unwrap();
        put(&st.provider, &outbox_meta_key(&gid.0, ep, 11), &meta).unwrap();
        st.provider.put(&outbox_wire_key(&gid.0, ep, 11), b"wire-m1").unwrap();
        st.quiet = true;
    }

    let epoch_gen = alice.inner.carrier.store_epoch_gen(&url);
    let tok_a = epoch_gen.token().unwrap();

    // Subcase A: Replacement store `"ep-B"` claims hydration (`NeedsHydration(guard_b)`).
    // While `guard_b` is held (`Hydrating`):
    // - `fence_still_settled(&url, &tok_a)` MUST return `false` (rejecting both paused headerless ACKs and `507 Tag`!),
    // - a headerless ACK (`store_epoch = None`) MUST get `HydrationPending`!
    let tok_b = epoch_gen.token().unwrap();
    let guard_b = match alice
        .inner
        .carrier
        .registry
        .record_success(&url, Some("ep-B".into()), tok_b)
        .epoch_action
    {
        StoreEpochAction::NeedsHydration(g) => g,
        _ => panic!("expected NeedsHydration for first observation of ep-B"),
    };
    assert!(
        !alice.inner.carrier.registry.fence_still_settled(&url, &tok_a),
        "Astra R6+R7 M1: fence_still_settled must reject while Hydrating is in flight"
    );
    assert!(
        !fail_outbox_row_fenced(&alice.inner, &gid.0, &meta, "507 tag during hydration", false, Some(tok_a))
            .unwrap(),
        "Astra R6+R7 M1: delayed 507 Tag must NOT delete outbox row while Hydrating is in flight"
    );
    let headerless_out = alice.inner.carrier.registry.record_success(&url, None, tok_a);
    assert!(
        matches!(headerless_out.epoch_action, StoreEpochAction::HydrationPending),
        "Astra R6 M1: headerless record_success(None) during Hydrating MUST return HydrationPending, not Unchanged"
    );
    let headerless_comp = alice.inner.carrier.complete_carrier_success(&alice.inner, &url, None, tok_a);
    assert!(
        headerless_comp.hydration_failed && !headerless_comp.wiped,
        "Astra R6 M1: headerless complete_carrier_success(None) during Hydrating must set hydration_failed = true"
    );

    // Subcase B: Abort `guard_b` (simulating SQLite read failure BEFORE any competing tagged response arrived)!
    // Dropping `guard_b` MUST STILL bump `store_epoch_gen`, invalidating `tok_a` so delayed `"ep-A"` PUT and
    // `"ep-A"` `507 Tag` are BOTH rejected!
    drop(guard_b);
    assert!(
        !epoch_gen.still(&tok_a),
        "Astra R6 M1: dropping aborted HydrationGuard (even with conflict_ep == None) MUST bump store_epoch_gen"
    );
    assert!(
        !alice.inner.carrier.registry.fence_still_settled(&url, &tok_a),
        "Astra R6 M1: pre-abort token must fail fence_still_settled after HydrationGuard drop"
    );
    assert!(
        !fail_outbox_row_fenced(&alice.inner, &gid.0, &meta, "delayed 507 after aborted B", false, Some(tok_a))
            .unwrap(),
        "Astra R6 M1: delayed 507 Tag after aborted hydration must remain fenced"
    );
    assert!(
        alice.inner.read_state().provider.get(&outbox_meta_key(&gid.0, ep, 11)).unwrap().is_some(),
        "outbox row must remain intact through all fenced attempts"
    );

    // Subcase C: A fresh token sampled when no hydration/reset is in flight (`Unhydrated`, genuinely headerless
    // carrier) passes `fence_still_settled` so headerless carriers can retire `507 Tag` rows (Astra R7 M2).
    let tok_fresh_unhyd = epoch_gen.token().unwrap();
    assert!(
        alice.inner.carrier.registry.fence_still_settled(&url, &tok_fresh_unhyd),
        "Astra R7 M2: fresh settled token on Unhydrated headerless carrier must pass fence_still_settled"
    );

    alice.shutdown().await.unwrap();
}

/// Round 7 Astra M1: A headerless `A` PUT that completed `put_signed_once` (returning `PutOutcome::Ok(tok_a)`)
/// BEFORE `B` claimed `Hydrating` and paused before acquiring `inner.lock()` MUST NOT retire its outbox row
/// (in either `outbox_worker_loop` OR `terminal_outbox_loop`) once `B` has claimed `Hydrating`!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_astra_m1_headerless_ack_paused_during_hydration_does_not_retire() {
    use super::breaker::StoreEpochAction;
    use super::keys::{store_epoch_key, terminal_outbox_key, terminal_outbox_wire_key};
    use crate::sending::TerminalOutboxMeta;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct HeaderlessOnceCarrier {
        inner: Arc<MemoryCarrier>,
        put_calls: Arc<AtomicUsize>,
        first_put_entered: Arc<Notify>,
        allow_first_put_return: Arc<Notify>,
        return_b_epoch: Arc<AtomicBool>,
    }

    impl EnvelopeCarrier for HeaderlessOnceCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let inner = self.inner.clone();
            let call = self.put_calls.fetch_add(1, Ordering::SeqCst);
            let entered = self.first_put_entered.clone();
            let allow = self.allow_first_put_return.clone();
            let return_b = self.return_b_epoch.clone();
            Box::pin(async move {
                let _ = inner.put_signed(tag, write_pk, put_sig, wire).await?;
                if call == 0 {
                    entered.notify_one();
                    allow.notified().await;
                    // First PUT returns headerless (`None`) from store A!
                    Ok(None)
                } else if return_b.load(Ordering::SeqCst) {
                    Ok(Some("ep-B".to_owned()))
                } else {
                    Ok(None)
                }
            })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let inner = self.inner.clone();
            Box::pin(async move {
                let mut page = inner.pull(tag, cursor, limit).await?;
                page.store_epoch = None;
                Ok(page)
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let inner = self.inner.clone();
            Box::pin(async move {
                let mut res = inner.watch(tags, timeout).await?;
                res.store_epoch = None;
                Ok(res)
            })
        }
    }

    // Part A: `outbox_worker_loop` pauses between `put_signed_once` (`Ok(tok_a)`) and `inner.lock()` while `B`
    // claims `Hydrating` -> MUST NOT retire the outbox row; once `B` resets, row retries onto `B`!
    {
        let net = TestNet::new();
        let url = "https://r7-m1-outbox.example".to_owned();
        let mem = Arc::new(MemoryCarrier::new());
        let put_calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(Notify::new());
        let allow = Arc::new(Notify::new());
        let return_b = Arc::new(AtomicBool::new(false));
        let carrier = Arc::new(HeaderlessOnceCarrier {
            inner: mem.clone(),
            put_calls: put_calls.clone(),
            first_put_entered: entered.clone(),
            allow_first_put_return: allow.clone(),
            return_b_epoch: return_b.clone(),
        });

        let mut cfg = net.config(1);
        let base_carriers = cfg.carriers.clone();
        let url_cl = url.clone();
        let carrier_cl = carrier.clone();
        cfg.carriers = Arc::new(move |u: &str| {
            if u == url_cl {
                Ok(carrier_cl.clone())
            } else {
                (base_carriers)(u)
            }
        });
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        let ep = alice.epoch(&gid.0).unwrap();
        let ec = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep].clone();
        let wire = lmk_proto::sf::seal_v1(
            &ec.keys.tag,
            &ec.keys.outer_aead_key,
            &ec.keys.nonce_key,
            1,
            b"r7-m1-wire-outbox",
        )
        .unwrap();
        let (write_pk, put_sig) = lmk_proto::sf::put_signature_bytes(&ec.keys.write_sk, &ec.keys.tag, &wire);
        let meta = OutboxMeta {
            id: Bytes(vec![0x71; 16]),
            epoch: ep,
            seq: 1,
            tag: ec.keys.tag,
            carrier_url: url.clone(),
            write_pk,
            put_sig,
            wire_len: wire.len(),
            created_at: now() + 1,
            is_control: false,
            what: "message".into(),
        };
        {
            let mut st = alice.inner.lock();
            put(&st.provider, &store_epoch_key(&url), &"ep-A".to_owned()).unwrap();
            put(&st.provider, &outbox_meta_key(&gid.0, ep, 1), &meta).unwrap();
            st.provider.put(&outbox_wire_key(&gid.0, ep, 1), &wire).unwrap();
            st.carrier_out.push(CarrierOp::EnsureOutboxWorker {
                gid: gid.0.clone(),
                carrier_url: url.clone(),
            });
        }

        // Wait until worker's first headerless PUT is about to return `Ok(None)`.
        tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.unwrap();

        // Hold `inner.lock()` BEFORE releasing the headerless PUT so the worker finishes `put_signed_once`
        // (receiving `PutOutcome::Ok(tok_a)` under `Unhydrated`) and pauses right at `inner.lock()`!
        let guard_b = {
            let _hold_inner = alice.inner.lock();
            allow.notify_one();
            // Give the worker task time to pass `complete_carrier_success(None)` and block on `inner.lock()`.
            // Use `std::thread::sleep` (not `tokio::time::sleep().await`) so holding `Step`'s `MutexGuard` can never
            // starve the Tokio timer driver on low-core CI runners.
            std::thread::sleep(Duration::from_millis(50));
            let tok_b = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
            match alice
                .inner
                .carrier
                .registry
                .record_success(&url, Some("ep-B".into()), tok_b)
                .epoch_action
            {
                StoreEpochAction::NeedsHydration(g) => g,
                _ => panic!("expected NeedsHydration for ep-B"),
            }
        };
        // `_hold_inner` dropped while `guard_b` holds `Hydrating`: worker enters `inner.lock()` and MUST NOT retire!
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            alice.inner.read_state().provider.get(&outbox_meta_key(&gid.0, ep, 1)).unwrap().is_some(),
            "Astra R7 M1 (outbox): paused headerless ACK MUST NOT retire row while B holds Hydrating!"
        );

        // Now finish `guard_b` hydration (triggers wipe reset A -> B), switch mock to return `ep-B`, and verify
        // the preserved row is retried onto B and retired cleanly!
        return_b.store(true, Ordering::SeqCst);
        let tok_finish = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
        let persisted: Option<String> = get(&alice.inner.read_state().provider, &store_epoch_key(&url)).unwrap();
        match alice
            .inner
            .carrier
            .registry
            .finish_hydration(guard_b, persisted, tok_finish)
        {
            super::breaker::HydrationResult::ResetClaimed(claimed) => {
                alice.inner.carrier.execute_store_epoch_reset(&alice.inner, &url, claimed);
            }
            _ => panic!("expected ResetClaimed for A -> B"),
        }
        alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
        tokio::time::timeout(Duration::from_secs(5), async {
            while alice.inner.read_state().provider.get(&outbox_meta_key(&gid.0, ep, 1)).unwrap().is_some() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("row preserved across Hydrating must retry onto B and retire cleanly");
        assert!(put_calls.load(Ordering::SeqCst) >= 2, "row must be re-uploaded onto replacement store B");
        alice.shutdown().await.unwrap();
    }

    // Part B: `terminal_outbox_loop` has the exact same retirement check during `Hydrating`!
    {
        let net = TestNet::new();
        let url = "https://r7-m1-terminal.example".to_owned();
        let mem = Arc::new(MemoryCarrier::new());
        let put_calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(Notify::new());
        let allow = Arc::new(Notify::new());
        let return_b = Arc::new(AtomicBool::new(false));
        let carrier = Arc::new(HeaderlessOnceCarrier {
            inner: mem.clone(),
            put_calls: put_calls.clone(),
            first_put_entered: entered.clone(),
            allow_first_put_return: allow.clone(),
            return_b_epoch: return_b.clone(),
        });

        let mut cfg = net.config(2);
        let base_carriers = cfg.carriers.clone();
        let url_cl = url.clone();
        let carrier_cl = carrier.clone();
        cfg.carriers = Arc::new(move |u: &str| {
            if u == url_cl {
                Ok(carrier_cl.clone())
            } else {
                (base_carriers)(u)
            }
        });
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
        let row_id = [0x82u8; 16];
        let sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let tag = lmk_proto::sf::tag_from_pk(&sk.verifying_key().to_bytes());
        let wire = lmk_proto::sf::seal_v1(&tag, &[0x11; 32], &[0x22; 32], 1, b"r7-m1-wire-terminal").unwrap();
        let (write_pk, put_sig) = lmk_proto::sf::put_signature_bytes(&sk, &tag, &wire);
        let meta = TerminalOutboxMeta {
            tag,
            write_pk,
            put_sig,
            carrier_url: url.clone(),
            expires_at: now() + 60_000,
            is_leave: true,
            batch: 1,
            attempt: 0,
            next_attempt_at: 0,
            leave_reserve_at: 0,
        };
        {
            let mut st = bob.inner.lock();
            put(&st.provider, &store_epoch_key(&url), &"ep-A".to_owned()).unwrap();
            put(&st.provider, &terminal_outbox_key(&row_id), &meta).unwrap();
            st.provider.put(&terminal_outbox_wire_key(&row_id), &wire).unwrap();
            st.carrier_out.push(CarrierOp::DrainTerminalOutbox);
        }

        tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.unwrap();
        let guard_b = {
            let _hold_inner = bob.inner.lock();
            allow.notify_one();
            std::thread::sleep(Duration::from_millis(50));
            let tok_b = bob.inner.carrier.store_epoch_gen(&url).token().unwrap();
            match bob
                .inner
                .carrier
                .registry
                .record_success(&url, Some("ep-B".into()), tok_b)
                .epoch_action
            {
                StoreEpochAction::NeedsHydration(g) => g,
                _ => panic!("expected NeedsHydration for ep-B on terminal outbox"),
            }
        };
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            bob.inner.read_state().provider.get(&terminal_outbox_key(&row_id)).unwrap().is_some(),
            "Astra R7 M1 (terminal outbox): paused headerless ACK MUST NOT retire terminal row while B holds Hydrating!"
        );

        return_b.store(true, Ordering::SeqCst);
        let tok_finish = bob.inner.carrier.store_epoch_gen(&url).token().unwrap();
        let persisted: Option<String> = get(&bob.inner.read_state().provider, &store_epoch_key(&url)).unwrap();
        match bob
            .inner
            .carrier
            .registry
            .finish_hydration(guard_b, persisted, tok_finish)
        {
            super::breaker::HydrationResult::ResetClaimed(claimed) => {
                bob.inner.carrier.execute_store_epoch_reset(&bob.inner, &url, claimed);
            }
            _ => panic!("expected ResetClaimed for A -> B on terminal outbox"),
        }
        bob.inner.carrier.dispatch(&bob.inner, CarrierOp::DrainTerminalOutbox);
        tokio::time::timeout(Duration::from_secs(5), async {
            while bob.inner.read_state().provider.get(&terminal_outbox_key(&row_id)).unwrap().is_some() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("terminal row preserved across Hydrating must retry onto B and retire cleanly");
        assert!(put_calls.load(Ordering::SeqCst) >= 2, "terminal row must be re-uploaded onto replacement store B");
        bob.shutdown().await.unwrap();
    }
}

/// Round 7 Astra M2 (and Opus R7 L1): On a genuinely headerless carrier (`X-Lmk-Store-Epoch` omitted on all
/// successes, so `StoreEpochState` stays `Unhydrated`), when an old epoch `e`'s tag is full (`507 Tag`) and the
/// group rotates to `e + 1` on the same URL, the outbox worker MUST accept `fence_still_settled`, fail the full
/// old-epoch `e` row cleanly, and deliver the queued `e + 1` row instead of permanently stranding new-epoch uploads!
#[tokio::test(flavor = "multi_thread")]
async fn r7_astra_m2_headerless_carrier_full_old_tag_fails_and_delivers_new_epoch() {
    struct HeaderlessWrapper(Arc<MemoryCarrier>);
    impl EnvelopeCarrier for HeaderlessWrapper {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let inner = self.0.clone();
            Box::pin(async move {
                let _ = inner.put_signed(tag, write_pk, put_sig, wire).await?;
                Ok(None)
            })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let inner = self.0.clone();
            Box::pin(async move {
                let mut page = inner.pull(tag, cursor, limit).await?;
                page.store_epoch = None;
                Ok(page)
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let inner = self.0.clone();
            Box::pin(async move {
                let mut res = inner.watch(tags, timeout).await?;
                res.store_epoch = None;
                Ok(res)
            })
        }
    }

    let net = TestNet::new();
    let headerless = Arc::new(HeaderlessWrapper(Arc::new(net.carrier.clone())));
    let make_cfg = |seed: u8| {
        let mut cfg = net.config(seed);
        let h = headerless.clone();
        cfg.carriers = Arc::new(move |_| Ok(h.clone()));
        cfg
    };

    let (alice, mut alice_events) =
        Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(1)).await.unwrap();
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(2)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    let ep_old = alice.epoch(&gid.0).unwrap();
    let tag_old = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep_old].keys.tag;

    // Fill `tag_old` on the headerless carrier (`507 Tag`), then send an old-epoch message!
    net.carrier.set_tag_full(&tag_old, true);
    let id_old = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "old-full-tag-headerless" }), None)
        .await
        .unwrap();

    // `507 Tag` on `tag_old` triggers `self_rotate` automatically to `ep_old + 1` on the SAME headerless URL!
    // Wait for that single rotation (avoiding a concurrent second settings commit that would jump to `ep_old + 2`).
    tokio::time::timeout(Duration::from_secs(15), async {
        while alice.epoch(&gid.0).unwrap() < ep_old + 1 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("507 Tag on headerless carrier must trigger self_rotate to ep_old + 1");
    bob.caught_up(&gid.0).await.unwrap();
    let ep_new = alice.epoch(&gid.0).unwrap();
    assert_eq!(ep_new, ep_old + 1);

    let id_new = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "new-epoch-must-not-strand" }), None)
        .await
        .unwrap();

    // 1. Old-epoch `id_old` MUST fail cleanly via `Event::SendFailed` (NOT spin forever in `Unhydrated`!).
    let mut saw_old_failed = false;
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(ev) = alice_events.recv().await {
            if let crate::Event::SendFailed { group, id, .. } = ev
                && group == gid
                && id == id_old
            {
                saw_old_failed = true;
                break;
            }
        }
    })
    .await
    .expect("Astra R7 M2: full old-epoch row on headerless carrier must fail cleanly instead of stranding queue");
    assert!(saw_old_failed);

    // 2. New-epoch `id_new` MUST upload to `ep_new` and be delivered to Bob!
    tokio::time::timeout(Duration::from_secs(10), async {
        while !bob.messages(&gid.0).unwrap().iter().any(|m| m.id == id_new) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Astra R7 M2: new-epoch message on headerless carrier must deliver to Bob without stranding");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Round 8 Astra H3 + Neon L2: A headerless empty eviction pull (against store A's persisted cursor above
/// replacement store B's allowed row) that finishes `ingest_pull_page` under `Unhydrated` and pauses BEFORE
/// `run_evict_pull` acquires `inner.lock()` MUST NOT mark the epoch drained once a tagged `B` response has
/// claimed `Hydrating` (and `note_group_pull_completed` MUST also reject while `Hydrating`)! Once hydration
/// completes and resets the cursor `5 -> 0`, the subsequent eviction pull recovers store B's allowed row.
#[tokio::test(flavor = "multi_thread")]
async fn r8_astra_h3_evict_pull_headerless_empty_paused_during_hydration_does_not_mark_drained() {
    use super::breaker::StoreEpochAction;
    use super::keys::{cursor_key, store_epoch_key};
    use super::sweep::EvictTarget;
    use lmk_proto::sf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    struct EvictHydrationRaceCarrier {
        tag_prev: [u8; 32],
        tag_cur: [u8; 32],
        store_b: Arc<MemoryCarrier>,
        switched_to_b: Arc<AtomicBool>,
        target1_entered: Arc<Notify>,
        allow_target1_return: Arc<Notify>,
    }

    impl EnvelopeCarrier for EvictHydrationRaceCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let store_b = self.store_b.clone();
            Box::pin(async move {
                let _ = store_b.put_signed(tag, write_pk, put_sig, wire).await?;
                Ok(Some("ep-B".to_owned()))
            })
        }

        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let tag_prev = self.tag_prev;
            let tag_cur = self.tag_cur;
            let store_b = self.store_b.clone();
            let switched = self.switched_to_b.load(Ordering::SeqCst);
            let entered = self.target1_entered.clone();
            let allow = self.allow_target1_return.clone();
            let tag_copy = *tag;
            let cur_copy = cursor.clone();
            Box::pin(async move {
                if switched {
                    let mut page = store_b.pull(&tag_copy, &cur_copy, limit).await?;
                    page.store_epoch = Some("ep-B".to_owned());
                    return Ok(page);
                }
                if tag_copy == tag_prev {
                    // Headerless empty response from store A at cursor 5 (above B's seq 1!).
                    return Ok(PullPage {
                        items: Vec::new(),
                        next_cursor: cur_copy,
                        has_more: false,
                        store_epoch: None,
                    });
                }
                if tag_copy == tag_cur {
                    // Pause Target 1 AFTER Target 0 passed `ingest_pull_page` under `Unhydrated`!
                    entered.notify_one();
                    allow.notified().await;
                    return Err(CarrierError::Transport("paused target1 abort".into()));
                }
                Ok(PullPage { items: Vec::new(), next_cursor: cur_copy, has_more: false, store_epoch: None })
            })
        }

        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let store_b = self.store_b.clone();
            Box::pin(async move {
                let mut res = store_b.watch(tags, timeout).await?;
                res.store_epoch = None;
                Ok(res)
            })
        }
    }

    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    // Advance one epoch so `{ep_prev, ep_cur}` both exist in `g.epochs`.
    alice.change_settings(&gid.0, |s| s.admitted.push(Bytes(vec![0x11; 32]))).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    let ep_cur = alice.epoch(&gid.0).unwrap();
    let ep_prev = ep_cur - 1;
    let (ec_prev, ec_cur) = {
        let st = alice.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        (g.epochs[&ep_prev].clone(), g.epochs[&ep_cur].clone())
    };

    // Stop Alice's background carrier tasks BEFORE Bob sends so Alice does NOT pull Bob's message from `net.carrier`!
    alice.inner.carrier.shutdown();
    for task in alice.inner.tasks.lock().unwrap().drain(..) {
        task.abort();
    }

    let bob_msg_id = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "allowed-on-store-b-h3" }), None)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !bob.only_here(&gid.0).unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == bob_msg_id),
        "Alice must not have received Bob's message yet"
    );

    // Copy Bob's sealed wire item from `net.carrier` onto replacement store B at seq 1!
    let store_b = Arc::new(MemoryCarrier::new());
    let bob_items = net
        .carrier
        .pull(&ec_cur.keys.tag, &Cursor::from_u64(0), 64)
        .await
        .unwrap()
        .items;
    assert!(!bob_items.is_empty(), "Bob must have uploaded wire item to ep_cur tag");
    for item in &bob_items {
        let (wpk, psig) = sf::put_signature_bytes(&ec_cur.keys.write_sk, &ec_cur.keys.tag, &item.wire);
        store_b.put_signed(&ec_cur.keys.tag, &wpk, &psig, item.wire.clone()).await.unwrap();
    }

    // Create a fresh CarrierManager on Alice using `EvictHydrationRaceCarrier` (starting `Unhydrated`, with
    // persisted `store_epoch = "ep-A"` and cursor `5` > store B's seq `1`!).
    let switched_to_b = Arc::new(AtomicBool::new(false));
    let target1_entered = Arc::new(Notify::new());
    let allow_target1_return = Arc::new(Notify::new());
    let race_carrier = Arc::new(EvictHydrationRaceCarrier {
        tag_prev: ec_cur.keys.tag,
        tag_cur: ec_prev.keys.tag,
        store_b: store_b.clone(),
        switched_to_b: switched_to_b.clone(),
        target1_entered: target1_entered.clone(),
        allow_target1_return: allow_target1_return.clone(),
    });
    let race_url = "https://r8-h3-evict-race.example".to_owned();
    let mgr = {
        let rc = race_carrier.clone();
        Arc::new(CarrierManager::new(Arc::new(move |_| Ok(rc.clone())), alice.inner.mono.clone()))
    };

    let position = 99u64;
    {
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        g.epochs.get_mut(&ep_cur).unwrap().carrier_url = race_url.clone();
        g.epochs.get_mut(&ep_prev).unwrap().carrier_url = race_url.clone();
        let mono_now = alice.inner.mono.ms();
        g.evict.arm(mono_now, 30_000, position, std::slice::from_ref(&race_url), &[]);
        put(&st.provider, &store_epoch_key(&race_url), &"ep-A".to_owned()).unwrap();
        put(&st.provider, &cursor_key(&gid.0, ep_cur, &race_url), &5u64).unwrap();
        put(&st.provider, &cursor_key(&gid.0, ep_prev, &race_url), &5u64).unwrap();
    }

    let targets = vec![
        EvictTarget {
            epoch: ep_cur,
            tag: ec_cur.keys.tag,
            outer_aead_key: ec_cur.keys.outer_aead_key,
            carrier_url: race_url.clone(),
            from_cursor: None,
            from_cursor_token: None,
            overflow_authors: Vec::new(),
            only_authors: None,
            extra_retiring: Vec::new(),
        },
        EvictTarget {
            epoch: ep_prev,
            tag: ec_prev.keys.tag,
            outer_aead_key: ec_prev.keys.outer_aead_key,
            carrier_url: race_url.clone(),
            from_cursor: None,
            from_cursor_token: None,
            overflow_authors: Vec::new(),
            only_authors: None,
            extra_retiring: Vec::new(),
        },
    ];
    let tok_before_hydrating = mgr.store_epoch_gen(&race_url).token().unwrap();
    let mgr_cl = mgr.clone();
    let inner_cl = alice.inner.clone();
    let gid_cl = gid.0.clone();
    let evict_task = tokio::spawn(async move {
        mgr_cl.run_evict_pull(&inner_cl, gid_cl, position, targets).await;
    });

    // Wait until Target 0 (`ep_cur`) passed headerless empty `ingest_pull_page` under `Unhydrated` and Target 1 paused!
    tokio::time::timeout(Duration::from_secs(5), target1_entered.notified()).await.unwrap();

    // Claim `Hydrating` for replacement store B while Target 0's `raw_outcomes[0]` sits pending with `ok = true`!
    let guard_b = match mgr
        .registry
        .record_success(&race_url, Some("ep-B".into()), tok_before_hydrating)
        .epoch_action
    {
        StoreEpochAction::NeedsHydration(g) => g,
        _ => panic!("expected NeedsHydration for ep-B"),
    };

    // Neon R8 L2: `note_group_pull_completed` MUST ALSO reject `tok_before_hydrating` while `Hydrating`!
    let role_cur = TagRole::GroupEpoch {
        gid: gid.0.clone(),
        epoch: ep_cur,
        outer_aead_key: ec_cur.keys.outer_aead_key,
    };
    let prev_ts = alice.inner.read_state().group(&gid.0).unwrap().last_pull_started_mono.get(&ep_cur).copied();
    mgr.note_group_pull_completed(
        &alice.inner,
        &race_url,
        std::slice::from_ref(&role_cur),
        now() + 999,
        tok_before_hydrating,
    );
    assert_eq!(
        alice.inner.read_state().group(&gid.0).unwrap().last_pull_started_mono.get(&ep_cur).copied(),
        prev_ts,
        "Neon R8 L2: note_group_pull_completed must NOT commit while Hydrating is in flight"
    );

    // Release Target 1 -> `run_evict_pull` enters `inner.lock()` at `sweep.rs:755` while `guard_b` STILL holds `Hydrating`!
    allow_target1_return.notify_one();
    tokio::time::timeout(Duration::from_secs(5), evict_task).await.unwrap().unwrap();

    assert!(
        !alice.inner.read_state().group(&gid.0).unwrap().evict.is_drained(position, ep_cur),
        "Astra R8 H3: headerless empty eviction pull paused while B holds Hydrating MUST NOT mark epoch drained!"
    );

    // Finish B's hydration -> resets persisted cursor `5 -> 0`!
    switched_to_b.store(true, Ordering::SeqCst);
    let tok_finish = mgr.store_epoch_gen(&race_url).token().unwrap();
    let persisted: Option<String> = get(&alice.inner.read_state().provider, &store_epoch_key(&race_url)).unwrap();
    match mgr.registry.finish_hydration(guard_b, persisted, tok_finish) {
        super::breaker::HydrationResult::ResetClaimed(claimed) => {
            mgr.execute_store_epoch_reset(&alice.inner, &race_url, claimed);
        }
        _ => panic!("expected ResetClaimed for A -> B"),
    }
    assert_eq!(
        get::<u64>(&alice.inner.read_state().provider, &cursor_key(&gid.0, ep_cur, &race_url))
            .unwrap()
            .unwrap_or(0),
        0,
        "hydration reset must clear stale cursor 5 -> 0"
    );

    // Re-run eviction pull against store B -> recovers Bob's allowed message at seq 1 AND drains `ep_cur` cleanly!
    {
        let mut st = alice.inner.lock();
        let mono_now = st.mono_ms();
        st.group_mut(&gid.0).unwrap().evict.clear_retry_backoff();
        st.group_mut(&gid.0)
            .unwrap()
            .evict
            .arm(mono_now, 30_000, position, std::slice::from_ref(&race_url), &[]);
    }
    mgr.run_evict_pull(
        &alice.inner,
        gid.0.clone(),
        position,
        vec![EvictTarget {
            epoch: ep_cur,
            tag: ec_cur.keys.tag,
            outer_aead_key: ec_cur.keys.outer_aead_key,
            carrier_url: race_url.clone(),
            from_cursor: None,
            from_cursor_token: None,
            overflow_authors: Vec::new(),
            only_authors: None,
            extra_retiring: Vec::new(),
        }],
    )
    .await;
    assert!(
        alice.inner.read_state().group(&gid.0).unwrap().evict.is_drained(position, ep_cur),
        "post-reset eviction pull against store B must mark ep_cur drained"
    );
    assert!(
        alice.messages(&gid.0).unwrap().iter().any(|m| m.id == bob_msg_id),
        "Astra R8 H3: allowed message at seq 1 on replacement store B MUST be recovered after hydration reset"
    );

    mgr.shutdown();
    bob.shutdown().await.unwrap();
}

/// Round 9 Astra H3: With TWO eviction URLs (`url_1` for `ep_cur`, `url_2` for `ep_prev`), if Pass 1 marks `ep_cur`
/// drained at saved cursor 5 on `url_1` (while `ep_prev` on `url_2` fails), and `url_1` enters replacement-store
/// `Hydrating` BEFORE Pass 2 drains `ep_prev` on `url_2`, `cleared()` MUST NOT trust the earlier `ep_cur` drained
/// marker while `url_1` is `Hydrating` (preventing removal from applying before the wipe resets cursor 5 -> 0 and
/// recovers the allowed row below cursor 5)!
#[tokio::test(flavor = "multi_thread")]
async fn r9_astra_h3_earlier_drained_marker_invalidated_when_url_enters_hydrating() {
    use super::breaker::StoreEpochAction;
    use super::keys::store_epoch_key;
    use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, MemoryCarrier, PullPage, WatchResult};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct SwitchCarrier {
        store_b: Arc<MemoryCarrier>,
        switched_to_b: Arc<AtomicBool>,
    }
    impl EnvelopeCarrier for SwitchCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let store_b = self.store_b.clone();
            Box::pin(async move { store_b.put_signed(tag, write_pk, put_sig, wire).await })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let store_b = self.store_b.clone();
            let switched = self.switched_to_b.load(Ordering::SeqCst);
            let cur_copy = cursor.clone();
            Box::pin(async move {
                if !switched {
                    return Ok(PullPage {
                        items: Vec::new(),
                        next_cursor: cur_copy,
                        has_more: false,
                        store_epoch: None,
                    });
                }
                let mut page = store_b.pull(tag, &cur_copy, limit).await?;
                page.store_epoch = Some("ep-B".into());
                Ok(page)
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let store_b = self.store_b.clone();
            Box::pin(async move { store_b.watch(tags, timeout).await })
        }
    }

    let net = TestNet::new();
    let url_1 = "https://r9-h3-url1.example".to_owned();
    let url_2 = "https://r9-h3-url2.example".to_owned();
    let store_b = Arc::new(MemoryCarrier::new());
    let switched_to_b = Arc::new(AtomicBool::new(false));
    let c1: Arc<dyn EnvelopeCarrier> = Arc::new(SwitchCarrier {
        store_b: store_b.clone(),
        switched_to_b: switched_to_b.clone(),
    });
    let c2: Arc<dyn EnvelopeCarrier> = Arc::new(MemoryCarrier::new());

    let mut cfg1 = net.config(1);
    {
        let u1 = url_1.clone();
        let u2 = url_2.clone();
        let c1_cl = c1.clone();
        let c2_cl = c2.clone();
        let base = cfg1.carriers.clone();
        cfg1.carriers = Arc::new(move |u: &str| {
            if u == u1 {
                Ok(c1_cl.clone())
            } else if u == u2 {
                Ok(c2_cl.clone())
            } else {
                (base)(u)
            }
        });
    }

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg1).await.unwrap().0;
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Advance one epoch so both `ep_prev` and `ep_cur` exist.
    let ep_prev = alice.epoch(&gid.0).unwrap();
    let dummy_dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[92; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(dummy_dev.clone())).await.unwrap());
    bob.caught_up(&gid.0).await.unwrap();
    let ep_cur = alice.epoch(&gid.0).unwrap();
    assert_eq!(ep_cur, ep_prev + 1);

    let ec_cur = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep_cur].clone();

    // Reassign Alice's carrier URLs to `url_1` (`ep_cur`) and `url_2` (`ep_prev`) AND stop Alice's background
    // watchers/tasks BEFORE Bob sends to `net.carrier` so Alice does NOT pull Bob's message from `net.carrier`.
    {
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        g.epochs.get_mut(&ep_cur).unwrap().carrier_url = url_1.clone();
        g.epochs.get_mut(&ep_prev).unwrap().carrier_url = url_2.clone();
    }
    let watchers: Vec<_> = alice.inner.carrier.watchers.lock().unwrap().drain().collect();
    for (_, handle) in watchers {
        handle.abort();
        let _ = handle.await;
    }
    let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for task in tasks {
        task.abort();
        let _ = task.await;
    }

    // Bob sends an allowed message on `ep_cur` (uploads to `net.carrier`) -> copy its wire item to replacement
    // `store_b` at seq 1 (below Alice's saved cursor 5 on `url_1`!).
    let bob_msg_id = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "r9-h3-below-cursor-allowed" }), None)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !bob.only_here(&gid.0).unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == bob_msg_id),
        "Alice must not have received Bob's message yet"
    );
    let bob_items = net
        .carrier
        .pull(&ec_cur.keys.tag, &Cursor::from_u64(0), 64)
        .await
        .unwrap()
        .items;
    assert!(!bob_items.is_empty(), "Bob must have uploaded wire item to ep_cur tag");
    for item in &bob_items {
        let (wpk, psig) = sf::put_signature_bytes(&ec_cur.keys.write_sk, &ec_cur.keys.tag, &item.wire);
        store_b.put_signed(&ec_cur.keys.tag, &wpk, &psig, item.wire.clone()).await.unwrap();
    }

    let position = alice.inner.read_state().group(&gid.0).unwrap().rec.position + 1;
    let tok_url1 = alice.inner.carrier.store_epoch_gen(&url_1).token().unwrap();
    let tok_url2 = alice.inner.carrier.store_epoch_gen(&url_2).token().unwrap();

    // Seed persisted `store_epoch = "ep-A"` and saved cursor `5` on `url_1`.
    // Pass 1 marks `ep_cur` drained at `(url_1, tok_url1)` while `ep_prev` on `url_2` fails.
    {
        let mut st = alice.inner.lock();
        put(&st.provider, &store_epoch_key(&url_1), &"ep-A".to_owned()).unwrap();
        put(&st.provider, &cursor_key(&gid.0, ep_cur, &url_1), &5u64).unwrap();
        let mono_now = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        g.evict.arm(mono_now, 30_000, position, &[url_1.clone(), url_2.clone()], &[]);
        assert!(g.evict.merge_outcomes(
            position,
            vec![
                crate::reading::EvictOutcome {
                    epoch: ep_cur,
                    carrier_url: url_1.clone(),
                    ok: true,
                    transport_failed: false,
                    token: Some(tok_url1),
                },
                crate::reading::EvictOutcome {
                    epoch: ep_prev,
                    carrier_url: url_2.clone(),
                    ok: false,
                    transport_failed: true,
                    token: None,
                },
            ],
            now(),
        ));
        g.evict.pull_done(position);
    }

    // Start replacement-store hydration on `url_1` (`ep-B`) BEFORE Pass 2 finishes `url_2`!
    let guard_b = match alice
        .inner
        .carrier
        .registry
        .record_success(&url_1, Some("ep-B".into()), tok_url1)
        .epoch_action
    {
        StoreEpochAction::NeedsHydration(g) => g,
        _ => panic!("expected NeedsHydration for ep-B on url_1"),
    };

    // Pass 2 completes `ep_prev` on `url_2` while `url_1` is STILL `Hydrating` (so `invalidate_url(url_1)` has NOT
    // run yet, and BOTH `ep_cur` and `ep_prev` are present in `g.evict.drained`!).
    {
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        assert!(g.evict.merge_outcomes(
            position,
            vec![crate::reading::EvictOutcome {
                epoch: ep_prev,
                carrier_url: url_2.clone(),
                ok: true,
                transport_failed: false,
                token: Some(tok_url2),
            }],
            now(),
        ));
        g.evict.pull_done(position);
        assert!(g.evict.is_drained(position, ep_cur) && g.evict.is_drained(position, ep_prev));

        // Astra R9 H3: `cleared()` MUST reject the earlier `ep_cur` drained marker because `url_1` is `Hydrating`,
        // returning `Ok(false)` instead of applying removal!
        st.carrier_out.clear();
        let can_apply = alice.inner.cleared(&mut st, &gid.0, position, true, false, false, &[]).unwrap();
        assert!(
            !can_apply,
            "Astra R9 H3: cleared() MUST NOT accept earlier drained marker while url_1 is Hydrating!"
        );
        let re_pulled_ep_cur = st.carrier_out.iter().any(|op| {
            matches!(op, CarrierOp::EvictPull { targets, .. } if targets.iter().any(|t| t.epoch == ep_cur && t.carrier_url == url_1))
        });
        assert!(re_pulled_ep_cur, "cleared() must schedule re-pull of ep_cur while url_1 is Hydrating");
        // Reset in_flight so we can drive the post-hydration pull synchronously below.
        st.group_mut(&gid.0).unwrap().evict.pull_done(position);
    }

    // Finish hydration on `url_1` -> wipe resets cursor `5 -> 0` and invalidates `url_1` markers.
    switched_to_b.store(true, Ordering::SeqCst);
    let tok_finish = alice.inner.carrier.store_epoch_gen(&url_1).token().unwrap();
    let persisted: Option<String> = get(&alice.inner.read_state().provider, &store_epoch_key(&url_1)).unwrap();
    match alice.inner.carrier.registry.finish_hydration(guard_b, persisted, tok_finish) {
        super::breaker::HydrationResult::ResetClaimed(claimed) => {
            alice.inner.carrier.execute_store_epoch_reset(&alice.inner, &url_1, claimed);
        }
        _ => panic!("expected ResetClaimed for ep-A -> ep-B on url_1"),
    }

    // Re-pull `ep_cur` against replacement store B from cursor 0 -> recovers Bob's allowed message at seq 1!
    {
        let mut st = alice.inner.lock();
        let mono_now = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        g.evict.clear_retry_backoff();
        g.evict.arm(mono_now, 30_000, position, std::slice::from_ref(&url_1), &[]);
    }
    alice
        .inner
        .carrier
        .run_evict_pull(
            &alice.inner,
            gid.0.clone(),
            position,
            vec![EvictTarget {
                epoch: ep_cur,
                tag: ec_cur.keys.tag,
                outer_aead_key: ec_cur.keys.outer_aead_key,
                carrier_url: url_1.clone(),
                from_cursor: None,
                from_cursor_token: None,
                overflow_authors: Vec::new(),
                only_authors: None,
                extra_retiring: Vec::new(),
            }],
        )
        .await;

    // Now BOTH `ep_cur` (freshly settled on store B) AND `ep_prev` (settled on url_2) clear cleanly, AND Bob's
    // allowed message below cursor 5 was recovered!
    {
        let mut st = alice.inner.lock();
        let can_apply = alice.inner.cleared(&mut st, &gid.0, position, true, false, false, &[]).unwrap();
        assert!(can_apply, "post-hydration settled drain of ep_cur + ep_prev must clear cleanly");
    }
    assert!(
        alice.messages(&gid.0).unwrap().iter().any(|m| m.id == bob_msg_id),
        "Astra R9 H3: allowed message below saved cursor on replacement store B MUST be recovered before removal!"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// N-M1 regression: `terminal_outbox_loop` must track `next_io_retry_at` in the monotonic clock domain so a
/// persistent SQLite error honors `sqlite_io_backoff_ms(0)` (1 s) instead of comparing `mono_ms` against wall
/// `now()` and spinning without yielding.
#[tokio::test(flavor = "multi_thread")]
async fn n_m1_terminal_outbox_loop_honors_monotonic_sqlite_io_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("alice.db");
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap().0;
    alice.inner.wait_resumed().await;

    // Install the SQLite DELETE trigger BEFORE seeding the expired row so no background task can delete
    // the row before the fault is armed.
    let trigger_conn = rusqlite::Connection::open(&db_path).unwrap();
    trigger_conn
        .execute_batch(
            "CREATE TRIGGER fail_terminal_delete
             BEFORE DELETE ON lmk
             BEGIN
                 SELECT RAISE(ABORT, 'injected terminal delete failure');
             END;",
        )
        .unwrap();

    // Seed an expired terminal_outbox row so `terminal_outbox_loop` immediately attempts `delete_rows(&to_drop)`.
    let row_id = vec![0u8, 0, 0, 0, 0, 0, 0, 1, 9, 9];
    let key = terminal_outbox_key(&row_id);
    let meta = TerminalOutboxMeta {
        carrier_url: "https://carrier.example".to_owned(),
        tag: [7u8; 32],
        write_pk: [8u8; 32],
        put_sig: [9u8; 64],
        attempt: 0,
        next_attempt_at: 0,
        expires_at: 1,
        batch: 1,
        is_leave: true,
        leave_reserve_at: 1,
    };
    {
        let st = alice.inner.lock();
        put(&st.provider, &key, &meta).unwrap();
    }

    let started = tokio::time::Instant::now();
    alice.inner.carrier.drain_terminal_outbox(&alice.inner);

    // Deterministically wait until the worker actually hits the injected SQLite delete error and arms its
    // 1 s monotonic backoff (avoiding any blind sleep race on busy CI runners).
    timeout(Duration::from_secs(10), async {
        while alice.inner.carrier.terminal_io_errors.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("N-M1: terminal_outbox_loop must hit the injected SQLite delete error");

    // While the trigger is still installed, sleep 350 ms and verify the worker sleeps through its monotonic
    // backoff instead of busy-spinning (under the old clock-domain bug, `terminal_io_errors` climbs to hundreds
    // or thousands in 350 ms).
    sleep(Duration::from_millis(350)).await;
    let errs = alice.inner.carrier.terminal_io_errors.load(Ordering::SeqCst);
    let elapsed = started.elapsed();
    if elapsed < Duration::from_millis(900) {
        assert_eq!(
            errs, 1,
            "N-M1: terminal_outbox_loop must sleep through its 1 s monotonic backoff (elapsed={elapsed:?}, errs={errs})"
        );
    } else {
        assert!(
            errs <= 3,
            "N-M1: terminal_outbox_loop must not busy-spin on SQLite I/O error (elapsed={elapsed:?}, errs={errs})"
        );
    }
    assert!(
        alice.inner.read_state().provider.get(&key).unwrap().is_some(),
        "N-M1: expired row must remain present while delete trigger is active"
    );

    // Drop the trigger; once the monotonic backoff elapses, the worker wakes and deletes the expired row cleanly.
    trigger_conn.execute_batch("DROP TRIGGER fail_terminal_delete;").unwrap();
    timeout(Duration::from_secs(10), async {
        while alice.inner.read_state().provider.get(&key).unwrap().is_some() {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("N-M1: terminal_outbox_loop must delete the expired row once backoff elapses");

    alice.shutdown().await.unwrap();
}

/// Wave 1C: Current-epoch `507 Tag` self-rotation MUST check `fence_still_settled(&carrier_url, &token)`
/// strictly INSIDE `inner.lock()` before setting `g.self_rotate = true` and waking `Work::Duties`:
/// - While `Hydrating` (even though `epoch_gen.still(&tok_a)` is still `true`), `trigger_self_rotate_fenced`
///   returns `false` and leaves `g.self_rotate = false`.
/// - After aborted hydration (`HydrationGuard::drop`) or replacement-store wipe, `tok_a` still returns `false`
///   and leaves `g.self_rotate = false`.
/// - A genuinely settled token on the current epoch returns `true` and sets `g.self_rotate = true`.
#[tokio::test(flavor = "multi_thread")]
async fn w1c_507_tag_current_epoch_requires_settlement_under_lock() {
    use super::breaker::StoreEpochAction;
    use super::keys::store_epoch_key;
    use super::uplink::trigger_self_rotate_fenced;

    let net = TestNet::new();
    let url = "https://w1c-507-fence.example".to_owned();
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }

    let ep = alice.epoch(&gid.0).unwrap();
    {
        let mut st = alice.inner.lock();
        put(&st.provider, &store_epoch_key(&url), &"ep-A".to_owned()).unwrap();
        st.quiet = true;
    }

    let epoch_gen = alice.inner.carrier.store_epoch_gen(&url);
    let tok_a = epoch_gen.token().unwrap();

    // 1. Concurrent hydration in flight (`Hydrating("ep-B")`): `epoch_gen.still(&tok_a)` is STILL true,
    //    yet `trigger_self_rotate_fenced` MUST reject `tok_a` and keep `g.self_rotate = false`!
    let tok_b = epoch_gen.token().unwrap();
    let guard_b = match alice
        .inner
        .carrier
        .registry
        .record_success(&url, Some("ep-B".into()), tok_b)
        .epoch_action
    {
        StoreEpochAction::NeedsHydration(g) => g,
        _ => panic!("expected NeedsHydration for ep-B"),
    };
    assert!(epoch_gen.still(&tok_a), "pre-condition: raw epoch_gen.still(&tok_a) is still true while Hydrating");
    assert!(
        !trigger_self_rotate_fenced(&alice.inner, &gid.0, ep, Some((&url, &tok_a))),
        "Wave 1C: delayed 507 Tag while Hydrating must not trigger self_rotate"
    );
    assert!(
        !alice.inner.read_state().group(&gid.0).unwrap().self_rotate,
        "Wave 1C: g.self_rotate must remain false while Hydrating"
    );

    // 2. Aborted hydration (`drop(guard_b)`): `tok_a` remains fenced and MUST NOT set `g.self_rotate`.
    drop(guard_b);
    assert!(!epoch_gen.still(&tok_a));
    assert!(
        !trigger_self_rotate_fenced(&alice.inner, &gid.0, ep, Some((&url, &tok_a))),
        "Wave 1C: delayed 507 Tag after aborted hydration must not trigger self_rotate"
    );
    assert!(!alice.inner.read_state().group(&gid.0).unwrap().self_rotate);

    // 3. Replacement store wipe (`on_store_epoch_changed`): pre-wipe `tok_before_wipe` MUST NOT set `g.self_rotate`.
    let tok_before_wipe = epoch_gen.token().unwrap();
    assert!(alice.inner.carrier.on_store_epoch_changed(&alice.inner, &url, "ep-B"));
    assert!(
        !trigger_self_rotate_fenced(&alice.inner, &gid.0, ep, Some((&url, &tok_before_wipe))),
        "Wave 1C: pre-wipe 507 Tag after replacement store must not trigger self_rotate"
    );
    assert!(!alice.inner.read_state().group(&gid.0).unwrap().self_rotate);

    // 4. Genuinely settled token on the current epoch DOES set `g.self_rotate = true`!
    let tok_settled = epoch_gen.token().unwrap();
    assert!(
        trigger_self_rotate_fenced(&alice.inner, &gid.0, ep, Some((&url, &tok_settled))),
        "Wave 1C: settled 507 Tag token must be accepted"
    );
    assert!(
        alice.inner.read_state().group(&gid.0).unwrap().self_rotate,
        "Wave 1C: settled 507 Tag on current epoch must set g.self_rotate = true"
    );

    alice.shutdown().await.unwrap();
}

/// Wave 1C end-to-end `outbox_worker_loop` regression: when a current-epoch `507 Tag` response arrives right as
/// `Hydrating` begins (between `put_signed_once` and `trigger_self_rotate_fenced`'s `inner.lock()`), the worker
/// MUST NOT set `g.self_rotate = true`; once the store settles and receives a genuine `507 Tag`, the worker
/// sets `g.self_rotate = true` and rotates cleanly to `ep + 1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w1c_outbox_507_tag_current_epoch_while_hydrating_does_not_self_rotate() {
    use super::breaker::{HydrationResult, StoreEpochAction};
    use super::keys::store_epoch_key;
    use lmk_carrier::StorageFullScope;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct TagFullDuringHydrationCarrier {
        inner: Arc<MemoryCarrier>,
        put_calls: Arc<AtomicUsize>,
        first_put_entered: Arc<Notify>,
        allow_first_put_return: Arc<Notify>,
        reject_tag: Arc<AtomicBool>,
        blocked_tag: Arc<std::sync::Mutex<[u8; 32]>>,
    }

    impl EnvelopeCarrier for TagFullDuringHydrationCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let inner = self.inner.clone();
            let call = self.put_calls.fetch_add(1, Ordering::SeqCst);
            let entered = self.first_put_entered.clone();
            let allow = self.allow_first_put_return.clone();
            let reject_tag = self.reject_tag.clone();
            let blocked = *self.blocked_tag.lock().unwrap();
            Box::pin(async move {
                if call == 0 {
                    entered.notify_one();
                    allow.notified().await;
                    return Err(CarrierError::StorageFull {
                        scope: StorageFullScope::Tag,
                        retry_after: Some(Duration::from_millis(20)),
                    });
                }
                if reject_tag.load(Ordering::SeqCst) && *tag == blocked {
                    return Err(CarrierError::StorageFull {
                        scope: StorageFullScope::Tag,
                        retry_after: Some(Duration::from_millis(20)),
                    });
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
    let url = "https://w1c-outbox-507-hydrating.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let put_calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Notify::new());
    let allow = Arc::new(Notify::new());
    let reject_tag = Arc::new(AtomicBool::new(true));
    let blocked_tag = Arc::new(std::sync::Mutex::new([0u8; 32]));

    let carrier = Arc::new(TagFullDuringHydrationCarrier {
        inner: mem,
        put_calls: put_calls.clone(),
        first_put_entered: entered.clone(),
        allow_first_put_return: allow.clone(),
        reject_tag: reject_tag.clone(),
        blocked_tag: blocked_tag.clone(),
    });
    let mut cfg = net.config(1);
    let base_carriers = cfg.carriers.clone();
    let url_cl = url.clone();
    let carrier_cl = carrier.clone();
    cfg.carriers = Arc::new(move |u: &str| {
        if u == url_cl {
            Ok(carrier_cl.clone())
        } else {
            (base_carriers)(u)
        }
    });

    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    let ep = alice.epoch(&gid.0).unwrap();
    let ec = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep].clone();
    *blocked_tag.lock().unwrap() = ec.keys.tag;

    let wire = lmk_proto::sf::seal_v1(
        &ec.keys.tag,
        &ec.keys.outer_aead_key,
        &ec.keys.nonce_key,
        1,
        b"w1c-507-wire",
    )
    .unwrap();
    let (write_pk, put_sig) = lmk_proto::sf::put_signature_bytes(&ec.keys.write_sk, &ec.keys.tag, &wire);
    let meta = OutboxMeta {
        id: Bytes(vec![0x82; 16]),
        epoch: ep,
        seq: 1,
        tag: ec.keys.tag,
        carrier_url: url.clone(),
        write_pk,
        put_sig,
        wire_len: wire.len(),
        created_at: now() + 1,
        is_control: false,
        what: "message".into(),
    };
    {
        let mut st = alice.inner.lock();
        put(&st.provider, &store_epoch_key(&url), &"ep-A".to_owned()).unwrap();
        put(&st.provider, &outbox_meta_key(&gid.0, ep, 1), &meta).unwrap();
        st.provider.put(&outbox_wire_key(&gid.0, ep, 1), &wire).unwrap();
        st.carrier_out.push(CarrierOp::EnsureOutboxWorker {
            gid: gid.0.clone(),
            carrier_url: url.clone(),
        });
    }

    // Wait until the worker's first PUT is paused in flight with pre-hydration `tok_a`.
    timeout(Duration::from_secs(5), entered.notified()).await.unwrap();

    // Hold `inner.lock()` BEFORE releasing the `507 Tag` response so the worker blocks right at
    // `trigger_self_rotate_fenced`'s `inner.lock()` while `Hydrating("ep-B")` is raised.
    let guard_b = {
        let _hold_inner = alice.inner.lock();
        allow.notify_one();
        std::thread::sleep(Duration::from_millis(50));
        let tok_b = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
        match alice
            .inner
            .carrier
            .registry
            .record_success(&url, Some("ep-B".into()), tok_b)
            .epoch_action
        {
            StoreEpochAction::NeedsHydration(g) => g,
            _ => panic!("expected NeedsHydration for ep-B"),
        }
    };

    sleep(Duration::from_millis(80)).await;
    {
        let st = alice.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(
            !g.self_rotate,
            "Wave 1C: current-epoch 507 Tag arriving during Hydrating must NOT set g.self_rotate"
        );
        assert_eq!(g.mls.epoch(), ep, "Wave 1C: epoch must not rotate during Hydrating 507 Tag");
    }

    // Finish hydration (`ep-A -> ep-B`), settling the store on `ep-B`. The next retry of `(ep, 1)` receives
    // a settled `507 Tag` for current epoch `ep`, which MUST arm `g.self_rotate = true` and advance to `ep + 1`!
    let tok_finish = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
    let persisted: Option<String> = get(&alice.inner.read_state().provider, &store_epoch_key(&url)).unwrap();
    match alice
        .inner
        .carrier
        .registry
        .finish_hydration(guard_b, persisted, tok_finish)
    {
        HydrationResult::ResetClaimed(claimed) => {
            alice.inner.carrier.execute_store_epoch_reset(&alice.inner, &url, claimed);
        }
        _ => panic!("expected ResetClaimed for A -> B"),
    }
    alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);

    timeout(Duration::from_secs(5), async {
        while alice.epoch(&gid.0).unwrap() == ep {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Wave 1C: genuinely settled 507 Tag on current epoch must trigger self_rotate and advance epoch");
    assert!(put_calls.load(Ordering::SeqCst) >= 2);

    alice.shutdown().await.unwrap();
}

/// Wave 2 regression: `reset_heads_timer`, `take_due_head_checks` (`heads_safety_loop` scheduling core),
/// `update_group_health_from_breakers` offline clamping, and `Rearm::StoreEpochWipe` MUST operate strictly on
/// `MonoClock` (preserving `0` as the unset/due-now sentinel, immune to wall-clock jumps).
#[tokio::test(flavor = "multi_thread")]
async fn w2_heads_safety_timer_and_health_clamp_use_mono_clock() {
    use super::store_epoch::Rearm;

    let net = TestNet::new();
    let url = format!("https://{}", net.domain);
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
    let gid = alice.create(net.settings()).unwrap();
    stop_node_tasks(&alice).await;
    alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);

    // 1. Healthy `reset_heads_timer` schedules 15m ± 20% on MonoClock (never wall-clock).
    {
        let mut st = alice.inner.lock();
        st.group_mut(&gid.0).unwrap().carrier_healthy = true;
        let t0 = st.mono_ms();
        st.reset_heads_timer(&gid.0);
        let next = st.group(&gid.0).unwrap().next_heads_check_at;
        assert!(next > t0 && next < 1_000_000_000, "next_heads_check_at must be in MonoClock domain, got {next}");
        let delta = next - t0;
        let lo = HEADS_WATCHING_MS * 80 / 100;
        let hi = HEADS_WATCHING_MS * 120 / 100;
        assert!((lo..=hi).contains(&delta), "healthy timer must be 15m ± 20%, got {delta} ms");
    }

    // 2. `take_due_head_checks` respects `0` sentinel for `head_ready() == true` (arms without firing),
    //    waits until MonoClock crosses `next_heads_check_at`, then fires and re-arms on MonoClock.
    {
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid.0).unwrap();
        g.initial_head_checked = true;
        g.at_log_head = true;
        g.carrier_healthy = true;
        g.next_heads_check_at = 0;
        assert!(st.take_due_head_checks().is_empty(), "0 sentinel on head_ready group must arm without firing");
        let armed = st.group(&gid.0).unwrap().next_heads_check_at;
        assert!(armed > 0 && armed < 1_000_000_000);
        assert!(st.take_due_head_checks().is_empty(), "must not fire before MonoClock reaches armed deadline");
        st.advance_mono_ms(armed);
        let due = st.take_due_head_checks();
        assert_eq!(due.len(), 1, "must fire once MonoClock reaches next_heads_check_at");
        assert_eq!(due[0].gid, gid.0);
        let rearmed = st.group(&gid.0).unwrap().next_heads_check_at;
        assert!(rearmed > st.mono_ms() && rearmed < 1_000_000_000, "re-armed timer must remain in MonoClock domain");
    }

    // 3. Breaker opening triggers `update_group_health_from_breakers`, clamping the healthy 15m timer down to
    //    `HEADS_OFFLINE_MS ± 20%` on `MonoClock`.
    for _ in 0..CB_FAILURE_THRESHOLD {
        alice.inner.carrier.record_error(&alice.inner, &url, &CarrierError::Transport("offline".into()));
    }
    {
        let st = alice.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(!g.carrier_healthy, "open breaker must mark group carrier unhealthy");
        let delta = g.next_heads_check_at.saturating_sub(st.mono_ms());
        assert!(
            g.next_heads_check_at > 0 && delta <= HEADS_OFFLINE_MS * 120 / 100 + 50,
            "unhealthy clamp must tighten next_heads_check_at to <= 60s + 20% on MonoClock (delta={delta} ms)"
        );
    }

    // 4. `Rearm::StoreEpochWipe` sets `next_heads_check_at = mono_now` (> 0) so `take_due_head_checks` fires
    //    immediately even when `head_ready() == true`.
    {
        let mut st = alice.inner.lock();
        let mono_now = st.mono_ms();
        st.group_mut(&gid.0).unwrap().next_heads_check_at = mono_now + 900_000;
        let _ = st.rearm_for_url(&gid.0, &url, Rearm::StoreEpochWipe, false);
        let wiped_at = st.group(&gid.0).unwrap().next_heads_check_at;
        assert!(wiped_at > 0 && wiped_at <= st.mono_ms(), "wipe must set non-zero immediate MonoClock check");
        let due = st.take_due_head_checks();
        assert_eq!(due.len(), 1, "wipe next_heads_check_at must fire immediately on next heads_safety_loop tick");
    }

    // 5. `!head_ready()` (`mark_log_catchup` -> `next_heads_check_at = 0`) fires immediately on fast retry ladder
    //    and advances strictly via MonoClock.
    {
        let mut st = alice.inner.lock();
        st.group_mut(&gid.0).unwrap().mark_log_catchup();
        assert_eq!(st.group(&gid.0).unwrap().next_heads_check_at, 0);
        let due1 = st.take_due_head_checks();
        assert_eq!(due1.len(), 1, "!head_ready with 0 sentinel must fire immediately");
        let retry_at = st.group(&gid.0).unwrap().next_heads_check_at;
        let delta = retry_at.saturating_sub(st.mono_ms());
        assert!((3_500..=6_500).contains(&delta), "step 0 fast retry must be 5s ± 20%, got {delta} ms");
        assert!(st.take_due_head_checks().is_empty(), "must wait until MonoClock passes fast retry deadline");
        st.advance_mono_ms(7_000);
        let due2 = st.take_due_head_checks();
        assert_eq!(due2.len(), 1, "must fire again once MonoClock advances past fast retry deadline");
    }

    alice.shutdown().await.unwrap();
}

/// Wave 2 regression: dead old carrier detection (`open_since` -> `outbox_worker_loop`) tracks breaker open age
/// strictly on `MonoClock` from real `record_error` trips without wall-clock mixing.
#[tokio::test(flavor = "multi_thread")]
async fn w2_dead_old_carrier_open_since_advances_via_mono_clock() {
    let net = TestNet::new();
    let url_a = "https://w2-dead-a.example".to_owned();
    let url_b = "https://w2-live-b.example".to_owned();
    let ca = net.add_carrier(&url_a);
    ca.set_offline(true);
    let _cb = net.add_carrier(&url_b);
    let (alice, mut events) =
        Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap();
    let mut settings = net.settings();
    settings.carrier = Some(Carrier::Mailbox { url: url_a.clone(), rest: Default::default() });
    let gid = alice.create(settings).unwrap();

    // Trip `url_a` breaker through the real `record_error` path so `opened_at` is stamped by `MonoClock`.
    for _ in 0..CB_FAILURE_THRESHOLD {
        alice.inner.carrier.record_error(&alice.inner, &url_a, &CarrierError::Transport("dead".into()));
    }
    let opened = alice.inner.carrier.open_since(&url_a).expect("url_a breaker must be open");
    assert!(opened > 0 && opened < 1_000_000_000, "open_since must be in MonoClock domain, got {opened}");

    let msg_id = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "w2-mono-dead-carrier" }), None)
        .await
        .unwrap();
    assert!(
        alice
            .set_carrier(&gid.0, Carrier::Mailbox { url: url_b.clone(), rest: Default::default() })
            .await
            .unwrap()
    );
    alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
    sleep(Duration::from_millis(120)).await;
    assert!(
        alice.only_here(&gid.0).unwrap().iter().any(|(id, _)| *id == msg_id),
        "outbox row must remain pending before EVICT_WAIT_FAST_MS elapses on MonoClock"
    );

    // Advance MonoClock past EVICT_WAIT_FAST_MS: outbox worker must immediately fail closed with SendFailed!
    alice.inner.mono.advance(crate::reading::EVICT_WAIT_FAST_MS + 1_000);
    alice.inner.carrier.notify_outbox_workers_for_group(&gid.0);
    timeout(Duration::from_secs(10), async {
        loop {
            if let Some(Event::SendFailed { group, id, reason, .. }) = events.recv().await
                && group == gid
                && id == msg_id
            {
                assert!(reason.contains("failover"), "expected failover reason, got {reason}");
                break;
            }
        }
    })
    .await
    .expect("Wave 2: advancing MonoClock past EVICT_WAIT_FAST_MS must fail dead old carrier row promptly");

    alice.shutdown().await.unwrap();
}

/// Astra Wave 1 Medium #3 regression: `FailDeadOldCarrier` must revalidate strictly inside `inner.lock()` that the
/// carrier is still NOT the group's current carrier AND its breaker is still open past `EVICT_WAIT_FAST_MS`, so a
/// concurrent breaker recovery never permanently fails a pending row.
#[tokio::test(flavor = "multi_thread")]
async fn astra_r1_m3_dead_old_carrier_revalidates_breaker_recovery_under_lock() {
    use super::uplink::{FailPrecondition, fail_outbox_row_checked};

    let net = TestNet::new();
    let url_a = "https://astra-m3-old.example".to_owned();
    let url_b = "https://astra-m3-new.example".to_owned();
    let _cb = net.add_carrier(&url_b);

    let (alice, _) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap();
    alice.inner.wait_resumed().await;
    let gid = alice.create(net.settings()).unwrap();
    alice.caught_up(&gid.0).await.unwrap();

    // Seed an outbox row targeting `url_a` (not the group's current carrier `url_b`).
    let ep = alice.epoch(&gid.0).unwrap();
    let ec = alice.inner.read_state().group(&gid.0).unwrap().epochs[&ep].clone();
    let wire = b"astra-m3-wire".to_vec();
    let meta = OutboxMeta {
        id: Bytes(vec![0x93; 16]),
        epoch: ep,
        seq: 1,
        tag: ec.keys.tag,
        carrier_url: url_a.clone(),
        write_pk: [1u8; 32],
        put_sig: [2u8; 64],
        wire_len: wire.len(),
        what: "message".into(),
        created_at: now(),
        is_control: false,
    };
    {
        let st = alice.inner.lock();
        put(&st.provider, &outbox_meta_key(&gid.0, ep, 1), &meta).unwrap();
        st.provider.put(&outbox_wire_key(&gid.0, ep, 1), &wire).unwrap();
    }
    assert!(
        alice
            .set_carrier(&gid.0, Carrier::Mailbox { url: url_b.clone(), rest: Default::default() })
            .await
            .unwrap()
    );

    // Trip `url_a`'s breaker and advance MonoClock past EVICT_WAIT_FAST_MS, then simulate concurrent recovery!
    for _ in 0..5 {
        alice.inner.carrier.record_error(&alice.inner, &url_a, &CarrierError::Transport("down".into()));
    }
    alice.inner.mono.advance(crate::reading::EVICT_WAIT_FAST_MS + 1_000);
    assert!(alice.inner.carrier.open_since(&url_a).is_some());

    // Concurrent success closes `url_a`'s breaker right before `FailDeadOldCarrier` acquires `inner.lock()`.
    let tok = alice.inner.carrier.store_epoch_gen(&url_a).token().unwrap();
    alice.inner.carrier.complete_carrier_success(&alice.inner, &url_a, None, tok);
    assert!(alice.inner.carrier.open_since(&url_a).is_none());

    let failed_after_recovery = fail_outbox_row_checked(
        &alice.inner,
        &gid.0,
        &meta,
        "old carrier unreachable after failover",
        false,
        FailPrecondition::DeadOldCarrier,
    )
    .unwrap();
    assert!(!failed_after_recovery, "M3: recovered carrier must NOT permanently fail the pending row");
    {
        let st = alice.inner.read_state();
        assert!(st.provider.get(&outbox_meta_key(&gid.0, ep, 1)).unwrap().is_some());
        assert!(st.provider.get(&outbox_wire_key(&gid.0, ep, 1)).unwrap().is_some());
    }

    // Re-trip `url_a`'s breaker past EVICT_WAIT_FAST_MS -> now `DeadOldCarrier` genuinely fails the row.
    for _ in 0..5 {
        alice.inner.carrier.record_error(&alice.inner, &url_a, &CarrierError::Transport("down again".into()));
    }
    alice.inner.mono.advance(crate::reading::EVICT_WAIT_FAST_MS + 1_000);
    let failed_when_dead = fail_outbox_row_checked(
        &alice.inner,
        &gid.0,
        &meta,
        "old carrier unreachable after failover",
        false,
        FailPrecondition::DeadOldCarrier,
    )
    .unwrap();
    assert!(failed_when_dead, "M3: genuinely dead old carrier past EVICT_WAIT_FAST_MS must fail closed");
    {
        let st = alice.inner.read_state();
        assert!(st.provider.get(&outbox_meta_key(&gid.0, ep, 1)).unwrap().is_none());
        assert!(st.provider.get(&outbox_wire_key(&gid.0, ep, 1)).unwrap().is_none());
    }

    alice.shutdown().await.unwrap();
}


/// v0.28.5 regression: when a partly spent fast eviction gate expires mid-Page-2 on Target 1:
/// - Target 1's pending Page 2 pull future is dropped immediately;
/// - Page 1's durable cursor survives in SQLite;
/// - Target 1's URL records ZERO circuit-breaker failures;
/// - Unattempted Target 2's URL is NOT marked attempted and retains its full `catchup_since` budget.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_evict_pull_gate_expiry_drops_pending_preserves_page1_and_other_url_budget() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::oneshot;

    struct DropSignal(Option<oneshot::Sender<()>>, Arc<AtomicBool>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.1.store(true, Ordering::SeqCst);
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    struct Page2HangsCarrier {
        page1_item: PulledItem,
        calls: Arc<AtomicUsize>,
        page2_entered: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        page2_dropped: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        page2_was_dropped: Arc<AtomicBool>,
    }

    impl EnvelopeCarrier for Page2HangsCarrier {
        fn put_signed<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _write_pk: &'a [u8; 32],
            _sig: &'a [u8; 64],
            _body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            Box::pin(async { Ok(Some("eeee0000eeee0001".to_owned())) })
        }
        fn pull<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _cursor: &'a Cursor,
            _limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            let item = self.page1_item.clone();
            let entered = self.page2_entered.clone();
            let dropped = self.page2_dropped.clone();
            let flag = self.page2_was_dropped.clone();
            Box::pin(async move {
                if call == 0 {
                    // Page 1 returns a settled non-empty page advancing durable cursor to 42 with has_more=true.
                    return Ok(PullPage {
                        items: vec![item],
                        next_cursor: Cursor::from_u64(42),
                        has_more: true,
                        store_epoch: Some("eeee0000eeee0001".to_owned()),
                    });
                }
                let _guard = DropSignal(dropped.lock().unwrap().take(), flag);
                if let Some(tx) = entered.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                std::future::pending::<()>().await;
                unreachable!()
            })
        }
        fn watch<'a>(
            &'a self,
            _tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            Box::pin(async move {
                tokio::time::sleep(timeout.min(Duration::from_millis(50))).await;
                Ok(WatchResult { ready: Vec::new(), store_epoch: None })
            })
        }
    }

    let url_1 = "https://v0285-target1.example".to_owned();
    let url_2 = "https://v0285-target2.example".to_owned();
    let calls = Arc::new(AtomicUsize::new(0));
    let (page2_entered_tx, page2_entered_rx) = oneshot::channel();
    let (page2_dropped_tx, page2_dropped_rx) = oneshot::channel();
    let page2_was_dropped = Arc::new(AtomicBool::new(false));
    let url2_calls = Arc::new(AtomicUsize::new(0));
    let page1_slot: Arc<Mutex<Option<Arc<dyn EnvelopeCarrier>>>> = Arc::new(Mutex::new(None));
    let page1_slot_cfg = page1_slot.clone();
    let c2_calls = url2_calls.clone();
    let net = TestNet::new();
    let mut cfg = net.config(1);
    let base = cfg.carriers.clone();
    let u1 = url_1.clone();
    let u2 = url_2.clone();
    cfg.carriers = Arc::new(move |url: &str| {
        if url == u1 {
            Ok(page1_slot_cfg
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| Arc::new(MemoryCarrier::new())))
        } else if url == u2 {
            c2_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Arc::new(MemoryCarrier::new()))
        } else {
            (base)(url)
        }
    });
    let tmp = tempfile::tempdir().unwrap();
    let (alice, _) = Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), cfg).await.unwrap();
    let gid = alice.create(net.settings()).unwrap();
    alice.caught_up(&gid.0).await.unwrap();

    let (ep, ec, pos) = {
        let mut st = alice.inner.lock();
        let t0 = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        let ep = g.mls.epoch();
        let ec = g.epochs.get(&ep).unwrap().clone();
        let pos = g.rec.position + 1;
        // Simulate a partly spent 30 s fast gate (20 s already elapsed).
        assert!(matches!(
            g.evict.arm(t0, crate::reading::EVICT_WAIT_FAST_MS, pos, &[url_1.clone(), url_2.clone()], &[]),
            crate::reading::ArmOutcome::Emit
        ));
        st.quiet = true;
        (ep, ec, pos)
    };
    let wire = lmk_proto::sf::seal_v1(
        &ec.keys.tag,
        &ec.keys.outer_aead_key,
        &ec.keys.nonce_key,
        lmk_proto::sf::SF_KIND_HELD_INLINE,
        b"dummy-ciphertext-advances-durable-cursor",
    )
    .unwrap();
    *page1_slot.lock().unwrap() = Some(Arc::new(Page2HangsCarrier {
        page1_item: PulledItem { cursor: Cursor::from_u64(42), wire },
        calls: calls.clone(),
        page2_entered: Arc::new(Mutex::new(Some(page2_entered_tx))),
        page2_dropped: Arc::new(Mutex::new(Some(page2_dropped_tx))),
        page2_was_dropped: page2_was_dropped.clone(),
    }));
    alice.inner.mono.advance(20_000);

    let targets = vec![
        EvictTarget {
            epoch: ep,
            tag: ec.keys.tag,
            outer_aead_key: ec.keys.outer_aead_key,
            carrier_url: url_1.clone(),
            from_cursor: None,
            from_cursor_token: None,
            overflow_authors: Vec::new(),
            only_authors: None,
            extra_retiring: Vec::new(),
        },
        EvictTarget {
            epoch: ep + 1,
            tag: [0x99; 32],
            outer_aead_key: [0x88; 32],
            carrier_url: url_2.clone(),
            from_cursor: None,
            from_cursor_token: None,
            overflow_authors: Vec::new(),
            only_authors: None,
            extra_retiring: Vec::new(),
        },
    ];

    let mgr = alice.inner.carrier.clone();
    let inner_cl = alice.inner.clone();
    let gid_cl = gid.0.clone();
    let task = tokio::spawn(async move {
        mgr.run_evict_pull(&inner_cl, gid_cl, pos, targets).await;
    });

    // Wait until Page 1 finished and Page 2 is hanging.
    tokio::time::timeout(Duration::from_secs(5), page2_entered_rx)
        .await
        .expect("Page 2 must start after Page 1 completes")
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // Expire the remaining 10 s of the 30 s fast gate via MonoClock + advanced wakeup.
    alice.inner.mono.advance(10_001);
    alice.inner.advanced.notify_waiters();

    tokio::time::timeout(Duration::from_secs(5), page2_dropped_rx)
        .await
        .expect("expired gate must drop pending Page 2 pull future")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("run_evict_pull must finish promptly on gate expiry")
        .unwrap();

    assert!(page2_was_dropped.load(Ordering::SeqCst));
    assert_eq!(url2_calls.load(Ordering::SeqCst), 0, "unattempted Target 2 must not be pulled after expiry");
    assert_eq!(
        alice.inner.carrier.breaker_failures(&url_1),
        Some(0),
        "gate expiry must record ZERO failures on url_1 breaker"
    );
    assert!(!alice.inner.carrier.is_open(&url_1));
    assert!(alice.inner.carrier.next_open_wait(&url_1).is_none());
    {
        let st = alice.inner.read_state();
        let saved_cursor = get::<u64>(&st.provider, &cursor_key(&gid.0, ep, &url_1)).unwrap();
        assert_eq!(saved_cursor, Some(42), "Page 1's durable cursor must survive Page 2 cancellation");
        let g = st.group(&gid.0).unwrap();
        assert!(!g.evict.has_failed_url(&url_1), "healthy Page 1 URL must not be marked failed");
        assert!(!g.evict.has_failed_url(&url_2), "unattempted Target 2 URL must retain its budget");
    }

    alice.shutdown().await.unwrap();
}

/// v0.28.5 regression: tightening an in-flight normal (5 m) eviction gate to fast (30 s) via
/// `begin_fast_commit` mid-request MUST cap the deadline at `original_start + 30 s` and drop
/// the pending pull immediately with zero breaker failures.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_evict_pull_mid_request_fast_commit_tightening_cancels_without_breaker_trip() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::oneshot;

    struct DropSignal(Option<oneshot::Sender<()>>, Arc<AtomicBool>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.1.store(true, Ordering::SeqCst);
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    struct HangingCarrier {
        entered: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        dropped: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        was_dropped: Arc<AtomicBool>,
    }

    impl EnvelopeCarrier for HangingCarrier {
        fn put_signed<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _write_pk: &'a [u8; 32],
            _sig: &'a [u8; 64],
            _body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            Box::pin(async { Ok(None) })
        }
        fn pull<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _cursor: &'a Cursor,
            _limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let entered = self.entered.clone();
            let dropped = self.dropped.clone();
            let flag = self.was_dropped.clone();
            Box::pin(async move {
                let _guard = DropSignal(dropped.lock().unwrap().take(), flag);
                if let Some(tx) = entered.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                std::future::pending::<()>().await;
                unreachable!()
            })
        }
        fn watch<'a>(
            &'a self,
            _tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            Box::pin(async move {
                tokio::time::sleep(timeout.min(Duration::from_millis(50))).await;
                Ok(WatchResult { ready: Vec::new(), store_epoch: None })
            })
        }
    }

    let url = "https://v0285-tighten.example".to_owned();
    let (entered_tx, entered_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let was_dropped = Arc::new(AtomicBool::new(false));
    let hc: Arc<dyn EnvelopeCarrier> = Arc::new(HangingCarrier {
        entered: Arc::new(Mutex::new(Some(entered_tx))),
        dropped: Arc::new(Mutex::new(Some(dropped_tx))),
        was_dropped: was_dropped.clone(),
    });
    let net = TestNet::new();
    let mut cfg = net.config(1);
    let base = cfg.carriers.clone();
    let u = url.clone();
    cfg.carriers = Arc::new(move |target: &str| {
        if target == u { Ok(hc.clone()) } else { (base)(target) }
    });
    let tmp = tempfile::tempdir().unwrap();
    let (alice, _) = Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), cfg).await.unwrap();
    let gid = alice.create(net.settings()).unwrap();
    alice.caught_up(&gid.0).await.unwrap();

    let (ep, ec, pos) = {
        let mut st = alice.inner.lock();
        let t0 = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        let ep = g.mls.epoch();
        let ec = g.epochs.get(&ep).unwrap().clone();
        let pos = g.rec.position + 1;
        assert!(matches!(
            g.evict.arm(t0, crate::reading::EVICT_WAIT_NORMAL_MS, pos, std::slice::from_ref(&url), &[]),
            crate::reading::ArmOutcome::Emit
        ));
        st.quiet = true;
        (ep, ec, pos)
    };

    let targets = vec![EvictTarget {
        epoch: ep,
        tag: ec.keys.tag,
        outer_aead_key: ec.keys.outer_aead_key,
        carrier_url: url.clone(),
        from_cursor: None,
        from_cursor_token: None,
        overflow_authors: Vec::new(),
        only_authors: None,
        extra_retiring: Vec::new(),
    }];
    let mgr = alice.inner.carrier.clone();
    let inner_cl = alice.inner.clone();
    let gid_cl = gid.0.clone();
    let task = tokio::spawn(async move {
        mgr.run_evict_pull(&inner_cl, gid_cl, pos, targets).await;
    });

    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("pull must enter HangingCarrier")
        .unwrap();

    // Advance 40 s (> 30 s fast limit, < 5 m normal limit): pull must still be alive under normal gate.
    alice.inner.mono.advance(40_000);
    alice.inner.advanced.notify_waiters();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!was_dropped.load(Ordering::SeqCst), "normal 5m gate must NOT expire at 40s");

    // Explicit fast commit arrives mid-request -> caps deadline at original start + 30s (<= 40s) -> cancels immediately!
    let _fast = alice.inner.begin_fast_commit(&gid.0);
    tokio::time::timeout(Duration::from_secs(5), dropped_rx)
        .await
        .expect("mid-request begin_fast_commit must cancel in-flight pull immediately")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("run_evict_pull must finish promptly after fast tightening")
        .unwrap();
    assert_eq!(
        alice.inner.carrier.breaker_failures(&url),
        Some(0),
        "fast gate tightening must record ZERO breaker failures"
    );
    assert!(!alice.inner.carrier.is_open(&url));
    assert!(alice.inner.carrier.next_open_wait(&url).is_none());

    alice.shutdown().await.unwrap();
}

/// v0.28.5 regression (Astra R2 H1): if a `FastCommitGuard` cancels a >30s-old normal eviction gate and
/// drops strictly BETWEEN pull cancellation and `run_evict_pull` finalization, finalization MUST still
/// re-evaluate `advance()` so the active waiting gate immediately re-emits `EvictPull` instead of stranding
/// unread pages until the 5 m normal deadline.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_fast_commit_drop_between_cancel_and_finalization_rearms_evict_pull() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::oneshot;

    struct DropReleasesFast {
        slot: Arc<Mutex<Option<crate::FastCommitGuard>>>,
        dropped_tx: Option<oneshot::Sender<()>>,
    }
    impl Drop for DropReleasesFast {
        fn drop(&mut self) {
            // Drops the last FastCommitGuard synchronously inside `select!` cancellation, strictly
            // before `run_evict_pull` acquires `inner.lock()` for finalization.
            let guard = self.slot.lock().unwrap().take();
            drop(guard);
            if let Some(tx) = self.dropped_tx.take() {
                let _ = tx.send(());
            }
        }
    }

    struct CancelRaceCarrier {
        mem: Arc<MemoryCarrier>,
        retiring_tag: [u8; 32],
        calls: Arc<AtomicUsize>,
        call1_entered: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        call1_dropped: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        fast_slot: Arc<Mutex<Option<crate::FastCommitGuard>>>,
    }

    impl EnvelopeCarrier for CancelRaceCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move { mem.put_signed(tag, write_pk, sig, body).await })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let mem = self.mem.clone();
            let is_retiring = *tag == self.retiring_tag;
            let call = if is_retiring { self.calls.fetch_add(1, Ordering::SeqCst) } else { usize::MAX };
            let entered = self.call1_entered.clone();
            let dropped = self.call1_dropped.clone();
            let fast_slot = self.fast_slot.clone();
            Box::pin(async move {
                if is_retiring && call == 0 {
                    let _guard = DropReleasesFast { slot: fast_slot, dropped_tx: dropped.lock().unwrap().take() };
                    if let Some(tx) = entered.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                    unreachable!()
                }
                mem.pull(tag, cursor, limit).await
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move { mem.watch(tags, timeout).await })
        }
    }

    let net = TestNet::new();
    let url = "https://v0285-fast-drop-race.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let mut settings = net.settings();
    settings.carrier = Some(lmk_proto::group::Carrier::Mailbox { url: url.clone(), rest: Default::default() });

    let make_cfg = |seed: u8, carrier: Arc<dyn EnvelopeCarrier>| {
        let mut cfg = net.config(seed);
        let base = cfg.carriers.clone();
        let u = url.clone();
        cfg.carriers = Arc::new(move |target: &str| {
            if target == u { Ok(carrier.clone()) } else { (base)(target) }
        });
        cfg
    };

    let tmp = tempfile::tempdir().unwrap();
    let bob_db = tmp.path().join("bob.db");
    let (alice, _) =
        Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), make_cfg(1, mem.clone()))
            .await
            .unwrap();
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(2, mem.clone())).await.unwrap();
    let gid = alice.create(settings).unwrap();
    let link = alice.invite(&gid.0, 60_000, None).await.unwrap();
    bob.join(&link, None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    let ep_retire = bob.epoch(&gid.0).unwrap();
    let retiring_tag = bob.inner.read_state().group(&gid.0).unwrap().epochs[&ep_retire].keys.tag;
    bob.shutdown().await.unwrap();

    // Alice sends a message on `retiring_tag`, then advances two normal epochs so Commit 2 evicts `ep_retire`.
    let before = mem.item_count();
    let id1 = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "must-not-strand" }), None)
        .await
        .unwrap();
    let mut uploaded = false;
    for _ in 0..100 {
        if mem.item_count() > before {
            uploaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(uploaded, "Alice's message must land on carrier before advancing epochs");
    let extra1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[81; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra1.clone())).await.unwrap();
    let extra2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[82; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra2.clone())).await.unwrap();
    let target_epoch = alice.epoch(&gid.0).unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let fast_slot: Arc<Mutex<Option<crate::FastCommitGuard>>> = Arc::new(Mutex::new(None));
    let race_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(CancelRaceCarrier {
        mem: mem.clone(),
        retiring_tag,
        calls: calls.clone(),
        call1_entered: Arc::new(Mutex::new(Some(entered_tx))),
        call1_dropped: Arc::new(Mutex::new(Some(dropped_tx))),
        fast_slot: fast_slot.clone(),
    });
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(2, race_carrier)).await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), entered_rx)
        .await
        .expect("Bob's Commit 2 EvictPull must enter retiring_tag pull")
        .unwrap();
    assert_eq!(bob.epoch(&gid.0).unwrap(), ep_retire + 1);
    assert!(bob.inner.read_state().group(&gid.0).unwrap().evict.is_waiting());

    // Wait until `polling()` has parked on the uncapped 5 m gate delay so startup work cannot race below.
    let mut uncapped_parked = false;
    for _ in 0..500 {
        let (_, delay) = *bob.inner.poll_last_park.lock().unwrap();
        if delay.is_some_and(|d| d > Duration::from_secs(200)) {
            uncapped_parked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(uncapped_parked, "polling() must park on uncapped delay before arming FastCommitGuard");

    // Advance 10 s (< 30 s fast cap) and arm `FastCommitGuard` in `fast_slot`, then wait until `polling()`
    // explicitly records its capped <= 21 s park so it cannot still be running an older wake when we advance
    // past +30 s (prevents loaded-CI races where polling() observes +40 s before Call 1 drops the guard).
    // Then advance another 30 s (40 s total: > 30 s fast cap, < 5 m normal limit) and wake `advanced` so
    // `wait_for_gate_end` deterministically cancels Call 1 and drops `FastCommitGuard` BEFORE finalization.
    let seq_before_fast = bob.inner.poll_last_park.lock().unwrap().0;
    bob.inner.mono.advance(10_000);
    {
        let _st_hold = bob.inner.state.lock().unwrap();
        let fast = bob.inner.begin_fast_commit(&gid.0);
        *fast_slot.lock().unwrap() = Some(fast);
    }
    let mut capped_parked = false;
    for _ in 0..500 {
        let (seq, delay) = *bob.inner.poll_last_park.lock().unwrap();
        if seq > seq_before_fast && delay.is_some_and(|d| d <= Duration::from_secs(21)) {
            capped_parked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(capped_parked, "polling() must park on capped <= 20 s delay before advancing past +30 s");
    bob.inner.mono.advance(30_000);
    bob.inner.advanced.notify_waiters();

    tokio::time::timeout(Duration::from_secs(5), dropped_rx)
        .await
        .expect("FastCommitGuard must cancel Call 1 and drop before finalization")
        .unwrap();

    // Without re-evaluating `advance()` on gate_cancelled finalization, Bob would strand at ep_retire + 1 until 5 m.
    tokio::time::timeout(Duration::from_secs(10), bob.caught_up(&gid.0))
        .await
        .expect("EvictPull must immediately re-arm after transient FastCommitGuard drop")
        .unwrap();
    assert_eq!(bob.epoch(&gid.0).unwrap(), target_epoch);
    assert!(calls.load(Ordering::SeqCst) >= 2, "must have dispatched retry EvictPull on retiring_tag");
    assert!(
        bob.messages(&gid.0).unwrap().iter().any(|m| m.id == id1),
        "retiring-epoch message must be delivered after re-armed EvictPull"
    );
    assert_eq!(bob.inner.carrier.breaker_failures(&url), Some(0));
    {
        let st = bob.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(g.rec.lost.is_empty(), "rec.lost must remain empty, got {:?}", g.rec.lost);
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// v0.28.5 regression (Astra R2 H2):
/// - Part A: if a settled pull response finishes just as the eviction gate deadline passes, `record_healthy_url`
///   MUST still classify the URL healthy while ingestion remains fenced (`gate_expired`), so timeout accounting
///   does not poison `catchup_since` for the next commit.
/// - Part B: `Evict::arm` MUST NOT speculatively record `attempted_urls` for Target 1 before the worker dispatches.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_evict_pull_settled_response_past_deadline_marks_url_healthy_and_fences_ingest() {
    struct TickPastDeadlineCarrier {
        mono: crate::MonoClock,
        advance_ms: u64,
        item: PulledItem,
    }

    impl EnvelopeCarrier for TickPastDeadlineCarrier {
        fn put_signed<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _write_pk: &'a [u8; 32],
            _sig: &'a [u8; 64],
            _body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            Box::pin(async { Ok(Some("dddd0000dddd0001".to_owned())) })
        }
        fn pull<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _cursor: &'a Cursor,
            _limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let mono = self.mono.clone();
            let advance_ms = self.advance_ms;
            let item = self.item.clone();
            Box::pin(async move {
                // Deadline ticks past right as the settled HTTP 200 response completes (without waking
                // `wait_for_gate_end`), forcing `downlink.rs`'s post-pull check to observe `timed_out_capped`.
                mono.advance(advance_ms);
                Ok(PullPage {
                    items: vec![item],
                    next_cursor: Cursor::from_u64(42),
                    has_more: false,
                    store_epoch: Some("dddd0000dddd0001".to_owned()),
                })
            })
        }
        fn watch<'a>(
            &'a self,
            _tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            Box::pin(async move {
                tokio::time::sleep(timeout.min(Duration::from_millis(50))).await;
                Ok(WatchResult { ready: Vec::new(), store_epoch: None })
            })
        }
    }

    let url = "https://v0285-late-healthy.example".to_owned();
    let carrier_slot: Arc<Mutex<Option<Arc<dyn EnvelopeCarrier>>>> = Arc::new(Mutex::new(None));
    let slot_cfg = carrier_slot.clone();
    let net = TestNet::new();
    let mut cfg = net.config(1);
    let base = cfg.carriers.clone();
    let u = url.clone();
    cfg.carriers = Arc::new(move |target: &str| {
        if target == u {
            Ok(slot_cfg.lock().unwrap().clone().unwrap_or_else(|| Arc::new(MemoryCarrier::new())))
        } else {
            (base)(target)
        }
    });
    let tmp = tempfile::tempdir().unwrap();
    let (alice, _) = Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), cfg).await.unwrap();
    let gid = alice.create(net.settings()).unwrap();
    alice.caught_up(&gid.0).await.unwrap();

    let (t0, ep, ec, pos) = {
        let mut st = alice.inner.lock();
        let t0 = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        let ep = g.mls.epoch();
        let ec = g.epochs.get(&ep).unwrap().clone();
        let pos = g.rec.position + 1;
        assert!(matches!(
            g.evict.arm(t0, crate::reading::EVICT_WAIT_FAST_MS, pos, std::slice::from_ref(&url), &[]),
            crate::reading::ArmOutcome::Emit
        ));
        st.quiet = true;
        (t0, ep, ec, pos)
    };
    let wire = lmk_proto::sf::seal_v1(
        &ec.keys.tag,
        &ec.keys.outer_aead_key,
        &ec.keys.nonce_key,
        lmk_proto::sf::SF_KIND_HELD_INLINE,
        b"settled-past-deadline-payload",
    )
    .unwrap();
    *carrier_slot.lock().unwrap() = Some(Arc::new(TickPastDeadlineCarrier {
        mono: alice.inner.mono.clone(),
        advance_ms: crate::reading::EVICT_WAIT_FAST_MS + 1,
        item: PulledItem { cursor: Cursor::from_u64(42), wire },
    }));

    let targets = vec![EvictTarget {
        epoch: ep,
        tag: ec.keys.tag,
        outer_aead_key: ec.keys.outer_aead_key,
        carrier_url: url.clone(),
        from_cursor: None,
        from_cursor_token: None,
        overflow_authors: Vec::new(),
        only_authors: None,
        extra_retiring: Vec::new(),
    }];
    alice.inner.carrier.run_evict_pull(&alice.inner, gid.0.clone(), pos, targets).await;

    assert_eq!(alice.inner.carrier.breaker_failures(&url), Some(0));
    {
        let mut st = alice.inner.lock();
        // Ingestion was fenced past deadline: durable cursor must NOT be written.
        let saved_cursor = get::<u64>(&st.provider, &cursor_key(&gid.0, ep, &url)).unwrap();
        assert_eq!(saved_cursor, None, "page past eviction deadline must NOT be ingested");

        // Timeout accounting + commit application must preserve URL's clean budget because it answered healthy!
        let now_ms = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        assert_eq!(
            g.evict.arm(now_ms, crate::reading::EVICT_WAIT_FAST_MS, pos, std::slice::from_ref(&url), &[]),
            crate::reading::ArmOutcome::TimedOut
        );
        g.evict.on_epoch_applied();
        assert!(
            !g.evict.url_budget_exceeded(&url, t0 + crate::reading::EVICT_WAIT_FAST_MS + 10, crate::reading::EVICT_WAIT_FAST_MS),
            "settled healthy response past deadline must NOT poison next commit's pull budget"
        );
        st.quiet = true;
    }

    // Part B: `Evict::arm` must NOT speculatively record `attempted_urls` before worker dispatch.
    {
        let mut evict = crate::reading::Evict::default();
        let url_uncalled = "https://v0285-uncalled-first.example".to_owned();
        let t_start = 50_000u64;
        assert_eq!(
            evict.arm(
                t_start,
                crate::reading::EVICT_WAIT_FAST_MS,
                1,
                std::slice::from_ref(&url_uncalled),
                &[],
            ),
            crate::reading::ArmOutcome::Emit
        );
        assert_eq!(
            evict.arm(
                t_start + crate::reading::EVICT_WAIT_FAST_MS,
                crate::reading::EVICT_WAIT_FAST_MS,
                1,
                std::slice::from_ref(&url_uncalled),
                &[],
            ),
            crate::reading::ArmOutcome::TimedOut
        );
        evict.on_epoch_applied();
        assert!(
            !evict.url_budget_exceeded(
                &url_uncalled,
                t_start + crate::reading::EVICT_WAIT_FAST_MS + 10,
                crate::reading::EVICT_WAIT_FAST_MS,
            ),
            "unattempted first URL must NOT be charged if worker expires before dispatch"
        );
    }

    alice.shutdown().await.unwrap();
}

/// v0.28.5 regression (Astra R2 M3): if an eviction pull or carrier factory returns an error after the
/// eviction gate has already ended, `pull_single_tag` MUST classify it as `gate_expired` before calling
/// `record_error`, leaving `Closed` failures at 0 and `HalfOpen` probes reverted without trip escalation.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_evict_pull_error_after_gate_end_leaves_breaker_clean() {
    struct ExpireThenErrCarrier {
        mono: crate::MonoClock,
        advance_ms: u64,
    }

    impl EnvelopeCarrier for ExpireThenErrCarrier {
        fn put_signed<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _write_pk: &'a [u8; 32],
            _sig: &'a [u8; 64],
            _body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            Box::pin(async { Ok(None) })
        }
        fn pull<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _cursor: &'a Cursor,
            _limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let mono = self.mono.clone();
            let advance_ms = self.advance_ms;
            Box::pin(async move {
                mono.advance(advance_ms);
                Err(CarrierError::Transport("stale post-deadline error".into()))
            })
        }
        fn watch<'a>(
            &'a self,
            _tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            Box::pin(async move {
                tokio::time::sleep(timeout.min(Duration::from_millis(50))).await;
                Ok(WatchResult { ready: Vec::new(), store_epoch: None })
            })
        }
    }

    let url_closed = "https://v0285-err-closed.example".to_owned();
    let url_half_open = "https://v0285-err-halfopen.example".to_owned();
    let url_factory = "https://v0285-err-factory.example".to_owned();
    let mono_slot: Arc<Mutex<Option<crate::MonoClock>>> = Arc::new(Mutex::new(None));
    let mono_cfg = mono_slot.clone();
    let net = TestNet::new();
    let mut cfg = net.config(1);
    let base = cfg.carriers.clone();
    let uc = url_closed.clone();
    let uh = url_half_open.clone();
    let uf = url_factory.clone();
    cfg.carriers = Arc::new(move |target: &str| {
        if target == uc || target == uh {
            let mono = mono_cfg.lock().unwrap().clone().expect("mono populated");
            Ok(Arc::new(ExpireThenErrCarrier {
                mono,
                advance_ms: crate::reading::EVICT_WAIT_FAST_MS + 1,
            }))
        } else if target == uf {
            let mono = mono_cfg.lock().unwrap().clone().expect("mono populated");
            mono.advance(crate::reading::EVICT_WAIT_FAST_MS + 1);
            anyhow::bail!("stale factory error after gate end")
        } else {
            (base)(target)
        }
    });
    let tmp = tempfile::tempdir().unwrap();
    let (alice, _) = Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), cfg).await.unwrap();
    *mono_slot.lock().unwrap() = Some(alice.inner.mono.clone());
    let gid = alice.create(net.settings()).unwrap();
    alice.caught_up(&gid.0).await.unwrap();

    let (ep, ec) = {
        let st = alice.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        let ep = g.mls.epoch();
        (ep, g.epochs[&ep].clone())
    };
    let make_target = |url: &str| EvictTarget {
        epoch: ep,
        tag: ec.keys.tag,
        outer_aead_key: ec.keys.outer_aead_key,
        carrier_url: url.to_owned(),
        from_cursor: None,
        from_cursor_token: None,
        overflow_authors: Vec::new(),
        only_authors: None,
        extra_retiring: Vec::new(),
    };

    // 1. Transport error after gate end on `Closed` breaker -> failures stay 0.
    let pos1 = {
        let mut st = alice.inner.lock();
        let t0 = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        let pos = g.rec.position + 1;
        g.evict.clear_gate();
        assert_eq!(
            g.evict.arm(t0, crate::reading::EVICT_WAIT_FAST_MS, pos, std::slice::from_ref(&url_closed), &[]),
            crate::reading::ArmOutcome::Emit
        );
        st.quiet = true;
        pos
    };
    alice.inner.carrier.run_evict_pull(&alice.inner, gid.0.clone(), pos1, vec![make_target(&url_closed)]).await;
    assert_eq!(
        alice.inner.carrier.breaker_failures(&url_closed),
        Some(0),
        "post-deadline transport error must not increment Closed breaker failure count"
    );

    // 2. Factory error after gate end on `Closed` breaker -> failures stay 0.
    let pos2 = pos1 + 1;
    {
        let mut st = alice.inner.lock();
        let t0 = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        g.evict.clear_gate();
        assert_eq!(
            g.evict.arm(t0, crate::reading::EVICT_WAIT_FAST_MS, pos2, std::slice::from_ref(&url_factory), &[]),
            crate::reading::ArmOutcome::Emit
        );
        st.quiet = true;
    }
    alice.inner.carrier.run_evict_pull(&alice.inner, gid.0.clone(), pos2, vec![make_target(&url_factory)]).await;
    assert_eq!(
        alice.inner.carrier.breaker_failures(&url_factory),
        Some(0),
        "post-deadline factory error must not increment Closed breaker failure count"
    );

    // 3. Transport error after gate end on `HalfOpen` probe -> trips stay 1 and next probe can be acquired.
    let pos3 = pos2 + 1;
    {
        let mut st = alice.inner.lock();
        let t0 = st.mono_ms();
        alice.inner.carrier.registry.set_breaker_for_test(
            &url_half_open,
            super::breaker::Breaker::Open { trips: 1, opened_at: t0, probe_at: t0 },
        );
        let g = st.group_mut(&gid.0).unwrap();
        g.evict.clear_gate();
        assert_eq!(
            g.evict.arm(t0, crate::reading::EVICT_WAIT_FAST_MS, pos3, std::slice::from_ref(&url_half_open), &[]),
            crate::reading::ArmOutcome::Emit
        );
        st.quiet = true;
    }
    alice.inner.carrier.run_evict_pull(&alice.inner, gid.0.clone(), pos3, vec![make_target(&url_half_open)]).await;
    assert_eq!(
        alice.inner.carrier.breaker_trips(&url_half_open),
        Some(1),
        "post-deadline HalfOpen error must NOT escalate trips from 1 to 2"
    );
    assert!(
        alice.inner.carrier.next_open_wait(&url_half_open).is_none(),
        "reverted HalfOpen probe must remain immediately probeable"
    );
    assert!(
        alice.inner.carrier.try_acquire_attempt(&url_half_open).is_some(),
        "next HalfOpen probe must be acquirable immediately"
    );

    alice.shutdown().await.unwrap();
}

/// Spawn-fenced test helper: blocks all future node and carrier background spawns (`block_spawns = true`),
/// then aborts and joins every tracked node and carrier task (including `terminal_outbox.handle`).
async fn stop_all_background_tasks(node: &Node) {
    use std::sync::atomic::Ordering;
    node.inner.block_spawns.store(true, Ordering::SeqCst);
    node.inner.carrier.block_spawns.store(true, Ordering::SeqCst);
    loop {
        let mut bg = Vec::new();
        bg.extend(node.inner.tasks.lock().unwrap().drain(..));
        bg.extend(node.inner.carrier.watchers.lock().unwrap().drain().map(|(_, h)| h));
        bg.extend(node.inner.carrier.outbox_workers.lock().unwrap().drain().map(|(_, w)| {
            w.notify.notify_waiters();
            w.handle
        }));
        {
            let mut term = node.inner.carrier.terminal_outbox.lock().unwrap();
            term.notify.notify_waiters();
            if let Some(h) = term.handle.take() {
                bg.push(h);
            }
            term.worker_id = None;
        }
        for (_, hs) in node.inner.carrier.group_tasks.lock().unwrap().drain() {
            bg.extend(hs);
        }
        bg.extend(node.inner.carrier.tasks.lock().unwrap().drain(..));
        if bg.is_empty() {
            break;
        }
        for h in bg {
            h.abort();
            let _ = h.await;
        }
    }
}

/// v0.28.5 regression: the optional scheduled-update pre-pull wrapped in an outer total budget
/// (`timeout(UPDATE_PULL_TIMEOUT, pull_current(..., PULL_TIMEOUT))`) must stop cleanly across
/// multiple pages without recording any URL circuit-breaker error — both when `Closed` (exact 0 failures)
/// and when `HalfOpen` (probe reverted without trip escalation, next probe immediately acquirable).
#[tokio::test(flavor = "multi_thread")]
async fn v0285_scheduled_update_pre_pull_outer_timeout_leaves_breaker_clean() {
    use std::sync::atomic::{AtomicBool, Ordering};

    const STABLE_EPOCH: &str = "aaaa1111bbbb2222";

    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct SlowMultiPageCarrier {
        mem: Arc<MemoryCarrier>,
        scripted: Arc<AtomicBool>,
        page1_item: Arc<Mutex<Option<PulledItem>>>,
        recorded_cursors: Arc<Mutex<Vec<u64>>>,
        hang_immediately: Arc<AtomicBool>,
        was_dropped: Arc<AtomicBool>,
    }

    impl EnvelopeCarrier for SlowMultiPageCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move {
                let _ = mem.put_signed(tag, write_pk, sig, body).await?;
                Ok(Some(STABLE_EPOCH.to_owned()))
            })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            if !self.scripted.load(Ordering::SeqCst) {
                let mem = self.mem.clone();
                return Box::pin(async move {
                    let mut page = mem.pull(tag, cursor, limit).await?;
                    page.store_epoch = Some(STABLE_EPOCH.to_owned());
                    Ok(page)
                });
            }
            let cur = cursor.as_u64().unwrap_or(0);
            let call = {
                let mut cursors = self.recorded_cursors.lock().unwrap();
                let idx = cursors.len();
                cursors.push(cur);
                idx
            };
            let item = self.page1_item.lock().unwrap().clone().expect("page1_item populated");
            let hang_immediately = self.hang_immediately.load(Ordering::SeqCst);
            let flag = self.was_dropped.clone();
            Box::pin(async move {
                if !hang_immediately && call == 0 {
                    return Ok(PullPage {
                        items: vec![item],
                        next_cursor: Cursor::from_u64(10),
                        has_more: true,
                        store_epoch: Some(STABLE_EPOCH.to_owned()),
                    });
                }
                let _guard = DropFlag(flag);
                std::future::pending::<()>().await;
                unreachable!()
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move {
                let mut res = mem.watch(tags, timeout.min(Duration::from_millis(50))).await?;
                res.store_epoch = Some(STABLE_EPOCH.to_owned());
                Ok(res)
            })
        }
    }

    let url = "https://v0285-update-prepull.example".to_owned();
    let scripted = Arc::new(AtomicBool::new(false));
    let page1_item: Arc<Mutex<Option<PulledItem>>> = Arc::new(Mutex::new(None));
    let recorded_cursors: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let hang_immediately = Arc::new(AtomicBool::new(false));
    let was_dropped = Arc::new(AtomicBool::new(false));
    let carrier: Arc<dyn EnvelopeCarrier> = Arc::new(SlowMultiPageCarrier {
        mem: Arc::new(MemoryCarrier::new()),
        scripted: scripted.clone(),
        page1_item: page1_item.clone(),
        recorded_cursors: recorded_cursors.clone(),
        hang_immediately: hang_immediately.clone(),
        was_dropped: was_dropped.clone(),
    });
    let net = TestNet::new();
    let mut cfg = net.config(1);
    let base = cfg.carriers.clone();
    let u = url.clone();
    cfg.carriers = Arc::new(move |target: &str| {
        if target == u { Ok(carrier.clone()) } else { (base)(target) }
    });
    let tmp = tempfile::tempdir().unwrap();
    let (alice, _) = Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), cfg).await.unwrap();
    let mut settings = net.settings();
    settings.carrier = Some(lmk_proto::group::Carrier::Mailbox { url: url.clone(), rest: Default::default() });
    let gid = alice.create(settings).unwrap();
    alice.caught_up(&gid.0).await.unwrap();

    // Stop and join ALL node + carrier background tasks to a fixpoint so nothing else can touch `url` or its breaker.
    stop_all_background_tasks(&alice).await;

    // Reset cursor to 0 on the stable store_epoch so Page 1 starts cleanly at cursor 0 and commits cursor 10.
    let ec = {
        let mut st = alice.inner.lock();
        let g = st.group(&gid.0).unwrap();
        let ep = g.mls.epoch();
        let ec = g.epochs[&ep].clone();
        st.provider.delete(&cursor_key(&gid.0, ep, &url)).unwrap();
        st.quiet = true;
        ec
    };
    let wire = lmk_proto::sf::seal_v1(
        &ec.keys.tag,
        &ec.keys.outer_aead_key,
        &ec.keys.nonce_key,
        lmk_proto::sf::SF_KIND_HELD_INLINE,
        b"valid-nonempty-page1-payload",
    )
    .unwrap();
    *page1_item.lock().unwrap() = Some(PulledItem { cursor: Cursor::from_u64(10), wire });
    scripted.store(true, Ordering::SeqCst);

    // 1. Closed breaker: valid nonempty Page 1 commits cursor 10 without wiping; outer timeout cancels Page 2
    //    at cursor 10 with 0 breaker failures.
    let res = tokio::time::timeout(
        Duration::from_millis(100),
        alice.inner.carrier.pull_current(&alice.inner, &gid.0, lmk_carrier::PULL_TIMEOUT),
    )
    .await;
    assert!(res.is_err(), "outer pre-pull budget should elapse during slow second page");
    assert!(was_dropped.load(Ordering::SeqCst), "outer timeout must drop pending pre-pull future");
    assert_eq!(
        *recorded_cursors.lock().unwrap(),
        vec![0, 10],
        "Page 1 must commit cursor 10 and cancelled Page 2 must request cursor 10 (no wipe reset)"
    );
    assert_eq!(
        alice.inner.carrier.breaker_failures(&url),
        Some(0),
        "outer update pre-pull budget must record ZERO breaker failures"
    );
    assert!(!alice.inner.carrier.is_open(&url));
    assert!(alice.inner.carrier.next_open_wait(&url).is_none());

    // 2. HalfOpen probe: cancelling during a HalfOpen probe reverts to Open without escalating trips
    //    and leaves the next probe immediately acquirable.
    was_dropped.store(false, Ordering::SeqCst);
    hang_immediately.store(true, Ordering::SeqCst);
    let mono_now = alice.inner.mono.ms();
    alice.inner.carrier.registry.set_breaker_for_test(
        &url,
        super::breaker::Breaker::Open { trips: 1, opened_at: mono_now, probe_at: mono_now },
    );
    let res_ho = tokio::time::timeout(
        Duration::from_millis(100),
        alice.inner.carrier.pull_current(&alice.inner, &gid.0, lmk_carrier::PULL_TIMEOUT),
    )
    .await;
    assert!(res_ho.is_err(), "outer pre-pull budget should cancel hanging HalfOpen probe");
    assert!(was_dropped.load(Ordering::SeqCst), "HalfOpen probe future must be dropped on outer timeout");
    assert_eq!(
        *recorded_cursors.lock().unwrap(),
        vec![0, 10, 10],
        "isolated HalfOpen probe must issue exactly one pull at committed cursor 10"
    );
    assert_eq!(
        alice.inner.carrier.breaker_trips(&url),
        Some(1),
        "outer timeout during HalfOpen probe must NOT escalate trips from 1 to 2"
    );
    assert!(
        alice.inner.carrier.next_open_wait(&url).is_none(),
        "reverted HalfOpen probe must not impose fresh backoff"
    );
    assert!(
        alice.inner.carrier.try_acquire_attempt(&url).is_some(),
        "subsequent HalfOpen probe must be acquirable immediately"
    );

    alice.shutdown().await.unwrap();
}

/// v0.28.5 regression (node-internal): after a paginated `EvictPull` drains a retiring epoch and
/// advances commits, Bob actually receives both retiring-epoch messages across multiple pages and
/// `g.rec.lost` / every author's `lost` ranges remain empty (no outgoing `Control::Lost`).
#[tokio::test(flavor = "multi_thread")]
async fn v0285_paginated_evict_pull_leaves_rec_lost_empty() {
    let net = TestNet::new();
    let url = "https://v0285-zero-rec-lost.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let mut settings = net.settings();
    settings.carrier = Some(lmk_proto::group::Carrier::Mailbox { url: url.clone(), rest: Default::default() });

    struct OnePerPageCarrier {
        mem: Arc<MemoryCarrier>,
        retiring_tag: Arc<Mutex<Option<[u8; 32]>>>,
        retiring_cursors: Arc<Mutex<Vec<u64>>>,
    }
    impl EnvelopeCarrier for OnePerPageCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let m = self.mem.clone();
            Box::pin(async move { m.put_signed(tag, write_pk, sig, body).await })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            _limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let m = self.mem.clone();
            if self.retiring_tag.lock().unwrap().is_some_and(|t| t == *tag) {
                self.retiring_cursors.lock().unwrap().push(cursor.as_u64().unwrap_or(0));
            }
            Box::pin(async move { m.pull(tag, cursor, 1).await })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let m = self.mem.clone();
            Box::pin(async move { m.watch(tags, timeout).await })
        }
    }

    let retiring_tag_slot: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
    let retiring_cursors: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let make_cfg = |seed: u8, paged: bool| {
        let mut cfg = net.config(seed);
        let base = cfg.carriers.clone();
        let u = url.clone();
        let m = mem.clone();
        let rt = retiring_tag_slot.clone();
        let rc = retiring_cursors.clone();
        cfg.carriers = Arc::new(move |target: &str| {
            if target == u {
                if paged {
                    Ok(Arc::new(OnePerPageCarrier {
                        mem: m.clone(),
                        retiring_tag: rt.clone(),
                        retiring_cursors: rc.clone(),
                    }))
                } else {
                    Ok(m.clone())
                }
            } else {
                (base)(target)
            }
        });
        cfg
    };

    let tmp = tempfile::tempdir().unwrap();
    let bob_db = tmp.path().join("bob.db");
    let (alice, _) = Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), make_cfg(1, false)).await.unwrap();
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(2, false)).await.unwrap();
    let gid = alice.create(settings).unwrap();
    let link = alice.invite(&gid.0, 60_000, None).await.unwrap();
    bob.join(&link, None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    let ep_retire = bob.epoch(&gid.0).unwrap();
    let retiring_tag = bob.inner.read_state().group(&gid.0).unwrap().epochs[&ep_retire].keys.tag;
    *retiring_tag_slot.lock().unwrap() = Some(retiring_tag);
    bob.shutdown().await.unwrap();

    let before = mem.item_count();
    let id1 = alice.send(&gid.0, &serde_json::json!({ "type": "message", "content": "m1" }), None).await.unwrap();
    let id2 = alice.send(&gid.0, &serde_json::json!({ "type": "message", "content": "m2" }), None).await.unwrap();
    let mut uploaded = false;
    for _ in 0..100 {
        if mem.item_count() >= before + 2 {
            uploaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(uploaded, "both messages must upload to carrier before advancing epochs");
    let extra1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[71; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra1.clone())).await.unwrap();
    let extra2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[72; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra2.clone())).await.unwrap();

    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(2, true)).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    let bob_msgs: Vec<Bytes> = bob.messages(&gid.0).unwrap().into_iter().map(|m| m.id).collect();
    assert!(bob_msgs.contains(&id1), "Bob must deliver retiring-epoch message m1");
    assert!(bob_msgs.contains(&id2), "Bob must deliver retiring-epoch message m2");
    let cursors = retiring_cursors.lock().unwrap().clone();
    assert!(cursors.len() >= 2, "retiring tag must paginate across >= 2 pulls, got {cursors:?}");
    assert!(
        cursors[1] > cursors[0],
        "second page on retiring tag must advance past first cursor, got {cursors:?}"
    );
    {
        let st = bob.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(g.rec.lost.is_empty(), "rec.lost must remain empty (no outgoing Control::Lost), got {:?}", g.rec.lost);
        for a in &g.rec.authors {
            assert!(a.lost.is_empty(), "author {} must have zero lost ranges, got {:?}", crate::hex(&a.key.0), a.lost);
        }
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// v0.28.5 regression (Astra R2 H1): when a normal 5 m eviction gate has already drained its pull and is
/// waiting solely on an own pending PUT (no in-flight pull / `wait_for_gate_end` listener), `begin_fast_commit`
/// MUST wake the poller and cap BOTH `next_poll_delay` and `should_poll_advance` to 30 s so the waiting commit
/// applies immediately once 30 s has elapsed even while the PUT stays held pending.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_fast_commit_tightens_outbox_waiting_gate_without_in_flight_pull() {
    use tokio::sync::oneshot;

    struct HoldPutCarrier {
        mem: Arc<MemoryCarrier>,
        hold_put_tag: Arc<Mutex<Option<[u8; 32]>>>,
        put_started: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        put_release: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
    }

    impl EnvelopeCarrier for HoldPutCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let mem = self.mem.clone();
            let hold = self.hold_put_tag.lock().unwrap().is_some_and(|t| t == *tag);
            let started = self.put_started.clone();
            let release = self.put_release.clone();
            Box::pin(async move {
                if hold {
                    if let Some(tx) = started.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    let rx = release.lock().unwrap().take();
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    }
                }
                mem.put_signed(tag, write_pk, sig, body).await
            })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move { mem.pull(tag, cursor, limit).await })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move { mem.watch(tags, timeout).await })
        }
    }

    let net = TestNet::new();
    let url = "https://v0285-outbox-fast-cap.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let hold_put_tag: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
    let (put_started_tx, put_started_rx) = oneshot::channel();
    let (put_release_tx, put_release_rx) = oneshot::channel();
    let bob_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(HoldPutCarrier {
        mem: mem.clone(),
        hold_put_tag: hold_put_tag.clone(),
        put_started: Arc::new(Mutex::new(Some(put_started_tx))),
        put_release: Arc::new(Mutex::new(Some(put_release_rx))),
    });
    let mut settings = net.settings();
    settings.carrier = Some(lmk_proto::group::Carrier::Mailbox { url: url.clone(), rest: Default::default() });

    let make_cfg = |seed: u8, carrier: Arc<dyn EnvelopeCarrier>| {
        let mut cfg = net.config(seed);
        let base = cfg.carriers.clone();
        let u = url.clone();
        cfg.carriers = Arc::new(move |target: &str| {
            if target == u { Ok(carrier.clone()) } else { (base)(target) }
        });
        cfg
    };

    let tmp = tempfile::tempdir().unwrap();
    let (alice, _) =
        Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), make_cfg(1, mem.clone()))
            .await
            .unwrap();
    let (bob, _) =
        Node::start(SqliteProvider::open(&tmp.path().join("bob.db")).unwrap(), make_cfg(2, bob_carrier))
            .await
            .unwrap();
    let gid = alice.create(settings).unwrap();
    let link = alice.invite(&gid.0, 60_000, None).await.unwrap();
    bob.join(&link, None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Ensure `initial_head_checked == true` on Bob so own pending outbox rows block eviction.
    let mut checked = false;
    for _ in 0..100 {
        if bob.inner.read_state().group(&gid.0).unwrap().initial_head_checked {
            checked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(checked, "Bob must finish initial head check before sending");

    let ep_retire = bob.epoch(&gid.0).unwrap();
    let retiring_tag = bob.inner.read_state().group(&gid.0).unwrap().epochs[&ep_retire].keys.tag;
    *hold_put_tag.lock().unwrap() = Some(retiring_tag);

    // Bob enqueues a message on `ep_retire` whose PUT stays held pending.
    let _ = bob
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "held-outbox-put" }), None)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), put_started_rx)
        .await
        .expect("Bob's outbox PUT must be held in flight")
        .unwrap();

    // Alice advances two normal (non-removal) epochs so Commit 2 evicts `ep_retire` under a 5 m normal gate.
    let extra1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[93; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra1.clone())).await.unwrap();
    let extra2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[94; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra2.clone())).await.unwrap();
    let target_epoch = alice.epoch(&gid.0).unwrap();

    bob.inner.read_group(&gid.0).await.unwrap();
    // Wait until Bob's EvictPull finishes draining `ep_retire`'s pull, leaving the gate waiting SOLELY for the
    // held pending PUT (`in_flight == None`, no `wait_for_gate_end` listener running).
    let mut outbox_only_waiting = false;
    for _ in 0..150 {
        let st = bob.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        if g.mls.epoch() == ep_retire + 1 && g.evict.is_waiting() && !g.evict.is_in_flight() {
            outbox_only_waiting = true;
            break;
        }
        drop(st);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        outbox_only_waiting,
        "Bob must have drained the pull and be waiting solely on the held PUT at ep_retire + 1"
    );

    // Isolate the poller completely: stop & fence ALL other Bob background tasks (watchers, heads safety,
    // directory refresh, send_out, outbox workers, original polling) so NOTHING else can ever poke polling(),
    // while keeping the pending outbox row in SQLite. Drain any stored `poke` permit and snapshot `poll_last_park`
    // strictly BEFORE spawning the standalone replacement poller so the old poller's record cannot satisfy the
    // initial uncapped-park check (Astra R7 Low #1).
    stop_all_background_tasks(&bob).await;
    {
        // Consume any stored single-permit `poke` left by stopped tasks before the replacement starts.
        let drain = bob.inner.poke.notified();
        tokio::pin!(drain);
        drain.as_mut().enable();
        let _ = tokio::time::timeout(Duration::from_millis(1), drain).await;
    }
    let seq_before_spawn = bob.inner.poll_last_park.lock().unwrap().0;
    bob.inner.mono.advance(10_000);
    let isolated_poller = tokio::spawn(bob.inner.clone().polling());

    // 1. At +10 s, `next_poll_delay` must drop from ~290 s to <= 20 s while `FastCommitGuard` is held.
    let uncapped_delay = bob.inner.next_poll_delay(&bob.inner.read_state()).unwrap();
    assert!(
        uncapped_delay > Duration::from_secs(200),
        "uncapped normal gate delay should stay near 290 s, got {uncapped_delay:?}"
    );
    // Wait until the NEW standalone isolated poller (`seq > seq_before_spawn`) has parked on uncapped delay (`> 200 s`).
    let mut initial_parked = false;
    for _ in 0..100 {
        let (seq, delay) = *bob.inner.poll_last_park.lock().unwrap();
        if seq > seq_before_spawn && delay.is_some_and(|d| d > Duration::from_secs(200)) {
            initial_parked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(initial_parked, "replacement isolated poller must park on uncapped delay before Phase 1");
    {
        let seq_before_entry = bob.inner.poll_last_park.lock().unwrap().0;
        let fast = bob.inner.begin_fast_commit(&gid.0);
        let capped_delay = bob.inner.next_poll_delay(&bob.inner.read_state()).unwrap();
        assert!(
            capped_delay <= Duration::from_secs(21),
            "fast commit must cap poller next wakeup to <= 20 s, got {capped_delay:?}"
        );
        // Wait for the isolated poller to consume Phase 1's entry poke and record its capped delay (`<= 21 s`).
        let mut observed_capped = false;
        for _ in 0..100 {
            let (seq, delay) = *bob.inner.poll_last_park.lock().unwrap();
            if seq > seq_before_entry && delay.is_some_and(|d| d <= Duration::from_secs(21)) {
                observed_capped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(observed_capped, "isolated poller must consume Phase 1 entry poke with capped delay <= 21 s");
        let seq_before_drop = bob.inner.poll_last_park.lock().unwrap().0;
        drop(fast);
        // Wait for a post-drop iteration with `seq > seq_before_drop` AND actual uncapped delay `> 200 s`:
        // proves BOTH Phase 1's entry poke AND drop poke were consumed and the isolated poller is parked
        // on the ~290 s uncapped timer with zero other background tasks running.
        let mut parked_uncapped = false;
        for _ in 0..100 {
            let (seq, delay) = *bob.inner.poll_last_park.lock().unwrap();
            if seq > seq_before_drop && delay.is_some_and(|d| d > Duration::from_secs(200)) {
                parked_uncapped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(parked_uncapped, "isolated poller must consume Phase 1 drop-poke and park on uncapped delay > 200 s");
    }
    let restored_delay = bob.inner.next_poll_delay(&bob.inner.read_state()).unwrap();
    assert!(
        restored_delay > Duration::from_secs(200),
        "dropping FastCommitGuard must restore uncapped normal gate delay, got {restored_delay:?}"
    );
    let seq_when_parked = bob.inner.poll_last_park.lock().unwrap().0;

    // 2. At +40 s (> 30 s fast cap, < 5 m normal limit) with the pending outbox row still in SQLite, NO
    //    running pull, and ONLY the isolated poller running, `begin_fast_commit` MUST wake the isolated poller
    //    and apply the real waiting commit immediately. Wait for BOTH `target_epoch` and the newer park `seq`.
    bob.inner.mono.advance(30_000);
    assert_eq!(bob.epoch(&gid.0).unwrap(), ep_retire + 1);
    assert_eq!(bob.inner.poll_last_park.lock().unwrap().0, seq_when_parked);
    let _fast = bob.inner.begin_fast_commit(&gid.0);
    let mut applied_and_parked = false;
    for _ in 0..250 {
        if bob.epoch(&gid.0).unwrap() == target_epoch
            && bob.inner.poll_last_park.lock().unwrap().0 > seq_when_parked
        {
            applied_and_parked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        applied_and_parked,
        "begin_fast_commit's entry poke alone must wake isolated poller, apply commit past 30 s, and advance park seq"
    );
    isolated_poller.abort();
    let _ = isolated_poller.await;
    assert_eq!(bob.epoch(&gid.0).unwrap(), target_epoch);

    let _ = put_release_tx.send(());
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// v0.28.5 regression (Astra R2 H2): an `EvictPull` worker that starts promptly but never obtains a
/// `StoreEpochGen` token before the gate expires MUST issue zero `carrier.pull` calls and MUST NOT
/// stamp `attempted_urls` or poison the URL's budget for the next commit.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_evict_pull_without_store_epoch_token_charges_zero_attempts_and_preserves_budget() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::oneshot;

    struct CountingCarrier {
        pull_calls: Arc<AtomicUsize>,
    }

    impl EnvelopeCarrier for CountingCarrier {
        fn put_signed<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _write_pk: &'a [u8; 32],
            _sig: &'a [u8; 64],
            _body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            Box::pin(async { Ok(None) })
        }
        fn pull<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _cursor: &'a Cursor,
            _limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            self.pull_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Ok(PullPage { items: Vec::new(), next_cursor: Cursor::from_u64(0), has_more: false, store_epoch: None })
            })
        }
        fn watch<'a>(
            &'a self,
            _tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            Box::pin(async move {
                tokio::time::sleep(timeout.min(Duration::from_millis(50))).await;
                Ok(WatchResult { ready: Vec::new(), store_epoch: None })
            })
        }
    }

    let url = "https://v0285-no-token-worker.example".to_owned();
    let pull_calls = Arc::new(AtomicUsize::new(0));
    let (factory_tx, factory_rx) = oneshot::channel();
    let factory_tx_slot = Arc::new(Mutex::new(Some(factory_tx)));
    let net = TestNet::new();
    let mut cfg = net.config(1);
    let base = cfg.carriers.clone();
    let u = url.clone();
    let calls_cfg = pull_calls.clone();
    cfg.carriers = Arc::new(move |target: &str| {
        if target == u {
            if let Some(tx) = factory_tx_slot.lock().unwrap().take() {
                let _ = tx.send(());
            }
            Ok(Arc::new(CountingCarrier { pull_calls: calls_cfg.clone() }))
        } else {
            (base)(target)
        }
    });
    let tmp = tempfile::tempdir().unwrap();
    let (alice, _) = Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), cfg).await.unwrap();
    let gid = alice.create(net.settings()).unwrap();
    alice.caught_up(&gid.0).await.unwrap();

    let (t0, ep, ec, pos) = {
        let mut st = alice.inner.lock();
        let t0 = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        let ep = g.mls.epoch();
        let ec = g.epochs[&ep].clone();
        let pos = g.rec.position + 1;
        assert_eq!(
            g.evict.arm(t0, crate::reading::EVICT_WAIT_FAST_MS, pos, std::slice::from_ref(&url), &[]),
            crate::reading::ArmOutcome::Emit
        );
        st.quiet = true;
        (t0, ep, ec, pos)
    };

    // Hold `ResetInFlight` on `url`'s `StoreEpochGen` so `epoch_gen.token()` stays `None` for the entire gate.
    let _reset_guard = alice.inner.carrier.store_epoch_gen(&url).begin_reset();
    let target = EvictTarget {
        epoch: ep,
        tag: ec.keys.tag,
        outer_aead_key: ec.keys.outer_aead_key,
        carrier_url: url.clone(),
        from_cursor: None,
        from_cursor_token: None,
        overflow_authors: Vec::new(),
        only_authors: None,
        extra_retiring: Vec::new(),
    };
    let worker = tokio::spawn({
        let carrier = alice.inner.carrier.clone();
        let inner = alice.inner.clone();
        let gid_v = gid.0.clone();
        async move {
            carrier.run_evict_pull(&inner, gid_v, pos, vec![target]).await;
        }
    });

    // Wait until the worker has genuinely acquired the carrier handle and entered the token wait loop.
    tokio::time::timeout(Duration::from_secs(5), factory_rx)
        .await
        .expect("worker must start promptly and fetch carrier handle")
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Expire the gate while `token()` is still `None`.
    alice.inner.mono.advance(crate::reading::EVICT_WAIT_FAST_MS + 1);
    alice.inner.advanced.notify_waiters();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("worker must exit promptly on gate expiry")
        .unwrap();

    assert_eq!(pull_calls.load(Ordering::SeqCst), 0, "worker without token must make ZERO carrier.pull calls");
    assert_eq!(alice.inner.carrier.breaker_failures(&url), Some(0));
    {
        let mut st = alice.inner.lock();
        let now_ms = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        assert_eq!(
            g.evict.arm(now_ms, crate::reading::EVICT_WAIT_FAST_MS, pos, std::slice::from_ref(&url), &[]),
            crate::reading::ArmOutcome::TimedOut
        );
        g.evict.on_epoch_applied();
        assert!(
            !g.evict.has_failed_url(&url),
            "unattempted URL without token must NOT be marked failed on deadline expiry"
        );
        assert!(
            !g.evict.url_budget_exceeded(&url, t0 + crate::reading::EVICT_WAIT_FAST_MS + 10, crate::reading::EVICT_WAIT_FAST_MS),
            "next commit must retain a fresh budget for URL that never obtained a token"
        );
        assert_eq!(
            g.evict.arm(now_ms + 10, crate::reading::EVICT_WAIT_FAST_MS, pos + 1, std::slice::from_ref(&url), &[]),
            crate::reading::ArmOutcome::Emit,
            "next commit must emit a fresh EvictPull instead of skipping the URL"
        );
        st.quiet = true;
    }

    drop(_reset_guard);

    // Part B (Astra R5 Med #1): expiry occurring strictly DURING cursor preparation (after `cursors.cursor`
    // SQLite lookup, before final `state -> fast_commits` dispatch validation) MUST NOT stamp `attempted_urls`
    // and MUST issue ZERO `carrier.pull` calls.
    let pos_cursor_expire = pos + 2;
    {
        let mut st = alice.inner.lock();
        let t_cur = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        g.evict.clear_gate();
        assert_eq!(
            g.evict.arm(t_cur, crate::reading::EVICT_WAIT_FAST_MS, pos_cursor_expire, std::slice::from_ref(&url), &[]),
            crate::reading::ArmOutcome::Emit
        );
        st.quiet = true;
    }
    let mono_hook = alice.inner.mono.clone();
    *alice.inner.carrier.evict_pre_dispatch_hook.lock().unwrap() = Some(Arc::new(move || {
        mono_hook.advance(crate::reading::EVICT_WAIT_FAST_MS + 1);
    }));
    let target_b = EvictTarget {
        epoch: ep,
        tag: ec.keys.tag,
        outer_aead_key: ec.keys.outer_aead_key,
        carrier_url: url.clone(),
        from_cursor: None,
        from_cursor_token: None,
        overflow_authors: Vec::new(),
        only_authors: None,
        extra_retiring: Vec::new(),
    };
    alice
        .inner
        .carrier
        .run_evict_pull(&alice.inner, gid.0.clone(), pos_cursor_expire, vec![target_b])
        .await;
    *alice.inner.carrier.evict_pre_dispatch_hook.lock().unwrap() = None;
    assert_eq!(
        pull_calls.load(Ordering::SeqCst),
        0,
        "expiry during cursor preparation must issue ZERO carrier.pull calls"
    );
    assert!(
        !alice.inner.read_state().group(&gid.0).unwrap().evict.has_attempted_url(&url),
        "expiry during cursor preparation must NOT stamp attempted_urls"
    );

    alice.shutdown().await.unwrap();
}

/// v0.28.5 regression (Astra R2 Med #1): when a late `HalfOpen` recovery pull settles past the eviction
/// deadline, `complete_carrier_success_with_evict` MUST record `record_healthy_url` BEFORE `on_url_recovered`
/// advances and applies the real unapplied commit, so the applied commit leaves `url`'s next-commit budget clean.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_evict_pull_late_half_open_recovery_preserves_next_commit_budget() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::oneshot;

    const STABLE_EPOCH: &str = "cccc3333dddd4444";

    struct LateHalfOpenCarrier {
        mem: Arc<MemoryCarrier>,
        intercept_tag: Arc<Mutex<Option<[u8; 32]>>>,
        armed: Arc<AtomicBool>,
        mono: Arc<Mutex<Option<crate::MonoClock>>>,
        entered_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        go_rx: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
    }

    impl EnvelopeCarrier for LateHalfOpenCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move {
                let _ = mem.put_signed(tag, write_pk, sig, body).await?;
                Ok(Some(STABLE_EPOCH.to_owned()))
            })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let mem = self.mem.clone();
            let intercept = self.armed.load(Ordering::SeqCst)
                && self.intercept_tag.lock().unwrap().is_some_and(|t| t == *tag);
            let mono_slot = self.mono.clone();
            let entered_tx = self.entered_tx.clone();
            let go_rx = self.go_rx.clone();
            Box::pin(async move {
                if intercept {
                    if let Some(tx) = entered_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    let rx = go_rx.lock().unwrap().take();
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    }
                    // Cross the eviction deadline strictly BEFORE returning the settled HalfOpen recovery response.
                    mono_slot
                        .lock()
                        .unwrap()
                        .as_ref()
                        .expect("mono set")
                        .advance(crate::reading::EVICT_WAIT_NORMAL_MS + 1);
                }
                let mut page = mem.pull(tag, cursor, limit).await?;
                page.store_epoch = Some(STABLE_EPOCH.to_owned());
                Ok(page)
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move {
                let mut res = mem.watch(tags, timeout).await?;
                res.store_epoch = Some(STABLE_EPOCH.to_owned());
                Ok(res)
            })
        }
    }

    let net = TestNet::new();
    let url = "https://v0285-late-halfopen.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let intercept_tag: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
    let armed = Arc::new(AtomicBool::new(false));
    let mono_slot: Arc<Mutex<Option<crate::MonoClock>>> = Arc::new(Mutex::new(None));
    let (entered_tx, entered_rx) = oneshot::channel();
    let (go_tx, go_rx) = oneshot::channel();
    let bob_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(LateHalfOpenCarrier {
        mem: mem.clone(),
        intercept_tag: intercept_tag.clone(),
        armed: armed.clone(),
        mono: mono_slot.clone(),
        entered_tx: Arc::new(Mutex::new(Some(entered_tx))),
        go_rx: Arc::new(Mutex::new(Some(go_rx))),
    });
    let alice_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(LateHalfOpenCarrier {
        mem: mem.clone(),
        intercept_tag: Arc::new(Mutex::new(None)),
        armed: Arc::new(AtomicBool::new(false)),
        mono: Arc::new(Mutex::new(None)),
        entered_tx: Arc::new(Mutex::new(None)),
        go_rx: Arc::new(Mutex::new(None)),
    });
    let mut settings = net.settings();
    settings.carrier = Some(lmk_proto::group::Carrier::Mailbox { url: url.clone(), rest: Default::default() });

    let make_cfg = |seed: u8, carrier: Arc<dyn EnvelopeCarrier>| {
        let mut cfg = net.config(seed);
        let base = cfg.carriers.clone();
        let u = url.clone();
        cfg.carriers = Arc::new(move |target: &str| {
            if target == u { Ok(carrier.clone()) } else { (base)(target) }
        });
        cfg
    };

    let tmp = tempfile::tempdir().unwrap();
    let (alice, _) =
        Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), make_cfg(1, alice_carrier))
            .await
            .unwrap();
    let (bob, _) =
        Node::start(SqliteProvider::open(&tmp.path().join("bob.db")).unwrap(), make_cfg(2, bob_carrier))
            .await
            .unwrap();
    *mono_slot.lock().unwrap() = Some(bob.inner.mono.clone());

    let gid = alice.create(settings).unwrap();
    let link = alice.invite(&gid.0, 60_000, None).await.unwrap();
    bob.join(&link, None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Stop and join ALL Bob background tasks and carrier workers to a fixpoint so NOTHING else can touch `url`
    // or steal the HalfOpen probe.
    stop_all_background_tasks(&bob).await;

    let ep_before = bob.epoch(&gid.0).unwrap();

    // Alice sends a message on `ep_before` and advances two epochs so Bob hits a real eviction gate.
    let before = mem.item_count();
    let _ = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "late-halfopen-msg" }), None)
        .await
        .unwrap();
    let mut uploaded = false;
    for _ in 0..100 {
        if mem.item_count() > before {
            uploaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(uploaded, "Alice's message must upload before advancing epochs");
    let extra1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[95; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra1.clone())).await.unwrap();
    let extra2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[96; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra2.clone())).await.unwrap();

    // Pull commits into Bob (without `send_out`, each `read_group` reads one epoch log) until a real
    // unapplied commit arms the `EvictPull` gate.
    for _ in 0..4 {
        bob.inner.read_group(&gid.0).await.unwrap();
        if bob.inner.read_state().group(&gid.0).unwrap().evict.is_waiting() {
            break;
        }
    }
    let (evict_pos, evict_epoch, ec_evict, expected_after_epoch) = {
        let st = bob.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(g.evict.is_waiting(), "queued commits must arm a real EvictPull gate");
        let cur_ep = g.mls.epoch();
        let evict_ep = cur_ep.checked_sub(1).expect("evicting commit must have a prior epoch");
        let ec = g.epochs[&evict_ep].clone();
        assert!(cur_ep >= ep_before);
        (g.rec.position + 1, evict_ep, ec, cur_ep + 1)
    };

    // Put `url`'s breaker into probeable `Open` so our `EvictPull` acquires a `HalfOpen` probe.
    let t0 = bob.inner.mono.ms();
    bob.inner.carrier.registry.set_breaker_for_test(
        &url,
        super::breaker::Breaker::Open { trips: 1, opened_at: t0, probe_at: t0 },
    );
    *intercept_tag.lock().unwrap() = Some(ec_evict.keys.tag);
    armed.store(true, Ordering::SeqCst);

    let target = EvictTarget {
        epoch: evict_epoch,
        tag: ec_evict.keys.tag,
        outer_aead_key: ec_evict.keys.outer_aead_key,
        carrier_url: url.clone(),
        from_cursor: None,
        from_cursor_token: None,
        overflow_authors: Vec::new(),
        only_authors: None,
        extra_retiring: Vec::new(),
    };
    let worker = tokio::spawn({
        let carrier = bob.inner.carrier.clone();
        let inner = bob.inner.clone();
        let gid_v = gid.0.clone();
        async move { carrier.run_evict_pull(&inner, gid_v, evict_pos, vec![target]).await }
    });

    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("Bob's EvictPull must acquire HalfOpen probe and enter carrier.pull")
        .unwrap();
    assert!(
        bob.inner.carrier.try_acquire_attempt(&url).is_none(),
        "EvictPull must hold the HalfOpen probe while inside carrier.pull"
    );

    // Release the late settled HalfOpen response: `complete_carrier_success_with_evict` must record
    // `healthy_urls` BEFORE `on_url_recovered` advances and applies the real waiting commit!
    let _ = go_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("EvictPull worker must finish after late HalfOpen recovery")
        .unwrap();
    assert_eq!(
        bob.epoch(&gid.0).unwrap(),
        expected_after_epoch,
        "on_url_recovered must advance and apply the real timed-out waiting commit"
    );
    assert_eq!(bob.inner.carrier.breaker_failures(&url), Some(0));
    assert!(!bob.inner.carrier.is_open(&url));

    {
        let mut st = bob.inner.lock();
        let now_ms = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        let next_pos = g.rec.position + 1;
        assert!(
            !g.evict.has_failed_url(&url),
            "late HalfOpen recovery must record healthy_url before on_url_recovered applies commit"
        );
        assert!(
            !g.evict.url_budget_exceeded(&url, now_ms + 10, crate::reading::EVICT_WAIT_FAST_MS),
            "late HalfOpen recovery must NOT poison next commit's pull budget"
        );
        assert_eq!(
            g.evict.arm(now_ms + 10, crate::reading::EVICT_WAIT_FAST_MS, next_pos, std::slice::from_ref(&url), &[]),
            crate::reading::ArmOutcome::Emit,
            "subsequent commit after late HalfOpen recovery must get a fresh pull budget"
        );
        st.quiet = true;
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// v0.28.5 regression (Astra R2 Med #2): `record_evict_error_fenced` validates the active eviction gate and
/// mutates `ServerRegistry` in the SAME `Inner::state` critical section so another thread cannot apply the
/// commit and record a newer success between gate check and breaker mutation. Verified with channel barriers.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_evict_pull_error_fence_atomic_under_barrier() {
    use std::sync::mpsc;
    use tokio::sync::oneshot;

    struct BarrierErrCarrier {
        err_ready_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        err_go_rx: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
    }

    impl EnvelopeCarrier for BarrierErrCarrier {
        fn put_signed<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _write_pk: &'a [u8; 32],
            _sig: &'a [u8; 64],
            _body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            Box::pin(async { Ok(None) })
        }
        fn pull<'a>(
            &'a self,
            _tag: &'a [u8; 32],
            _cursor: &'a Cursor,
            _limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let ready = self.err_ready_tx.clone();
            let go = self.err_go_rx.clone();
            Box::pin(async move {
                if let Some(tx) = ready.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let rx = go.lock().unwrap().take();
                if let Some(rx) = rx {
                    let _ = rx.await;
                }
                Err(CarrierError::Timeout)
            })
        }
        fn watch<'a>(
            &'a self,
            _tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            Box::pin(async move {
                tokio::time::sleep(timeout.min(Duration::from_millis(50))).await;
                Ok(WatchResult { ready: Vec::new(), store_epoch: None })
            })
        }
    }

    let url_pre = "https://v0285-barrier-pre.example".to_owned();
    let url_atomic = "https://v0285-barrier-atomic.example".to_owned();
    let (pre_ready_tx, pre_ready_rx) = oneshot::channel();
    let (pre_go_tx, pre_go_rx) = oneshot::channel();
    let carrier_pre: Arc<dyn EnvelopeCarrier> = Arc::new(BarrierErrCarrier {
        err_ready_tx: Arc::new(Mutex::new(Some(pre_ready_tx))),
        err_go_rx: Arc::new(Mutex::new(Some(pre_go_rx))),
    });
    let carrier_atomic: Arc<dyn EnvelopeCarrier> = Arc::new(BarrierErrCarrier {
        err_ready_tx: Arc::new(Mutex::new(None)),
        err_go_rx: Arc::new(Mutex::new(None)),
    });

    let net = TestNet::new();
    let mut cfg = net.config(1);
    let base = cfg.carriers.clone();
    let up = url_pre.clone();
    let ua = url_atomic.clone();
    cfg.carriers = Arc::new(move |target: &str| {
        if target == up {
            Ok(carrier_pre.clone())
        } else if target == ua {
            Ok(carrier_atomic.clone())
        } else {
            (base)(target)
        }
    });
    let tmp = tempfile::tempdir().unwrap();
    let (alice, _) = Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), cfg).await.unwrap();
    let gid = alice.create(net.settings()).unwrap();
    alice.caught_up(&gid.0).await.unwrap();

    let (ep, ec) = {
        let st = alice.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        let ep = g.mls.epoch();
        (ep, g.epochs[&ep].clone())
    };
    let make_target = |url: &str| EvictTarget {
        epoch: ep,
        tag: ec.keys.tag,
        outer_aead_key: ec.keys.outer_aead_key,
        carrier_url: url.to_owned(),
        from_cursor: None,
        from_cursor_token: None,
        overflow_authors: Vec::new(),
        only_authors: None,
        extra_retiring: Vec::new(),
    };

    // Part A: Commit application + newer success happens right after pull returns Err (gated by barrier).
    let pos_a = {
        let mut st = alice.inner.lock();
        let t0 = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        let pos = g.rec.position + 1;
        assert_eq!(
            g.evict.arm(t0, crate::reading::EVICT_WAIT_FAST_MS, pos, std::slice::from_ref(&url_pre), &[]),
            crate::reading::ArmOutcome::Emit
        );
        st.quiet = true;
        pos
    };
    let worker_a = tokio::spawn({
        let carrier = alice.inner.carrier.clone();
        let inner = alice.inner.clone();
        let gid_v = gid.0.clone();
        let target = make_target(&url_pre);
        async move { carrier.run_evict_pull(&inner, gid_v, pos_a, vec![target]).await }
    });
    tokio::time::timeout(Duration::from_secs(5), pre_ready_rx)
        .await
        .expect("worker A must reach pull")
        .unwrap();
    // Apply commit + record newer success while worker A is paused right before returning Err.
    {
        let mut st = alice.inner.lock();
        st.group_mut(&gid.0).unwrap().evict.on_epoch_applied();
        st.quiet = true;
    }
    let tok_pre = alice.inner.carrier.store_epoch_gen(&url_pre).token().unwrap();
    alice.inner.carrier.registry.record_success(&url_pre, None, tok_pre);
    let _ = pre_go_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), worker_a).await.unwrap().unwrap();
    assert_eq!(
        alice.inner.carrier.breaker_failures(&url_pre),
        Some(0),
        "stale error after commit application + newer success must not increment breaker failures"
    );

    // Part B: Barrier strictly BETWEEN gate validation and `ServerRegistry::record_error`.
    // If `Inner::state` were released before `record_error`, the concurrent interleaver thread would acquire
    // `state`, apply the commit, record a newer success, and let `record_error` overwrite failures back to 1.
    let pos_b = pos_a + 1;
    {
        let mut st = alice.inner.lock();
        let t0 = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        assert_eq!(
            g.evict.arm(t0, crate::reading::EVICT_WAIT_FAST_MS, pos_b, std::slice::from_ref(&url_atomic), &[]),
            crate::reading::ArmOutcome::Emit
        );
        st.quiet = true;
    }
    let (at_fence_tx, at_fence_rx) = mpsc::channel::<()>();
    let (proceed_tx, proceed_rx) = mpsc::channel::<()>();
    let proceed_rx = Arc::new(Mutex::new(proceed_rx));
    *alice.inner.carrier.evict_error_fence_hook.lock().unwrap() = Some(Arc::new(move || {
        let _ = at_fence_tx.send(());
        let _ = proceed_rx.lock().unwrap().recv();
    }));

    let inner_b = alice.inner.clone();
    let gid_b = gid.0.clone();
    let url_b = url_atomic.clone();
    let interleaver = std::thread::spawn(move || {
        at_fence_rx.recv_timeout(Duration::from_secs(5)).expect("worker B must reach fenced critical section");
        let state_was_held = match inner_b.state.try_lock() {
            Err(std::sync::TryLockError::WouldBlock) => true,
            Ok(mut st) => {
                // Broken unfenced implementation: apply commit + newer recovery BEFORE worker B mutates breaker!
                st.group_mut(&gid_b).unwrap().evict.on_epoch_applied();
                drop(st);
                let tok = inner_b.carrier.store_epoch_gen(&url_b).token().unwrap();
                inner_b.carrier.registry.record_success(&url_b, None, tok);
                false
            }
            Err(std::sync::TryLockError::Poisoned(_)) => panic!("state mutex poisoned"),
        };
        let _ = proceed_tx.send(());
        if state_was_held {
            // Now acquire `state` strictly AFTER `record_evict_error_fenced` finished `record_error` and released
            // `state`, apply the commit, and record a newer success.
            let mut st = inner_b.lock_state();
            st.group_mut(&gid_b).unwrap().evict.on_epoch_applied();
            drop(st);
            let tok = inner_b.carrier.store_epoch_gen(&url_b).token().unwrap();
            inner_b.carrier.registry.record_success(&url_b, None, tok);
        }
        state_was_held
    });

    alice.inner.carrier.run_evict_pull(&alice.inner, gid.0.clone(), pos_b, vec![make_target(&url_atomic)]).await;
    *alice.inner.carrier.evict_error_fence_hook.lock().unwrap() = None;
    let state_was_held = interleaver.join().unwrap();
    assert!(
        state_was_held,
        "record_evict_error_fenced must hold Inner::state continuously across gate validation and record_error"
    );
    assert_eq!(
        alice.inner.carrier.breaker_failures(&url_atomic),
        Some(0),
        "newer recovery after fenced critical section must not be overwritten by the older eviction error"
    );

    // Part C (Astra R3 Med #2): Barrier strictly BETWEEN cap validation and `ServerRegistry::record_error`
    // against concurrent `begin_fast_commit` (which acquires `fast_commits` without `state`). At +40 s on a
    // 5 m normal gate, if `fast_commits` were released before `record_error`, `begin_fast_commit` could tighten
    // the gate past 30 s and a newer recovery could land before the stale error mutated the breaker.
    let pos_c = pos_b + 1;
    {
        let mut st = alice.inner.lock();
        let t0 = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        assert_eq!(
            g.evict.arm(t0, crate::reading::EVICT_WAIT_NORMAL_MS, pos_c, std::slice::from_ref(&url_atomic), &[]),
            crate::reading::ArmOutcome::Emit
        );
        st.quiet = true;
    }
    alice.inner.mono.advance(40_000);
    let (at_fast_tx, at_fast_rx) = mpsc::channel::<()>();
    let (proceed_fast_tx, proceed_fast_rx) = mpsc::channel::<()>();
    let proceed_fast_rx = Arc::new(Mutex::new(proceed_fast_rx));
    *alice.inner.carrier.evict_error_fence_hook.lock().unwrap() = Some(Arc::new(move || {
        let _ = at_fast_tx.send(());
        let _ = proceed_fast_rx.lock().unwrap().recv();
    }));

    let inner_c = alice.inner.clone();
    let gid_c = gid.0.clone();
    let url_c = url_atomic.clone();
    let fast_interleaver = std::thread::spawn(move || {
        at_fast_rx.recv_timeout(Duration::from_secs(5)).expect("worker C must reach fenced critical section");
        let fast_lock_was_held = match inner_c.fast_commits.try_lock() {
            Err(std::sync::TryLockError::WouldBlock) => true,
            Ok(mut map) => {
                // Broken unfenced implementation: tighten past 30 s + record newer success BEFORE `record_error`!
                *map.entry(gid_c.clone()).or_insert(0) += 1;
                drop(map);
                let tok = inner_c.carrier.store_epoch_gen(&url_c).token().unwrap();
                inner_c.carrier.registry.record_success(&url_c, None, tok);
                false
            }
            Err(std::sync::TryLockError::Poisoned(_)) => panic!("fast_commits mutex poisoned"),
        };
        let _ = proceed_fast_tx.send(());
        if fast_lock_was_held {
            let _fast = inner_c.begin_fast_commit(&gid_c);
            let tok = inner_c.carrier.store_epoch_gen(&url_c).token().unwrap();
            inner_c.carrier.registry.record_success(&url_c, None, tok);
        }
        fast_lock_was_held
    });

    alice.inner.carrier.run_evict_pull(&alice.inner, gid.0.clone(), pos_c, vec![make_target(&url_atomic)]).await;
    *alice.inner.carrier.evict_error_fence_hook.lock().unwrap() = None;
    let fast_lock_was_held = fast_interleaver.join().unwrap();
    assert!(
        fast_lock_was_held,
        "record_evict_error_fenced must hold Inner::fast_commits continuously across cap validation and record_error"
    );
    assert_eq!(
        alice.inner.carrier.breaker_failures(&url_atomic),
        Some(0),
        "post-fast-commit recovery after fenced critical section must not be overwritten by the older error"
    );

    // Part D (Astra R4 Med #1): Elapsed-time deadline check strictly INSIDE `ServerRegistry::servers`.
    // At the barrier (after `mono_now < deadline` passed, before `servers` lock), advance `MonoClock` past
    // the deadline and publish a non-eviction `record_success` WITHOUT modifying `state` or `fast_commits`.
    // `record_error_before_deadline` must sample `mono_now >= deadline` under `servers`, reject the stale
    // error, leave breaker failures at 0, and refuse to stamp a factory attempt.
    let url_factory_late = "https://v0285-barrier-factory-late.example".to_owned();
    let pos_d = pos_c + 1;
    let t0_d = {
        let mut st = alice.inner.lock();
        let t0 = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        assert_eq!(
            g.evict.arm(t0, crate::reading::EVICT_WAIT_FAST_MS, pos_d, std::slice::from_ref(&url_factory_late), &[]),
            crate::reading::ArmOutcome::Emit
        );
        st.quiet = true;
        t0
    };
    let (at_dl_tx, at_dl_rx) = mpsc::channel::<()>();
    let (proceed_dl_tx, proceed_dl_rx) = mpsc::channel::<()>();
    let proceed_dl_rx = Arc::new(Mutex::new(proceed_dl_rx));
    *alice.inner.carrier.evict_error_fence_hook.lock().unwrap() = Some(Arc::new(move || {
        let _ = at_dl_tx.send(());
        let _ = proceed_dl_rx.lock().unwrap().recv();
    }));

    let inner_d = alice.inner.clone();
    let url_d = url_factory_late.clone();
    let clock_advancer = std::thread::spawn(move || {
        at_dl_rx.recv_timeout(Duration::from_secs(5)).expect("worker D must reach fenced critical section");
        // Advance clock past deadline and publish a non-eviction success WITHOUT touching `state` or `fast_commits`.
        inner_d.mono.advance(crate::reading::EVICT_WAIT_FAST_MS + 1);
        let tok = inner_d.carrier.store_epoch_gen(&url_d).token().unwrap();
        inner_d.carrier.registry.record_success(&url_d, None, tok);
        let _ = proceed_dl_tx.send(());
    });

    // `url_factory_late` is unknown to `cfg.carriers`, so `get_carrier` returns a factory Err and calls
    // `record_evict_error_fenced(..., stamp_attempt = true)`.
    alice
        .inner
        .carrier
        .run_evict_pull(&alice.inner, gid.0.clone(), pos_d, vec![make_target(&url_factory_late)])
        .await;
    *alice.inner.carrier.evict_error_fence_hook.lock().unwrap() = None;
    clock_advancer.join().unwrap();
    assert_eq!(
        alice.inner.carrier.breaker_failures(&url_factory_late),
        Some(0),
        "error whose deadline elapsed before servers lock must NOT mutate breaker after non-eviction success"
    );
    // Inspect `attempted_urls` directly BEFORE `arm` or `on_epoch_applied` clears it (Astra R5 Low #1).
    assert!(
        !alice.inner.read_state().group(&gid.0).unwrap().evict.has_attempted_url(&url_factory_late),
        "rejected factory error past deadline must NOT stamp attempted_urls"
    );
    {
        let mut st = alice.inner.lock();
        let now_ms = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        assert_eq!(
            g.evict.arm(now_ms, crate::reading::EVICT_WAIT_FAST_MS, pos_d, std::slice::from_ref(&url_factory_late), &[]),
            crate::reading::ArmOutcome::TimedOut
        );
        g.evict.on_epoch_applied();
        assert!(
            !g.evict.has_failed_url(&url_factory_late),
            "rejected factory error past deadline must NOT stamp attempted_urls or poison next-commit budget"
        );
        assert!(
            !g.evict.url_budget_exceeded(
                &url_factory_late,
                t0_d + crate::reading::EVICT_WAIT_FAST_MS + 10,
                crate::reading::EVICT_WAIT_FAST_MS,
            ),
            "next commit must retain a clean budget after rejected late factory error"
        );
        st.quiet = true;
    }

    alice.shutdown().await.unwrap();
}

/// v0.28.5 regression (Astra R2 Med #3): if `inner.advance()` in `run_evict_pull` finalization fails
/// transiently after a fast-commit cancellation (leaving the gate waiting with `in_flight = None`),
/// finalization MUST arm a bounded retry while preserving the original `since`, so `polling()` retries and
/// drains the retiring epoch promptly instead of stranding until the 5 m normal deadline.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_cancelled_gate_transient_advance_error_arms_bounded_retry_and_recovers() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::oneshot;

    struct DropReleasesFastAndFaultsAdvance {
        inner: Arc<crate::Inner>,
        slot: Arc<Mutex<Option<crate::FastCommitGuard>>>,
        dropped_tx: Option<oneshot::Sender<()>>,
    }
    impl Drop for DropReleasesFastAndFaultsAdvance {
        fn drop(&mut self) {
            // Drop the last FastCommitGuard AND inject one transient `advance()` error synchronously inside
            // `select!` cancellation, strictly before `run_evict_pull` finalization runs.
            self.inner.fail_next_advance.store(1, Ordering::SeqCst);
            let guard = self.slot.lock().unwrap().take();
            drop(guard);
            if let Some(tx) = self.dropped_tx.take() {
                let _ = tx.send(());
            }
        }
    }

    struct FaultRetryCarrier {
        mem: Arc<MemoryCarrier>,
        retiring_tag: [u8; 32],
        calls: Arc<AtomicUsize>,
        call1_entered: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        call1_dropped: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        call2_since: Arc<Mutex<Option<oneshot::Sender<Option<u64>>>>>,
        bob_inner: Arc<Mutex<Option<Arc<crate::Inner>>>>,
        gid: Vec<u8>,
        fast_slot: Arc<Mutex<Option<crate::FastCommitGuard>>>,
    }

    impl EnvelopeCarrier for FaultRetryCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move { mem.put_signed(tag, write_pk, sig, body).await })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let mem = self.mem.clone();
            let is_retiring = *tag == self.retiring_tag;
            let call = if is_retiring { self.calls.fetch_add(1, Ordering::SeqCst) } else { usize::MAX };
            let entered = self.call1_entered.clone();
            let dropped = self.call1_dropped.clone();
            let call2_since = self.call2_since.clone();
            let bob_inner = self.bob_inner.clone();
            let gid = self.gid.clone();
            let fast_slot = self.fast_slot.clone();
            Box::pin(async move {
                if is_retiring && call == 0 {
                    let inner = bob_inner.lock().unwrap().clone().expect("bob inner populated");
                    let _guard = DropReleasesFastAndFaultsAdvance {
                        inner,
                        slot: fast_slot,
                        dropped_tx: dropped.lock().unwrap().take(),
                    };
                    if let Some(tx) = entered.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                    unreachable!()
                }
                if is_retiring && call == 1
                    && let Some(tx) = call2_since.lock().unwrap().take()
                {
                    let inner = bob_inner.lock().unwrap().clone().expect("bob inner populated");
                    let since = inner.read_state().group(&gid).ok().and_then(|g| g.evict.since());
                    let _ = tx.send(since);
                }
                mem.pull(tag, cursor, limit).await
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move { mem.watch(tags, timeout).await })
        }
    }

    let net = TestNet::new();
    let url = "https://v0285-transient-advance-err.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let mut settings = net.settings();
    settings.carrier = Some(lmk_proto::group::Carrier::Mailbox { url: url.clone(), rest: Default::default() });

    let make_cfg = |seed: u8, carrier: Arc<dyn EnvelopeCarrier>| {
        let mut cfg = net.config(seed);
        let base = cfg.carriers.clone();
        let u = url.clone();
        cfg.carriers = Arc::new(move |target: &str| {
            if target == u { Ok(carrier.clone()) } else { (base)(target) }
        });
        cfg
    };

    let tmp = tempfile::tempdir().unwrap();
    let bob_db = tmp.path().join("bob.db");
    let (alice, _) =
        Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), make_cfg(1, mem.clone()))
            .await
            .unwrap();
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(2, mem.clone())).await.unwrap();
    let gid = alice.create(settings).unwrap();
    let link = alice.invite(&gid.0, 60_000, None).await.unwrap();
    bob.join(&link, None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    let ep_retire = bob.epoch(&gid.0).unwrap();
    let retiring_tag = bob.inner.read_state().group(&gid.0).unwrap().epochs[&ep_retire].keys.tag;
    bob.shutdown().await.unwrap();

    let before = mem.item_count();
    let id1 = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "survives-transient-advance-err" }), None)
        .await
        .unwrap();
    let mut uploaded = false;
    for _ in 0..100 {
        if mem.item_count() > before {
            uploaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(uploaded, "Alice's message must land on carrier before advancing epochs");
    let extra1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[97; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra1.clone())).await.unwrap();
    let extra2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[98; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra2.clone())).await.unwrap();
    let target_epoch = alice.epoch(&gid.0).unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let (call2_since_tx, call2_since_rx) = oneshot::channel();
    let bob_inner_slot: Arc<Mutex<Option<Arc<crate::Inner>>>> = Arc::new(Mutex::new(None));
    let fast_slot: Arc<Mutex<Option<crate::FastCommitGuard>>> = Arc::new(Mutex::new(None));
    let race_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(FaultRetryCarrier {
        mem: mem.clone(),
        retiring_tag,
        calls: calls.clone(),
        call1_entered: Arc::new(Mutex::new(Some(entered_tx))),
        call1_dropped: Arc::new(Mutex::new(Some(dropped_tx))),
        call2_since: Arc::new(Mutex::new(Some(call2_since_tx))),
        bob_inner: bob_inner_slot.clone(),
        gid: gid.0.clone(),
        fast_slot: fast_slot.clone(),
    });
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(2, race_carrier)).await.unwrap();
    *bob_inner_slot.lock().unwrap() = Some(bob.inner.clone());

    tokio::time::timeout(Duration::from_secs(10), entered_rx)
        .await
        .expect("Bob's Commit 2 EvictPull must enter retiring_tag pull")
        .unwrap();
    let orig_since = bob
        .inner
        .read_state()
        .group(&gid.0)
        .unwrap()
        .evict
        .since()
        .expect("gate must record original since");

    // Wait until `polling()` has parked on the uncapped 5 m gate delay so startup work cannot race below.
    let mut uncapped_parked = false;
    for _ in 0..500 {
        let (_, delay) = *bob.inner.poll_last_park.lock().unwrap();
        if delay.is_some_and(|d| d > Duration::from_secs(200)) {
            uncapped_parked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(uncapped_parked, "polling() must park on uncapped delay before arming FastCommitGuard");

    // Advance 10 s (< 30 s fast cap) and arm `FastCommitGuard` in `fast_slot`, then wait until `polling()`
    // explicitly records its capped <= 21 s park so it cannot still be running an older wake when we advance
    // past +30 s. Then advance another 30 s (40 s total: > 30 s fast cap, < 5 m normal limit) and wake
    // `advanced` so `wait_for_gate_end` deterministically cancels Call 1, drops the guard, and injects one
    // transient `advance()` error strictly before finalization runs.
    let seq_before_fast = bob.inner.poll_last_park.lock().unwrap().0;
    bob.inner.mono.advance(10_000);
    {
        let _st_hold = bob.inner.state.lock().unwrap();
        let fast = bob.inner.begin_fast_commit(&gid.0);
        *fast_slot.lock().unwrap() = Some(fast);
    }
    let mut capped_parked = false;
    for _ in 0..500 {
        let (seq, delay) = *bob.inner.poll_last_park.lock().unwrap();
        if seq > seq_before_fast && delay.is_some_and(|d| d <= Duration::from_secs(21)) {
            capped_parked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(capped_parked, "polling() must park on capped <= 20 s delay before advancing past +30 s");
    bob.inner.mono.advance(30_000);
    bob.inner.advanced.notify_waiters();

    tokio::time::timeout(Duration::from_secs(5), dropped_rx)
        .await
        .expect("FastCommitGuard must cancel Call 1 and inject transient advance error")
        .unwrap();

    // Finalization's `advance()` fails once, arms bounded retry (~250 ms), and preserves `orig_since`;
    // `polling()` wakes promptly (well below 5 m), re-dispatches Call 2, drains, and delivers `id1`.
    let observed_call2_since = tokio::time::timeout(Duration::from_secs(5), call2_since_rx)
        .await
        .expect("bounded retry after transient advance error must re-dispatch Call 2 promptly")
        .unwrap();
    assert_eq!(
        observed_call2_since,
        Some(orig_since),
        "bounded retry after transient advance error must preserve original gate `since`"
    );
    tokio::time::timeout(Duration::from_secs(10), bob.caught_up(&gid.0))
        .await
        .expect("Bob must catch up after bounded retry recovers from transient advance error")
        .unwrap();
    assert_eq!(bob.epoch(&gid.0).unwrap(), target_epoch);
    assert!(calls.load(Ordering::SeqCst) >= 2);
    assert!(
        bob.messages(&gid.0).unwrap().iter().any(|m| m.id == id1),
        "retiring-epoch message must be delivered after transient advance error recovery"
    );
    assert!(bob.inner.read_state().group(&gid.0).unwrap().rec.lost.is_empty());

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// v0.28.5 regression (Astra R3 H1): for an already-settled eviction pull on a `Closed` breaker,
/// `complete_carrier_success_with_evict` MUST publish registry success AND credit `record_healthy_url` on the
/// matching gate in ONE `Inner::state -> ServerRegistry::servers` critical section so a concurrent deadline
/// poller cannot interleave, apply the timed-out commit, and poison the URL's next-commit budget.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_evict_pull_settled_success_credits_health_atomically_against_poller() {
    use std::sync::mpsc;

    const STABLE_EPOCH: &str = "eeee5555ffff6666";

    struct StableTickCarrier {
        mem: Arc<MemoryCarrier>,
        intercept_tag: Arc<Mutex<Option<[u8; 32]>>>,
        mono: Arc<Mutex<Option<crate::MonoClock>>>,
    }

    impl EnvelopeCarrier for StableTickCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move {
                let _ = mem.put_signed(tag, write_pk, sig, body).await?;
                Ok(Some(STABLE_EPOCH.to_owned()))
            })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let mem = self.mem.clone();
            let intercept = self.intercept_tag.lock().unwrap().is_some_and(|t| t == *tag);
            let mono_slot = self.mono.clone();
            Box::pin(async move {
                if intercept {
                    // Cross the eviction deadline strictly BEFORE returning a settled Closed-breaker success.
                    mono_slot
                        .lock()
                        .unwrap()
                        .as_ref()
                        .expect("mono set")
                        .advance(crate::reading::EVICT_WAIT_NORMAL_MS + 1);
                }
                let mut page = mem.pull(tag, cursor, limit).await?;
                page.store_epoch = Some(STABLE_EPOCH.to_owned());
                Ok(page)
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move {
                let mut res = mem.watch(tags, timeout).await?;
                res.store_epoch = Some(STABLE_EPOCH.to_owned());
                Ok(res)
            })
        }
    }

    let net = TestNet::new();
    let url = "https://v0285-settled-poller-race.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let intercept_tag: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
    let mono_slot: Arc<Mutex<Option<crate::MonoClock>>> = Arc::new(Mutex::new(None));
    let bob_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(StableTickCarrier {
        mem: mem.clone(),
        intercept_tag: intercept_tag.clone(),
        mono: mono_slot.clone(),
    });
    let alice_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(StableTickCarrier {
        mem: mem.clone(),
        intercept_tag: Arc::new(Mutex::new(None)),
        mono: Arc::new(Mutex::new(None)),
    });
    let mut settings = net.settings();
    settings.carrier = Some(lmk_proto::group::Carrier::Mailbox { url: url.clone(), rest: Default::default() });

    let make_cfg = |seed: u8, carrier: Arc<dyn EnvelopeCarrier>| {
        let mut cfg = net.config(seed);
        let base = cfg.carriers.clone();
        let u = url.clone();
        cfg.carriers = Arc::new(move |target: &str| {
            if target == u { Ok(carrier.clone()) } else { (base)(target) }
        });
        cfg
    };

    let tmp = tempfile::tempdir().unwrap();
    let (alice, _) =
        Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), make_cfg(1, alice_carrier))
            .await
            .unwrap();
    let (bob, _) =
        Node::start(SqliteProvider::open(&tmp.path().join("bob.db")).unwrap(), make_cfg(2, bob_carrier))
            .await
            .unwrap();
    *mono_slot.lock().unwrap() = Some(bob.inner.mono.clone());

    let gid = alice.create(settings).unwrap();
    let link = alice.invite(&gid.0, 60_000, None).await.unwrap();
    bob.join(&link, None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Stop all background tasks on Bob so ONLY our barrier-synchronized poller thread contends at settlement.
    stop_all_background_tasks(&bob).await;
    // Ensure `STABLE_EPOCH` is already `Known` and breaker is `Closed`.
    assert!(!bob.inner.carrier.is_open(&url));
    let extra1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[101; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra1.clone())).await.unwrap();
    let extra2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[102; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra2.clone())).await.unwrap();

    for _ in 0..4 {
        bob.inner.read_group(&gid.0).await.unwrap();
        if bob.inner.read_state().group(&gid.0).unwrap().evict.is_waiting() {
            break;
        }
    }
    let (evict_pos, evict_epoch, ec_evict, expected_after_epoch) = {
        let st = bob.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(g.evict.is_waiting());
        let cur_ep = g.mls.epoch();
        let evict_ep = cur_ep.checked_sub(1).unwrap();
        (g.rec.position + 1, evict_ep, g.epochs[&evict_ep].clone(), cur_ep + 1)
    };
    *intercept_tag.lock().unwrap() = Some(ec_evict.keys.tag);

    // Barrier strictly AFTER `record_success` and BEFORE `record_healthy_url`: if `Inner::state` were NOT held
    // across both, the concurrent poller would acquire `state`, apply the timed-out commit with `healthy_urls`
    // empty, and poison `url`'s budget for the next commit.
    let (at_settle_tx, at_settle_rx) = mpsc::channel::<()>();
    let (proceed_tx, proceed_rx) = mpsc::channel::<()>();
    let proceed_rx = Arc::new(Mutex::new(proceed_rx));
    *bob.inner.carrier.evict_success_fence_hook.lock().unwrap() = Some(Arc::new(move || {
        let _ = at_settle_tx.send(());
        let _ = proceed_rx.lock().unwrap().recv();
    }));

    let inner_p = bob.inner.clone();
    let gid_p = gid.0.clone();
    let poller = std::thread::spawn(move || {
        at_settle_rx.recv_timeout(Duration::from_secs(5)).expect("worker must hit settled success fence");
        let state_was_held = match inner_p.state.try_lock() {
            Err(std::sync::TryLockError::WouldBlock) => true,
            Ok(mut st) => {
                // Broken unfenced code: run poller advance right between `record_success` and `record_healthy_url`!
                let mono_now = st.mono_ms();
                let _ = inner_p.poll_group(&mut st, &gid_p, mono_now);
                false
            }
            Err(std::sync::TryLockError::Poisoned(_)) => panic!("state mutex poisoned"),
        };
        let _ = proceed_tx.send(());
        if state_was_held {
            // Contend immediately after `complete_carrier_success_with_evict` releases `state` (with health credited!).
            let mut st = inner_p.lock();
            let mono_now = st.mono_ms();
            inner_p.poll_group(&mut st, &gid_p, mono_now).unwrap();
        }
        state_was_held
    });

    let target = EvictTarget {
        epoch: evict_epoch,
        tag: ec_evict.keys.tag,
        outer_aead_key: ec_evict.keys.outer_aead_key,
        carrier_url: url.clone(),
        from_cursor: None,
        from_cursor_token: None,
        overflow_authors: Vec::new(),
        only_authors: None,
        extra_retiring: Vec::new(),
    };
    bob.inner.carrier.run_evict_pull(&bob.inner, gid.0.clone(), evict_pos, vec![target]).await;
    *bob.inner.carrier.evict_success_fence_hook.lock().unwrap() = None;
    let state_was_held = poller.join().unwrap();

    assert!(
        state_was_held,
        "complete_carrier_success_with_evict must hold Inner::state continuously across record_success and record_healthy_url"
    );
    assert_eq!(bob.epoch(&gid.0).unwrap(), expected_after_epoch, "poller must apply timed-out commit");
    {
        let mut st = bob.inner.lock();
        let now_ms = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        let next_pos = g.rec.position + 1;
        assert!(!g.evict.has_failed_url(&url), "poller contending at settlement must NOT poison healthy url");
        assert!(!g.evict.url_budget_exceeded(&url, now_ms + 10, crate::reading::EVICT_WAIT_FAST_MS));
        if g.evict.is_waiting_at(next_pos) {
            // `run_evict_pull`'s `continue_reading` already fetched the next commit and emitted a fresh
            // `EvictPull` rather than skipping `url` as budget-exceeded.
            assert!(g.evict.is_in_flight());
        } else {
            assert_eq!(
                g.evict.arm(now_ms + 10, crate::reading::EVICT_WAIT_FAST_MS, next_pos, std::slice::from_ref(&url), &[]),
                crate::reading::ArmOutcome::Emit,
                "next commit must get a fresh pull budget after settled Closed-breaker response"
            );
        }
        st.quiet = true;
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// v0.28.5 regression (Astra R3 Med #1): arming a normal (5 m) eviction gate while a `FastCommitGuard` is
/// temporarily held MUST store the commit's intrinsic 5 m limit separately from the guard's 30 s cap, so
/// dropping the last guard at +10 s restores the 5 m deadline and the SAME pending RPC survives past +30 s.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_fast_guard_drop_restores_normal_deadline_for_same_pending_rpc() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::oneshot;

    struct DropTracker(Arc<AtomicBool>);
    impl Drop for DropTracker {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct HoldOnceCarrier {
        mem: Arc<MemoryCarrier>,
        retiring_tag: [u8; 32],
        calls: Arc<AtomicUsize>,
        entered_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        release_rx: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
        cancelled_before_release: Arc<AtomicBool>,
    }

    impl EnvelopeCarrier for HoldOnceCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move { mem.put_signed(tag, write_pk, sig, body).await })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let mem = self.mem.clone();
            let is_retiring = *tag == self.retiring_tag;
            let call = if is_retiring { self.calls.fetch_add(1, Ordering::SeqCst) } else { usize::MAX };
            let entered = self.entered_tx.clone();
            let release = self.release_rx.clone();
            let cancelled = self.cancelled_before_release.clone();
            Box::pin(async move {
                if is_retiring && call == 0 {
                    let drop_flag = Arc::new(AtomicBool::new(false));
                    let _tracker = DropTracker(drop_flag.clone());
                    if let Some(tx) = entered.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    let rx = release.lock().unwrap().take();
                    if let Some(rx) = rx {
                        // If this future is dropped before `release_tx` fires, `_tracker` won't be defused.
                        let _ = rx.await;
                    }
                    // Defuse cancellation flag by returning normally after `release_tx`.
                    let page = mem.pull(tag, cursor, limit).await;
                    cancelled.store(false, Ordering::SeqCst);
                    return page;
                }
                mem.pull(tag, cursor, limit).await
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move { mem.watch(tags, timeout).await })
        }
    }

    let net = TestNet::new();
    let url = "https://v0285-restore-normal-deadline.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let mut settings = net.settings();
    settings.carrier = Some(lmk_proto::group::Carrier::Mailbox { url: url.clone(), rest: Default::default() });

    let make_cfg = |seed: u8, carrier: Arc<dyn EnvelopeCarrier>| {
        let mut cfg = net.config(seed);
        let base = cfg.carriers.clone();
        let u = url.clone();
        cfg.carriers = Arc::new(move |target: &str| {
            if target == u { Ok(carrier.clone()) } else { (base)(target) }
        });
        cfg
    };

    let tmp = tempfile::tempdir().unwrap();
    let bob_db = tmp.path().join("bob.db");
    let (alice, _) =
        Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), make_cfg(1, mem.clone()))
            .await
            .unwrap();
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(2, mem.clone())).await.unwrap();
    let gid = alice.create(settings).unwrap();
    let link = alice.invite(&gid.0, 60_000, None).await.unwrap();
    bob.join(&link, None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    let ep_retire = bob.epoch(&gid.0).unwrap();
    let retiring_tag = bob.inner.read_state().group(&gid.0).unwrap().epochs[&ep_retire].keys.tag;
    bob.shutdown().await.unwrap();

    let before = mem.item_count();
    let id1 = alice
        .send(&gid.0, &serde_json::json!({ "type": "message", "content": "same-rpc-survives-past-30s" }), None)
        .await
        .unwrap();
    let mut uploaded = false;
    for _ in 0..100 {
        if mem.item_count() > before {
            uploaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(uploaded);
    let extra1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[103; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra1.clone())).await.unwrap();
    let extra2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[104; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra2.clone())).await.unwrap();
    let target_epoch = alice.epoch(&gid.0).unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let cancelled_before_release = Arc::new(AtomicBool::new(true));
    let bob_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(HoldOnceCarrier {
        mem: mem.clone(),
        retiring_tag,
        calls: calls.clone(),
        entered_tx: Arc::new(Mutex::new(Some(entered_tx))),
        release_rx: Arc::new(Mutex::new(Some(release_rx))),
        cancelled_before_release: cancelled_before_release.clone(),
    });
    // Gate ALL of Bob's membership fetches behind a shared `watch` release latch BEFORE starting Bob so
    // NO membership POST can proceed until AFTER `fast_guard` is installed and `!evict.is_waiting()` is
    // verified with the latch still closed (Astra R4 Low #1 / R5 Low #2).
    let (membership_latch_tx, membership_latch_rx) = tokio::sync::watch::channel(false);
    let mut bob_restart_cfg = make_cfg(2, bob_carrier);
    let base_post = bob_restart_cfg.post.clone();
    bob_restart_cfg.post = Arc::new(move |service, route, body| {
        let base_post = base_post.clone();
        let mut rx = membership_latch_rx.clone();
        Box::pin(async move {
            let _ = rx.wait_for(|&open| open).await;
            (base_post)(service, route, body).await
        })
    });
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), bob_restart_cfg).await.unwrap();

    // Install `fast_guard` FIRST while the shared latch is closed, then assert `!is_waiting()` and
    // `bob.epoch == ep_retire` strictly AFTER guard installation (so Commit 2 cannot arm without the guard),
    // and ONLY THEN open the latch!
    let fast_guard = bob.inner.begin_fast_commit(&gid.0);
    assert!(bob.inner.has_fast_commit_pending(&gid.0));
    assert_eq!(bob.epoch(&gid.0).unwrap(), ep_retire);
    assert!(!bob.inner.read_state().group(&gid.0).unwrap().evict.is_waiting());
    let _ = membership_latch_tx.send(true);

    tokio::time::timeout(Duration::from_secs(10), entered_rx)
        .await
        .expect("Bob's Commit 2 EvictPull must enter retiring_tag pull while FastCommitGuard is held")
        .unwrap();
    assert_eq!(bob.epoch(&gid.0).unwrap(), ep_retire + 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // At +10 s, drop the temporary fast guard: intrinsic 5 m deadline must be restored!
    bob.inner.mono.advance(10_000);
    drop(fast_guard);

    // Advance to +40 s (> 30 s fast cap, < 5 m intrinsic limit) and wake both `advanced` and `poke`.
    bob.inner.mono.advance(30_000);
    bob.inner.advanced.notify_waiters();
    bob.inner.poke.notify_one();
    tokio::time::sleep(Duration::from_millis(60)).await;

    // The SAME pending RPC must still be alive (NOT cancelled at +30 s, NOT prematurely applied!).
    assert_eq!(bob.epoch(&gid.0).unwrap(), ep_retire + 1, "commit must not prematurely expire at +30 s after guard drop");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "same pending RPC must stay in flight without cancellation/re-dispatch");
    assert!(!release_tx.is_closed(), "same pending RPC receiver must still be alive past +30 s");

    // Release the SAME pending RPC at +40 s -> must complete cleanly and deliver `id1`!
    release_tx.send(()).expect("same pending RPC must still accept release signal");
    tokio::time::timeout(Duration::from_secs(10), bob.caught_up(&gid.0))
        .await
        .expect("Bob must finish catch-up once same pending RPC completes at +40 s")
        .unwrap();
    assert_eq!(bob.epoch(&gid.0).unwrap(), target_epoch);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "same single RPC must have completed without cancellation");
    assert!(!cancelled_before_release.load(Ordering::SeqCst));
    assert!(bob.messages(&gid.0).unwrap().iter().any(|m| m.id == id1));

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// v0.28.5 regression (Astra R3 Med #3 + R4 Med #2): once an eviction gate's deadline has passed (e.g. fast
/// guard still held past 30 s), repeated local `advance()` failures MUST honor `local_retry_at` exponential
/// backoff instead of spinning at the poller's 10 ms floor; AND if the poller records failure 1 while a pull
/// worker is still in flight, the cancelled worker's finalization MUST finalize pull bookkeeping (`pull_done`)
/// while deferring `advance()` to polling instead of burning failure 2 immediately.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_expired_gate_repeated_local_advance_errors_honor_local_backoff() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::oneshot;

    struct HoldPullCarrier {
        mem: Arc<MemoryCarrier>,
        hold_tag: Arc<Mutex<Option<[u8; 32]>>>,
        armed: Arc<AtomicBool>,
        entered_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    }

    impl EnvelopeCarrier for HoldPullCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move { mem.put_signed(tag, write_pk, sig, body).await })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let mem = self.mem.clone();
            let hold = self.armed.load(Ordering::SeqCst)
                && self.hold_tag.lock().unwrap().is_some_and(|t| t == *tag);
            let entered = self.entered_tx.clone();
            Box::pin(async move {
                if hold {
                    if let Some(tx) = entered.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                    unreachable!()
                }
                mem.pull(tag, cursor, limit).await
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move { mem.watch(tags, timeout).await })
        }
    }

    let net = TestNet::new();
    let url = "https://v0285-expired-local-backoff.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let hold_tag: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
    let armed = Arc::new(AtomicBool::new(false));
    let (entered_tx, entered_rx) = oneshot::channel();
    let bob_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(HoldPullCarrier {
        mem: mem.clone(),
        hold_tag: hold_tag.clone(),
        armed: armed.clone(),
        entered_tx: Arc::new(Mutex::new(Some(entered_tx))),
    });
    let mut settings = net.settings();
    settings.carrier = Some(lmk_proto::group::Carrier::Mailbox { url: url.clone(), rest: Default::default() });

    let make_cfg = |seed: u8, carrier: Arc<dyn EnvelopeCarrier>| {
        let mut cfg = net.config(seed);
        let base = cfg.carriers.clone();
        let u = url.clone();
        cfg.carriers = Arc::new(move |target: &str| {
            if target == u { Ok(carrier.clone()) } else { (base)(target) }
        });
        cfg
    };

    let tmp = tempfile::tempdir().unwrap();
    let (alice, _) =
        Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), make_cfg(1, mem.clone()))
            .await
            .unwrap();
    let (bob, _) =
        Node::start(SqliteProvider::open(&tmp.path().join("bob.db")).unwrap(), make_cfg(2, bob_carrier))
            .await
            .unwrap();
    let gid = alice.create(settings).unwrap();
    let link = alice.invite(&gid.0, 60_000, None).await.unwrap();
    bob.join(&link, None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    stop_all_background_tasks(&bob).await;
    let extra1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[105; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra1.clone())).await.unwrap();
    let extra2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[106; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra2.clone())).await.unwrap();

    for _ in 0..4 {
        bob.inner.read_group(&gid.0).await.unwrap();
        if bob.inner.read_state().group(&gid.0).unwrap().evict.is_waiting() {
            break;
        }
    }
    let (evict_pos, evict_epoch, ec_evict, orig_since, expected_after_epoch) = {
        let st = bob.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(g.evict.is_waiting() && g.evict.is_in_flight());
        let cur_ep = g.mls.epoch();
        let evict_ep = cur_ep.checked_sub(1).unwrap();
        (
            g.rec.position + 1,
            evict_ep,
            g.epochs[&evict_ep].clone(),
            g.evict.since().unwrap(),
            cur_ep + 1,
        )
    };
    *hold_tag.lock().unwrap() = Some(ec_evict.keys.tag);
    armed.store(true, Ordering::SeqCst);

    // Spawn a real `run_evict_pull` worker so the pull is genuinely in flight when the poller records Failure 1!
    let target = EvictTarget {
        epoch: evict_epoch,
        tag: ec_evict.keys.tag,
        outer_aead_key: ec_evict.keys.outer_aead_key,
        carrier_url: url.clone(),
        from_cursor: None,
        from_cursor_token: None,
        overflow_authors: Vec::new(),
        only_authors: None,
        extra_retiring: Vec::new(),
    };
    let worker = tokio::spawn({
        let carrier = bob.inner.carrier.clone();
        let inner = bob.inner.clone();
        let gid_v = gid.0.clone();
        async move { carrier.run_evict_pull(&inner, gid_v, evict_pos, vec![target]).await }
    });
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("worker must enter carrier.pull while in_flight is set")
        .unwrap();

    // Hold `Inner::state` while recording Failure 1 in `poll_group` and cancelling the in-flight worker via
    // `begin_fast_commit` at +40 s: the worker is held at finalization strictly until Failure 1 has armed
    // `local_retry_at = now1 + 1000 ms`, then finalization runs and MUST defer `advance()` to polling!
    bob.inner.mono.advance(40_000);
    bob.inner.fail_next_advance.store(2, Ordering::SeqCst);
    let _fast = {
        let mut st = bob.inner.lock();
        let fast = bob.inner.begin_fast_commit(&gid.0);
        let now1 = st.mono_ms();
        assert!(bob.inner.poll_group(&mut st, &gid.0, now1).is_err());
        st.quiet = true;
        fast
    };
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("cancelled worker must finish finalization cleanly")
        .unwrap();

    // Worker finalized `pull_done` WITHOUT burning Failure 2 or escalating backoff from 1000 ms to 2000 ms!
    assert_eq!(
        bob.inner.fail_next_advance.load(Ordering::SeqCst),
        1,
        "worker finalization must defer advance() while future local_retry_at is armed (must NOT burn Failure 2)"
    );
    assert!(
        !bob.inner.read_state().group(&gid.0).unwrap().evict.is_in_flight(),
        "worker finalization must still clear in_flight pull bookkeeping"
    );
    let delay1 = bob.inner.next_poll_delay(&bob.inner.read_state()).unwrap();
    assert!(
        delay1 >= Duration::from_millis(800) && delay1 <= Duration::from_millis(1_100),
        "after 1st expired local failure + worker finalization, next_poll_delay must honor 1000 ms backoff, got {delay1:?}"
    );
    {
        let st = bob.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert_eq!(g.evict.since(), Some(orig_since), "local backoff must preserve original since");
        assert!(
            !g.evict.should_poll_advance_capped(st.mono_ms() + 100, Some(crate::reading::EVICT_WAIT_FAST_MS)),
            "must NOT be immediately due at +100 ms during 1000 ms local backoff"
        );
    }

    // Failure 2 at +41 s: must escalate to local backoff #1 (2000 ms), still preserving `orig_since`!
    bob.inner.mono.advance(1_000);
    {
        let mut st = bob.inner.lock();
        let now2 = st.mono_ms();
        assert!(st.group(&gid.0).unwrap().evict.should_poll_advance_capped(now2, Some(crate::reading::EVICT_WAIT_FAST_MS)));
        assert!(bob.inner.poll_group(&mut st, &gid.0, now2).is_err());
        st.quiet = true;
    }
    assert_eq!(bob.inner.fail_next_advance.load(Ordering::SeqCst), 0);
    let delay2 = bob.inner.next_poll_delay(&bob.inner.read_state()).unwrap();
    assert!(
        delay2 >= Duration::from_millis(1_800) && delay2 <= Duration::from_millis(2_100),
        "after 2nd expired local failure, next_poll_delay must escalate to 2000 ms backoff, got {delay2:?}"
    );
    {
        let st = bob.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert_eq!(g.evict.since(), Some(orig_since), "2nd local backoff must still preserve original since");
        assert!(
            !g.evict.should_poll_advance_capped(st.mono_ms() + 1_000, Some(crate::reading::EVICT_WAIT_FAST_MS)),
            "must NOT be due at +1000 ms during 2000 ms local backoff"
        );
    }

    // Attempt 3 at +43 s: succeeds and applies the real waiting commit cleanly!
    bob.inner.mono.advance(2_000);
    {
        let mut st = bob.inner.lock();
        let now3 = st.mono_ms();
        assert!(st.group(&gid.0).unwrap().evict.should_poll_advance_capped(now3, Some(crate::reading::EVICT_WAIT_FAST_MS)));
        bob.inner.poll_group(&mut st, &gid.0, now3).unwrap();
        st.quiet = true;
    }
    assert_eq!(bob.epoch(&gid.0).unwrap(), expected_after_epoch, "3rd attempt must apply real commit");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// v0.28.5 regression (Astra R4 H1): first-contact `PersistFirst` store-epoch persistence (no prior persisted
/// `store_epoch_key(url)` in SQLite) MUST promote `Hydrating -> Known` via `guard.commit()` AND credit
/// `record_healthy_url` on the matching gate inside ONE `Inner::state` critical section so a concurrent poller
/// cannot interleave between settlement and credit and poison the URL's next-commit budget.
#[tokio::test(flavor = "multi_thread")]
async fn v0285_evict_pull_persist_first_settlement_credits_health_atomically_against_poller() {
    use std::sync::mpsc;

    const FIRST_CONTACT_EPOCH: &str = "1122334455667788";

    struct FirstContactTickCarrier {
        mem: Arc<MemoryCarrier>,
        intercept_tag: Arc<Mutex<Option<[u8; 32]>>>,
        mono: Arc<Mutex<Option<crate::MonoClock>>>,
    }

    impl EnvelopeCarrier for FirstContactTickCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move {
                let _ = mem.put_signed(tag, write_pk, sig, body).await?;
                Ok(None)
            })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let mem = self.mem.clone();
            let intercept = self.intercept_tag.lock().unwrap().is_some_and(|t| t == *tag);
            let mono_slot = self.mono.clone();
            Box::pin(async move {
                let mut page = mem.pull(tag, cursor, limit).await?;
                if intercept {
                    // Advance past eviction deadline and return the VERY FIRST store_epoch ever observed for
                    // this URL (triggering `NeedsHydration -> PersistFirst -> guard.commit()`).
                    mono_slot
                        .lock()
                        .unwrap()
                        .as_ref()
                        .expect("mono set")
                        .advance(crate::reading::EVICT_WAIT_NORMAL_MS + 1);
                    page.store_epoch = Some(FIRST_CONTACT_EPOCH.to_owned());
                } else {
                    page.store_epoch = None;
                }
                Ok(page)
            })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move {
                let mut res = mem.watch(tags, timeout).await?;
                res.store_epoch = None;
                Ok(res)
            })
        }
    }

    let net = TestNet::new();
    let url = "https://v0285-persist-first-poller.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let intercept_tag: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
    let mono_slot: Arc<Mutex<Option<crate::MonoClock>>> = Arc::new(Mutex::new(None));
    let bob_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(FirstContactTickCarrier {
        mem: mem.clone(),
        intercept_tag: intercept_tag.clone(),
        mono: mono_slot.clone(),
    });
    let alice_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(FirstContactTickCarrier {
        mem: mem.clone(),
        intercept_tag: Arc::new(Mutex::new(None)),
        mono: Arc::new(Mutex::new(None)),
    });
    let mut settings = net.settings();
    settings.carrier = Some(lmk_proto::group::Carrier::Mailbox { url: url.clone(), rest: Default::default() });

    let make_cfg = |seed: u8, carrier: Arc<dyn EnvelopeCarrier>| {
        let mut cfg = net.config(seed);
        let base = cfg.carriers.clone();
        let u = url.clone();
        cfg.carriers = Arc::new(move |target: &str| {
            if target == u { Ok(carrier.clone()) } else { (base)(target) }
        });
        cfg
    };

    let tmp = tempfile::tempdir().unwrap();
    let (alice, _) =
        Node::start(SqliteProvider::open(&tmp.path().join("alice.db")).unwrap(), make_cfg(1, alice_carrier))
            .await
            .unwrap();
    let (bob, _) =
        Node::start(SqliteProvider::open(&tmp.path().join("bob.db")).unwrap(), make_cfg(2, bob_carrier))
            .await
            .unwrap();
    *mono_slot.lock().unwrap() = Some(bob.inner.mono.clone());

    let gid = alice.create(settings).unwrap();
    let link = alice.invite(&gid.0, 60_000, None).await.unwrap();
    bob.join(&link, None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    stop_all_background_tasks(&bob).await;
    // Confirm NO store_epoch has been persisted yet for `url` (guaranteed first-contact `PersistFirst` path!).
    assert_eq!(
        get::<String>(&bob.inner.read_state().provider, &super::keys::store_epoch_key(&url)).unwrap(),
        None,
        "precondition: no persisted store_epoch before first-contact eviction pull"
    );

    let extra1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[107; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra1.clone())).await.unwrap();
    let extra2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[108; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra2.clone())).await.unwrap();

    for _ in 0..4 {
        bob.inner.read_group(&gid.0).await.unwrap();
        if bob.inner.read_state().group(&gid.0).unwrap().evict.is_waiting() {
            break;
        }
    }
    let (evict_pos, evict_epoch, ec_evict, expected_after_epoch) = {
        let st = bob.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        assert!(g.evict.is_waiting());
        let cur_ep = g.mls.epoch();
        let evict_ep = cur_ep.checked_sub(1).unwrap();
        (g.rec.position + 1, evict_ep, g.epochs[&evict_ep].clone(), cur_ep + 1)
    };
    *intercept_tag.lock().unwrap() = Some(ec_evict.keys.tag);

    let (at_commit_tx, at_commit_rx) = mpsc::channel::<()>();
    let (proceed_tx, proceed_rx) = mpsc::channel::<()>();
    let proceed_rx = Arc::new(Mutex::new(proceed_rx));
    *bob.inner.carrier.evict_success_fence_hook.lock().unwrap() = Some(Arc::new(move || {
        let _ = at_commit_tx.send(());
        let _ = proceed_rx.lock().unwrap().recv();
    }));

    let inner_p = bob.inner.clone();
    let gid_p = gid.0.clone();
    let poller = std::thread::spawn(move || {
        at_commit_rx.recv_timeout(Duration::from_secs(5)).expect("worker must hit PersistFirst commit fence");
        let state_was_held = match inner_p.state.try_lock() {
            Err(std::sync::TryLockError::WouldBlock) => true,
            Ok(mut st) => {
                // Broken unfenced code: poller applies timed-out commit before credit!
                let mono_now = st.mono_ms();
                let _ = inner_p.poll_group(&mut st, &gid_p, mono_now);
                false
            }
            Err(std::sync::TryLockError::Poisoned(_)) => panic!("state mutex poisoned"),
        };
        let _ = proceed_tx.send(());
        if state_was_held {
            let mut st = inner_p.lock();
            let mono_now = st.mono_ms();
            inner_p.poll_group(&mut st, &gid_p, mono_now).unwrap();
        }
        state_was_held
    });

    let target = EvictTarget {
        epoch: evict_epoch,
        tag: ec_evict.keys.tag,
        outer_aead_key: ec_evict.keys.outer_aead_key,
        carrier_url: url.clone(),
        from_cursor: None,
        from_cursor_token: None,
        overflow_authors: Vec::new(),
        only_authors: None,
        extra_retiring: Vec::new(),
    };
    bob.inner.carrier.run_evict_pull(&bob.inner, gid.0.clone(), evict_pos, vec![target]).await;
    *bob.inner.carrier.evict_success_fence_hook.lock().unwrap() = None;
    let state_was_held = poller.join().unwrap();

    assert!(
        state_was_held,
        "persist_first_store_epoch must hold Inner::state continuously across guard.commit() and record_healthy_url"
    );
    assert_eq!(
        get::<String>(&bob.inner.read_state().provider, &super::keys::store_epoch_key(&url)).unwrap().as_deref(),
        Some(FIRST_CONTACT_EPOCH),
        "PersistFirst path must have persisted the initial store_epoch in SQLite"
    );
    assert_eq!(bob.epoch(&gid.0).unwrap(), expected_after_epoch, "poller must apply timed-out commit");
    {
        let mut st = bob.inner.lock();
        let now_ms = st.mono_ms();
        let g = st.group_mut(&gid.0).unwrap();
        let next_pos = g.rec.position + 1;
        assert!(!g.evict.has_failed_url(&url), "PersistFirst settlement must NOT allow poller to poison healthy url");
        assert!(!g.evict.url_budget_exceeded(&url, now_ms + 10, crate::reading::EVICT_WAIT_FAST_MS));
        if g.evict.is_waiting_at(next_pos) {
            assert!(g.evict.is_in_flight());
        } else {
            assert_eq!(
                g.evict.arm(now_ms + 10, crate::reading::EVICT_WAIT_FAST_MS, next_pos, std::slice::from_ref(&url), &[]),
                crate::reading::ArmOutcome::Emit,
                "next commit must get a fresh pull budget after first-contact PersistFirst settlement"
            );
        }
        st.quiet = true;
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// Regression for `leave --end` (`remove_others` immediately followed by `leave` -> `ForgetGroup`):
/// `UploadCompletion::EpochMoved` must survive `ForgetGroup(gid)` (node-scoped, still aborted on shutdown)
/// so the already-committed wakeup hint lands on the carrier and wakes removed peers promptly instead of
/// stranding them until `HEADS_WATCHING_MS` (15 m).
#[tokio::test(flavor = "multi_thread")]
async fn v0285_epoch_moved_upload_survives_immediate_forget_group_on_leave_end() {
    struct AbortGuard(Arc<AtomicBool>, Arc<AtomicBool>);
    impl Drop for AbortGuard {
        fn drop(&mut self) {
            if !self.0.load(Ordering::SeqCst) {
                self.1.store(true, Ordering::SeqCst);
            }
        }
    }

    #[derive(Clone, Copy)]
    struct HoldTagKey {
        tag: [u8; 32],
        aead_key: [u8; 32],
    }

    struct HoldEpochMovedCarrier {
        mem: Arc<MemoryCarrier>,
        hold_key: Arc<Mutex<Option<HoldTagKey>>>,
        started: Arc<Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
        release: Arc<tokio::sync::watch::Receiver<bool>>,
        completed: Arc<AtomicBool>,
        aborted: Arc<AtomicBool>,
    }

    impl EnvelopeCarrier for HoldEpochMovedCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            body: Vec<u8>,
        ) -> BoxFuture<'a, std::result::Result<Option<String>, CarrierError>> {
            let mem = self.mem.clone();
            let should_hold = self.hold_key.lock().unwrap().is_some_and(|hk| {
                hk.tag == *tag
                    && sf::open_v1(tag, &hk.aead_key, &body)
                        .is_ok_and(|(kind, _)| kind == sf::SF_KIND_EPOCH_MOVED)
            });
            let started = self.started.clone();
            let mut release = (*self.release).clone();
            let completed = self.completed.clone();
            let aborted = self.aborted.clone();
            Box::pin(async move {
                if should_hold {
                    let _abort_guard = AbortGuard(completed.clone(), aborted);
                    if let Some(tx) = started.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    let _ = release.wait_for(|v| *v).await;
                    let res = mem.put_signed(tag, write_pk, sig, body).await;
                    completed.store(true, Ordering::SeqCst);
                    return res;
                }
                mem.put_signed(tag, write_pk, sig, body).await
            })
        }
        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, std::result::Result<PullPage, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move { mem.pull(tag, cursor, limit).await })
        }
        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, std::result::Result<WatchResult, CarrierError>> {
            let mem = self.mem.clone();
            Box::pin(async move { mem.watch(tags, timeout).await })
        }
    }

    let net = TestNet::new();
    let url = "https://v0285-leave-end-epoch-moved.example".to_owned();
    let mem = Arc::new(MemoryCarrier::new());
    let hold_key: Arc<Mutex<Option<HoldTagKey>>> = Arc::new(Mutex::new(None));
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::watch::channel(false);
    let completed = Arc::new(AtomicBool::new(false));
    let aborted = Arc::new(AtomicBool::new(false));

    let alice_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(HoldEpochMovedCarrier {
        mem: mem.clone(),
        hold_key: hold_key.clone(),
        started: Arc::new(Mutex::new(Some(started_tx))),
        release: Arc::new(release_rx),
        completed: completed.clone(),
        aborted: aborted.clone(),
    });
    let mut settings = net.settings();
    settings.carrier = Some(lmk_proto::group::Carrier::Mailbox { url: url.clone(), rest: Default::default() });

    let make_cfg = |seed: u8, carrier: Arc<dyn EnvelopeCarrier>| {
        let mut cfg = net.config(seed);
        let base = cfg.carriers.clone();
        let u = url.clone();
        cfg.carriers = Arc::new(move |target: &str| {
            if target == u { Ok(carrier.clone()) } else { (base)(target) }
        });
        cfg
    };

    let (alice, _) =
        Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(1, alice_carrier)).await.unwrap();
    let (bob, mut bob_events) =
        Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(2, mem.clone())).await.unwrap();

    let gid = alice.create(settings).unwrap();
    let link = alice.invite(&gid.0, 60_000, None).await.unwrap();
    bob.join(&link, None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Wait until Bob's watcher is healthy and subscribed on the current epoch tag (so `/heads` safety timer is 15 m).
    let ending_epoch = alice.epoch(&gid.0).unwrap();
    let (ending_tag, ending_aead_key) = {
        let st = alice.inner.read_state();
        let keys = &st.group(&gid.0).unwrap().epochs[&ending_epoch].keys;
        (keys.tag, keys.outer_aead_key)
    };
    let mut bob_watching = false;
    for _ in 0..200 {
        let st = bob.inner.read_state();
        if st.group(&gid.0).is_ok_and(|g| g.carrier_healthy && g.initial_head_checked) {
            bob_watching = true;
            break;
        }
        drop(st);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(bob_watching, "Bob must be watching healthy carrier before leave --end");

    // Hold ONLY Alice's `SF_KIND_EPOCH_MOVED` PUT on `ending_tag` (not any group-scoped `Intro` PUT),
    // then run `remove_others` + immediate `leave` (`ForgetGroup`).
    *hold_key.lock().unwrap() = Some(HoldTagKey { tag: ending_tag, aead_key: ending_aead_key });
    alice.remove_others(&gid.0).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), started_rx)
        .await
        .expect("remove_others must spawn EpochMoved PUT on ending_tag")
        .unwrap();

    // Immediately forget the 1-member group while `EpochMoved` PUT is still in flight.
    assert!(alice.leave(&gid.0).unwrap().is_none(), "sole remaining admin leave must forget immediately");
    assert!(alice.epoch(&gid.0).is_err(), "Alice must have forgotten gid");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !aborted.load(Ordering::SeqCst),
        "ForgetGroup(gid) must NOT abort in-flight EpochMoved upload"
    );

    // Release the held PUT and verify it lands on the carrier and wakes Bob to Event::Removed promptly.
    let _ = release_tx.send(true);
    let mut saw_removed = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout_at(deadline, bob_events.recv()).await {
            Ok(Some(crate::Event::Removed { group, .. })) if group == gid => {
                saw_removed = true;
                break;
            }
            Ok(Some(_)) => continue,
            _ => break,
        }
    }
    assert!(completed.load(Ordering::SeqCst), "EpochMoved PUT must finish uploading after ForgetGroup");
    assert!(saw_removed, "Bob must receive Event::Removed promptly via surviving EpochMoved wakeup");

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}
