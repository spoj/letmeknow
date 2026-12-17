//! In-process test infrastructure: real `lmk-membership` service + reusable `MockCarrier` / `MemoryCarrier`
//! registry, zero TCP/TLS/iroh.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, MemoryCarrier, PullPage, WatchResult};
use lmk_core::provider::SqliteProvider;
use lmk_membership::client::{Post, Resolve, ResolvedDirectory};
use lmk_membership::service::{Policy, Route, Service as Membership};
use lmk_membership::store::Store;
use lmk_proto::Bytes;
use lmk_proto::directory::Directory;
use lmk_proto::group::{Carrier, PROTOCOL, Service, Settings, UPDATE};
use tokio::sync::Notify;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::carrier::outbox_meta_prefix;
use crate::{CarrierFactory, Config, Event, INVITE_VALID, Node};

pub(crate) type PutHook = Arc<dyn Fn(&[u8; 32], &[u8]) -> Option<CarrierError> + Send + Sync>;
pub(crate) type PullHook =
    Arc<dyn Fn(&[u8; 32], &Cursor, usize) -> Option<Result<PullPage, CarrierError>> + Send + Sync>;
pub(crate) type AsyncPutHook =
    Arc<dyn Fn([u8; 32], Vec<u8>) -> BoxFuture<'static, Option<Result<Option<String>, CarrierError>>> + Send + Sync>;
pub(crate) type AsyncPullHook =
    Arc<dyn Fn([u8; 32], Cursor, usize) -> BoxFuture<'static, Option<Result<PullPage, CarrierError>>> + Send + Sync>;
pub(crate) type WatchFilter = Arc<dyn Fn(&[([u8; 32], Cursor)]) -> Vec<([u8; 32], Cursor)> + Send + Sync>;
pub(crate) type PutLog = Arc<Mutex<Vec<([u8; 32], Vec<u8>)>>>;

/// Reusable fault-, delay-, gate-, and hook-injecting wrapper around `MemoryCarrier` replacing ad-hoc test mocks.
#[derive(Clone, Default)]
pub(crate) struct MockCarrier {
    pub inner: MemoryCarrier,
    pub offline: Arc<AtomicBool>,
    pub block_puts: Arc<AtomicBool>,
    pub block_reads: Arc<AtomicBool>,
    pub unblocked: Arc<Notify>,
    pub fail_puts: Arc<AtomicUsize>,
    pub fail_pulls: Arc<AtomicUsize>,
    pub fail_watches: Arc<AtomicUsize>,
    pub error_kind: Arc<Mutex<Option<CarrierError>>>,
    pub put_delay: Arc<Mutex<Duration>>,
    pub pull_delay: Arc<Mutex<Duration>>,
    pub put_count: Arc<AtomicUsize>,
    pub pull_count: Arc<AtomicUsize>,
    pub watch_timeouts: Arc<Mutex<Vec<Duration>>>,
    pub watch_hold_nonzero: Arc<AtomicBool>,
    pub watch_release: Arc<Notify>,
    pub watch_filter: Arc<Mutex<Option<WatchFilter>>>,
    pub strip_store_epoch: Arc<AtomicBool>,
    pub pull_page_cap: Arc<AtomicUsize>,
    pub put_hook: Arc<Mutex<Option<PutHook>>>,
    pub pull_hook: Arc<Mutex<Option<PullHook>>>,
    pub async_put_hook: Arc<Mutex<Option<AsyncPutHook>>>,
    pub async_pull_hook: Arc<Mutex<Option<AsyncPullHook>>>,
    pub put_log: PutLog,
}

impl MockCarrier {
    pub fn new() -> Self { Self::default() }
    pub fn wrap(inner: MemoryCarrier) -> Self { Self { inner, ..Self::default() } }
    pub fn set_offline(&self, v: bool) { self.offline.store(v, Ordering::SeqCst); }
    pub fn set_blocked(&self, v: bool) {
        self.block_puts.store(v, Ordering::SeqCst);
        self.block_reads.store(v, Ordering::SeqCst);
        if !v { self.unblocked.notify_waiters(); }
    }
    pub fn set_puts_blocked(&self, v: bool) {
        self.block_puts.store(v, Ordering::SeqCst);
        if !v { self.unblocked.notify_waiters(); }
    }
    pub fn set_error(&self, err: CarrierError) { *self.error_kind.lock().unwrap() = Some(err); }
    pub fn set_put_hook(&self, hook: Option<PutHook>) { *self.put_hook.lock().unwrap() = hook; }
    pub fn set_pull_hook(&self, hook: Option<PullHook>) { *self.pull_hook.lock().unwrap() = hook; }
    pub fn set_async_put_hook(&self, hook: Option<AsyncPutHook>) { *self.async_put_hook.lock().unwrap() = hook; }
    pub fn set_async_pull_hook(&self, hook: Option<AsyncPullHook>) { *self.async_pull_hook.lock().unwrap() = hook; }

    fn fault_err(&self) -> CarrierError {
        self.error_kind.lock().unwrap().clone().unwrap_or_else(|| CarrierError::Transport("injected fault".into()))
    }

    fn consume_fault(counter: &AtomicUsize) -> bool {
        counter.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1)).is_ok()
    }

    async fn wait_unblocked(flag: &AtomicBool, notify: &Notify) {
        while flag.load(Ordering::SeqCst) { notify.notified().await; }
    }
}

impl EnvelopeCarrier for MockCarrier {
    fn put_signed<'a>(
        &'a self,
        tag: &'a [u8; 32],
        write_pk: &'a [u8; 32],
        put_sig: &'a [u8; 64],
        wire: Vec<u8>,
    ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
        Box::pin(async move {
            Self::wait_unblocked(&self.block_puts, &self.unblocked).await;
            self.put_count.fetch_add(1, Ordering::SeqCst);
            if self.offline.load(Ordering::SeqCst) {
                return Err(CarrierError::Transport("carrier offline".into()));
            }
            let delay = *self.put_delay.lock().unwrap();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let async_hook = self.async_put_hook.lock().unwrap().clone();
            if let Some(hook) = async_hook
                && let Some(res) = hook(*tag, wire.clone()).await
            {
                return res;
            }
            let sync_hook = self.put_hook.lock().unwrap().clone();
            if let Some(hook) = sync_hook
                && let Some(err) = hook(tag, &wire)
            {
                return Err(err);
            }
            if Self::consume_fault(&self.fail_puts) {
                return Err(self.fault_err());
            }
            self.put_log.lock().unwrap().push((*tag, wire.clone()));
            let mut ep = self.inner.put_signed(tag, write_pk, put_sig, wire).await?;
            if self.strip_store_epoch.load(Ordering::SeqCst) {
                ep = None;
            }
            Ok(ep)
        })
    }

    fn pull<'a>(
        &'a self,
        tag: &'a [u8; 32],
        cursor: &'a Cursor,
        limit: usize,
    ) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
        Box::pin(async move {
            Self::wait_unblocked(&self.block_reads, &self.unblocked).await;
            self.pull_count.fetch_add(1, Ordering::SeqCst);
            if self.offline.load(Ordering::SeqCst) {
                return Err(CarrierError::Transport("carrier offline".into()));
            }
            let delay = *self.pull_delay.lock().unwrap();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let async_hook = self.async_pull_hook.lock().unwrap().clone();
            if let Some(hook) = async_hook
                && let Some(res) = hook(*tag, cursor.clone(), limit).await
            {
                return res;
            }
            let sync_hook = self.pull_hook.lock().unwrap().clone();
            if let Some(hook) = sync_hook
                && let Some(res) = hook(tag, cursor, limit)
            {
                return res;
            }
            if Self::consume_fault(&self.fail_pulls) {
                return Err(self.fault_err());
            }
            let cap = self.pull_page_cap.load(Ordering::SeqCst);
            let effective = if cap > 0 { limit.min(cap) } else { limit };
            let mut page = self.inner.pull(tag, cursor, effective).await?;
            if self.strip_store_epoch.load(Ordering::SeqCst) {
                page.store_epoch = None;
            }
            Ok(page)
        })
    }

    fn watch<'a>(
        &'a self,
        tags: &'a [([u8; 32], Cursor)],
        timeout_dur: Duration,
    ) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
        let filtered = self.watch_filter.lock().unwrap().clone().map(|f| f(tags));
        Box::pin(async move {
            Self::wait_unblocked(&self.block_reads, &self.unblocked).await;
            self.watch_timeouts.lock().unwrap().push(timeout_dur);
            if self.offline.load(Ordering::SeqCst) {
                return Err(CarrierError::Transport("carrier offline".into()));
            }
            if !timeout_dur.is_zero() && self.watch_hold_nonzero.load(Ordering::SeqCst) {
                self.watch_release.notified().await;
            }
            if Self::consume_fault(&self.fail_watches) {
                return Err(self.fault_err());
            }
            let mut res = if let Some(ftags) = filtered {
                let cap = timeout_dur.min(Duration::from_millis(250));
                if ftags.is_empty() {
                    tokio::time::sleep(cap.min(Duration::from_millis(100))).await;
                    WatchResult { ready: Vec::new(), store_epoch: None }
                } else {
                    self.inner.watch(&ftags, cap).await?
                }
            } else {
                self.inner.watch(tags, timeout_dur).await?
            };
            if self.strip_store_epoch.load(Ordering::SeqCst) {
                res.store_epoch = None;
            }
            Ok(res)
        })
    }
}

pub(crate) fn mock_factory(map: Arc<Mutex<HashMap<String, MockCarrier>>>) -> CarrierFactory {
    Arc::new(move |url: &str| {
        map.lock()
            .unwrap()
            .get(url)
            .cloned()
            .map(|c| Arc::new(c) as Arc<dyn EnvelopeCarrier>)
            .ok_or_else(|| anyhow::anyhow!("egress blocked for {url}"))
    })
}

pub(crate) struct TestNet {
    pub domain: String,
    pub service: Service,
    pub service_sk: SigningKey,
    pub public: [u8; 32],
    pub membership: Membership,
    pub carrier: MemoryCarrier,
    pub mock: MockCarrier,
    pub carriers: Arc<Mutex<HashMap<String, MockCarrier>>>,
    pub directories: Arc<Mutex<HashMap<String, Directory>>>,
    pub service_down: Arc<AtomicBool>,
    _dir: tempfile::TempDir,
}

impl TestNet {
    pub fn new() -> Self { Self::with_domain("relay.test.example") }

    pub fn with_domain(domain: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = init_membership_store(&dir.path().join("membership"));
        let service_sk = store.key().clone();
        let public = service_sk.verifying_key().to_bytes();
        let membership = Membership::new(store, unlimited());
        let carrier = MemoryCarrier::new();
        let mock = MockCarrier::wrap(carrier.clone());
        let default_url = format!("https://{domain}");
        let mut carriers_map = HashMap::new();
        carriers_map.insert(default_url.clone(), mock.clone());
        let mut dirs = HashMap::new();
        dirs.insert(domain.to_owned(), Directory { key: public, carriers: vec![default_url] });
        TestNet {
            domain: domain.to_owned(),
            service: Service::Serve { key: Bytes(public.to_vec()), domain: domain.to_owned(), rest: Default::default() },
            service_sk,
            public,
            membership,
            carrier,
            mock,
            carriers: Arc::new(Mutex::new(carriers_map)),
            directories: Arc::new(Mutex::new(dirs)),
            service_down: Arc::new(AtomicBool::new(false)),
            _dir: dir,
        }
    }

    pub fn default_url(&self) -> String { format!("https://{}", self.domain) }

    pub fn add_carrier(&self, url: &str) -> MockCarrier {
        let c = MockCarrier::new();
        self.carriers.lock().unwrap().insert(url.to_owned(), c.clone());
        c
    }

    pub fn post(&self) -> Post {
        let (membership, down) = (self.membership.clone(), self.service_down.clone());
        Arc::new(move |_, route, body| {
            let (membership, down) = (membership.clone(), down.clone());
            Box::pin(async move {
                if down.load(Ordering::SeqCst) { anyhow::bail!("membership service offline"); }
                let Some(parsed) = Route::parse(route) else {
                    return Err(lmk_membership::Unsupported("test".into()).into());
                };
                let admission = membership
                    .admit(IpAddr::V4(Ipv4Addr::LOCALHOST), parsed, body.len())
                    .ok_or_else(|| anyhow::anyhow!("service unavailable"))?;
                membership.post(parsed, &admission, &body).await
            })
        })
    }

    pub fn post_gated(&self, blocked: Arc<AtomicBool>) -> Post {
        let base = self.post();
        Arc::new(move |domain, route, body| {
            let (base, flag) = (base.clone(), blocked.clone());
            Box::pin(async move {
                if flag.load(Ordering::SeqCst) { anyhow::bail!("simulated Plane 1 block"); }
                base(domain, route, body).await
            })
        })
    }

    pub fn resolve(&self) -> Resolve {
        let directories = self.directories.clone();
        Arc::new(move |domain| {
            let found = directories.lock().unwrap().get(&domain).cloned();
            Box::pin(async move {
                found.map(ResolvedDirectory::live).ok_or_else(|| anyhow::anyhow!("no directory for {domain}"))
            })
        })
    }

    pub fn carrier_factory(&self) -> CarrierFactory {
        mock_factory(self.carriers.clone())
    }

    pub fn config(&self, _device_seed: u8) -> Config {
        Config {
            home: self.domain.clone(),
            post: self.post(),
            resolve: self.resolve(),
            carriers: self.carrier_factory(),
        }
    }

    pub fn config_with_mock(&self, device_seed: u8, mock: MockCarrier) -> Config {
        self.config_single_mock(device_seed, &self.default_url(), mock)
    }

    pub fn config_single_mock(&self, seed: u8, url: &str, mock: MockCarrier) -> Config {
        let mut cfg = self.config(seed);
        let u = url.to_owned();
        let base = cfg.carriers.clone();
        cfg.carriers = Arc::new(move |t: &str| {
            if t == u { Ok(Arc::new(mock.clone()) as Arc<dyn EnvelopeCarrier>) } else { (base)(t) }
        });
        cfg
    }

    pub fn settings(&self) -> Settings {
        Settings {
            protocol: PROTOCOL,
            carry: 7,
            update: UPDATE,
            membership: self.service.clone(),
            carrier: Carrier::Directory,
            admins: vec![],
            admitted: vec![],
        }
    }

    pub fn mailbox_settings(&self, url: &str) -> Settings {
        Settings { carrier: Carrier::Mailbox { url: url.to_owned(), rest: Default::default() }, ..self.settings() }
    }

    pub async fn start_mem(&self, seed: u8) -> (Node, UnboundedReceiver<Event>) {
        self.start_cfg(self.config(seed)).await
    }

    pub async fn start_cfg(&self, cfg: Config) -> (Node, UnboundedReceiver<Event>) {
        Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap()
    }

    pub async fn start_db(&self, db: &std::path::Path, seed: u8) -> (Node, UnboundedReceiver<Event>) {
        self.start_db_cfg(db, self.config(seed)).await
    }

    pub async fn start_db_cfg(&self, db: &std::path::Path, cfg: Config) -> (Node, UnboundedReceiver<Event>) {
        Node::start(SqliteProvider::open(db).unwrap(), cfg).await.unwrap()
    }

    pub async fn start_mock(&self, seed: u8, mock: MockCarrier) -> (Node, UnboundedReceiver<Event>) {
        self.start_cfg(self.config_with_mock(seed, mock)).await
    }

    pub async fn start_db_mock(
        &self,
        db: &std::path::Path,
        seed: u8,
        mock: MockCarrier,
    ) -> (Node, UnboundedReceiver<Event>) {
        self.start_db_cfg(db, self.config_with_mock(seed, mock)).await
    }

    pub async fn open_group(&self, creator: &Node, settings: Settings, peers: &[&Node]) -> Bytes {
        let gid = creator.create(settings).unwrap();
        for p in peers {
            p.join(&creator.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        }
        creator.caught_up(&gid.0).await.unwrap();
        for p in peers {
            p.caught_up(&gid.0).await.unwrap();
        }
        gid
    }

    pub async fn join_all(&self, creator: &Node, peers: &[&Node]) -> Bytes {
        self.open_group(creator, self.settings(), peers).await
    }

    pub async fn join_pair(&self, a: &Node, b: &Node) -> Bytes {
        self.join_all(a, &[b]).await
    }
}

pub(crate) fn init_membership_store(path: &std::path::Path) -> Store {
    #[cfg(debug_assertions)]
    {
        Store::initialize_fast_for_test(path).unwrap()
    }
    #[cfg(not(debug_assertions))]
    {
        Store::initialize(path).unwrap()
    }
}

pub(crate) fn msg(text: &str) -> serde_json::Value {
    serde_json::json!({ "type": "message", "content": text })
}

pub(crate) fn dev_key(seed: u8) -> Bytes {
    Bytes(SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes().to_vec())
}

pub(crate) async fn admit_dev(node: &Node, gid: &[u8], seed: u8) {
    let k = dev_key(seed);
    node.change_settings(gid, |s| s.admitted.push(k.clone())).await.unwrap();
}

pub(crate) fn exec_sql(db: &std::path::Path, sql: &str) {
    rusqlite::Connection::open(db).unwrap().execute_batch(sql).unwrap();
}

pub(crate) async fn shutdown_all(nodes: impl IntoIterator<Item = Node>) {
    for n in nodes {
        n.shutdown().await.unwrap();
    }
}

pub(crate) async fn wait_event<T>(
    rx: &mut UnboundedReceiver<Event>,
    limit: Duration,
    mut f: impl FnMut(Event) -> Option<T>,
) -> T {
    tokio::time::timeout(limit, async {
        while let Some(ev) = rx.recv().await {
            if let Some(found) = f(ev) {
                return found;
            }
        }
        panic!("events channel closed before expected event")
    })
    .await
    .expect("timed out waiting for event")
}

pub(crate) async fn wait_msg(rx: &mut UnboundedReceiver<Event>, limit: Duration, text: &str) {
    wait_event(rx, limit, |e| matches!(e, Event::Message(m) if m.payload["content"] == text).then_some(())).await;
}

pub(crate) async fn wait_id(rx: &mut UnboundedReceiver<Event>, limit: Duration, id: &Bytes) -> crate::Message {
    wait_event(rx, limit, |e| match e { Event::Message(m) if m.id == *id => Some(m), _ => None }).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_payload(
    node: &Node, gid: &Bytes, joined: Option<u64>, seq: u64, epoch_seq: u64, prior_epoch: u64,
    prev: Option<(Bytes, u64)>, deps: Vec<lmk_proto::held::Ref>, payload: serde_json::Value,
) -> (Bytes, Vec<u8>) {
    let mut st = node.inner.lock();
    let author = Bytes(st.session.key().to_vec());
    let g = st.group(&gid.0).unwrap();
    let joined = joined.unwrap_or_else(|| g.mls.joined(&author.0).unwrap());
    let header = lmk_proto::held::Header {
        group: gid.clone(), author, joined, seq, epoch: g.mls.epoch(),
        epoch_seq, prior_epoch, prev, deps, reply_to: None, payload,
    };
    let pt = header.encode();
    let crate::State { provider, session, groups, .. } = &mut *st;
    let ct = groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &pt).unwrap();
    (Bytes(lmk_proto::held::id(&pt).to_vec()), ct)
}

pub(crate) fn dummy_pending_join(
    domain: &str,
    group: [u8; 16],
    carrier_url: String,
    kp: Vec<u8>,
    kp_ref: [u8; 32],
) -> crate::admission::PendingJoin {
    let (sk, pk) = lmk_proto::sf::x25519_keypair();
    crate::admission::PendingJoin {
        completion: Default::default(),
        secret: [0x11; 16],
        domain: domain.to_owned(),
        service_key: [0x22; 32],
        group,
        by: [0x33; 32],
        joined: 0,
        invite_pk: pk,
        carrier_url,
        key_package: Bytes(kp),
        key_package_ref: kp_ref,
        exchange: crate::admission::Exchange::Legacy { joiner_eph_sk: *sk, joiner_eph_pk: pk },
        join_req_tag: [0x44; 32],
        join_resp_tag: [0x55; 32],
        leave: None,
        expires: lmk_proto::clock::corrected() + 60_000,
        created_local_ms: crate::now(),
    }
}

pub(crate) async fn stop_node_tasks(node: &Node) {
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

pub(crate) fn outbox_empty(node: &Node, gid: &[u8]) -> bool {
    node.inner.read_state().provider.list_prefix(&outbox_meta_prefix(gid)).unwrap().is_empty()
}

pub(crate) async fn eventually(what: &str, limit: Duration, mut cond: impl FnMut() -> bool) {
    tokio::time::timeout(limit, async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for: {what}"));
}

fn unlimited() -> Policy {
    let big = 1 << 40;
    Policy {
        appends_per_minute: u32::MAX,
        append_bytes_per_day: big,
        reads_per_minute: u32::MAX,
        read_bytes_per_minute: big,
        new_logs_per_day: big,
        requests_at_once: 1 << 20,
        bytes_at_once: big,
        bytes_at_once_in_all: big,
        ..Policy::default()
    }
}
