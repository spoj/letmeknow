//! Consolidated end-to-end integration suite for `lmk-node` over blind S&F carriers (`MemoryCarrier` / `HookCarrier`)
//! and in-process `lmk-membership` services (plus real HTTPS split-host `TestBackend` lifecycle).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::slice::from_ref;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use lmk_carrier::{
    BoxFuture, CarrierError, Cursor, EgressPolicy, EnvelopeCarrier, HttpTransport, MemoryCarrier, PullPage,
    WatchResult,
};
use lmk_core::group::Invited;
use lmk_core::provider::SqliteProvider;
use lmk_membership::Refused;
use lmk_membership::client::{Post, Resolve, ResolvedDirectory};
use lmk_membership::service::{Policy, Route, Service as Membership};
use lmk_membership::store::Store;
use lmk_node::{
    CarrierFactory, Config, Event, INVITE_VALID, Node, SendError, has_pending_notifications,
    has_pending_terminal_outbox, http_carriers,
};
use lmk_proto::{Answer, Bytes};
use lmk_proto::clock::corrected;
use lmk_proto::directory::Directory;
use lmk_proto::group::{Carrier, PROTOCOL, Service, Settings, Subgroup, UPDATE};
use lmk_proto::links::Invite;
use lmk_proto::membership::{Answer as MembershipAnswer, Refusal, refusal_message};
use lmk_proto::peer::MAX_INTRO;
use lmk_proto::sf;
use lmk_testing::{TestBackend, post_trusting, resolve as testing_resolve, tls_config_trusting};
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::Instant;

const WAIT: Duration = Duration::from_secs(30);

type PutHook = Arc<dyn Fn(&[u8; 32], &[u8]) -> Option<CarrierError> + Send + Sync>;
type PullHook = Arc<dyn Fn([u8; 32], Cursor, usize) -> BoxFuture<'static, Option<Result<PullPage, CarrierError>>> + Send + Sync>;
type WatchFilter = Arc<dyn Fn(&[([u8; 32], Cursor)]) -> Vec<([u8; 32], Cursor)> + Send + Sync>;
type PutLog = Arc<Mutex<Vec<([u8; 32], Vec<u8>)>>>;
type SignedWire = ([u8; 32], [u8; 32], [u8; 64], Vec<u8>);

#[derive(Clone)]
struct HookCarrier {
    inner: MemoryCarrier,
    offline: Arc<AtomicBool>,
    fail_pulls: Arc<AtomicUsize>,
    put_hook: Arc<Mutex<Option<PutHook>>>,
    pull_hook: Arc<Mutex<Option<PullHook>>>,
    watch_filter: Arc<Mutex<Option<WatchFilter>>>,
    put_log: PutLog,
}

impl HookCarrier {
    fn new() -> Self {
        Self::wrap(MemoryCarrier::new())
    }

    fn wrap(inner: MemoryCarrier) -> Self {
        Self {
            inner,
            offline: Arc::new(AtomicBool::new(false)),
            fail_pulls: Arc::new(AtomicUsize::new(0)),
            put_hook: Arc::new(Mutex::new(None)),
            pull_hook: Arc::new(Mutex::new(None)),
            watch_filter: Arc::new(Mutex::new(None)),
            put_log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn set_offline(&self, v: bool) {
        self.offline.store(v, Ordering::SeqCst);
    }

    fn set_put_hook(&self, hook: Option<PutHook>) {
        *self.put_hook.lock().unwrap() = hook;
    }
}

impl EnvelopeCarrier for HookCarrier {
    fn put_signed<'a>(
        &'a self,
        tag: &'a [u8; 32],
        write_pk: &'a [u8; 32],
        put_sig: &'a [u8; 64],
        wire: Vec<u8>,
    ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
        Box::pin(async move {
            if self.offline.load(Ordering::SeqCst) {
                return Err(CarrierError::Transport("carrier offline".into()));
            }
            if let Some(hook) = self.put_hook.lock().unwrap().clone()
                && let Some(err) = hook(tag, &wire)
            {
                return Err(err);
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
            if self.offline.load(Ordering::SeqCst) {
                return Err(CarrierError::Transport("carrier offline".into()));
            }
            let hook = self.pull_hook.lock().unwrap().clone();
            if let Some(hook) = hook
                && let Some(res) = hook(*tag, cursor.clone(), limit).await
            {
                return res;
            }
            if self.fail_pulls.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1)).is_ok() {
                return Err(CarrierError::Transport("pull fault".into()));
            }
            self.inner.pull(tag, cursor, limit).await
        })
    }

    fn watch<'a>(
        &'a self,
        tags: &'a [([u8; 32], Cursor)],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
        let filtered = self.watch_filter.lock().unwrap().clone().map(|f| f(tags));
        Box::pin(async move {
            if self.offline.load(Ordering::SeqCst) {
                return Err(CarrierError::Transport("carrier offline".into()));
            }
            let cap = timeout.min(Duration::from_millis(250));
            if let Some(tags) = filtered {
                if tags.is_empty() {
                    tokio::time::sleep(cap.min(Duration::from_millis(100))).await;
                    return Ok(WatchResult { ready: Vec::new(), store_epoch: None });
                }
                return self.inner.watch(&tags, cap).await;
            }
            self.inner.watch(tags, cap).await
        })
    }
}

struct World {
    _dir: tempfile::TempDir,
    domain: String,
    service: Service,
    service_sk: SigningKey,
    public: [u8; 32],
    membership: Membership,
    carrier: HookCarrier,
    carriers: Arc<Mutex<HashMap<String, HookCarrier>>>,
    directories: Arc<Mutex<HashMap<String, Directory>>>,
    service_down: Arc<AtomicBool>,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::initialize(&dir.path().join("membership")).unwrap();
        let service_sk = store.key().clone();
        let public = service_sk.verifying_key().to_bytes();
        let membership = Membership::new(store, unlimited());
        let domain = "relay.int.example".to_owned();
        let carrier = HookCarrier::new();
        let default_url = format!("https://{domain}");
        let mut carriers_map = HashMap::new();
        carriers_map.insert(default_url.clone(), carrier.clone());
        let mut dirs = HashMap::new();
        dirs.insert(domain.clone(), Directory { key: public, carriers: vec![default_url] });
        Self {
            _dir: dir,
            domain: domain.clone(),
            service: Service::Serve { key: Bytes(public.to_vec()), domain, rest: Default::default() },
            service_sk,
            public,
            membership,
            carrier,
            carriers: Arc::new(Mutex::new(carriers_map)),
            directories: Arc::new(Mutex::new(dirs)),
            service_down: Arc::new(AtomicBool::new(false)),
        }
    }

    fn default_url(&self) -> String {
        format!("https://{}", self.domain)
    }

    fn add_carrier(&self, url: &str) -> HookCarrier {
        let c = HookCarrier::new();
        self.carriers.lock().unwrap().insert(url.to_owned(), c.clone());
        c
    }

    fn post(&self) -> Post {
        let membership = self.membership.clone();
        let down = self.service_down.clone();
        Arc::new(move |_, route, body| {
            let membership = membership.clone();
            let down = down.clone();
            Box::pin(async move {
                if down.load(Ordering::SeqCst) {
                    anyhow::bail!("membership service offline");
                }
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

    fn resolve(&self) -> Resolve {
        let dirs = self.directories.clone();
        Arc::new(move |domain| {
            let found = dirs.lock().unwrap().get(&domain).cloned();
            Box::pin(async move {
                found.map(ResolvedDirectory::live).ok_or_else(|| anyhow::anyhow!("no directory for {domain}"))
            })
        })
    }

    fn carrier_factory(&self) -> CarrierFactory {
        let carriers = self.carriers.clone();
        Arc::new(move |url: &str| {
            carriers
                .lock()
                .unwrap()
                .get(url)
                .cloned()
                .map(|c| Arc::new(c) as Arc<dyn EnvelopeCarrier>)
                .ok_or_else(|| anyhow::anyhow!("no test carrier for {url}"))
        })
    }

    fn config(&self, seed: u8) -> Config {
        Config {
            home: self.domain.clone(),
            post: self.post(),
            resolve: self.resolve(),
            carriers: self.carrier_factory(),
            device: SigningKey::from_bytes(&[seed; 32]),
        }
    }

    fn settings(&self, carrier: Carrier) -> Settings {
        Settings {
            protocol: PROTOCOL,
            carry: 7,
            update: UPDATE,
            membership: self.service.clone(),
            carrier: Some(carrier),
            admins: vec![],
            admitted: vec![],
            subgroup: None,
        }
    }

    async fn mem(&self, seed: u8) -> Session {
        let (node, events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), self.config(seed)).await.unwrap();
        Session { node, events }
    }

    async fn stored(&self, db: &Path, seed: u8) -> Session {
        let (node, events) = Node::start(SqliteProvider::open(db).unwrap(), self.config(seed)).await.unwrap();
        Session { node, events }
    }

    async fn stored_with(&self, db: &Path, cfg: Config) -> Session {
        let (node, events) = Node::start(SqliteProvider::open(db).unwrap(), cfg).await.unwrap();
        Session { node, events }
    }
}

struct Session {
    node: Node,
    events: UnboundedReceiver<Event>,
}

impl Session {
    async fn until<T>(&mut self, mut wanted: impl FnMut(Event) -> Option<T>) -> T {
        tokio::time::timeout(WAIT, async {
            loop {
                let event = self.events.recv().await.unwrap();
                if let Some(found) = wanted(event) {
                    return found;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out awaiting event"))
    }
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

fn msg(text: &str) -> Value {
    json!({ "type": "message", "content": text })
}

async fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for: {what}"));
}

async fn wait_message(events: &mut UnboundedReceiver<Event>, expected_text: &str) {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Event::Message(m) = events.recv().await.expect("events channel closed")
                && m.payload["content"] == expected_text
            {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for message '{expected_text}'"));
}

// ── Core chat, causal order, pinned send, presence, invites, leaves, scrub, mailbox ─────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn chat_causal_order_pinned_offline_service_and_removal() {
    let world = World::new();
    let mut alice = world.mem(1).await;
    let mut bob = world.mem(2).await;
    let mut carol = world.mem(3).await;

    let gid = alice.node.create(world.settings(Carrier::Directory)).unwrap();
    // Alone send retires on carrier ACK and never reaches later joiners.
    let solo = alice.node.send(&gid.0, &msg("alone"), None).await.unwrap();
    eventually("Alice solo outbox retires", || alice.node.only_here(&gid.0).unwrap().is_empty()).await;

    let link = alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert_eq!(bob.node.join(&link, None).await.unwrap(), gid);
    alice.until(|e| matches!(e, Event::Joined { member, .. } if member.key == bob.node.key()).then_some(())).await;
    assert!(bob.node.message(&gid.0, &solo.0).unwrap().is_none(), "pre-join msg must not reach joiner");

    carol.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for s in [&alice, &bob, &carol] {
        s.node.caught_up(&gid.0).await.unwrap();
    }

    // Causal order + reply_to + mark_shown across 3 members.
    let a1 = alice.node.send(&gid.0, &msg("one"), None).await.unwrap();
    let got_a1 = bob.until(|e| match e { Event::Message(m) if m.id == a1 => Some(m), _ => None }).await;
    assert_eq!((got_a1.payload["content"].as_str(), got_a1.sender.key), (Some("one"), alice.node.key()));
    bob.node.mark_shown(&gid.0, from_ref(&a1)).unwrap();
    assert!(bob.node.shown(&gid.0, &a1.0).unwrap());
    let b1 = bob.node.send(&gid.0, &msg("two"), Some(&a1.0)).await.unwrap();
    let got_b1 = alice.until(|e| match e { Event::Message(m) if m.id == b1 => Some(m), _ => None }).await;
    assert_eq!(got_b1.reply_to.as_ref(), Some(&a1));

    let c1 = carol.until(|e| match e { Event::Message(m) => Some(m), _ => None }).await;
    let c2 = carol.until(|e| match e { Event::Message(m) => Some(m), _ => None }).await;
    assert_eq!((c1.id, c2.id), (a1, b1), "Carol must deliver causally: a1 before b1");

    // Pinned send succeeds on exact recipient set, rejects wrong recipient, and fails closed when P1 is down
    // while ordinary chat still delivers over S&F.
    let pin_ok = alice.node.send_pinned(&gid.0, &msg("pinned"), None, Some(&[bob.node.key(), carol.node.key()])).await.unwrap();
    bob.until(|e| matches!(e, Event::Message(m) if m.id == pin_ok).then_some(())).await;
    let err = alice.node.send_pinned(&gid.0, &msg("bad"), None, Some(&[Bytes(vec![9; 32])])).await.unwrap_err();
    assert!(matches!(err.downcast_ref::<SendError>(), Some(SendError::Pinned(_))), "{err:#}");

    world.service_down.store(true, Ordering::SeqCst);
    let err = alice.node.send_pinned(&gid.0, &msg("unverified"), None, Some(&[bob.node.key()])).await.unwrap_err();
    assert!(matches!(err.downcast_ref::<SendError>(), Some(SendError::Unverified(_))), "{err:#}");
    let p1_down = alice.node.send(&gid.0, &msg("works-offline-p1"), None).await.unwrap();
    bob.until(|e| matches!(e, Event::Message(m) if m.id == p1_down).then_some(())).await;
    world.service_down.store(false, Ordering::SeqCst);

    eventually("Alice only_here clears", || alice.node.only_here(&gid.0).unwrap().is_empty()).await;
    eventually("Bob only_here clears", || bob.node.only_here(&gid.0).unwrap().is_empty()).await;

    // Removal emits Event::Left + Event::Removed and forgets group on removed member.
    assert!(alice.node.remove(&gid.0, from_ref(&bob.node.key())).await.unwrap());
    alice.until(|e| matches!(e, Event::Left { member, .. } if member.key == bob.node.key()).then_some(())).await;
    let _ = bob.node.read_group(&gid.0).await;
    bob.until(|e| matches!(e, Event::Removed { group, by: Some(by), .. } if group == gid && by.key == alice.node.key()).then_some(())).await;
    assert!(!bob.node.groups().contains(&gid));

    for s in [alice, bob, carol] {
        s.node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn inviter_only_invite_rules_leaves_intros_and_forget_scrub() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let carol_db = dir.path().join("carol.db");
    let mut alice = world.stored(&alice_db, 1).await;
    let mut bob = world.mem(1).await;
    let carol = world.stored(&carol_db, 1).await;
    let dave = world.mem(2).await; // non-admin device
    let erin = world.mem(3).await; // unadmitted device

    // Solo leave forgets immediately.
    let solo = alice.node.create(world.settings(Carrier::Directory)).unwrap();
    assert!(alice.node.leave(&solo.0).unwrap().is_none());
    assert!(!alice.node.groups().contains(&solo));

    let gid = alice.node.create(world.settings(Carrier::Directory)).unwrap();
    assert!(alice.node.set_intro(&gid.0, Some("x".repeat(MAX_INTRO + 1))).is_err());
    alice.node.set_intro(&gid.0, Some("alice here".into())).unwrap();

    // 1. Targeted invite, reuse refusal, already-member refusal, expired refusal.
    let for_bob = alice.node.invite(&gid.0, INVITE_VALID, Some(&bob.node.key().0)).await.unwrap();
    assert!(format!("{:#}", carol.node.join(&for_bob, None).await.unwrap_err()).contains("another member"));
    assert_eq!(bob.node.join(&for_bob, None).await.unwrap(), gid);
    assert!(format!("{:#}", carol.node.join(&for_bob, None).await.unwrap_err()).contains("unknown, used or expired"));
    let fresh = alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert!(format!("{:#}", bob.node.join(&fresh, None).await.unwrap_err()).contains("in that group already"));

    let t0 = std::time::Instant::now();
    let expired = alice.node.invite(&gid.0, 1_500, None).await.unwrap();
    let wait = Duration::from_millis(1_700).saturating_sub(t0.elapsed());
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
    assert!(format!("{:#}", carol.node.join(&expired, None).await.unwrap_err()).contains("unknown, used or expired"));

    // Intro re-upload on Add + passive presence tracking (`connected = false`).
    eventually("Bob gets Alice intro", || {
        bob.node.intros(&gid.0).unwrap().get(&alice.node.key()).map(String::as_str) == Some("alice here")
    })
    .await;
    let presence = bob.node.presence(&gid.0).unwrap();
    let alice_seen = presence.iter().find(|(m, _)| m.key == alice.node.key()).and_then(|(_, s)| *s);
    assert!(alice_seen.is_some_and(|s| s.at > 0 && !s.connected));
    assert!(presence.iter().find(|(m, _)| m.key == bob.node.key()).and_then(|(_, s)| *s).is_none());

    // 2. Non-admin device admission rule + admitting device 3 + dying invite on inviter leave.
    assert_eq!(dave.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap(), gid);
    assert!(!alice.node.admin(&gid.0, &dave.node.key().0).unwrap());
    let daves_inv = dave.node.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert!(format!("{:#}", erin.node.join(&daves_inv, None).await.unwrap_err()).contains("neither admitted nor an admin"));

    let erin_dev = Bytes(SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes().to_vec());
    alice.node.change_settings(&gid.0, |s| s.admitted.push(erin_dev.clone())).await.unwrap();
    dave.node.caught_up(&gid.0).await.unwrap();
    assert_eq!(erin.node.join(&dave.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap(), gid);

    // Held leave -> automatic removal by remaining member; redaction + atomic forget scrubs every SQLite prefix.
    assert!(bob.node.leave(&gid.0).unwrap().is_some());
    assert!(bob.node.leaving(&gid.0));
    alice.until(|e| matches!(e, Event::Left { member, .. } if member.key == bob.node.key()).then_some(())).await;
    let _ = bob.node.read_group(&gid.0).await;
    bob.until(|e| matches!(e, Event::Removed { group, .. } if group == gid).then_some(())).await;

    let id = alice.node.send(&gid.0, &msg("secret"), None).await.unwrap();
    alice.node.redact(&gid.0, &id.0, json!({ "type": "message", "content": "[redacted]" })).unwrap();
    assert_eq!(alice.node.message(&gid.0, &id.0).unwrap().unwrap().payload["content"], "[redacted]");

    // Dying invite when inviter leaves (pause other peers so Dave isn't removed before Carol tries).
    bob.node.shutdown().await.unwrap();
    erin.node.shutdown().await.unwrap();
    alice.node.shutdown().await.unwrap();
    let dying = dave.node.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    dave.node.leave(&gid.0).unwrap();
    assert!(format!("{:#}", carol.node.join(&dying, None).await.unwrap_err()).contains("inviter left"));
    carol.node.shutdown().await.unwrap();
    dave.node.shutdown().await.unwrap();

    // Reopen Alice, remove remaining members, leave alone -> atomic forget scrubs all prefixes.
    let alice = world.stored(&alice_db, 1).await;
    alice.node.remove_others(&gid.0).await.unwrap();
    assert_eq!(alice.node.members(&gid.0).unwrap().len(), 1);
    assert!(alice.node.leave(&gid.0).unwrap().is_none());
    alice.node.shutdown().await.unwrap();

    assert!(SqliteProvider::open(&carol_db).unwrap().list_prefix(b"node/joining/").unwrap().is_empty());
    let db = SqliteProvider::open(&alice_db).unwrap();
    for prefix in [
        b"node/carrier/epoch/".as_slice(),
        b"node/carrier/cursor/".as_slice(),
        b"node/carrier/unopened/".as_slice(),
        b"node/outbox_meta/".as_slice(),
        b"node/outbox_wire/".as_slice(),
        b"node/admitting/".as_slice(),
        b"node/invite_sk/".as_slice(),
        b"node/message/".as_slice(),
        b"node/seq/".as_slice(),
        b"node/delivered/".as_slice(),
        b"node/commit/".as_slice(),
    ] {
        assert!(db.list_prefix(prefix).unwrap().is_empty(), "prefix {:?} not scrubbed", String::from_utf8_lossy(prefix));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn single_url_mailbox_and_dead_carrier_admin_failover() {
    let world = World::new();
    let url1 = "https://sf1.failover.example";
    let url2 = "https://sf2.failover.example";
    let url3 = "https://sf3.failover.example";
    let c1 = world.add_carrier(url1);
    let c2 = world.add_carrier(url2);
    let c3 = world.add_carrier(url3);

    let alice = world.mem(1).await;
    let mut bob = world.mem(2).await;
    alice.node.set_evict_wait_ms(300);
    bob.node.set_evict_wait_ms(300);

    let gid = alice.node.create(world.settings(Carrier::Mailbox { url: url1.into(), rest: Default::default() })).unwrap();
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();

    let m1 = alice.node.send(&gid.0, &msg("on-sf1"), None).await.unwrap();
    bob.until(|e| matches!(e, Event::Message(m) if m.id == m1).then_some(())).await;
    assert!(c1.inner.item_count() >= 1 && c2.inner.item_count() == 0);

    // Live failover url1 -> url2.
    let cfg2 = Carrier::Mailbox { url: url2.into(), rest: Default::default() };
    alice.node.change_settings(&gid.0, |s| s.carrier = Some(cfg2.clone())).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();
    assert_eq!((alice.node.carrier(&gid.0).unwrap(), bob.node.carrier(&gid.0).unwrap()), (url2.into(), url2.into()));
    let m2 = alice.node.send(&gid.0, &msg("on-sf2"), None).await.unwrap();
    bob.until(|e| matches!(e, Event::Message(m) if m.id == m2).then_some(())).await;
    assert!(c2.inner.item_count() >= 1);

    // Dead-carrier failover url2 (offline!) -> url3 completes cleanly within bounded evict wait.
    c2.set_offline(true);
    let started = Instant::now();
    let cfg3 = Carrier::Mailbox { url: url3.into(), rest: Default::default() };
    let alice_fut = alice.node.change_settings(&gid.0, |s| s.carrier = Some(cfg3.clone()));
    let bob_fut = async {
        loop {
            bob.node.caught_up(&gid.0).await?;
            if bob.node.settings(&gid.0)?.carrier == Some(cfg3.clone()) {
                return Ok::<(), anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    let (changed, bob_res) = tokio::join!(alice_fut, bob_fut);
    assert!(changed.unwrap());
    bob_res.unwrap();
    assert!(started.elapsed() < Duration::from_secs(10), "dead failover took {:?}", started.elapsed());

    alice.node.send(&gid.0, &msg("on-sf3"), None).await.unwrap();
    wait_message(&mut bob.events, "on-sf3").await;
    assert!(c3.inner.item_count() >= 1);

    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

/// R8 Astra H4 + R9 Neon M1: Non-chat application payloads and large unshown `final_messages` are stored per-row
/// under `node/notify_msg/<event_id_be>/<idx_be>` (respecting 10 KiB row cap), replay in exact order across crash,
/// remain backward-compatible with legacy inline `final_messages`, and clean up atomically on `ack_notification`.
#[tokio::test(flavor = "multi_thread")]
async fn final_messages_non_chat_per_row_storage_replay_and_legacy_compat() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let alice = world.mem(1).await;
    let bob = world.stored(&bob_db, 2).await;
    let bob_key = bob.node.key();

    let gid = alice.node.create(world.settings(Carrier::Directory)).unwrap();
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();
    bob.node.shutdown().await.unwrap();

    let receipt = json!({ "type": "receipt", "value": 1 });
    let p2 = json!({ "type": "chat", "text": format!("m2:{}", "B".repeat(6000)) });
    let p3 = json!({ "type": "chat", "text": format!("m3:{}", "C".repeat(6000)) });
    let id1 = alice.node.send(&gid.0, &receipt, None).await.unwrap();
    let id2 = alice.node.send(&gid.0, &p2, None).await.unwrap();
    let id3 = alice.node.send(&gid.0, &p3, None).await.unwrap();
    eventually("Alice's 3 msgs confirm", || alice.node.only_here(&gid.0).unwrap().is_empty()).await;
    assert!(alice.node.remove(&gid.0, from_ref(&bob_key)).await.unwrap());

    // Enforce 10 KiB single-row ceiling on `node/notify/*` and `node/notify_msg/*`.
    {
        let conn = rusqlite::Connection::open(&bob_db).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER cap_notify_blob BEFORE INSERT ON lmk
             WHEN length(NEW.value) > 10000
               AND (substr(NEW.key, 1, 12) = CAST('node/notify/' AS BLOB)
                 OR substr(NEW.key, 1, 16) = CAST('node/notify_msg/' AS BLOB))
             BEGIN SELECT RAISE(ABORT, 'SQLITE_TOOBIG simulated'); END;",
        )
        .unwrap();
    }

    let mut bob2 = world.stored(&bob_db, 2).await;
    let (ev_id, msgs) = bob2
        .until(|e| match e { Event::Removed { event_id, group, final_messages, .. } if group == gid => Some((event_id, final_messages)), _ => None })
        .await;
    let expected = vec![id1.clone(), id2.clone(), id3.clone()];
    assert_eq!(msgs.iter().map(|m| m.id.clone()).collect::<Vec<_>>(), expected);
    assert_eq!(msgs[0].payload, receipt);
    bob2.node.shutdown().await.unwrap();

    {
        let provider = SqliteProvider::open(&bob_db).unwrap();
        assert!(has_pending_notifications(&provider).unwrap());
        let raw = provider.get(&[b"node/notify/".as_slice(), &ev_id.to_be_bytes()].concat()).unwrap().unwrap();
        assert!(raw.len() < 1024);
        assert!(serde_json::from_slice::<Value>(&raw).unwrap().get("final_messages").is_none());
        let rows = provider.list_prefix(&[b"node/notify_msg/".as_slice(), &ev_id.to_be_bytes(), b"/"].concat()).unwrap();
        assert_eq!(rows.len(), 3);
    }

    // Reopen without ACK -> exact replay; ACK removes all rows; legacy inline row still replays cleanly.
    let mut bob3 = world.stored(&bob_db, 2).await;
    let replayed = bob3
        .until(|e| match e { Event::Removed { event_id, group, final_messages, .. } if group == gid && event_id == ev_id => Some(final_messages), _ => None })
        .await;
    assert_eq!(replayed.iter().map(|m| m.id.clone()).collect::<Vec<_>>(), expected);
    assert_eq!((&replayed[0].payload, &replayed[1].payload, &replayed[2].payload), (&receipt, &p2, &p3));
    bob3.node.ack_notification(ev_id).unwrap();
    bob3.node.shutdown().await.unwrap();

    let legacy_eid = ev_id + 1;
    {
        let provider = SqliteProvider::open(&bob_db).unwrap();
        assert!(!has_pending_notifications(&provider).unwrap());
        assert!(provider.list_prefix(b"node/notify/").unwrap().is_empty());
        assert!(provider.list_prefix(b"node/notify_msg/").unwrap().is_empty());
        let legacy_row = json!({
            "kind": "removed", "event_id": legacy_eid, "group": gid,
            "by": null, "not_kept": [], "leave": null, "parent": null,
            "final_messages": [&replayed[0]], "final_reply_to_me": []
        });
        provider
            .put(&[b"node/notify/".as_slice(), &legacy_eid.to_be_bytes()].concat(), &serde_json::to_vec(&legacy_row).unwrap())
            .unwrap();
    }

    let mut bob4 = world.stored(&bob_db, 2).await;
    let legacy = bob4
        .until(|e| match e { Event::Removed { event_id, group, final_messages, .. } if group == gid && event_id == legacy_eid => Some(final_messages), _ => None })
        .await;
    assert_eq!((legacy.len(), &legacy[0].id), (1, &id1));
    bob4.node.ack_notification(legacy_eid).unwrap();

    alice.node.shutdown().await.unwrap();
    bob4.node.shutdown().await.unwrap();
}

// ── Offline delivery, dropbox wipe, crash-safe async admission ──────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn offline_to_offline_delivery_and_dropbox_wipe_cursor_reset() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");

    let alice = world.stored(&alice_db, 1).await;
    let bob = world.stored(&bob_db, 2).await;
    let gid = alice.node.create(world.settings(Carrier::Directory)).unwrap();
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();

    // Offline-to-offline: Bob stops -> Alice sends & retires outbox & stops -> Bob wakes and receives!
    bob.node.shutdown().await.unwrap();
    let before = world.carrier.inner.item_count();
    let offline_id = alice.node.send(&gid.0, &msg("offline-hello"), None).await.unwrap();
    eventually("offline msg uploaded", || world.carrier.inner.item_count() > before).await;
    eventually("Alice outbox retires", || alice.node.only_here(&gid.0).unwrap().is_empty()).await;
    assert!(alice.node.message(&gid.0, &offline_id.0).unwrap().is_some());
    alice.node.shutdown().await.unwrap();

    let mut bob = world.stored(&bob_db, 2).await;
    wait_message(&mut bob.events, "offline-hello").await;

    // Dropbox wipe: advance cursors past seq 1, wipe dropbox (rotates X-Lmk-Store-Epoch), post-wipe seq 1 delivers!
    let alice = world.stored(&alice_db, 1).await;
    for i in 1..=3 {
        let t = format!("pre-wipe-{i}");
        alice.node.send(&gid.0, &msg(&t), None).await.unwrap();
        wait_message(&mut bob.events, &t).await;
    }
    let old_ep = world.carrier.inner.store_epoch();
    let new_ep = world.carrier.inner.wipe();
    assert_ne!(old_ep, new_ep);
    assert_eq!(world.carrier.inner.item_count(), 0);

    alice.node.send(&gid.0, &msg("post-wipe-seq-1"), None).await.unwrap();
    wait_message(&mut bob.events, "post-wipe-seq-1").await;

    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn crash_safe_inviter_only_async_admission_and_forged_refusal_rejection() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");

    let alice = world.stored(&alice_db, 1).await;
    let gid = alice.node.create(world.settings(Carrier::Directory)).unwrap();
    let invite = alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    alice.node.shutdown().await.unwrap();

    let bob = world.stored(&bob_db, 2).await;
    let bob_node = bob.node.clone();
    let inv_cl = invite.clone();
    let join_task = tokio::spawn(async move { bob_node.join(&inv_cl, None).await });
    let invite_hash: [u8; 32] = Invited::new(Bytes(invite.by.to_vec()), invite.joined, &invite.secret)
        .hash(&invite.group)
        .0
        .try_into()
        .unwrap();
    let req_ch = sf::join_req_keys(&invite.group, &invite_hash);
    eventually("Bob uploaded SfJoinRequest", || world.carrier.inner.tag_item_count(&req_ch.tag) >= 1).await;

    // Inject forged Refused sealed with attacker key != invite_sk.
    let page = world.carrier.inner.pull(&req_ch.tag, &Cursor::empty(), 10).await.unwrap();
    let joiner_eph_pk: [u8; 32] = page.items[0].wire[1..33].try_into().unwrap();
    let resp_ch = sf::join_resp_keys(&invite.group, &invite_hash, &joiner_eph_pk);
    let (attacker_sk, _) = sf::x25519_keypair();
    let forged = serde_json::to_vec(&Answer::<lmk_proto::peer::Admitted>::Refused { refused: "forged".into() }).unwrap();
    let wire = sf::seal_v2_with_key(&resp_ch.tag, &joiner_eph_pk, &attacker_sk, sf::SF_KIND_JOIN_RESPONSE, &forged).unwrap();
    world.carrier.inner.put(&resp_ch.tag, &resp_ch.write_sk, wire).await.unwrap();

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!join_task.is_finished(), "forged Refused must never abort join");
    join_task.abort();
    bob.node.shutdown().await.unwrap();

    // Alice wakes -> admits Bob -> Bob restarts and auto-completes join!
    let alice = world.stored(&alice_db, 1).await;
    eventually("Alice published Admitted", || world.carrier.inner.tag_item_count(&resp_ch.tag) >= 2).await;
    let mut bob = world.stored(&bob_db, 2).await;
    eventually("Bob auto-completed durable join", || bob.node.groups().contains(&gid)).await;

    alice.node.caught_up(&gid.0).await.unwrap();
    alice.node.send(&gid.0, &msg("welcome-after-crash"), None).await.unwrap();
    wait_message(&mut bob.events, "welcome-after-crash").await;
    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

// ── Split-host HTTPS + Review regressions (F14, F16, F17, F23, F25/F35, F32) ───────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn f14_split_host_directory_full_node_lifecycle() {
    let carrier = TestBackend::start_carrier_only().await;
    let hub = TestBackend::start_membership_only(Some(carrier.carrier_url().to_owned())).await;
    let transport = HttpTransport::new(tls_config_trusting(&[&hub, &carrier]), EgressPolicy::AllowLoopback, None).unwrap();
    let cfg = |seed: u8| Config {
        home: hub.domain().to_owned(),
        post: post_trusting(&[&hub, &carrier]),
        resolve: testing_resolve(),
        carriers: http_carriers(transport.clone()),
        device: SigningKey::from_bytes(&[seed; 32]),
    };
    let settings = Settings {
        protocol: PROTOCOL,
        carry: 7,
        update: UPDATE,
        membership: hub.service(),
        carrier: Some(Carrier::Directory),
        admins: vec![],
        admitted: vec![],
        subgroup: None,
    };
    let (alice, mut alice_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap();
    let (bob, mut bob_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap();
    alice.set_evict_wait_ms(300);
    bob.set_evict_wait_ms(300);
    let gid = alice.create(settings).unwrap();
    let link = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert_eq!(link.carrier.as_deref(), Some(carrier.carrier_url()));
    assert_eq!(bob.join(&link, None).await.unwrap(), gid);
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    assert_eq!((alice.carrier(&gid.0).unwrap(), bob.carrier(&gid.0).unwrap()), (carrier.carrier_url().into(), carrier.carrier_url().into()));

    alice.send(&gid.0, &msg("split-host-hello"), None).await.unwrap();
    wait_message(&mut bob_events, "split-host-hello").await;
    bob.send(&gid.0, &msg("split-host-reply"), None).await.unwrap();
    wait_message(&mut alice_events, "split-host-reply").await;
    eventually("Alice outbox clears", || alice.only_here(&gid.0).unwrap().is_empty()).await;

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    hub.shutdown().await;
    carrier.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn f17_inviter_crash_recovery_across_rule_expires() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let block_read = Arc::new(AtomicBool::new(false));
    let appended = Arc::new(AtomicBool::new(false));

    let alice_cfg = |block: Arc<AtomicBool>, app: Arc<AtomicBool>| {
        let base = world.post();
        let mut cfg = world.config(1);
        cfg.post = Arc::new(move |dom, route, body| {
            let base = base.clone();
            let block = block.clone();
            let app = app.clone();
            Box::pin(async move {
                if route.ends_with("/read") && block.load(Ordering::SeqCst) {
                    anyhow::bail!("simulated post-append drop before apply");
                }
                let res = base(dom, route, body).await;
                if route.ends_with("/append") && res.is_ok() {
                    block.store(true, Ordering::SeqCst);
                    app.store(true, Ordering::SeqCst);
                }
                res
            })
        });
        cfg
    };

    let alice = world.stored_with(&alice_db, alice_cfg(block_read.clone(), appended.clone())).await;
    let mut bob = world.mem(2).await;
    let gid = alice.node.create(world.settings(Carrier::Directory)).unwrap();
    let invite = alice.node.invite(&gid.0, 1_500, None).await.unwrap();

    let bob_node = bob.node.clone();
    let bob_join = tokio::spawn(async move { bob_node.join(&invite, None).await });
    eventually("Alice appended Add commit", || appended.load(Ordering::SeqCst)).await;
    alice.node.shutdown().await.unwrap();

    // No inviter-side `node/admitting/` state persisted; wait past `rule.expires`.
    assert!(SqliteProvider::open(&alice_db).unwrap().list_prefix(b"node/admitting/").unwrap().is_empty());
    tokio::time::sleep(Duration::from_millis(1_800)).await;

    let alice = world
        .stored_with(&alice_db, alice_cfg(Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false))))
        .await;
    assert_eq!(tokio::time::timeout(WAIT, bob_join).await.unwrap().unwrap().unwrap(), gid);
    alice.node.caught_up(&gid.0).await.unwrap();
    alice.node.send(&gid.0, &msg("survived-crash-past-expiry"), None).await.unwrap();
    wait_message(&mut bob.events, "survived-crash-past-expiry").await;
    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn f25_and_f35_low_order_invite_and_expired_pending_join_recovery() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");
    let alice = world.stored(&alice_db, 1).await;
    let gid = alice.node.create(world.settings(Carrier::Directory)).unwrap();
    let good_invite = alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap();

    // 1. Low-order `invite_pk` rejected before persisting `PendingJoin`.
    let mut bad = good_invite.clone();
    bad.invite_pk = [0u8; 32];
    bad.secret = [0xAA; 16];
    let bob = world.stored(&bob_db, 1).await;
    assert!(bob.node.join(&bad, None).await.is_err());
    bob.node.shutdown().await.unwrap();
    assert!(SqliteProvider::open(&bob_db).unwrap().list_prefix(b"node/joining/").unwrap().is_empty());

    // 2. Runtime sweep of expired PendingJoin + poisoned low-order sibling doesn't block retry of `good_invite`.
    let bob = world.stored(&bob_db, 1).await;
    alice.node.shutdown().await.unwrap();
    let dummy = Invite {
        secret: [0xBB; 16],
        domain: world.domain.clone(),
        key: world.public,
        group: [0xCC; 16],
        by: good_invite.by,
        joined: 0,
        invite_pk: good_invite.invite_pk,
        carrier: Some(world.default_url()),
    };
    let bn = bob.node.clone();
    let jt = tokio::spawn(async move { bn.join(&dummy, None).await });
    eventually("PendingJoin persisted", || SqliteProvider::open(&bob_db).unwrap().list_prefix(b"node/joining/").unwrap().len() == 1).await;
    jt.abort();
    bob.node.shutdown().await.unwrap();

    {
        let db = SqliteProvider::open(&bob_db).unwrap();
        let (k, v) = db.list_prefix(b"node/joining/").unwrap().remove(0);
        let mut val: Value = serde_json::from_slice(&v).unwrap();
        val["expires"] = json!(corrected() + 300);
        val["created_local_ms"] = json!(lmk_node::now().saturating_sub(24 * 3600 * 1000 - 300));
        db.put(&k, &serde_json::to_vec(&val).unwrap()).unwrap();
    }
    let bob = world.stored(&bob_db, 1).await;
    eventually("polling sweeps expired PendingJoin", || SqliteProvider::open(&bob_db).unwrap().list_prefix(b"node/joining/").unwrap().is_empty()).await;

    let bn = bob.node.clone();
    let gcl = good_invite.clone();
    let jt = tokio::spawn(async move { bn.join(&gcl, None).await });
    eventually("good PendingJoin persisted", || SqliteProvider::open(&bob_db).unwrap().list_prefix(b"node/joining/").unwrap().len() == 1).await;
    jt.abort();
    bob.node.shutdown().await.unwrap();

    {
        let db = SqliteProvider::open(&bob_db).unwrap();
        let (k, v) = db.list_prefix(b"node/joining/").unwrap().remove(0);
        let mut val: Value = serde_json::from_slice(&v).unwrap();
        val["expires"] = json!(corrected().saturating_sub(10_000));
        val["created_local_ms"] = json!(lmk_node::now().saturating_sub(24 * 3600 * 1000 + 10_000));
        db.put(&k, &serde_json::to_vec(&val).unwrap()).unwrap();
        let mut poisoned = val;
        poisoned["invite_pk"] = json!(vec![0u8; 32]);
        poisoned["expires"] = json!(corrected() + 60_000);
        poisoned["created_local_ms"] = json!(lmk_node::now());
        let mut pk = b"node/joining/".to_vec();
        pk.extend_from_slice(&[0u8; 32]);
        db.put(&pk, &serde_json::to_vec(&poisoned).unwrap()).unwrap();
    }
    world.carrier.inner.wipe();

    let alice = world.stored(&alice_db, 1).await;
    let bob = world.stored(&bob_db, 1).await;
    assert_eq!(bob.node.join(&good_invite, None).await.unwrap(), gid);
    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn f16_transient_evict_pull_failure_retries_without_false_lost() {
    let world = World::new();
    let url1 = "https://sf1.f16.example";
    let c1 = world.add_carrier(url1);
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let alice = world.mem(1).await;
    let bob = world.stored(&bob_db, 1).await;

    let gid = alice.node.create(world.settings(Carrier::Mailbox { url: url1.into(), rest: Default::default() })).unwrap();
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();
    bob.node.shutdown().await.unwrap();

    let before = c1.inner.item_count();
    alice.node.send(&gid.0, &msg("survives-evict-pull-retry"), None).await.unwrap();
    eventually("msg landed", || c1.inner.item_count() > before).await;
    let extra = Bytes(SigningKey::from_bytes(&[88; 32]).verifying_key().to_bytes().to_vec());
    alice.node.change_settings(&gid.0, |s| s.admitted.push(extra.clone())).await.unwrap();

    c1.fail_pulls.store(1, Ordering::SeqCst);
    let mut bob = world.stored(&bob_db, 1).await;
    let mut got_lost = false;
    bob.until(|e| match e {
        Event::Message(m) if m.payload["content"] == "survives-evict-pull-retry" => Some(()),
        Event::Lost(_) => {
            got_lost = true;
            None
        }
        _ => None,
    })
    .await;
    bob.node.caught_up(&gid.0).await.unwrap();
    while let Ok(ev) = bob.events.try_recv() {
        got_lost |= matches!(ev, Event::Lost(_));
    }
    assert!(!got_lost, "transient EvictPull failure must not emit Event::Lost");
    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn f23_refused_commit_appended_later_merges_and_admits_without_copied_warning() {
    let world = World::new();
    let lies = Arc::new(Mutex::new(VecDeque::<Refusal>::new()));
    let mut alice_cfg = world.config(1);
    {
        let base = world.post();
        let sk = world.service_sk.clone();
        let q = lies.clone();
        alice_cfg.post = Arc::new(move |dom, route, body| {
            let base = base.clone();
            let sk = sk.clone();
            let lie = if route.ends_with("/append") { q.lock().unwrap().pop_front() } else { None };
            Box::pin(async move {
                let resp = base(dom, route, body.clone()).await?;
                if let Some(refusal) = lie {
                    let sig = Bytes(sk.sign(&refusal_message(refusal, &body)).to_bytes().to_vec());
                    return Ok(serde_json::to_vec(&MembershipAnswer::<()>::Refused { refusal, sig }).unwrap());
                }
                Ok(resp)
            })
        });
    }
    let (alice_node, mut alice_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), alice_cfg).await.unwrap();
    let mut bob = world.mem(1).await;
    let gid = alice_node.create(world.settings(Carrier::Directory)).unwrap();

    // Part 1: Lying Busy on Add commit -> merges cancelled commit & admits Bob via logged_commit()!
    lies.lock().unwrap().push_back(Refusal::Busy);
    let link = alice_node.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert_eq!(bob.node.join(&link, None).await.unwrap(), gid);
    alice_node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();

    // Part 2: Lying Policy on settings commit -> merges without Verdict::Copied or warnings!
    let extra = Bytes(SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes().to_vec());
    lies.lock().unwrap().push_back(Refusal::Policy);
    let err = alice_node.change_settings(&gid.0, |s| s.admitted.push(extra.clone())).await.unwrap_err();
    assert!(matches!(err.downcast_ref::<Refused>(), Some(Refused(Refusal::Policy))), "{err:#}");
    alice_node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();

    alice_node.send(&gid.0, &msg("after-refused"), None).await.unwrap();
    wait_message(&mut bob.events, "after-refused").await;
    bob.node.send(&gid.0, &msg("bob-ack-f23"), None).await.unwrap();
    wait_message(&mut alice_events, "bob-ack-f23").await;
    while let Ok(ev) = alice_events.try_recv() {
        assert!(!matches!(ev, Event::Warning { .. }), "unexpected Alice warning: {ev:?}");
    }
    while let Ok(ev) = bob.events.try_recv() {
        assert!(!matches!(ev, Event::Warning { .. }), "unexpected Bob warning: {ev:?}");
    }
    alice_node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

/// F32 (paused virtual clock): >10 s slow multi-page `EvictPull` paginates from page 1's cursor, delivers every
/// message once in order, and emits zero `Event::Lost` (runs in <100 ms wall time under `start_paused = true`).
#[tokio::test(start_paused = true)]
async fn f32_slow_multipage_evict_pull_exceeding_10s_delivers_all_with_zero_lost() {
    let world = World::new();
    let url1 = "https://sf1.f32.example";
    let shared_mem = MemoryCarrier::new();
    let alice_carrier = HookCarrier::wrap(shared_mem.clone());
    let bob_carrier = HookCarrier::wrap(shared_mem.clone());

    let gated_tag: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
    let gate_enabled = Arc::new(AtomicBool::new(false));
    let recorded_cursors = Arc::new(Mutex::new(Vec::<u64>::new()));
    let page1_delayed = Arc::new(AtomicBool::new(false));
    let retiring_drained = Arc::new(AtomicBool::new(false));

    {
        let inner = shared_mem.clone();
        let gt = gated_tag.clone();
        let ge = gate_enabled.clone();
        let rec = recorded_cursors.clone();
        let del = page1_delayed.clone();
        let dr = retiring_drained.clone();
        *bob_carrier.pull_hook.lock().unwrap() = Some(Arc::new(move |tag, cursor, limit| {
            let gated = ge.load(Ordering::SeqCst) && gt.lock().unwrap().is_some_and(|t| t == tag);
            let inner = inner.clone();
            let rec = rec.clone();
            let del = del.clone();
            let dr = dr.clone();
            Box::pin(async move {
                if !gated {
                    return None;
                }
                rec.lock().unwrap().push(cursor.as_u64().unwrap_or(0));
                if !del.swap(true, Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(10_500)).await;
                    let page = inner.pull(&tag, &cursor, 1).await;
                    if let Ok(ref p) = page {
                        assert_eq!((p.items.len(), p.has_more), (1, true));
                    }
                    return Some(page);
                }
                let page = inner.pull(&tag, &cursor, limit).await;
                if page.as_ref().is_ok_and(|p| !p.has_more) {
                    dr.store(true, Ordering::SeqCst);
                }
                Some(page)
            })
        }));
    }
    {
        let gt = gated_tag.clone();
        let ge = gate_enabled.clone();
        *bob_carrier.watch_filter.lock().unwrap() = Some(Arc::new(move |tags| {
            let g = if ge.load(Ordering::SeqCst) { *gt.lock().unwrap() } else { None };
            tags.iter().filter(|(t, _)| g.is_none_or(|x| x != *t)).cloned().collect()
        }));
    }

    let make_cfg = |seed: u8, c: HookCarrier| {
        let mut cfg = world.config(seed);
        let u = url1.to_owned();
        cfg.carriers = Arc::new(move |url: &str| {
            if url == u { Ok(Arc::new(c.clone()) as Arc<dyn EnvelopeCarrier>) } else { anyhow::bail!("unknown {url}") }
        });
        cfg
    };

    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(1, alice_carrier.clone())).await.unwrap().0;
    let bob = world.stored_with(&bob_db, make_cfg(2, bob_carrier.clone())).await;
    let gid = alice.create(world.settings(Carrier::Mailbox { url: url1.into(), rest: Default::default() })).unwrap();
    bob.node.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();
    bob.node.shutdown().await.unwrap();

    let c0 = shared_mem.item_count();
    let id1 = alice.send(&gid.0, &msg("slow-evict-page-1"), None).await.unwrap();
    eventually("page-1 landed", || shared_mem.item_count() > c0).await;
    let retiring_tag = alice_carrier.put_log.lock().unwrap().last().unwrap().0;

    let c1 = shared_mem.item_count();
    let id2 = alice.send(&gid.0, &msg("slow-evict-page-2"), None).await.unwrap();
    eventually("page-2 landed", || shared_mem.item_count() > c1).await;

    for seed in [91u8, 92u8] {
        let extra = Bytes(SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes().to_vec());
        alice.change_settings(&gid.0, |s| s.admitted.push(extra.clone())).await.unwrap();
    }
    let c2 = shared_mem.item_count();
    let id3 = alice.send(&gid.0, &msg("post-evict-head-msg"), None).await.unwrap();
    eventually("head msg landed", || shared_mem.item_count() > c2).await;

    *gated_tag.lock().unwrap() = Some(retiring_tag);
    gate_enabled.store(true, Ordering::SeqCst);

    let mut bob = world.stored_with(&bob_db, make_cfg(2, bob_carrier.clone())).await;
    tokio::time::timeout(WAIT, bob.node.caught_up(&gid.0)).await.unwrap().unwrap();
    eventually("retiring drained", || retiring_drained.load(Ordering::SeqCst)).await;

    let marker = alice.send(&gid.0, &msg("evict-barrier"), None).await.unwrap();
    let targets = [id1.clone(), id2.clone(), id3.clone()];
    let mut delivered = Vec::new();
    let mut lost = 0usize;
    bob.until(|e| match e {
        Event::Message(m) if m.id == marker => Some(()),
        Event::Message(m) if targets.contains(&m.id) => {
            delivered.push(m.id);
            None
        }
        Event::Lost(_) => {
            lost += 1;
            None
        }
        _ => None,
    })
    .await;

    assert_eq!(lost, 0);
    assert_eq!(delivered, vec![id1, id2, id3]);
    let cursors = recorded_cursors.lock().unwrap().clone();
    assert!(cursors.len() >= 2 && cursors[1] > cursors[0], "expected paginated cursors: {cursors:?}");

    alice.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

// ── 0.28 Mandatory End-to-End Regressions (#1, #2, #3, #4, #10, #11, #13) ──────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn v028_01_and_02_durable_outbox_crash_resume_and_cross_epoch_429_ordering() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let alice = world.stored(&alice_db, 1).await;
    let mut bob = world.mem(2).await;
    let gid = alice.node.create(world.settings(Carrier::Directory)).unwrap();
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // #1: Crash-safe durable outbox resumes exact persisted wire bytes (zero resealing, zero write_sk stored).
    world.carrier.set_offline(true);
    let mut ids = Vec::new();
    for i in 1..=3 {
        ids.push(alice.node.send(&gid.0, &msg(&format!("crash-safe-{i}")), None).await.unwrap());
    }
    assert_eq!(alice.node.only_here(&gid.0).unwrap().len(), 3);
    alice.node.shutdown().await.unwrap();

    let expected_wires: Vec<([u8; 32], Vec<u8>)> = {
        let db = SqliteProvider::open(&alice_db).unwrap();
        let metas = db.list_prefix(b"node/outbox_meta/").unwrap();
        let wires = db.list_prefix(b"node/outbox_wire/").unwrap();
        assert_eq!((metas.len(), wires.len()), (3, 3));
        metas
            .into_iter()
            .zip(wires)
            .map(|((_, mv), (_, wv))| {
                assert!(!std::str::from_utf8(&mv).unwrap().contains("write_sk"));
                let v: Value = serde_json::from_slice(&mv).unwrap();
                (serde_json::from_value(v["tag"].clone()).unwrap(), wv)
            })
            .collect()
    };

    world.carrier.put_log.lock().unwrap().clear();
    world.carrier.set_offline(false);
    let alice = world.stored(&alice_db, 1).await;
    let mut rec = Vec::new();
    bob.until(|e| match e {
        Event::Message(m) => {
            rec.push(m.id);
            (rec.len() == 3).then_some(())
        }
        _ => None,
    })
    .await;
    assert_eq!(rec, ids);
    eventually("Alice outbox empty", || alice.node.only_here(&gid.0).unwrap().is_empty()).await;

    let mut matched: Vec<_> = world
        .carrier
        .put_log
        .lock()
        .unwrap()
        .iter()
        .filter(|p| expected_wires.contains(p))
        .cloned()
        .collect();
    matched.dedup();
    assert_eq!(matched, expected_wires, "exact persisted ciphertext bytes in order, zero resealing");

    // #2: Cross-epoch 429 retry preserves `(epoch, seq)` ordering on single URL.
    let rem_429 = Arc::new(AtomicUsize::new(2));
    world.carrier.set_put_hook(Some({
        let rem = rem_429.clone();
        Arc::new(move |_, _| {
            rem.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                .ok()
                .map(|_| CarrierError::RateLimited { retry_after: Some(Duration::from_millis(250)) })
        })
    }));
    let m_old = alice.node.send(&gid.0, &msg("epoch-e-429"), None).await.unwrap();
    let extra = Bytes(SigningKey::from_bytes(&[33; 32]).verifying_key().to_bytes().to_vec());
    alice.node.change_settings(&gid.0, |s| s.admitted.push(extra.clone())).await.unwrap();
    let m_new = alice.node.send(&gid.0, &msg("epoch-e+1-after"), None).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();

    let mut rec2 = Vec::new();
    bob.until(|e| match e {
        Event::Message(m) => {
            rec2.push(m.id);
            (rec2.len() == 2).then_some(())
        }
        _ => None,
    })
    .await;
    assert_eq!(rec2, vec![m_old, m_new]);
    assert_eq!(rem_429.load(Ordering::SeqCst), 0);
    world.carrier.set_put_hook(None);
    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn v028_03_stale_outbox_fails_closed_live_and_on_startup() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let mut alice = world.stored(&alice_db, 1).await;
    let bob = world.mem(2).await;
    let carol = world.mem(3).await;
    for n in [&alice.node, &bob.node, &carol.node] {
        n.set_evict_wait_ms(300);
    }

    let gid = alice.node.create(world.settings(Carrier::Directory)).unwrap();
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    let bob_key = bob.node.key();
    let carol_key = carol.node.key();
    alice.node.change_settings(&gid.0, |s| s.admins.push(bob_key.clone())).await.unwrap();
    for s in [&alice, &bob, &carol] {
        s.node.caught_up(&gid.0).await.unwrap();
    }
    while alice.events.try_recv().is_ok() {}

    // Part A (live): PUTs blocked across e -> e+1 (retained) -> e+2 (evicted -> Event::SendFailed).
    world.carrier.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("block puts".into())))));
    let live_id = alice.node.send(&gid.0, &msg("live-stale"), None).await.unwrap();
    assert_eq!(alice.node.only_here(&gid.0).unwrap().len(), 1);
    let d1 = Bytes(SigningKey::from_bytes(&[41; 32]).verifying_key().to_bytes().to_vec());
    bob.node.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();
    assert_eq!(alice.node.only_here(&gid.0).unwrap().len(), 1);
    bob.node.remove(&gid.0, from_ref(&carol_key)).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();

    alice
        .until(|e| match e {
            Event::SendFailed { group, id, reason, .. } if group == gid && id == live_id => {
                assert!(reason.contains("upload unconfirmed before epoch closed"), "{reason}");
                Some(())
            }
            _ => None,
        })
        .await;
    assert!(alice.node.only_here(&gid.0).unwrap().is_empty());
    carol.node.shutdown().await.unwrap();

    // Part B (startup 2 epochs behind `/heads`): 0 PUTs to evicted tag, fails closed with Event::SendFailed.
    let startup_id = alice.node.send(&gid.0, &msg("startup-stale"), None).await.unwrap();
    alice.node.shutdown().await.unwrap();
    let evicted_tag: [u8; 32] = {
        let db = SqliteProvider::open(&alice_db).unwrap();
        let rows = db.list_prefix(b"node/outbox_meta/").unwrap();
        serde_json::from_value(serde_json::from_slice::<Value>(&rows[0].1).unwrap()["tag"].clone()).unwrap()
    };

    world.carrier.set_put_hook(None);
    for seed in [43u8, 44u8] {
        let d = Bytes(SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes().to_vec());
        bob.node.change_settings(&gid.0, |s| s.admitted.push(d.clone())).await.unwrap();
    }
    let evicted_puts = Arc::new(AtomicUsize::new(0));
    world.carrier.set_put_hook(Some({
        let c = evicted_puts.clone();
        Arc::new(move |tag, _| {
            if *tag == evicted_tag {
                c.fetch_add(1, Ordering::SeqCst);
            }
            None
        })
    }));

    let mut alice = world.stored(&alice_db, 1).await;
    alice.node.set_evict_wait_ms(300);
    alice
        .until(|e| match e {
            Event::SendFailed { group, id, reason, .. } if group == gid && id == startup_id => {
                assert!(reason.contains("upload unconfirmed before epoch closed"), "{reason}");
                Some(())
            }
            _ => None,
        })
        .await;
    assert_eq!(evicted_puts.load(Ordering::SeqCst), 0, "startup /heads hold must prevent evicted-tag PUTs");
    assert!(alice.node.only_here(&gid.0).unwrap().is_empty());

    world.carrier.set_put_hook(None);
    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn v028_04_and_10_final_seqs_silence_and_send_after_expire() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");
    let carol_db = dir.path().join("carol.db");

    let alice = world.stored(&alice_db, 1).await;
    let bob = world.stored(&bob_db, 2).await;
    let carol = world.stored(&carol_db, 3).await;
    let gid = alice.node.create(world.settings(Carrier::Directory)).unwrap();
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for s in [&alice, &bob, &carol] {
        s.node.caught_up(&gid.0).await.unwrap();
    }
    carol.node.shutdown().await.unwrap();

    // #4: Bob sends m1 (seq 1, accepted), then offline m2 (seq 2 > final_seq) & m3 (post-removal).
    let m1 = bob.node.send(&gid.0, &msg("bob-before-removal"), None).await.unwrap();
    eventually("Alice got m1", || alice.node.message(&gid.0, &m1.0).unwrap().is_some()).await;

    world.carrier.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("hold".into())))));
    let m2 = bob.node.send(&gid.0, &msg("bob-exceeds-final"), None).await.unwrap();
    let m3 = bob.node.send(&gid.0, &msg("bob-post-removal"), None).await.unwrap();
    let bob_key = bob.node.key();
    bob.node.shutdown().await.unwrap();

    let staged: Vec<SignedWire> = {
        let db = SqliteProvider::open(&bob_db).unwrap();
        db.list_prefix(b"node/outbox_meta/")
            .unwrap()
            .into_iter()
            .zip(db.list_prefix(b"node/outbox_wire/").unwrap())
            .map(|((_, mv), (_, wv))| {
                let v: Value = serde_json::from_slice(&mv).unwrap();
                let sig: Bytes = serde_json::from_value(v["put_sig"].clone()).unwrap();
                (
                    serde_json::from_value(v["tag"].clone()).unwrap(),
                    serde_json::from_value(v["write_pk"].clone()).unwrap(),
                    sig.0.try_into().unwrap(),
                    wv,
                )
            })
            .collect()
    };

    world.carrier.set_put_hook(None);
    alice.node.remove(&gid.0, from_ref(&bob_key)).await.unwrap();
    let (t2, pk2, s2, w2) = &staged[0];
    world.carrier.inner.put_signed(t2, pk2, s2, w2.clone()).await.unwrap();

    let mut carol = world.stored(&carol_db, 3).await;
    wait_message(&mut carol.events, "bob-before-removal").await;
    carol.node.caught_up(&gid.0).await.unwrap();
    assert!(carol.node.message(&gid.0, &m1.0).unwrap().is_some());
    assert!(carol.node.message(&gid.0, &m2.0).unwrap().is_none());
    assert!(alice.node.message(&gid.0, &m2.0).unwrap().is_none());

    let (t3, pk3, s3, w3) = &staged[1];
    world.carrier.inner.put_signed(t3, pk3, s3, w3.clone()).await.unwrap();
    let a_msg = alice.node.send(&gid.0, &msg("after-bob-removed"), None).await.unwrap();
    wait_message(&mut carol.events, "after-bob-removed").await;
    assert!(carol.node.message(&gid.0, &m3.0).unwrap().is_none());
    assert!(alice.node.message(&gid.0, &m3.0).unwrap().is_none());

    // #10: Backdate Alice's stored Records past 7-day carry so `expire()` deletes them; `send()` still works via `own_last`!
    eventually("Alice outbox retired", || alice.node.only_here(&gid.0).unwrap().is_empty()).await;
    alice.node.shutdown().await.unwrap();
    {
        let db = SqliteProvider::open(&alice_db).unwrap();
        let prefix = [b"node/message/".as_slice(), gid.0.as_slice(), b"/"].concat();
        for (k, raw) in db.list_prefix(&prefix).unwrap() {
            let mut v: Value = serde_json::from_slice(&raw).unwrap();
            if let Some(at) = v["delivered"]["at"].as_u64() {
                v["delivered"]["at"] = json!(at.saturating_sub(8 * 86_400 * 1000));
                db.put(&k, &serde_json::to_vec(&v).unwrap()).unwrap();
            }
        }
    }
    let mut alice = world.stored(&alice_db, 1).await;
    eventually("expire deletes a_msg", || alice.node.message(&gid.0, &a_msg.0).unwrap().is_none()).await;
    let a_next = alice.node.send(&gid.0, &msg("after-expire"), None).await.unwrap();
    wait_message(&mut carol.events, "after-expire").await;
    assert_eq!(
        carol.node.message(&gid.0, &a_next.0).unwrap().unwrap().seq,
        carol.node.message(&gid.0, &a_msg.0).unwrap().unwrap().seq + 1
    );
    while let Ok(ev) = alice.events.try_recv() {
        assert!(!matches!(ev, Event::Warning { .. }), "unexpected warning: {ev:?}");
    }
    alice.node.shutdown().await.unwrap();
    carol.node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn v028_11_subgroup_adopts_parent_carrier_failover_cleanly() {
    let world = World::new();
    let url1 = "https://sub-old.v028.example";
    let url2 = "https://sub-new.v028.example";
    let c1 = world.add_carrier(url1);
    let c2 = world.add_carrier(url2);

    let alice = world.mem(1).await;
    let mut bob = world.mem(2).await;
    alice.node.set_evict_wait_ms(300);
    bob.node.set_evict_wait_ms(300);

    let parent = alice.node.create(world.settings(Carrier::Mailbox { url: url1.into(), rest: Default::default() })).unwrap();
    bob.node.join(&alice.node.invite(&parent.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&parent.0).await.unwrap();
    bob.node.caught_up(&parent.0).await.unwrap();

    let mut members = vec![alice.node.key(), bob.node.key()];
    members.sort();
    let sub = alice
        .node
        .create(Settings {
            carrier: None,
            subgroup: Some(Subgroup { parent: parent.clone(), members }),
            ..world.settings(Carrier::Directory)
        })
        .unwrap();
    bob.node.join(&alice.node.invite(&sub.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&sub.0).await.unwrap();
    bob.node.caught_up(&sub.0).await.unwrap();

    c1.set_offline(true);
    let cfg2 = Carrier::Mailbox { url: url2.into(), rest: Default::default() };
    let af = alice.node.change_settings(&parent.0, |s| s.carrier = Some(cfg2.clone()));
    let bf = async {
        loop {
            bob.node.caught_up(&parent.0).await?;
            if bob.node.carrier(&parent.0)? == url2 {
                return Ok::<(), anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    let (r1, r2) = tokio::join!(af, bf);
    r1.unwrap();
    r2.unwrap();

    eventually("Alice subgroup adopts url2", || alice.node.carrier(&sub.0).ok().as_deref() == Some(url2)).await;
    eventually("Bob subgroup adopts url2", || bob.node.carrier(&sub.0).ok().as_deref() == Some(url2)).await;
    alice.node.send(&sub.0, &msg("sub-on-new-carrier"), None).await.unwrap();
    wait_message(&mut bob.events, "sub-on-new-carrier").await;
    assert!(c2.inner.item_count() >= 1);
    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn v028_13_terminal_outbox_crash_recovery_and_ordinary_leave_stale_recovery() {
    // Part A: Terminal subgroup leave durable `node/terminal_outbox/*` crash recovery.
    {
        let world = World::new();
        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("alice.db");
        let alice = world.stored(&alice_db, 1).await;
        let bob = world.mem(2).await;
        let carol = world.mem(3).await;
        let (ak, bk, ck) = (alice.node.key(), bob.node.key(), carol.node.key());
        let parent = alice.node.create(world.settings(Carrier::Directory)).unwrap();
        bob.node.join(&alice.node.invite(&parent.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        carol.node.join(&alice.node.invite(&parent.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.node.change_settings(&parent.0, |s| s.admins.push(bk.clone())).await.unwrap();
        for s in [&alice, &bob, &carol] {
            s.node.caught_up(&parent.0).await.unwrap();
        }
        let mut members = vec![ak.clone(), bk.clone(), ck.clone()];
        members.sort();
        let sub = alice
            .node
            .create(Settings { carrier: None, subgroup: Some(Subgroup { parent: parent.clone(), members }), ..world.settings(Carrier::Directory) })
            .unwrap();
        bob.node.join(&alice.node.invite(&sub.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        carol.node.join(&alice.node.invite(&sub.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        for s in [&alice, &bob, &carol] {
            s.node.caught_up(&sub.0).await.unwrap();
        }

        world.carrier.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("block".into())))));
        bob.node.remove(&parent.0, from_ref(&ak)).await.unwrap();
        let _ = alice.node.caught_up(&parent.0).await;
        eventually("Alice forgets parent & sub", || !alice.node.groups().contains(&parent) && !alice.node.groups().contains(&sub)).await;
        alice.node.shutdown().await.unwrap();
        assert!(has_pending_terminal_outbox(&SqliteProvider::open(&alice_db).unwrap()).unwrap());

        let before = world.carrier.inner.item_count();
        world.carrier.set_put_hook(None);
        let alice = world.stored(&alice_db, 1).await;
        eventually("terminal Leave uploaded", || world.carrier.inner.item_count() > before).await;
        eventually("Bob removes Alice from sub", || {
            bob.node.left(&sub.0, &ak.0).unwrap_or(false) || !bob.node.members(&sub.0).unwrap().iter().any(|m| m.key == ak)
        })
        .await;
        eventually("terminal_outbox retired", || !has_pending_terminal_outbox(&SqliteProvider::open(&alice_db).unwrap()).unwrap()).await;
        for s in [alice, bob, carol] {
            s.node.shutdown().await.unwrap();
        }
    }

    // Part B: Ordinary `leave()` recovery after stale-epoch eviction.
    {
        let world = World::new();
        let alice = world.mem(1).await;
        let bob = world.mem(2).await;
        let carol = world.mem(3).await;
        for n in [&alice.node, &bob.node, &carol.node] {
            n.set_evict_wait_ms(300);
        }
        let (ak, bk, ck) = (alice.node.key(), bob.node.key(), carol.node.key());
        let gid = alice.node.create(world.settings(Carrier::Directory)).unwrap();
        bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        carol.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.node.change_settings(&gid.0, |s| s.admins.push(bk.clone())).await.unwrap();
        for s in [&alice, &bob, &carol] {
            s.node.caught_up(&gid.0).await.unwrap();
        }

        world.carrier.set_put_hook(Some(Arc::new(|_, _| {
            Some(CarrierError::RateLimited { retry_after: Some(Duration::from_secs(1)) })
        })));
        assert!(alice.node.leave(&gid.0).unwrap().is_some());
        let d1 = Bytes(SigningKey::from_bytes(&[51; 32]).verifying_key().to_bytes().to_vec());
        bob.node.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap();
        bob.node.remove(&gid.0, from_ref(&ck)).await.unwrap();
        alice.node.caught_up(&gid.0).await.unwrap();

        world.carrier.set_put_hook(None);
        eventually("Bob removes Alice", || !bob.node.members(&gid.0).unwrap().iter().any(|m| m.key == ak)).await;
        eventually("Alice forgets group", || !alice.node.groups().contains(&gid)).await;
        alice.node.shutdown().await.unwrap();
        bob.node.shutdown().await.unwrap();
    }
}
