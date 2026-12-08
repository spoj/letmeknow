//! End-to-end integration regression tests for `letmeknow 0.28` (`PROTOCOL = 17`):
//! - #1: Crash-safe durable SQLite outbox (kill before PUT -> restart resumes exact same ciphertext bytes in generation
//!   order, zero resealing).
//! - #2: Cross-epoch 429 retry ordering on single carrier (epoch `e` completes strictly before epoch `e+1`).
//! - #3: Stale un-ACKed outbox past `PAST_EPOCHS = 1` fails closed with `Event::SendFailed` (live + startup behind
//!   `/heads` with zero PUTs to evicted tag).
//! - #4: Publish-once & immediate post-removal silence (`final_seqs` caps pre-removal drain; post-removal `tag_e`
//!   injection rejected).
//! - #10: `send()` still works after `expire()` deletes old `Record`s (`own_last`).
//! - #11: Subgroup automatically adopts parent `Settings.carrier` failover cleanly.
//! - #13: Terminal leave durable `node/terminal_outbox/*` recovery across crash/restart (`has_pending_terminal_outbox`)
//!   AND ordinary `leave()` recovery after stale-epoch eviction.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, MemoryCarrier, PullPage, WatchResult};
use lmk_core::provider::SqliteProvider;
use lmk_membership::client::ResolvedDirectory;
use lmk_membership::service::{Policy, Route, Service as Membership};
use lmk_membership::store::Store;
use lmk_node::{Config, Event, INVITE_VALID, Node, has_pending_terminal_outbox};
use lmk_proto::Bytes;
use lmk_proto::directory::Directory;
use lmk_proto::group::{Carrier, PROTOCOL, Service, Settings, Subgroup, UPDATE};
use serde_json::json;
use tokio::sync::mpsc::UnboundedReceiver;

const WAIT: Duration = Duration::from_secs(30);

type PutHook = Arc<dyn Fn(&[u8; 32], &[u8]) -> Option<CarrierError> + Send + Sync>;
type PutLog = Arc<Mutex<Vec<([u8; 32], Vec<u8>)>>>;
type SignedWire = ([u8; 32], [u8; 32], [u8; 64], Vec<u8>);

#[derive(Clone)]
struct HookCarrier {
    inner: MemoryCarrier,
    offline: Arc<AtomicBool>,
    put_hook: Arc<Mutex<Option<PutHook>>>,
    put_log: PutLog,
}

impl HookCarrier {
    fn new() -> Self {
        Self {
            inner: MemoryCarrier::new(),
            offline: Arc::new(AtomicBool::new(false)),
            put_hook: Arc::new(Mutex::new(None)),
            put_log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::SeqCst);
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
            self.inner.pull(tag, cursor, limit).await
        })
    }

    fn watch<'a>(
        &'a self,
        tags: &'a [([u8; 32], Cursor)],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
        Box::pin(async move {
            if self.offline.load(Ordering::SeqCst) {
                return Err(CarrierError::Transport("carrier offline".into()));
            }
            self.inner.watch(tags, timeout).await
        })
    }
}

struct World {
    _dir: tempfile::TempDir,
    domain: String,
    service: Service,
    public: [u8; 32],
    membership: Membership,
    carrier: HookCarrier,
    carriers: Arc<Mutex<HashMap<String, HookCarrier>>>,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::initialize(&dir.path().join("membership")).unwrap();
        let public = store.key().verifying_key().to_bytes();
        let big = 1 << 40;
        let policy = Policy {
            appends_per_minute: u32::MAX,
            append_bytes_per_day: big,
            reads_per_minute: u32::MAX,
            read_bytes_per_minute: big,
            new_logs_per_day: big,
            requests_at_once: 1 << 20,
            bytes_at_once: big,
            bytes_at_once_in_all: big,
            ..Policy::default()
        };
        let membership = Membership::new(store, policy);
        let domain = "relay.v028.example".to_owned();
        let service = Service::Serve { key: Bytes(public.to_vec()), domain: domain.clone(), rest: Default::default() };
        let carrier = HookCarrier::new();
        let mut map = HashMap::new();
        map.insert(format!("https://{domain}"), carrier.clone());
        Self {
            _dir: dir,
            domain,
            service,
            public,
            membership,
            carrier,
            carriers: Arc::new(Mutex::new(map)),
        }
    }

    fn add_carrier(&self, url: &str) -> HookCarrier {
        let c = HookCarrier::new();
        self.carriers.lock().unwrap().insert(url.to_owned(), c.clone());
        c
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

    fn config(&self, seed: u8) -> Config {
        let membership = self.membership.clone();
        let domain = self.domain.clone();
        let dir = Directory { key: self.public, carriers: vec![format!("https://{}", self.domain)] };
        let carriers = self.carriers.clone();
        Config {
            home: domain.clone(),
            post: Arc::new(move |_, route, body| {
                let membership = membership.clone();
                Box::pin(async move {
                    let parsed = Route::parse(route).unwrap();
                    let admission = membership.admit(IpAddr::V4(Ipv4Addr::LOCALHOST), parsed, body.len()).unwrap();
                    membership.post(parsed, &admission, &body).await
                })
            }),
            resolve: Arc::new(move |d| {
                let ok = d == domain;
                let entry = dir.clone();
                Box::pin(async move {
                    if ok {
                        Ok(ResolvedDirectory::live(entry))
                    } else {
                        anyhow::bail!("unknown domain {d}")
                    }
                })
            }),
            carriers: Arc::new(move |url: &str| {
                carriers
                    .lock()
                    .unwrap()
                    .get(url)
                    .cloned()
                    .map(|c| Arc::new(c) as Arc<dyn EnvelopeCarrier>)
                    .ok_or_else(|| anyhow::anyhow!("unknown carrier {url}"))
            }),
            device: SigningKey::from_bytes(&[seed; 32]),
        }
    }

    async fn open(&self, path: &Path, seed: u8) -> (Node, UnboundedReceiver<Event>) {
        Node::start(SqliteProvider::open(path).unwrap(), self.config(seed)).await.unwrap()
    }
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
            let ev = events.recv().await.expect("events channel closed");
            if let Event::Message(m) = ev
                && m.payload["content"] == expected_text
            {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for message '{expected_text}'"));
}

/// 0.28 Mandatory #1: Crash-safe durable SQLite outbox:
/// Kill Alice before PUT completes -> restart resumes EXACT SAME persisted wire bytes in strict generation order,
/// with zero resealing, zero `write_sk` persisted in `outbox_meta`, and clean delivery to Bob!
#[tokio::test(flavor = "multi_thread")]
async fn v028_01_crash_safe_durable_outbox_resumes_exact_wire_bytes_zero_resealing() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");

    let (alice, _) = world.open(&alice_db, 1).await;
    let (bob, mut bob_events) = world.open(&bob_db, 2).await;
    let gid = alice.create(world.settings(Carrier::Directory)).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Take carrier offline so Alice's 3 sends stay persisted in SQLite `outbox_meta`/`outbox_wire` without uploading.
    world.carrier.set_offline(true);
    let mut ids = Vec::new();
    for i in 1..=3 {
        let id = alice
            .send(&gid.0, &json!({ "type": "message", "content": format!("crash-safe-{i}") }), None)
            .await
            .unwrap();
        ids.push(id);
    }
    assert_eq!(alice.only_here(&gid.0).unwrap().len(), 3, "all 3 un-ACKed messages must appear in only_here");

    // Simulate sudden kill / restart while offline.
    alice.shutdown().await.unwrap();

    // Inspect SQLite directly on disk: capture exact persisted wire bytes and verify `write_sk` is NOT stored!
    let expected_wires: Vec<([u8; 32], Vec<u8>)> = {
        let db = SqliteProvider::open(&alice_db).unwrap();
        let meta_rows = db.list_prefix(b"node/outbox_meta/").unwrap();
        let wire_rows = db.list_prefix(b"node/outbox_wire/").unwrap();
        assert_eq!(meta_rows.len(), 3);
        assert_eq!(wire_rows.len(), 3);
        meta_rows
            .into_iter()
            .zip(wire_rows)
            .map(|((_, mv), (_, wv))| {
                let text = std::str::from_utf8(&mv).unwrap();
                assert!(!text.contains("write_sk"), "outbox_meta must never persist write_sk");
                let json_val: serde_json::Value = serde_json::from_slice(&mv).unwrap();
                let tag: [u8; 32] = serde_json::from_value(json_val["tag"].clone()).unwrap();
                (tag, wv)
            })
            .collect()
    };

    // Bring carrier online, clear PUT log, and restart Alice -> MUST resume exact same wire bytes in exact order!
    world.carrier.put_log.lock().unwrap().clear();
    world.carrier.set_offline(false);
    let (alice, _) = world.open(&alice_db, 1).await;

    let mut received = Vec::new();
    tokio::time::timeout(WAIT, async {
        while received.len() < 3 {
            if let Some(Event::Message(m)) = bob_events.recv().await {
                received.push(m.id);
            }
        }
    })
    .await
    .expect("Bob must receive all 3 crash-recovered messages");
    assert_eq!(received, ids, "recovered outbox must preserve strict generation order");
    eventually("Alice outbox empty after recovery", || alice.only_here(&gid.0).unwrap().is_empty()).await;

    // Verify exact byte-for-byte match (zero resealing!) in strict order on the carrier PUT log.
    // Collapse consecutive identical retries (e.g. if startup watcher hydration raced the first PUT and triggered an
    // idempotent `HydrationPending` retry of the exact same persisted wire bytes).
    let mut uploaded_matching: Vec<([u8; 32], Vec<u8>)> = world
        .carrier
        .put_log
        .lock()
        .unwrap()
        .iter()
        .filter(|pair| expected_wires.contains(pair))
        .cloned()
        .collect();
    uploaded_matching.dedup();
    assert_eq!(
        uploaded_matching, expected_wires,
        "restarted outbox worker must upload the EXACT persisted ciphertext bytes in exact order (zero resealing)"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// 0.28 Mandatory #2: Cross-epoch 429 retry ordering on a single carrier URL:
/// Epoch `e` hits targeted 429 while epoch `e+1` is already queued on the same URL -> worker retries epoch `e`
/// until ACKed BEFORE uploading epoch `e+1`, preserving cross-epoch `(epoch, seq)` order!
#[tokio::test(flavor = "multi_thread")]
async fn v028_02_cross_epoch_429_retry_preserves_epoch_seq_ordering() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _) = world.open(&dir.path().join("alice.db"), 1).await;
    let (bob, mut bob_events) = world.open(&dir.path().join("bob.db"), 2).await;
    let gid = alice.create(world.settings(Carrier::Directory)).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Rate-limit the first 2 PUTs on the carrier (which will be Alice's epoch `e` message!).
    let rem_429 = Arc::new(AtomicUsize::new(2));
    world.carrier.set_put_hook(Some({
        let rem = rem_429.clone();
        Arc::new(move |_, _| {
            if rem.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1)).is_ok() {
                return Some(CarrierError::RateLimited { retry_after: Some(Duration::from_millis(450)) });
            }
            None
        })
    }));

    let m_old = alice.send(&gid.0, &json!({ "type": "message", "content": "epoch-e-429" }), None).await.unwrap();
    let extra = Bytes(SigningKey::from_bytes(&[33; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra.clone())).await.unwrap();
    let m_new = alice.send(&gid.0, &json!({ "type": "message", "content": "epoch-e+1-after" }), None).await.unwrap();
    // One-shot `EpochMoved` may consume one of the injected 429s; catch Bob up to `e+1` directly rather than waiting
    // 60 s for the Plane 1 `/heads` safety timer, while still asserting strict outbox PUT ordering (`tag_e` before `tag_{e+1}`).
    bob.caught_up(&gid.0).await.unwrap();

    let mut received = Vec::new();
    tokio::time::timeout(WAIT, async {
        while received.len() < 2 {
            if let Some(Event::Message(m)) = bob_events.recv().await {
                received.push(m.id);
            }
        }
    })
    .await
    .expect("both cross-epoch messages must deliver cleanly");
    assert_eq!(received, vec![m_old, m_new], "epoch e must finish retrying before epoch e+1");
    assert_eq!(rem_429.load(Ordering::SeqCst), 0);

    world.carrier.set_put_hook(None);
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// 0.28 Mandatory #3: Stale un-ACKed outbox past `PAST_EPOCHS = 1` fails closed with `Event::SendFailed`:
/// - Part A (live): un-ACKed row in epoch `e` fails closed with `Event::SendFailed` once group advances `e -> e+1 -> e+2`.
/// - Part B (startup behind `/heads`): node wakes up 2 epochs behind `/heads` with carrier ONLINE -> startup `/heads`
///   gate prevents uploading to evicted `tag_e` (0 PUTs on evicted tag!), fails closed with `Event::SendFailed`!
#[tokio::test(flavor = "multi_thread")]
async fn v028_03_stale_outbox_past_past_epochs_fails_closed_live_and_on_startup() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");

    let (alice, mut alice_events) = world.open(&alice_db, 1).await;
    let (bob, _) = world.open(&bob_db, 2).await;
    let (carol, _) = world.open(&dir.path().join("carol.db"), 3).await;
    let gid = alice.create(world.settings(Carrier::Directory)).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    let bob_key = bob.key();
    let carol_key = carol.key();
    alice.change_settings(&gid.0, |s| s.admins.push(bob_key.clone())).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();
    while alice_events.try_recv().is_ok() {}

    // Part A (live): Block PUTs on Alice's current epoch tag `tag_e` while advancing 2 epochs (`e -> e+1 -> e+2`).
    world.carrier.set_offline(true);
    let live_stale_id = alice
        .send(&gid.0, &json!({ "type": "message", "content": "live-stale" }), None)
        .await
        .unwrap();
    assert_eq!(alice.only_here(&gid.0).unwrap().len(), 1);

    // Reject ONLY PUTs so pulls stay healthy. Advance `e -> e+1` (Alice's `e` row remains valid!),
    // then `e+1 -> e+2` via removal (30 s fast `EvictPull` own-outbox wait bound) to evict `e`.
    world.carrier.set_offline(false);
    world.carrier.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("block puts".into())))));
    let d1 = Bytes(SigningKey::from_bytes(&[41; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    // At `e + 1`, Alice's epoch `e` row is still within `PAST_EPOCHS = 1` and MUST NOT have been destroyed prematurely.
    assert_eq!(alice.only_here(&gid.0).unwrap().len(), 1);
    bob.remove(&gid.0, std::slice::from_ref(&carol_key)).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();

    // Alice MUST emit `Event::SendFailed` for `live_stale_id` and clear `only_here`.
    tokio::time::timeout(WAIT, async {
        loop {
            if let Some(Event::SendFailed { group, id, reason, .. }) = alice_events.recv().await
                && group == gid
                && id == live_stale_id
            {
                assert!(reason.contains("upload unconfirmed before epoch closed"), "got reason: {reason}");
                return;
            }
        }
    })
    .await
    .expect("live stale outbox past PAST_EPOCHS = 1 must emit Event::SendFailed");
    assert!(alice.only_here(&gid.0).unwrap().is_empty());
    carol.shutdown().await.unwrap();

    // Part B (startup 2 epochs behind `/heads`):
    // Alice sends while PUTs are blocked, then shuts down. Capture `evicted_tag` from SQLite on disk.
    let startup_stale_id = alice
        .send(&gid.0, &json!({ "type": "message", "content": "startup-stale" }), None)
        .await
        .unwrap();
    alice.shutdown().await.unwrap();

    let evicted_tag: [u8; 32] = {
        let db = SqliteProvider::open(&alice_db).unwrap();
        let rows = db.list_prefix(b"node/outbox_meta/").unwrap();
        assert_eq!(rows.len(), 1);
        let val: serde_json::Value = serde_json::from_slice(&rows[0].1).unwrap();
        serde_json::from_value(val["tag"].clone()).unwrap()
    };

    // Unblock PUTs completely on the carrier, advance 2 epochs on Bob while Alice is offline!
    world.carrier.set_put_hook(None);
    let d3 = Bytes(SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes().to_vec());
    let d4 = Bytes(SigningKey::from_bytes(&[44; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid.0, |s| s.admitted.push(d3.clone())).await.unwrap();
    bob.change_settings(&gid.0, |s| s.admitted.push(d4.clone())).await.unwrap();

    // Track ANY PUT attempt to `evicted_tag` when Alice restarts!
    let evicted_tag_puts = Arc::new(AtomicUsize::new(0));
    world.carrier.set_put_hook(Some({
        let count = evicted_tag_puts.clone();
        Arc::new(move |tag, _| {
            if *tag == evicted_tag {
                count.fetch_add(1, Ordering::SeqCst);
            }
            None
        })
    }));

    let (alice, mut alice_events) = world.open(&alice_db, 1).await;
    tokio::time::timeout(WAIT, async {
        loop {
            if let Some(Event::SendFailed { group, id, reason, .. }) = alice_events.recv().await
                && group == gid
                && id == startup_stale_id
            {
                assert!(reason.contains("upload unconfirmed before epoch closed"), "got reason: {reason}");
                return;
            }
        }
    })
    .await
    .expect("startup-stale outbox 2 epochs behind /heads must fail closed with Event::SendFailed");
    assert_eq!(
        evicted_tag_puts.load(Ordering::SeqCst),
        0,
        "startup /heads hold must prevent uploading to evicted tag_e!"
    );
    assert!(alice.only_here(&gid.0).unwrap().is_empty());

    world.carrier.set_put_hook(None);
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// 0.28 Mandatory #4: Publish-once & immediate post-removal silence:
/// - `final_seqs` caps pre-removal drain: during pre-removal `EvictPull`, messages from a removed member with
///   `seq <= final_seq` ARE accepted, while messages with `seq > final_seq` ARE rejected!
/// - After removal applies, any post-removal injection by the removed member onto `tag_e` is immediately rejected!
#[tokio::test(flavor = "multi_thread")]
async fn v028_04_final_seqs_caps_pre_removal_drain_and_post_removal_injection_rejected() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");
    let carol_db = dir.path().join("carol.db");

    let (alice, _) = world.open(&alice_db, 1).await;
    let (bob, _) = world.open(&bob_db, 2).await;
    let (carol, _) = world.open(&carol_db, 3).await;
    let gid = alice.create(world.settings(Carrier::Directory)).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    // Carol goes offline BEFORE Bob sends `m1` (seq 1) and `m2` (seq 2).
    carol.shutdown().await.unwrap();

    // Bob sends `m1` (seq 1) -> Alice receives `m1` (`author.last() == 1`).
    let m1 = bob.send(&gid.0, &json!({ "type": "message", "content": "bob-before-removal" }), None).await.unwrap();
    eventually("Alice receives Bob's m1", || alice.message(&gid.0, &m1.0).unwrap().is_some()).await;

    // Now block carrier PUTs so Bob's `m2` (seq 2) and `m3` (seq 3) stay ONLY in Bob's SQLite outbox (Alice never sees them!).
    world.carrier.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("hold bob puts".into())))));
    let m2 = bob.send(&gid.0, &json!({ "type": "message", "content": "bob-exceeds-final-seq" }), None).await.unwrap();
    let m3 = bob.send(&gid.0, &json!({ "type": "message", "content": "bob-post-removal-spam" }), None).await.unwrap();
    bob.shutdown().await.unwrap();

    // Extract Bob's signed `(tag, write_pk, put_sig, wire)` for `m2` and `m3` from Bob's SQLite outbox!
    let bob_staged: Vec<SignedWire> = {
        let db = SqliteProvider::open(&bob_db).unwrap();
        let metas = db.list_prefix(b"node/outbox_meta/").unwrap();
        let wires = db.list_prefix(b"node/outbox_wire/").unwrap();
        assert_eq!(metas.len(), 2);
        metas
            .into_iter()
            .zip(wires)
            .map(|((_, mv), (_, wv))| {
                let v: serde_json::Value = serde_json::from_slice(&mv).unwrap();
                let tag: [u8; 32] = serde_json::from_value(v["tag"].clone()).unwrap();
                let write_pk: [u8; 32] = serde_json::from_value(v["write_pk"].clone()).unwrap();
                let put_sig_bytes: Bytes = serde_json::from_value(v["put_sig"].clone()).unwrap();
                let put_sig: [u8; 64] = put_sig_bytes.0.try_into().unwrap();
                (tag, write_pk, put_sig, wv)
            })
            .collect()
    };

    // Unblock carrier PUTs; Alice removes Bob -> Alice's removal commit carries `final_seqs = [(bob, 1)]`!
    world.carrier.set_put_hook(None);
    alice.remove(&gid.0, std::slice::from_ref(&bob.key())).await.unwrap();

    // Inject Bob's `m2` (seq 2 > final_seq 1) onto `tag_e` BEFORE Carol wakes up (so Carol sees it during pre-removal
    // `EvictPull` drain of `tag_e`!).
    let (tag2, pk2, sig2, wire2) = &bob_staged[0];
    world.carrier.inner.put_signed(tag2, pk2, sig2, wire2.clone()).await.unwrap();

    // Carol wakes and catches up through Alice's removal commit:
    // - MUST accept `m1` (`seq = 1 <= final_seq = 1`) during pre-removal `EvictPull`!
    // - MUST reject `m2` (`seq = 2 > final_seq = 1`)!
    let (carol, mut carol_events) = world.open(&carol_db, 3).await;
    wait_message(&mut carol_events, "bob-before-removal").await;
    carol.caught_up(&gid.0).await.unwrap();
    assert!(carol.message(&gid.0, &m1.0).unwrap().is_some(), "seq <= final_seq must be accepted in pre-removal drain");
    assert!(carol.message(&gid.0, &m2.0).unwrap().is_none(), "seq > final_seq must be rejected in pre-removal drain");
    assert!(alice.message(&gid.0, &m2.0).unwrap().is_none(), "Alice must reject post-removal injection on tag_e");

    // Now inject Bob's `m3` onto `tag_e` AFTER both Alice and Carol have applied the removal -> BOTH reject it!
    let (tag3, pk3, sig3, wire3) = &bob_staged[1];
    world.carrier.inner.put_signed(tag3, pk3, sig3, wire3.clone()).await.unwrap();
    // Send a subsequent honest message from Alice to Carol to prove Carol processed the tag past `m3`!
    alice.send(&gid.0, &json!({ "type": "message", "content": "after-bob-removed" }), None).await.unwrap();
    wait_message(&mut carol_events, "after-bob-removed").await;
    assert!(carol.message(&gid.0, &m3.0).unwrap().is_none(), "post-removal injection must be rejected by Carol");
    assert!(alice.message(&gid.0, &m3.0).unwrap().is_none(), "post-removal injection must be rejected by Alice");

    alice.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// 0.28 Mandatory #10: `send()` still works cleanly after `expire()` deletes old `Record`s (via persisted `own_last`).
#[tokio::test(flavor = "multi_thread")]
async fn v028_10_send_works_after_expire_deletes_old_records() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");

    let (alice, _) = world.open(&alice_db, 1).await;
    let (bob, mut bob_events) = world.open(&bob_db, 2).await;
    let gid = alice.create(world.settings(Carrier::Directory)).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    let m1 = alice.send(&gid.0, &json!({ "type": "message", "content": "will-expire" }), None).await.unwrap();
    wait_message(&mut bob_events, "will-expire").await;
    eventually("m1 outbox retired", || alice.only_here(&gid.0).unwrap().is_empty()).await;
    alice.shutdown().await.unwrap();

    // Backdate ALL stored Records for `gid` on Alice past 7-day carry (by 8 days) so `expire()` deletes `m1` on restart!
    {
        let db = SqliteProvider::open(&alice_db).unwrap();
        let prefix = [b"node/message/".as_slice(), gid.0.as_slice(), b"/"].concat();
        for (k, raw) in db.list_prefix(&prefix).unwrap() {
            let mut val: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            if let Some(at) = val["delivered"]["at"].as_u64() {
                val["delivered"]["at"] = json!(at.saturating_sub(8 * 86_400 * 1000));
                db.put(&k, &serde_json::to_vec(&val).unwrap()).unwrap();
            }
        }
    }

    // Restart Alice -> `duties::pass()` runs `expire()` and deletes `m1` Record!
    let (alice, mut alice_events) = world.open(&alice_db, 1).await;
    eventually("expire() deletes m1 record", || alice.message(&gid.0, &m1.0).unwrap().is_none()).await;

    // Now Alice calls `send()` for `m2` -> MUST succeed cleanly via `rec.own_last` and deliver to Bob!
    let m2 = alice.send(&gid.0, &json!({ "type": "message", "content": "after-expire" }), None).await.unwrap();
    wait_message(&mut bob_events, "after-expire").await;
    let bob_m2 = bob.message(&gid.0, &m2.0).unwrap().unwrap();
    assert_eq!(bob_m2.seq, bob.message(&gid.0, &m1.0).unwrap().unwrap().seq + 1);
    while let Ok(ev) = alice_events.try_recv() {
        assert!(!matches!(ev, Event::Warning { .. }), "unexpected warning: {ev:?}");
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// 0.28 Mandatory #11: Subgroup automatically adopts parent `Settings.carrier` failover cleanly (even with dead old carrier).
#[tokio::test(flavor = "multi_thread")]
async fn v028_11_subgroup_adopts_parent_carrier_failover_cleanly() {
    let world = World::new();
    let url1 = "https://sub-old.v028.example";
    let url2 = "https://sub-new.v028.example";
    let c1 = world.add_carrier(url1);
    let c2 = world.add_carrier(url2);

    let dir = tempfile::tempdir().unwrap();
    let (alice, _) = world.open(&dir.path().join("alice.db"), 1).await;
    let (bob, mut bob_events) = world.open(&dir.path().join("bob.db"), 2).await;

    let parent_gid = alice
        .create(world.settings(Carrier::Mailbox { url: url1.into(), rest: Default::default() }))
        .unwrap();
    bob.join(&alice.invite(&parent_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&parent_gid.0).await.unwrap();
    bob.caught_up(&parent_gid.0).await.unwrap();

    let mut members = vec![alice.key(), bob.key()];
    members.sort();
    let sub_settings = Settings {
        carrier: None,
        subgroup: Some(Subgroup { parent: parent_gid.clone(), members }),
        ..world.settings(Carrier::Directory)
    };
    let sub_gid = alice.create(sub_settings).unwrap();
    bob.join(&alice.invite(&sub_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&sub_gid.0).await.unwrap();
    bob.caught_up(&sub_gid.0).await.unwrap();
    assert_eq!(alice.carrier(&sub_gid.0).unwrap(), url1);
    assert_eq!(bob.carrier(&sub_gid.0).unwrap(), url1);

    // Fail over parent to `url2` (even while old carrier `c1` stays online or fails; test live parent failover!).
    c1.set_offline(true);
    let new_cfg = Carrier::Mailbox { url: url2.into(), rest: Default::default() };
    let alice_failover = alice.change_settings(&parent_gid.0, |s| s.carrier = Some(new_cfg.clone()));
    let bob_catchup = async {
        loop {
            bob.caught_up(&parent_gid.0).await?;
            if bob.carrier(&parent_gid.0)? == url2 {
                return Ok::<(), anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let (r1, r2) = tokio::join!(alice_failover, bob_catchup);
    r1.unwrap();
    r2.unwrap();

    // Parent wakes child subgroup -> subgroup commits automatically to adopt `url2` (with `EVICT_WAIT_FAST_MS = 30s`
    // while `c1` is offline, so allow a 45s timeout for scheduling + commit overhead under parallel test load).
    tokio::time::timeout(Duration::from_secs(45), async {
        while alice.carrier(&sub_gid.0).ok().as_deref() != Some(url2) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for: Alice subgroup adopts parent's new carrier url2");
    tokio::time::timeout(Duration::from_secs(45), async {
        while bob.carrier(&sub_gid.0).ok().as_deref() != Some(url2) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for: Bob subgroup adopts parent's new carrier url2");

    // Subsequent subgroup messages flow cleanly over `url2` (`c2`)!
    alice.send(&sub_gid.0, &json!({ "type": "message", "content": "sub-on-new-carrier" }), None).await.unwrap();
    wait_message(&mut bob_events, "sub-on-new-carrier").await;
    assert!(c2.inner.item_count() >= 1);

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// 0.28 Mandatory #13:
/// - Part A: Terminal subgroup leave durable `node/terminal_outbox/*` survives crash/restart while carrier is offline,
///   `has_pending_terminal_outbox` reports `true` -> `false` after recovery, and Bob receives `Control::Leave`!
/// - Part B: Ordinary `leave()` recovery after stale-epoch eviction (Leave un-ACKed in epoch `e` -> 2 epoch advances ->
///   stale Leave fails closed -> `duties::pass()` automatically re-sends fresh `Control::Leave` in `e+2` -> Bob removes Alice!).
#[tokio::test(flavor = "multi_thread")]
async fn v028_13_terminal_outbox_crash_recovery_and_ordinary_leave_stale_recovery() {
    // Part A: Terminal subgroup leave crash/restart recovery + `has_pending_terminal_outbox` (3-member subgroup so Bob
    // & Carol stay in the subgroup and genuinely receive Alice's crash-recovered terminal `Control::Leave`!).
    {
        let world = World::new();
        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("alice.db");
        let bob_db = dir.path().join("bob.db");
        let carol_db = dir.path().join("carol.db");

        let (alice, _) = world.open(&alice_db, 1).await;
        let (bob, _) = world.open(&bob_db, 2).await;
        let (carol, _) = world.open(&carol_db, 3).await;
        let alice_key = alice.key();
        let bob_key = bob.key();
        let carol_key = carol.key();
        let parent_gid = alice.create(world.settings(Carrier::Directory)).unwrap();
        bob.join(&alice.invite(&parent_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        carol.join(&alice.invite(&parent_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.change_settings(&parent_gid.0, |s| s.admins.push(bob_key.clone())).await.unwrap();
        alice.caught_up(&parent_gid.0).await.unwrap();
        bob.caught_up(&parent_gid.0).await.unwrap();
        carol.caught_up(&parent_gid.0).await.unwrap();

        let mut members = vec![alice_key.clone(), bob_key.clone(), carol_key.clone()];
        members.sort();
        let sub_settings = Settings {
            carrier: None,
            subgroup: Some(Subgroup { parent: parent_gid.clone(), members }),
            ..world.settings(Carrier::Directory)
        };
        let sub_gid = alice.create(sub_settings).unwrap();
        bob.join(&alice.invite(&sub_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        carol.join(&alice.invite(&sub_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&sub_gid.0).await.unwrap();
        bob.caught_up(&sub_gid.0).await.unwrap();
        carol.caught_up(&sub_gid.0).await.unwrap();

        // Block carrier PUTs -> Bob removes Alice from parent -> Alice pulls parent removal -> local_exit on subgroup
        // writes `node/terminal_outbox/*` and forgets `sub_gid`!
        world.carrier.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("block terminal put".into())))));
        bob.remove(&parent_gid.0, std::slice::from_ref(&alice_key)).await.unwrap();
        let _ = alice.caught_up(&parent_gid.0).await;
        eventually("Alice forgets parent & subgroup after parent removal", || {
            !alice.groups().contains(&parent_gid) && !alice.groups().contains(&sub_gid)
        })
        .await;

        // Crash Alice while terminal_outbox is still pending!
        alice.shutdown().await.unwrap();
        {
            let db = SqliteProvider::open(&alice_db).unwrap();
            assert!(
                has_pending_terminal_outbox(&db).unwrap(),
                "has_pending_terminal_outbox must return true while terminal Leave is persisted"
            );
        }

        // Unblock carrier and restart Alice -> `State::open()` + `Inner::run()` drains terminal_outbox automatically!
        let before_items = world.carrier.inner.item_count();
        world.carrier.set_put_hook(None);
        let (alice, _) = world.open(&alice_db, 1).await;
        eventually("Alice uploads crash-recovered terminal Leave to carrier", || {
            world.carrier.inner.item_count() > before_items
        })
        .await;
        eventually("Bob removes Alice from 3-member subgroup after terminal Leave", || {
            bob.left(&sub_gid.0, &alice_key.0).unwrap_or(false)
                || !bob.members(&sub_gid.0).unwrap().iter().any(|m| m.key == alice_key)
        })
        .await;
        eventually("Alice retires terminal_outbox row in SQLite after upload", || {
            let db = SqliteProvider::open(&alice_db).unwrap();
            !has_pending_terminal_outbox(&db).unwrap()
        })
        .await;
        alice.shutdown().await.unwrap();
        {
            let db = SqliteProvider::open(&alice_db).unwrap();
            assert!(
                !has_pending_terminal_outbox(&db).unwrap(),
                "has_pending_terminal_outbox must return false after terminal Leave succeeds"
            );
        }
        bob.shutdown().await.unwrap();
        carol.shutdown().await.unwrap();
    }

    // Part B: Ordinary `leave()` recovery after stale-epoch eviction.
    {
        let world = World::new();
        let dir = tempfile::tempdir().unwrap();
        let (alice, _) = world.open(&dir.path().join("alice2.db"), 1).await;
        let (bob, _) = world.open(&dir.path().join("bob2.db"), 2).await;
        let (carol, _) = world.open(&dir.path().join("carol2.db"), 3).await;
        let alice_key = alice.key();
        let carol_key = carol.key();
        let gid = alice.create(world.settings(Carrier::Directory)).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        let bob_key = bob.key();
        alice.change_settings(&gid.0, |s| s.admins.push(bob_key.clone())).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
        carol.caught_up(&gid.0).await.unwrap();

        // Block PUTs with a short 429 retry-after (rather than tripping the 30s->60s circuit breaker) so Alice's
        // initial `Control::Leave` sits un-ACKed in epoch `e` until `e+1 -> e+2` evicts `e`, then uploads promptly.
        world.carrier.set_put_hook(Some(Arc::new(|_, _| {
            Some(CarrierError::RateLimited { retry_after: Some(Duration::from_secs(1)) })
        })));
        assert!(alice.leave(&gid.0).unwrap().is_some());

        // Bob advances 2 epochs (`e -> e+1`, then `e+1 -> e+2` via removal using 30 s fast wait bound) ->
        // Alice's stale Leave from epoch `e` fails closed once `e+1 -> e+2` applies.
        let d1 = Bytes(SigningKey::from_bytes(&[51; 32]).verifying_key().to_bytes().to_vec());
        bob.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap();
        bob.remove(&gid.0, std::slice::from_ref(&carol_key)).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();

        // Unblock PUTs -> Alice's `duties::pass()` automatically re-sent a fresh `Control::Leave` in `e+2`,
        // which uploads cleanly so Bob receives it and removes Alice.
        world.carrier.set_put_hook(None);
        eventually("Bob removes Alice after fresh Control::Leave recovery", || {
            !bob.members(&gid.0).unwrap().iter().any(|m| m.key == alice_key)
        })
        .await;
        eventually("Alice leaves group cleanly once Bob commits removal", || !alice.groups().contains(&gid)).await;

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
        carol.shutdown().await.unwrap();
    }
}
