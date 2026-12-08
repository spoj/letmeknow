//! Integration regression tests for v0.27.1 node findings (`F14`, `F16`, `F17`, `F23`, `F25`, `F35`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use lmk_carrier::{BoxFuture, CarrierError, Cursor, EgressPolicy, EnvelopeCarrier, HttpTransport, MemoryCarrier, PullPage, WatchResult};
use lmk_core::provider::SqliteProvider;
use lmk_membership::Refused;
use lmk_membership::client::{Post, Resolve, ResolvedDirectory};
use lmk_membership::service::{Policy, Route, Service as Membership};
use lmk_membership::store::Store;
use lmk_node::{CarrierFactory, Config, Event, INVITE_VALID, Node, http_carriers};
use lmk_proto::Bytes;
use lmk_proto::clock::corrected;
use lmk_proto::directory::Directory;
use lmk_proto::group::{Carrier, PROTOCOL, Service, Settings, UPDATE};
use lmk_proto::links::Invite;
use lmk_proto::membership::{Answer as MembershipAnswer, Refusal, refusal_message};
use lmk_testing::{TestBackend, post_trusting, resolve as testing_resolve, tls_config_trusting};
use serde_json::json;
use tokio::sync::mpsc::UnboundedReceiver;

const WAIT: Duration = Duration::from_secs(30);

async fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(25)).await;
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

/// F14 (+ F13): Split-host `Carrier::Directory` full `Node` lifecycle over real HTTPS `TestBackend`s
/// (`start_membership_only` returning 404 on `/sf/1/*` + `start_carrier_only`) on fresh nodes with zero pre-cached
/// `dir_carriers`.
#[tokio::test(flavor = "multi_thread")]
async fn f14_split_host_directory_full_node_lifecycle() {
    let carrier = TestBackend::start_carrier_only().await;
    let hub = TestBackend::start_membership_only(Some(carrier.carrier_url().to_owned())).await;

    let transport = HttpTransport::new(
        tls_config_trusting(&[&hub, &carrier]),
        EgressPolicy::AllowLoopback,
        None,
    )
    .unwrap();
    let post = post_trusting(&[&hub, &carrier]);
    let resolve = testing_resolve();
    let factory = http_carriers(transport);

    let cfg = |seed: u8| Config {
        home: hub.domain().to_owned(),
        post: post.clone(),
        resolve: resolve.clone(),
        carriers: factory.clone(),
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

    // Fresh inviter & joiner with zero pre-cached `dir_carriers`.
    let (alice, mut alice_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap();
    let (bob, mut bob_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap();

    let gid = alice.create(settings).unwrap();
    let link = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert_eq!(
        link.carrier.as_deref(),
        Some(carrier.carrier_url()),
        "split-host #17. invite link binds exact external carrier URL"
    );

    assert_eq!(bob.join(&link, None).await.unwrap(), gid);
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    assert_eq!(alice.carrier(&gid.0).unwrap(), carrier.carrier_url());
    assert_eq!(bob.carrier(&gid.0).unwrap(), carrier.carrier_url());

    alice.send(&gid.0, &json!({ "type": "message", "content": "split-host-hello" }), None).await.unwrap();
    wait_message(&mut bob_events, "split-host-hello").await;

    bob.send(&gid.0, &json!({ "type": "message", "content": "split-host-reply" }), None).await.unwrap();
    wait_message(&mut alice_events, "split-host-reply").await;

    eventually("Alice's outbox clears on split-host external carrier", || {
        alice.only_here(&gid.0).unwrap().is_empty()
    })
    .await;

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    hub.shutdown().await;
    carrier.shutdown().await;
}

/// F17: Inviter crash AFTER `append()` of an Add commit (before `apply()`), restarting AFTER `rule.expires`.
/// `SavedInviteSk` survives past `rule.expires` (aligned to `JOIN_PENDING_TTL_MS`), so on restart the inviter
/// applies its Add commit (persisting `commit_key`), re-pulls Bob's `SfJoinRequest`, hits `logged_commit() ->
/// re_reply_admitted()`, and Bob joins cleanly without inviter-side `node/admitting/` state!
#[tokio::test(flavor = "multi_thread")]
async fn f17_inviter_crash_recovery_across_rule_expires() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::initialize(&dir.path().join("membership")).unwrap();
    let public = store.key().verifying_key().to_bytes();
    let membership = Membership::new(store, unlimited());
    let domain = "relay.f17.example".to_owned();
    let carrier = MemoryCarrier::new();
    let default_url = format!("https://{domain}");

    let service = Service::Serve { key: Bytes(public.to_vec()), domain: domain.clone(), rest: Default::default() };
    let settings = Settings {
        protocol: PROTOCOL,
        carry: 7,
        update: UPDATE,
        membership: service,
        carrier: Some(Carrier::Directory),
        admins: vec![],
        admitted: vec![],
        subgroup: None,
    };

    let block_alice_read = Arc::new(AtomicBool::new(false));
    let alice_appended = Arc::new(AtomicBool::new(false));
    let make_post = |is_alice: bool, block: Arc<AtomicBool>, appended: Arc<AtomicBool>| -> Post {
        let membership = membership.clone();
        Arc::new(move |_, route, body| {
            let membership = membership.clone();
            let block = block.clone();
            let appended = appended.clone();
            Box::pin(async move {
                if is_alice && route.ends_with("/read") && block.load(Ordering::SeqCst) {
                    anyhow::bail!("simulated post-append network drop before apply()");
                }
                let Some(parsed) = Route::parse(route) else {
                    return Err(lmk_membership::Unsupported("test".into()).into());
                };
                let admission = membership
                    .admit(IpAddr::V4(Ipv4Addr::LOCALHOST), parsed, body.len())
                    .ok_or_else(|| anyhow::anyhow!("service unavailable"))?;
                let res = membership.post(parsed, &admission, &body).await;
                if is_alice && route.ends_with("/append") && res.is_ok() {
                    block.store(true, Ordering::SeqCst);
                    appended.store(true, Ordering::SeqCst);
                }
                res
            })
        })
    };

    let make_resolve = {
        let dir_entry = Directory { key: public, carriers: vec![default_url.clone()] };
        let dom = domain.clone();
        move || -> Resolve {
            let dir_entry = dir_entry.clone();
            let dom = dom.clone();
            Arc::new(move |d| {
                let ok = d == dom;
                let entry = dir_entry.clone();
                Box::pin(async move {
                    if ok {
                        Ok(ResolvedDirectory::live(entry))
                    } else {
                        anyhow::bail!("unknown domain {d}")
                    }
                })
            })
        }
    };
    let make_factory = {
        let c = carrier.clone();
        let u = default_url.clone();
        move || -> CarrierFactory {
            let c = c.clone();
            let u = u.clone();
            Arc::new(move |url: &str| {
                if url == u {
                    Ok(Arc::new(c.clone()) as Arc<dyn EnvelopeCarrier>)
                } else {
                    anyhow::bail!("unknown carrier {url}")
                }
            })
        }
    };

    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");
    let alice_cfg = |block: Arc<AtomicBool>, appended: Arc<AtomicBool>| Config {
        home: domain.clone(),
        post: make_post(true, block, appended),
        resolve: make_resolve(),
        carriers: make_factory(),
        device: SigningKey::from_bytes(&[1; 32]),
    };
    let bob_cfg = || Config {
        home: domain.clone(),
        post: make_post(false, Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false))),
        resolve: make_resolve(),
        carriers: make_factory(),
        device: SigningKey::from_bytes(&[1; 32]),
    };

    let (alice, _) = Node::start(SqliteProvider::open(&alice_db).unwrap(), alice_cfg(block_alice_read.clone(), alice_appended.clone()))
        .await
        .unwrap();
    let gid = alice.create(settings).unwrap();

    // Start Bob BEFORE creating the short-lived invite so Windows NTFS SQLite schema initialization cannot consume
    // the invite window before Bob uploads his join request.
    let (bob, mut bob_events) = Node::start(SqliteProvider::open(&bob_db).unwrap(), bob_cfg()).await.unwrap();

    // Short invite lifetime: 4 s (plenty for Bob's immediate join on loaded CI runners, fast to expire after crash).
    let invite = alice.invite(&gid.0, 4_000, None).await.unwrap();

    // Bob starts joining while Alice is online; Alice appends Add commit, then "crashes" before `apply()`!
    let bob_join = {
        let bob = bob.clone();
        let invite = invite.clone();
        tokio::spawn(async move { bob.join(&invite, None).await })
    };

    eventually("Alice appended Add commit to membership service", || alice_appended.load(Ordering::SeqCst)).await;
    // Crash Alice BEFORE she can read back and apply her Add commit!
    alice.shutdown().await.unwrap();

    // Verify inviter-side `node/admitting/` is no longer used (joiner retry + `logged_commit()` handles recovery).
    {
        let db = SqliteProvider::open(&alice_db).unwrap();
        let rows = db.list_prefix(b"node/admitting/").unwrap();
        assert!(rows.is_empty(), "inviter-side PendingAdmission is replaced by logged_commit() + PendingJoin retry");
    }

    // Wait PAST `rule.expires` (4 s -> sleep 4.5 s)!
    tokio::time::sleep(Duration::from_millis(4_500)).await;

    // Restart Alice with normal membership reads restored!
    block_alice_read.store(false, Ordering::SeqCst);
    let (alice, _) = Node::start(
        SqliteProvider::open(&alice_db).unwrap(),
        alice_cfg(Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false))),
    )
    .await
    .unwrap();

    // Alice MUST keep `SavedInviteSk` across `rule.expires`, apply her Add commit, and re-reply `Admitted` so Bob joins!
    let joined_gid = tokio::time::timeout(WAIT, bob_join).await.unwrap().unwrap().unwrap();
    assert_eq!(joined_gid, gid);

    alice.caught_up(&gid.0).await.unwrap();
    alice.send(&gid.0, &json!({ "type": "message", "content": "survived-crash-past-expiry" }), None).await.unwrap();
    wait_message(&mut bob_events, "survived-crash-past-expiry").await;

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// F25 + F35:
/// - Low-order `invite_pk` is rejected BEFORE persisting `PendingJoin` (zero SQLite poisoning);
/// - Corrupted persisted `PendingJoin` does not starve valid `PendingJoin`s on `resume()`;
/// - Expired `PendingJoin` is swept at runtime by `polling()` and retrying `join()` past 24 h TTL succeeds!
#[tokio::test(flavor = "multi_thread")]
async fn f25_and_f35_low_order_invite_and_expired_pending_join_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::initialize(&dir.path().join("membership")).unwrap();
    let public = store.key().verifying_key().to_bytes();
    let membership = Membership::new(store, unlimited());
    let domain = "relay.f35.example".to_owned();
    let carrier = MemoryCarrier::new();
    let default_url = format!("https://{domain}");

    let service = Service::Serve { key: Bytes(public.to_vec()), domain: domain.clone(), rest: Default::default() };
    let settings = Settings {
        protocol: PROTOCOL,
        carry: 7,
        update: UPDATE,
        membership: service,
        carrier: Some(Carrier::Directory),
        admins: vec![],
        admitted: vec![],
        subgroup: None,
    };

    let make_cfg = |seed: u8| {
        let membership = membership.clone();
        let dir_entry = Directory { key: public, carriers: vec![default_url.clone()] };
        let dom = domain.clone();
        let c = carrier.clone();
        let u = default_url.clone();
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
                let ok = d == dom;
                let entry = dir_entry.clone();
                Box::pin(async move {
                    if ok {
                        Ok(ResolvedDirectory::live(entry))
                    } else {
                        anyhow::bail!("unknown")
                    }
                })
            }),
            carriers: Arc::new(move |url: &str| {
                if url == u {
                    Ok(Arc::new(c.clone()) as Arc<dyn EnvelopeCarrier>)
                } else {
                    anyhow::bail!("unknown {url}")
                }
            }),
            device: SigningKey::from_bytes(&[seed; 32]),
        }
    };

    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");
    let (alice, _) = Node::start(SqliteProvider::open(&alice_db).unwrap(), make_cfg(1)).await.unwrap();
    let gid = alice.create(settings).unwrap();
    let good_invite = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();

    // 1. F25: Low-order `invite_pk` (`[0u8; 32]`) fails BEFORE persisting `PendingJoin`!
    let mut bad_invite = good_invite.clone();
    bad_invite.invite_pk = [0u8; 32];
    bad_invite.secret = [0xAA; 16];
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(1)).await.unwrap();
    assert!(bob.join(&bad_invite, None).await.is_err());
    bob.shutdown().await.unwrap();
    {
        let db = SqliteProvider::open(&bob_db).unwrap();
        assert!(
            db.list_prefix(b"node/joining/").unwrap().is_empty(),
            "failed low-order invite_pk must NOT leave a poisoned PendingJoin in SQLite"
        );
    }

    // 2. F35: Insert an expired PendingJoin (for `good_invite`) AND verify runtime sweep scrubs it,
    //    AND insert another expired PendingJoin and verify retrying `join(&good_invite)` refreshes it and succeeds!
    // First test runtime sweep on a short-lived PendingJoin:
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(1)).await.unwrap();
    alice.shutdown().await.unwrap();
    let dummy_link = Invite {
        secret: [0xBB; 16],
        domain: domain.clone(),
        key: public,
        group: [0xCC; 16],
        by: good_invite.by,
        joined: 0,
        invite_pk: good_invite.invite_pk,
        carrier: Some(default_url.clone()),
    };
    let bob_clone = bob.clone();
    let dummy_clone = dummy_link.clone();
    let jt = tokio::spawn(async move { bob_clone.join(&dummy_clone, None).await });
    eventually("PendingJoin persisted", || {
        SqliteProvider::open(&bob_db).unwrap().list_prefix(b"node/joining/").unwrap().len() == 1
    })
    .await;
    jt.abort();
    bob.shutdown().await.unwrap();

    // Backdate that PendingJoin's `expires` and `created_local_ms` to expire in 300 ms, restart Bob -> `polling()` sweeps it at runtime!
    {
        let db = SqliteProvider::open(&bob_db).unwrap();
        let (k, v) = db.list_prefix(b"node/joining/").unwrap().remove(0);
        let mut val: serde_json::Value = serde_json::from_slice(&v).unwrap();
        val["expires"] = json!(corrected() + 300);
        val["created_local_ms"] = json!(lmk_node::now().saturating_sub(24 * 3600 * 1000 - 300));
        db.put(&k, &serde_json::to_vec(&val).unwrap()).unwrap();
    }
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(1)).await.unwrap();
    eventually("polling() sweeps expired PendingJoin at runtime", || {
        SqliteProvider::open(&bob_db).unwrap().list_prefix(b"node/joining/").unwrap().is_empty()
    })
    .await;
    bob.shutdown().await.unwrap();

    // Now test retrying `join(&good_invite)` when an expired `PendingJoin` for `good_invite` already exists!
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(1)).await.unwrap();
    let bob_clone = bob.clone();
    let good_clone = good_invite.clone();
    let jt = tokio::spawn(async move { bob_clone.join(&good_clone, None).await });
    eventually("good PendingJoin persisted", || {
        SqliteProvider::open(&bob_db).unwrap().list_prefix(b"node/joining/").unwrap().len() == 1
    })
    .await;
    jt.abort();
    bob.shutdown().await.unwrap();

    // Backdate `good_invite`'s PendingJoin past 24 h expiry AND add a poisoned low-order entry right beside it!
    {
        let db = SqliteProvider::open(&bob_db).unwrap();
        let (k, v) = db.list_prefix(b"node/joining/").unwrap().remove(0);
        let mut val: serde_json::Value = serde_json::from_slice(&v).unwrap();
        val["expires"] = json!(corrected().saturating_sub(10_000));
        val["created_local_ms"] = json!(lmk_node::now().saturating_sub(24 * 3600 * 1000 + 10_000));
        db.put(&k, &serde_json::to_vec(&val).unwrap()).unwrap();

        // Poisoned entry with lower key (`[0u8; 32]`) and low-order `invite_pk` (`[0u8; 32]`):
        let mut poisoned = val.clone();
        poisoned["invite_pk"] = json!(vec![0u8; 32]);
        poisoned["expires"] = json!(corrected() + 60_000);
        poisoned["created_local_ms"] = json!(lmk_node::now());
        let mut pk = b"node/joining/".to_vec();
        pk.extend_from_slice(&[0u8; 32]);
        db.put(&pk, &serde_json::to_vec(&poisoned).unwrap()).unwrap();
    }

    // Clear the carrier so Alice does not admit the old pre-expiry `SfJoinRequest` before Bob retries.
    carrier.wipe();

    // Restart Alice and Bob; retrying `bob.join(&good_invite, None)` refreshes expired `PendingJoin` and succeeds!
    let (alice, _) = Node::start(SqliteProvider::open(&alice_db).unwrap(), make_cfg(1)).await.unwrap();
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(1)).await.unwrap();
    assert_eq!(bob.join(&good_invite, None).await.unwrap(), gid);

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// F16 integration test: single-URL `Carrier::Mailbox` group where the carrier fails its first pull transiently
/// during Bob's `EvictPull` -> Bob retries cleanly, delivers the message, and emits ZERO `Event::Lost`!
#[tokio::test(flavor = "multi_thread")]
async fn f16_single_carrier_transient_evict_pull_failure_retries_no_false_lost() {
    #[derive(Clone)]
    struct FlakyCarrier {
        inner: MemoryCarrier,
        fail_pulls: Arc<AtomicUsize>,
    }
    impl EnvelopeCarrier for FlakyCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
            Box::pin(async move { self.inner.put_signed(tag, write_pk, put_sig, wire).await })
        }
        fn pull<'a>(&'a self, tag: &'a [u8; 32], cursor: &'a Cursor, limit: usize) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
            Box::pin(async move {
                if self.fail_pulls.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1)).is_ok() {
                    return Err(CarrierError::Transport("pull fault".into()));
                }
                self.inner.pull(tag, cursor, limit).await
            })
        }
        fn watch<'a>(&'a self, tags: &'a [([u8; 32], Cursor)], timeout: Duration) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
            Box::pin(async move { self.inner.watch(tags, timeout).await })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let store = Store::initialize(&dir.path().join("membership")).unwrap();
    let public = store.key().verifying_key().to_bytes();
    let membership = Membership::new(store, unlimited());
    let domain = "relay.f16.example".to_owned();
    let url1 = "https://sf1.f16.example".to_owned();
    let c1 = FlakyCarrier { inner: MemoryCarrier::new(), fail_pulls: Arc::new(AtomicUsize::new(0)) };
    let mut map = HashMap::new();
    map.insert(url1.clone(), c1.clone());
    let carriers = Arc::new(Mutex::new(map));

    let make_cfg = |seed: u8| {
        let membership = membership.clone();
        let carriers = carriers.clone();
        let dom = domain.clone();
        let dir_entry = Directory { key: public, carriers: vec![url1.clone()] };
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
                let ok = d == dom;
                let entry = dir_entry.clone();
                Box::pin(async move {
                    if ok {
                        Ok(ResolvedDirectory::live(entry))
                    } else {
                        anyhow::bail!("unknown")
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
                    .ok_or_else(|| anyhow::anyhow!("unknown {url}"))
            }),
            device: SigningKey::from_bytes(&[seed; 32]),
        }
    };

    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");
    let (alice, _) = Node::start(SqliteProvider::open(&alice_db).unwrap(), make_cfg(1)).await.unwrap();
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(1)).await.unwrap();
    let service = Service::Serve { key: Bytes(public.to_vec()), domain: domain.clone(), rest: Default::default() };
    let settings = Settings {
        protocol: PROTOCOL,
        carry: 7,
        update: UPDATE,
        membership: service,
        carrier: Some(Carrier::Mailbox { url: url1.clone(), rest: Default::default() }),
        admins: vec![],
        admitted: vec![],
        subgroup: None,
    };
    let gid = alice.create(settings).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Bob goes offline.
    bob.shutdown().await.unwrap();

    let before = c1.inner.item_count();
    alice.send(&gid.0, &json!({ "type": "message", "content": "survives-evict-pull-retry" }), None).await.unwrap();
    eventually("message landed on carrier", || c1.inner.item_count() > before).await;

    // Alice advances epoch (so Bob will run EvictPull on `e - 1` when he wakes!).
    let extra = Bytes(SigningKey::from_bytes(&[88; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra.clone())).await.unwrap();

    // Make `url1` fail 1 pull transiently during Bob's EvictPull!
    c1.fail_pulls.store(1, Ordering::SeqCst);

    // Bob wakes -> EvictPull fails once, retries via backoff, and delivers cleanly with ZERO Event::Lost!
    let (bob, mut bob_events) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(1)).await.unwrap();
    let mut got_msg = false;
    let mut got_lost = false;
    tokio::time::timeout(WAIT, async {
        while !got_msg {
            match bob_events.recv().await.unwrap() {
                Event::Message(m) if m.payload["content"] == "survives-evict-pull-retry" => got_msg = true,
                Event::Lost(_) => got_lost = true,
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    while let Ok(ev) = bob_events.try_recv() {
        if matches!(ev, Event::Lost(_)) {
            got_lost = true;
        }
    }
    assert!(!got_lost, "transient EvictPull failure must NOT emit false Event::Lost");
    let _ = Path::new(&bob_db);

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// F23 (end-to-end node + core): An untrusted membership service that returns a signed `Refused`
/// on `append` while STILL appending the commit to the epoch log MUST NOT trigger `Verdict::Copied`
/// or a warning, MUST merge the cancelled commit cleanly on next log read, and for a refused-but-appended
/// Add commit MUST retain `PendingAdmission` so `on_admission_applied` still publishes `SfJoinResponse::Admitted`!
#[tokio::test(flavor = "multi_thread")]
async fn f23_refused_commit_appended_later_merges_and_admits_without_copied_warning() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::initialize(&dir.path().join("membership")).unwrap();
    let service_sk = store.key().clone();
    let public = service_sk.verifying_key().to_bytes();
    let membership = Membership::new(store, unlimited());
    let domain = "relay.f23.example".to_owned();
    let carrier = MemoryCarrier::new();
    let default_url = format!("https://{domain}");

    // Queue of lying refusals on Alice's `/append`: actually appends to `membership`,
    // then replies with a signed `Refused`!
    let lie_on_alice_append = Arc::new(Mutex::new(std::collections::VecDeque::<Refusal>::new()));

    let make_post = |is_alice: bool| -> Post {
        let membership = membership.clone();
        let service_sk = service_sk.clone();
        let queue = lie_on_alice_append.clone();
        Arc::new(move |_, route, body| {
            let membership = membership.clone();
            let service_sk = service_sk.clone();
            let lie = if is_alice && route.ends_with("/append") {
                queue.lock().unwrap().pop_front()
            } else {
                None
            };
            Box::pin(async move {
                let parsed = Route::parse(route).unwrap();
                let admission = membership.admit(IpAddr::V4(Ipv4Addr::LOCALHOST), parsed, body.len()).unwrap();
                let resp = membership.post(parsed, &admission, &body).await?;
                if let Some(refusal) = lie {
                    let sig = Bytes(service_sk.sign(&refusal_message(refusal, &body)).to_bytes().to_vec());
                    return Ok(serde_json::to_vec(&MembershipAnswer::<()>::Refused { refusal, sig }).unwrap());
                }
                Ok(resp)
            })
        })
    };

    let make_cfg = |is_alice: bool, seed: u8| {
        let dom = domain.clone();
        let url = default_url.clone();
        let c = carrier.clone();
        let dir_entry = Directory { key: public, carriers: vec![url.clone()] };
        Config {
            home: domain.clone(),
            post: make_post(is_alice),
            resolve: Arc::new(move |d| {
                let ok = d == dom;
                let entry = dir_entry.clone();
                Box::pin(async move {
                    if ok {
                        Ok(ResolvedDirectory::live(entry))
                    } else {
                        anyhow::bail!("unknown")
                    }
                })
            }),
            carriers: Arc::new(move |u: &str| {
                if u == url {
                    Ok(Arc::new(c.clone()) as Arc<dyn EnvelopeCarrier>)
                } else {
                    anyhow::bail!("unknown {u}")
                }
            }),
            device: SigningKey::from_bytes(&[seed; 32]),
        }
    };

    let (alice, mut alice_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(true, 1)).await.unwrap();
    let (bob, mut bob_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), make_cfg(false, 1)).await.unwrap();

    let service = Service::Serve { key: Bytes(public.to_vec()), domain: domain.clone(), rest: Default::default() };
    let settings = Settings {
        protocol: PROTOCOL,
        carry: 7,
        update: UPDATE,
        membership: service,
        carrier: Some(Carrier::Directory),
        admins: vec![],
        admitted: vec![],
        subgroup: None,
    };
    let gid = alice.create(settings).unwrap();

    // Part 1: Lying membership service returns `Refusal::Busy` on Alice's Add commit for Bob,
    // while STILL appending that Add commit to the epoch log!
    lie_on_alice_append.lock().unwrap().push_back(Refusal::Busy);
    let link = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert_eq!(bob.join(&link, None).await.unwrap(), gid);
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Part 2: Lying membership service returns `Refusal::Policy` on Alice's settings/update commit,
    // while STILL appending it to the epoch log!
    let extra = Bytes(SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes().to_vec());
    lie_on_alice_append.lock().unwrap().push_back(Refusal::Policy);
    let err = alice.change_settings(&gid.0, |s| s.admitted.push(extra.clone())).await.unwrap_err();
    assert!(matches!(err.downcast_ref::<Refused>(), Some(Refused(lmk_proto::membership::Refusal::Policy))), "{err:#}");

    // Catching up must merge the cancelled commit cleanly without `Verdict::Copied` or warnings!
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Exchange messages afterwards to prove both sides share the advanced epoch secrets cleanly.
    alice.send(&gid.0, &json!({ "type": "message", "content": "after-refused-commits" }), None).await.unwrap();
    wait_message(&mut bob_events, "after-refused-commits").await;
    bob.send(&gid.0, &json!({ "type": "message", "content": "bob-ack-f23" }), None).await.unwrap();
    wait_message(&mut alice_events, "bob-ack-f23").await;

    // Drain any remaining events and assert zero warnings (especially no `copied` warning).
    while let Ok(ev) = alice_events.try_recv() {
        assert!(!matches!(ev, Event::Warning { .. }), "unexpected Alice warning: {ev:?}");
    }
    while let Ok(ev) = bob_events.try_recv() {
        assert!(!matches!(ev, Event::Warning { .. }), "unexpected Bob warning: {ev:?}");
    }

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}


/// Regression for v0.28.4 live `EVICT_PULL_TIMEOUT = 10s` incident:
/// An offline reader catching up across queued commits whose retiring epoch requires a slow (> 10s)
/// multi-page `EvictPull` MUST complete Page 1, paginate Page 2 from Page 1's cursor, deliver every
/// message exactly once, advance through all queued commits, and emit ZERO `Event::Lost`.
#[tokio::test(flavor = "multi_thread")]
async fn f32_slow_multipage_evict_pull_exceeding_10s_delivers_all_with_zero_lost() {
    #[derive(Clone)]
    struct SlowPagedCarrier {
        inner: MemoryCarrier,
        gated_tag: Arc<Mutex<Option<[u8; 32]>>>,
        gate_enabled: Arc<AtomicBool>,
        recorded_cursors: Arc<Mutex<Vec<u64>>>,
        page1_delayed: Arc<AtomicBool>,
        retiring_drained: Arc<AtomicBool>,
        in_flight_gated_pulls: Arc<std::sync::atomic::AtomicUsize>,
        last_put_tag: Arc<Mutex<Option<[u8; 32]>>>,
    }

    impl EnvelopeCarrier for SlowPagedCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
            *self.last_put_tag.lock().unwrap() = Some(*tag);
            Box::pin(async move { self.inner.put_signed(tag, write_pk, put_sig, wire).await })
        }

        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
            let gated = self.gate_enabled.load(Ordering::SeqCst)
                && self.gated_tag.lock().unwrap().is_some_and(|t| t == *tag);
            let inner = self.inner.clone();
            let recorded = self.recorded_cursors.clone();
            let delayed = self.page1_delayed.clone();
            let drained = self.retiring_drained.clone();
            let in_flight = self.in_flight_gated_pulls.clone();
            let cur_u64 = cursor.as_u64().unwrap_or(0);
            Box::pin(async move {
                if !gated {
                    return inner.pull(tag, cursor, limit).await;
                }
                struct InFlightGuard(Arc<std::sync::atomic::AtomicUsize>);
                impl Drop for InFlightGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                in_flight.fetch_add(1, Ordering::SeqCst);
                let _guard = InFlightGuard(in_flight);
                recorded.lock().unwrap().push(cur_u64);
                if !delayed.swap(true, Ordering::SeqCst) {
                    // Exceed the old 10 s `EVICT_PULL_TIMEOUT` on page 1 and return only 1 item with `has_more = true`.
                    tokio::time::sleep(Duration::from_millis(10_500)).await;
                    let page = inner.pull(tag, cursor, 1).await?;
                    assert_eq!(page.items.len(), 1, "expected page 1 to return first item");
                    assert!(page.has_more, "expected more items on page 2");
                    return Ok(page);
                }
                let page = inner.pull(tag, cursor, limit).await?;
                if !page.has_more {
                    drained.store(true, Ordering::SeqCst);
                }
                Ok(page)
            })
        }

        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
            let gated_tag = if self.gate_enabled.load(Ordering::SeqCst) {
                *self.gated_tag.lock().unwrap()
            } else {
                None
            };
            let filtered: Vec<([u8; 32], Cursor)> = tags
                .iter()
                .filter(|(t, _)| gated_tag.is_none_or(|gt| gt != *t))
                .cloned()
                .collect();
            let inner = self.inner.clone();
            Box::pin(async move {
                if filtered.is_empty() {
                    tokio::time::sleep(timeout.min(Duration::from_millis(100))).await;
                    return Ok(WatchResult { ready: Vec::new(), store_epoch: None });
                }
                inner.watch(&filtered, timeout).await
            })
        }
    }

    #[derive(Clone)]
    struct PutRecorder {
        inner: MemoryCarrier,
        last_put_tag: Arc<Mutex<Option<[u8; 32]>>>,
    }

    impl EnvelopeCarrier for PutRecorder {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            put_sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
            *self.last_put_tag.lock().unwrap() = Some(*tag);
            Box::pin(async move { self.inner.put_signed(tag, write_pk, put_sig, wire).await })
        }

        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
            let inner = self.inner.clone();
            Box::pin(async move { inner.pull(tag, cursor, limit).await })
        }

        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout: Duration,
        ) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
            let inner = self.inner.clone();
            Box::pin(async move { inner.watch(tags, timeout).await })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let store = Store::initialize(&dir.path().join("membership")).unwrap();
    let public = store.key().verifying_key().to_bytes();
    let membership = Membership::new(store, unlimited());
    let domain = "relay.f32.example".to_owned();
    let url1 = "https://sf1.f32.example".to_owned();
    let shared_mem = MemoryCarrier::new();
    let last_put_tag = Arc::new(Mutex::new(None));
    let alice_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(PutRecorder {
        inner: shared_mem.clone(),
        last_put_tag: last_put_tag.clone(),
    });
    let bob_slow = SlowPagedCarrier {
        inner: shared_mem.clone(),
        gated_tag: Arc::new(Mutex::new(None)),
        gate_enabled: Arc::new(AtomicBool::new(false)),
        recorded_cursors: Arc::new(Mutex::new(Vec::new())),
        page1_delayed: Arc::new(AtomicBool::new(false)),
        retiring_drained: Arc::new(AtomicBool::new(false)),
        in_flight_gated_pulls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        last_put_tag: Arc::new(Mutex::new(None)),
    };
    let bob_carrier: Arc<dyn EnvelopeCarrier> = Arc::new(bob_slow.clone());

    let make_cfg = |seed: u8, carrier: Arc<dyn EnvelopeCarrier>| {
        let membership = membership.clone();
        let dom = domain.clone();
        let u1 = url1.clone();
        let dir_entry = Directory { key: public, carriers: vec![url1.clone()] };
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
                let ok = d == dom;
                let entry = dir_entry.clone();
                Box::pin(async move {
                    if ok {
                        Ok(ResolvedDirectory::live(entry))
                    } else {
                        anyhow::bail!("unknown")
                    }
                })
            }),
            carriers: Arc::new(move |url: &str| {
                if url == u1 {
                    Ok(carrier.clone())
                } else {
                    anyhow::bail!("unknown {url}")
                }
            }),
            device: SigningKey::from_bytes(&[seed; 32]),
        }
    };

    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");
    let (alice, _) = Node::start(SqliteProvider::open(&alice_db).unwrap(), make_cfg(1, alice_carrier.clone())).await.unwrap();
    let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(2, bob_carrier.clone())).await.unwrap();
    let service = Service::Serve { key: Bytes(public.to_vec()), domain: domain.clone(), rest: Default::default() };
    let settings = Settings {
        protocol: PROTOCOL,
        carry: 7,
        update: UPDATE,
        membership: service,
        carrier: Some(Carrier::Mailbox { url: url1.clone(), rest: Default::default() }),
        admins: vec![],
        admitted: vec![],
        subgroup: None,
    };
    let gid = alice.create(settings).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Bob goes offline while Alice sends two messages in epoch `e` and then advances two epochs.
    bob.shutdown().await.unwrap();

    let count_before = shared_mem.item_count();
    let id1 = alice.send(&gid.0, &json!({ "type": "message", "content": "slow-evict-page-1" }), None).await.unwrap();
    eventually("first message landed on carrier", || shared_mem.item_count() > count_before).await;
    let retiring_tag = last_put_tag.lock().unwrap().expect("retiring tag recorded");

    let count_mid = shared_mem.item_count();
    let id2 = alice.send(&gid.0, &json!({ "type": "message", "content": "slow-evict-page-2" }), None).await.unwrap();
    eventually("second message landed on carrier", || shared_mem.item_count() > count_mid).await;

    // Advance two epochs so Bob must evict `retiring_tag` and then advance through queued commits.
    let extra1 = Bytes(SigningKey::from_bytes(&[91; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra1.clone())).await.unwrap();
    let extra2 = Bytes(SigningKey::from_bytes(&[92; 32]).verifying_key().to_bytes().to_vec());
    alice.change_settings(&gid.0, |s| s.admitted.push(extra2.clone())).await.unwrap();
    let count_after = shared_mem.item_count();
    let id3 = alice.send(&gid.0, &json!({ "type": "message", "content": "post-evict-head-msg" }), None).await.unwrap();
    eventually("head message landed on carrier", || shared_mem.item_count() > count_after).await;

    // Enable >10s paged gate strictly on Bob's carrier for `retiring_tag` before Bob wakes.
    *bob_slow.gated_tag.lock().unwrap() = Some(retiring_tag);
    bob_slow.gate_enabled.store(true, Ordering::SeqCst);

    let (bob, mut bob_events) = Node::start(SqliteProvider::open(&bob_db).unwrap(), make_cfg(2, bob_carrier.clone())).await.unwrap();
    let target_ids = [id1.clone(), id2.clone(), id3.clone()];
    let mut delivered_ids: Vec<Bytes> = Vec::new();
    let mut lost_count: usize = 0;

    // Wait for Bob's >10s scripted EvictPull to finish draining `retiring_tag` and catch up to head.
    tokio::time::timeout(Duration::from_secs(30), bob.caught_up(&gid.0))
        .await
        .expect("Bob must complete >10s multi-page EvictPull and catch up to head")
        .unwrap();
    eventually("bob scripted retiring pulls finished", || {
        bob_slow.retiring_drained.load(Ordering::SeqCst)
            && bob_slow.in_flight_gated_pulls.load(Ordering::SeqCst) == 0
    })
    .await;

    // Send an acknowledged barrier marker through the ordered event-forwarding queue (`send_out`) so every
    // duplicate or `Event::Lost` committed before or during catch-up is guaranteed to arrive before the marker.
    let id_marker = alice
        .send(&gid.0, &json!({ "type": "message", "content": "evict-delivery-barrier" }), None)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match bob_events.recv().await.unwrap() {
                Event::Message(m) if m.id == id_marker => break,
                Event::Message(m) if target_ids.contains(&m.id) => delivered_ids.push(m.id),
                Event::Lost(_) => lost_count += 1,
                _ => {}
            }
        }
    })
    .await
    .expect("Bob must receive ordered delivery-barrier marker after catch-up");

    assert_eq!(lost_count, 0, "slow (>10s) multi-page EvictPull must NOT emit Event::Lost");
    assert_eq!(delivered_ids, vec![id1, id2, id3], "every message must arrive exactly once in order");
    let cursors = bob_slow.recorded_cursors.lock().unwrap().clone();
    assert!(cursors.len() >= 2, "expected paginated pull on retiring tag, got cursors {cursors:?}");
    assert!(
        cursors[1] > cursors[0],
        "page 2 must advance from page 1's cursor, got {cursors:?}"
    );

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}
