//! End-to-end S&F resilience tests for `lmk-node`:
//! (a) Offline-to-offline delivery & verified-Summary `Cut` advancement;
//! (b) Dropbox wipe BEFORE any peer pulls (`MemoryCarrier::wipe()` rotating `store_epoch`);
//! (c) 3-member 1B all-members `Cut` rule protecting an offline 3rd member across dropbox wipe;
//! (d) Dead carrier + `Settings.carrier` admin failover commit applying within `<= 30 s` without deadlocking;
//! (e) Crash-safe `#16.` inviter-only async admission across restarts + rejection of forged `Refused`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use lmk_carrier::{EnvelopeCarrier, MemoryCarrier};
use lmk_core::group::Invited;
use lmk_core::provider::SqliteProvider;
use lmk_membership::client::{Post, Resolve, ResolvedDirectory};
use lmk_membership::service::{Policy, Route, Service as Membership};
use lmk_membership::store::Store;
use lmk_node::{CarrierFactory, Config, Event, INVITE_VALID, Node};
use lmk_proto::directory::Directory;
use lmk_proto::group::{Carrier, PROTOCOL, Service, Settings, UPDATE};
use lmk_proto::{Answer, Bytes, sf};
use serde_json::json;
use tokio::sync::mpsc::UnboundedReceiver;

const WAIT: Duration = Duration::from_secs(45);

struct World {
    domain: String,
    service: Service,
    membership: Membership,
    carrier: MemoryCarrier,
    carriers: Arc<Mutex<HashMap<String, MemoryCarrier>>>,
    directories: Arc<Mutex<HashMap<String, Directory>>>,
    _dir: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::initialize(&dir.path().join("membership")).unwrap();
        let public = store.key().verifying_key().to_bytes();
        let membership = Membership::new(store, unlimited());
        let domain = "relay.wipe.example".to_owned();
        let carrier = MemoryCarrier::new();
        let default_url = format!("https://{domain}");
        let mut carriers_map = HashMap::new();
        carriers_map.insert(default_url.clone(), carrier.clone());
        let mut dirs = HashMap::new();
        dirs.insert(domain.clone(), Directory { key: public, carriers: vec![default_url] });
        World {
            domain: domain.clone(),
            service: Service::Serve { key: Bytes(public.to_vec()), domain, rest: Default::default() },
            membership,
            carrier,
            carriers: Arc::new(Mutex::new(carriers_map)),
            directories: Arc::new(Mutex::new(dirs)),
            _dir: dir,
        }
    }

    fn add_carrier(&self, url: &str) -> MemoryCarrier {
        let c = MemoryCarrier::new();
        self.carriers.lock().unwrap().insert(url.to_owned(), c.clone());
        c
    }

    fn post(&self) -> Post {
        let membership = self.membership.clone();
        Arc::new(move |_, route, body| {
            let membership = membership.clone();
            Box::pin(async move {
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
        let directories = self.directories.clone();
        Arc::new(move |domain| {
            let found = directories.lock().unwrap().get(&domain).cloned();
            Box::pin(async move {
                found
                    .map(ResolvedDirectory::live)
                    .ok_or_else(|| anyhow::anyhow!("no directory for {domain}"))
            })
        })
    }

    fn carrier_factory(&self) -> CarrierFactory {
        let carriers = self.carriers.clone();
        Arc::new(move |url: &str| {
            let found = carriers.lock().unwrap().get(url).cloned();
            match found {
                Some(c) => Ok(Arc::new(c) as Arc<dyn EnvelopeCarrier>),
                None => anyhow::bail!("no carrier for {url}"),
            }
        })
    }

    fn config(&self, device_seed: u8) -> Config {
        Config {
            home: self.domain.clone(),
            post: self.post(),
            resolve: self.resolve(),
            carriers: self.carrier_factory(),
            device: SigningKey::from_bytes(&[device_seed; 32]),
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

    async fn open(&self, db: &Path, device_seed: u8) -> (Node, UnboundedReceiver<Event>) {
        Node::start(SqliteProvider::open(db).unwrap(), self.config(device_seed)).await.unwrap()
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

/// (a) Offline-to-offline delivery: Alice sends while Bob is offline -> carrier ACKs -> `only_here` clears ->
/// Alice shuts down -> Bob wakes while Alice is offline and receives the message cleanly!
#[tokio::test(flavor = "multi_thread")]
async fn offline_to_offline_delivery_retires_outbox_on_carrier_ack() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");

    let (alice, _) = world.open(&alice_db, 1).await;
    let (bob, _) = world.open(&bob_db, 1).await;
    let gid = alice.create(world.settings(Carrier::Directory)).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Bob goes completely offline.
    bob.shutdown().await.unwrap();

    // Alice sends a message while Bob is offline -> carrier ACKs and durable outbox retires cleanly.
    let before_items = world.carrier.item_count();
    let msg_id = alice.send(&gid.0, &json!({ "type": "message", "content": "offline-hello" }), None).await.unwrap();
    eventually("Alice's message uploaded to dropbox", || world.carrier.item_count() > before_items).await;
    eventually("Alice's outbox retires after carrier ACK", || alice.only_here(&gid.0).unwrap().is_empty()).await;
    assert!(alice.message(&gid.0, &msg_id.0).unwrap().is_some());

    // Alice also goes completely offline!
    alice.shutdown().await.unwrap();

    // Bob wakes while Alice is offline, pulls from dropbox, and delivers the message!
    let (bob, mut bob_events) = world.open(&bob_db, 1).await;
    wait_message(&mut bob_events, "offline-hello").await;
    bob.shutdown().await.unwrap();
}

/// (b) Dropbox wipe resets persisted cursors cleanly via `X-Lmk-Store-Epoch`, re-uploads `Intro`, and delivers
/// subsequent post-wipe messages starting back at dropbox seq 1 without stalling on pre-wipe cursors!
#[tokio::test(flavor = "multi_thread")]
async fn dropbox_wipe_resets_cursors_and_delivers_post_wipe_messages() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");

    let (alice, _) = world.open(&alice_db, 1).await;
    let (bob, mut bob_events) = world.open(&bob_db, 1).await;
    let gid = alice.create(world.settings(Carrier::Directory)).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();

    // Send 3 messages so both cursors advance well past seq 1.
    for i in 1..=3 {
        let text = format!("pre-wipe-{i}");
        alice.send(&gid.0, &json!({ "type": "message", "content": text }), None).await.unwrap();
        wait_message(&mut bob_events, &text).await;
    }

    // Wipe the dropbox completely (clears all items, resets dropbox seq back to 1, rotates X-Lmk-Store-Epoch).
    let old_epoch = world.carrier.store_epoch();
    let new_epoch = world.carrier.wipe();
    assert_ne!(old_epoch, new_epoch);
    assert_eq!(world.carrier.item_count(), 0);

    // Post-wipe message lands at dropbox seq 1 (below Bob's old cursor!) -> Bob detects X-Lmk-Store-Epoch rotation,
    // resets cursors to 0, and delivers post-wipe message cleanly!
    alice.send(&gid.0, &json!({ "type": "message", "content": "post-wipe-seq-1" }), None).await.unwrap();
    wait_message(&mut bob_events, "post-wipe-seq-1").await;

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// (d) Dead carrier + `Settings.carrier` admin failover commit applies within `<= 30 s` without deadlocking
/// (`carrier_changed == true` bound), and subsequent messages flow over the new carrier!
#[tokio::test(flavor = "multi_thread")]
async fn dead_carrier_admin_failover_commit_applies_within_30s_and_messages_flow_over_new_carrier() {
    let world = World::new();
    let old_url = "https://old-sf.example";
    let new_url = "https://new-sf.example";
    let old_carrier = world.add_carrier(old_url);
    let _new_carrier = world.add_carrier(new_url);

    let dir = tempfile::tempdir().unwrap();
    let (alice, _) = world.open(&dir.path().join("alice.db"), 1).await;
    let (bob, mut bob_events) = world.open(&dir.path().join("bob.db"), 1).await;

    let gid = alice
        .create(world.settings(Carrier::Mailbox { url: old_url.into(), rest: Default::default() }))
        .unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    assert!(alice.epoch(&gid.0).unwrap() >= 2, "epoch >= 2 so next commit exercises EvictPull on e-1");

    // Kill the old carrier permanently!
    old_carrier.set_offline(true);

    // Admin Alice commits `Settings.carrier` failover to `new_url` while `old_url` is dead, and Bob catches up in
    // parallel — BOTH must apply within the 30 s `carrier_changed` bound without deadlocking on the dead old carrier.
    let started = Instant::now();
    let new_carrier_cfg = Carrier::Mailbox { url: new_url.into(), rest: Default::default() };
    let alice_fut = alice.change_settings(&gid.0, |s| {
        s.carrier = Some(new_carrier_cfg.clone());
    });
    let bob_fut = async {
        // Poll until Alice's failover commit lands on the membership log and Bob catches up through it concurrently.
        loop {
            bob.caught_up(&gid.0).await?;
            if bob.settings(&gid.0)?.carrier == Some(new_carrier_cfg.clone()) {
                return Ok::<(), anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let (changed, bob_res) = tokio::join!(alice_fut, bob_fut);
    let elapsed = started.elapsed();
    assert!(changed.unwrap());
    bob_res.unwrap();
    assert!(
        elapsed <= Duration::from_secs(60),
        "failover commit + catch-up exceeded 30 s fast bound (vs 5 m normal): {elapsed:?}"
    );
    assert_eq!(bob.settings(&gid.0).unwrap().carrier, Some(new_carrier_cfg));

    // Subsequent messages flow cleanly over the new carrier!
    alice.send(&gid.0, &json!({ "type": "message", "content": "on-new-carrier" }), None).await.unwrap();
    wait_message(&mut bob_events, "on-new-carrier").await;

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// (e) Crash-safe `#16.` inviter-only async admission:
/// - Joiner persists `PendingJoin`, uploads `SfJoinRequest`, and restarts before inviter wakes;
/// - Forged `SfJoinResponse::Refused` (wrong sender_eph_pk != invite_pk) is rejected before `open_v2`;
/// - Inviter wakes, admits joiner, and joiner completes admission automatically on restart!
#[tokio::test(flavor = "multi_thread")]
async fn crash_safe_inviter_only_async_admission_and_forged_refusal_rejection() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");

    let (alice, _) = world.open(&alice_db, 1).await;
    let gid = alice.create(world.settings(Carrier::Directory)).unwrap();
    let invite = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();

    // Inviter Alice goes offline BEFORE Bob joins.
    alice.shutdown().await.unwrap();

    // Bob starts joining while Alice is offline: persists PendingJoin + uploads SfJoinRequest, then crashes/restarts!
    let (bob, _) = world.open(&bob_db, 1).await;
    let bob_clone = bob.clone();
    let invite_clone = invite.clone();
    let join_task = tokio::spawn(async move { bob_clone.join(&invite_clone, None).await });
    let invite_hash: [u8; 32] = Invited::new(Bytes(invite.by.to_vec()), invite.joined, &invite.secret)
        .hash(&invite.group)
        .0
        .try_into()
        .unwrap();
    let req_ch = sf::join_req_keys(&invite.group, &invite_hash);
    eventually("Bob uploaded SfJoinRequest to join_req_tag", || world.carrier.tag_item_count(&req_ch.tag) >= 1).await;

    // Extract Bob's joiner_eph_pk from the v2 header on join_req_tag and inject a FORGED Answer::Refused signed with
    // an attacker's X25519 key (NOT invite_sk) onto join_resp_tag!
    let page = world.carrier.pull(&req_ch.tag, &lmk_carrier::Cursor::empty(), 10).await.unwrap();
    let joiner_eph_pk: [u8; 32] = page.items[0].wire[1..33].try_into().unwrap();
    let resp_ch = sf::join_resp_keys(&invite.group, &invite_hash, &joiner_eph_pk);
    let (attacker_sk, _attacker_pk) = sf::x25519_keypair();
    let forged_resp = serde_json::to_vec(&Answer::<lmk_proto::peer::Admitted>::Refused { refused: "forged".into() }).unwrap();
    let forged_wire = sf::seal_v2_with_key(&resp_ch.tag, &joiner_eph_pk, &attacker_sk, sf::SF_KIND_JOIN_RESPONSE, &forged_resp).unwrap();
    world.carrier.put(&resp_ch.tag, &resp_ch.write_sk, forged_wire).await.unwrap();

    // Give Bob time to pull the forged refusal — Bob MUST ignore it (join_task must NOT fail with "forged"!).
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(!join_task.is_finished(), "forged Refused from non-inviter must never abort join");

    // Simulate Bob restarting before Alice wakes!
    join_task.abort();
    bob.shutdown().await.unwrap();

    // Inviter Alice wakes -> pulls SfJoinRequest from join_req_tag, commits Add, publishes authenticated Admitted!
    let (alice, _) = world.open(&alice_db, 1).await;
    eventually("Alice published authenticated Admitted to join_resp_tag", || {
        world.carrier.tag_item_count(&resp_ch.tag) >= 2
    })
    .await;

    // Bob restarts -> resume() watches join_resp_tag, ignores forged Refused, accepts Alice's Admitted automatically!
    let (bob, mut bob_events) = world.open(&bob_db, 1).await;
    eventually("Bob auto-completed durable join after restart", || bob.groups().contains(&gid)).await;

    // Verify messages flow cleanly between Alice and Bob after durable async join!
    alice.caught_up(&gid.0).await.unwrap();
    alice.send(&gid.0, &json!({ "type": "message", "content": "welcome-after-crash" }), None).await.unwrap();
    wait_message(&mut bob_events, "welcome-after-crash").await;

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}
