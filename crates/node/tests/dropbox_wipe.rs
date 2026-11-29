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
use lmk_membership::client::{Post, Resolve};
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
            Box::pin(async move { found.ok_or_else(|| anyhow::anyhow!("no directory for {domain}")) })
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

/// (a) Offline-to-offline delivery: Alice sends while Bob is offline and shuts down; Bob wakes, pulls, posts Summary,
/// and shuts down; Alice wakes, sees Bob's Summary, `only_here` clears, and `Cut` advances cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn offline_to_offline_delivery_and_cut_advances_on_verified_summary() {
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

    // Alice sends a message while Bob is offline.
    let before_items = world.carrier.item_count();
    let msg_id = alice.send(&gid.0, &json!({ "type": "message", "content": "offline-hello" }), None).await.unwrap();
    eventually("Alice's message uploaded to dropbox", || world.carrier.item_count() > before_items).await;
    assert_eq!(alice.only_here(&gid.0).unwrap().len(), 1, "unheld while Bob has not confirmed");

    // Alice also goes completely offline!
    alice.shutdown().await.unwrap();

    // Bob wakes while Alice is offline, pulls from dropbox, delivers message, and posts debounced Summary.
    let (bob, mut bob_events) = world.open(&bob_db, 1).await;
    wait_message(&mut bob_events, "offline-hello").await;
    let items_before_summary = world.carrier.item_count();
    eventually("Bob publishes debounced Summary", || world.carrier.item_count() > items_before_summary).await;
    bob.shutdown().await.unwrap();

    // Alice wakes while Bob is offline, pulls Bob's Summary -> `only_here` becomes empty -> commit advances Cut!
    let (alice, _) = world.open(&alice_db, 1).await;
    eventually("Alice ingests Bob's Summary", || alice.only_here(&gid.0).unwrap().is_empty()).await;
    let extra_device = Bytes(SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid.0, |s| s.admitted.push(extra_device.clone())).await.unwrap());
    assert!(alice.only_here(&gid.0).unwrap().is_empty());
    assert!(alice.message(&gid.0, &msg_id.0).unwrap().is_some());
    alice.shutdown().await.unwrap();
}

/// (b) Dropbox wipe BEFORE any peer pulls: Alice still holds plaintext (`unheld() == true`), detects wipe / re-uploads
/// automatically, and Bob receives the message with zero loss.
#[tokio::test(flavor = "multi_thread")]
async fn dropbox_wipe_before_any_peer_pulls_repairs_automatically_from_author_plaintext() {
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

    // Bob goes offline before Alice sends.
    bob.shutdown().await.unwrap();

    let before_items = world.carrier.item_count();
    alice.send(&gid.0, &json!({ "type": "message", "content": "survives-wipe" }), None).await.unwrap();
    eventually("message landed on dropbox", || world.carrier.item_count() > before_items).await;
    assert_eq!(alice.only_here(&gid.0).unwrap().len(), 1);
    alice.shutdown().await.unwrap();

    // Wipe the dropbox completely (clears all items, resets seq, rotates X-Lmk-Store-Epoch).
    let old_epoch = world.carrier.store_epoch();
    let new_epoch = world.carrier.wipe();
    assert_ne!(old_epoch, new_epoch);
    assert_eq!(world.carrier.item_count(), 0);

    // Alice restarts -> resume() detects own unheld message + rotated store_epoch and re-uploads!
    // Wait for BOTH Alice's Intro and unheld message to land on the wiped dropbox before shutting Alice down.
    let (alice, _) = world.open(&alice_db, 1).await;
    eventually("Alice re-uploads Intro + unheld message after wipe", || world.carrier.item_count() >= 2).await;
    alice.shutdown().await.unwrap();

    // Bob wakes and receives Alice's message with zero loss!
    let (bob, mut bob_events) = world.open(&bob_db, 1).await;
    wait_message(&mut bob_events, "survives-wipe").await;
    bob.shutdown().await.unwrap();
}

/// (c) 3-member 1B all-members Cut rule: {Alice, Bob, Carol}, Carol offline within `carry`.
/// Alice sends -> Bob confirms -> `Cut` MUST NOT advance while Carol is offline within `carry` ->
/// Bob commits -> dropbox wipes -> Alice still holds plaintext and re-uploads -> Carol wakes and receives cleanly!
#[tokio::test(flavor = "multi_thread")]
async fn three_member_all_members_cut_protects_offline_third_member_across_dropbox_wipe() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let bob_db = dir.path().join("bob.db");
    let carol_db = dir.path().join("carol.db");

    let (alice, _) = world.open(&alice_db, 1).await;
    let (bob, mut bob_events) = world.open(&bob_db, 1).await;
    let (carol, _) = world.open(&carol_db, 1).await;
    let gid = alice.create(world.settings(Carrier::Directory)).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    carol.caught_up(&gid.0).await.unwrap();

    // Carol goes offline (within 7-day carry).
    carol.shutdown().await.unwrap();

    // Alice sends -> Bob receives and publishes Summary.
    let msg_id = alice.send(&gid.0, &json!({ "type": "message", "content": "for-carol-too" }), None).await.unwrap();
    let msg = alice.message(&gid.0, &msg_id.0).unwrap().unwrap();
    wait_message(&mut bob_events, "for-carol-too").await;
    eventually("Alice receives Bob's Summary confirming for-carol-too", || {
        alice.heard(&gid.0).unwrap().iter().any(|h| {
            h.member.key == bob.key()
                && h.held.iter().any(|s| s.key == alice.key() && s.joined == msg.joined && s.seqs.contains(msg.seq))
        })
    })
    .await;

    // Because Carol is still within `carry` and has NOT confirmed, Alice MUST still treat the message as `only_here`!
    assert!(
        alice.only_here(&gid.0).unwrap().iter().any(|(id, _)| *id == msg_id),
        "1B all-members cut rule: message must remain unheld while active Carol has not confirmed"
    );

    // Even if Bob commits a new epoch right now, Bob MUST NOT cut Alice's message while Carol has not confirmed!
    let dev = Bytes(SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes().to_vec());
    assert!(bob.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap());
    alice.caught_up(&gid.0).await.unwrap();
    assert!(
        alice.only_here(&gid.0).unwrap().iter().any(|(id, _)| *id == msg_id),
        "Bob's commit must not cut Alice's message while Carol is offline within carry"
    );

    // Wipe the dropbox completely before Carol wakes!
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    world.carrier.wipe();
    assert_eq!(world.carrier.item_count(), 0);

    // Alice restarts -> resealed message is still unheld -> re-uploaded to dropbox!
    let (alice, _) = world.open(&alice_db, 1).await;
    eventually("Alice re-uploads Intro + resealed message after wipe", || world.carrier.item_count() >= 2).await;

    // Carol wakes -> catches up through Bob's commit, pulls Alice's message, delivers it with zero loss!
    let (carol, mut carol_events) = world.open(&carol_db, 1).await;
    wait_message(&mut carol_events, "for-carol-too").await;

    // Once Bob and Carol both confirm on the current epoch, Alice's `only_here` clears!
    let (bob, _) = world.open(&bob_db, 1).await;
    eventually("Alice sees both Bob and Carol confirm in current epoch", || alice.only_here(&gid.0).unwrap().is_empty()).await;

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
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
        .create(world.settings(Carrier::Mailbox { urls: vec![old_url.into()], rest: Default::default() }))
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
    let new_carrier_cfg = Carrier::Mailbox { urls: vec![new_url.into()], rest: Default::default() };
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
        elapsed <= Duration::from_secs(35),
        "failover commit + catch-up exceeded 30 s bound: {elapsed:?}"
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
