//! Integration tests for `lmk-node` over blind S&F carriers (`MemoryCarrier`) and in-process `lmk-membership`
//! services (zero `iroh`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::slice::from_ref;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use lmk_carrier::{EnvelopeCarrier, MemoryCarrier};
use lmk_core::provider::SqliteProvider;
use lmk_membership::client::{Post, Resolve, ResolvedDirectory};
use lmk_membership::service::{Policy, Route, Service as Membership};
use lmk_membership::store::Store;
use lmk_node::{CarrierFactory, Config, Event, INVITE_VALID, Node, SendError};
use lmk_proto::Bytes;
use lmk_proto::directory::Directory;
use lmk_proto::group::{Carrier, PROTOCOL, Service, Settings, UPDATE};
use lmk_proto::peer::MAX_INTRO;
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedReceiver;

const WAIT: Duration = Duration::from_secs(30);

struct World {
    domain: String,
    service: Service,
    membership: Membership,
    carriers: Arc<Mutex<HashMap<String, MemoryCarrier>>>,
    directories: Arc<Mutex<HashMap<String, Directory>>>,
    service_down: Arc<AtomicBool>,
    _dir: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::initialize(&dir.path().join("membership")).unwrap();
        let public = store.key().verifying_key().to_bytes();
        let membership = Membership::new(store, unlimited());
        let domain = "relay.node.example".to_owned();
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
            carriers: Arc::new(Mutex::new(carriers_map)),
            directories: Arc::new(Mutex::new(dirs)),
            service_down: Arc::new(AtomicBool::new(false)),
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
                None => anyhow::bail!("no test carrier for {url}"),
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

    fn settings(&self) -> Settings {
        Settings {
            protocol: PROTOCOL,
            carry: 7,
            update: UPDATE,
            membership: self.service.clone(),
            carrier: Some(Carrier::Directory),
            admins: vec![],
            admitted: vec![],
            subgroup: None,
        }
    }

    async fn session(&self) -> Session {
        self.session_on(9).await
    }

    async fn session_on(&self, seed: u8) -> Session {
        let (node, events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), self.config(seed)).await.unwrap();
        Session { node, events }
    }

    async fn stored(&self, db: &Path, seed: u8) -> Session {
        let (node, events) = Node::start(SqliteProvider::open(db).unwrap(), self.config(seed)).await.unwrap();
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

fn message(text: &str) -> Value {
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

#[tokio::test(flavor = "multi_thread")]
async fn chat_and_removal() {
    let world = World::new();
    let mut alice = world.session().await;
    let mut bob = world.session().await;

    let gid = alice.node.create(world.settings()).unwrap();
    let link = alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert_eq!(bob.node.join(&link, None).await.unwrap(), gid);
    alice.until(|e| matches!(e, Event::Joined { member, .. } if member.key == bob.node.key()).then_some(())).await;

    let m1 = alice.node.send(&gid.0, &message("hello bob"), None).await.unwrap();
    let delivered = bob.until(|e| match e { Event::Message(m) if m.id == m1 => Some(m), _ => None }).await;
    assert_eq!(delivered.payload["content"], "hello bob");
    assert_eq!(delivered.sender.key, alice.node.key());

    bob.node.mark_shown(&gid.0, from_ref(&m1)).unwrap();
    assert!(bob.node.shown(&gid.0, &m1.0).unwrap());
    let m2 = bob.node.send(&gid.0, &message("hi alice"), Some(&m1.0)).await.unwrap();
    let reply = alice.until(|e| match e { Event::Message(m) if m.id == m2 => Some(m), _ => None }).await;
    assert_eq!(reply.reply_to.as_ref(), Some(&m1));
    assert_eq!(reply.payload["content"], "hi alice");

    // Wait for both sides to confirm summaries so `only_here` clears.
    eventually("Alice's only_here clears", || alice.node.only_here(&gid.0).unwrap().is_empty()).await;
    eventually("Bob's only_here clears", || bob.node.only_here(&gid.0).unwrap().is_empty()).await;

    assert!(alice.node.remove(&gid.0, from_ref(&bob.node.key())).await.unwrap());
    alice.until(|e| matches!(e, Event::Left { member, .. } if member.key == bob.node.key()).then_some(())).await;
    bob.node.read_group(&gid.0).await.ok();
    bob.until(|e| matches!(e, Event::Removed { group, by: Some(by), .. } if group == gid && by.key == alice.node.key()).then_some(())).await;
    assert!(!bob.node.groups().contains(&gid));

    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn three_members_chat_in_causal_order() {
    let world = World::new();
    let alice = world.session().await;
    let mut bob = world.session().await;
    let mut carol = world.session().await;

    let gid = alice.node.create(world.settings()).unwrap();
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();
    carol.node.caught_up(&gid.0).await.unwrap();

    let a1 = alice.node.send(&gid.0, &message("one"), None).await.unwrap();
    bob.until(|e| matches!(e, Event::Message(m) if m.id == a1).then_some(())).await;
    bob.node.mark_shown(&gid.0, from_ref(&a1)).unwrap();
    let b1 = bob.node.send(&gid.0, &message("two"), Some(&a1.0)).await.unwrap();

    let first = carol.until(|e| match e { Event::Message(m) => Some(m), _ => None }).await;
    let second = carol.until(|e| match e { Event::Message(m) => Some(m), _ => None }).await;
    assert_eq!((first.id, second.id), (a1, b1), "Carol must deliver causally: a1 before b1");

    for s in [alice, bob, carol] {
        s.node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn inviter_only_invite_admits_once_and_enforces_rules() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice = world.session_on(1).await;
    let bob = world.session_on(1).await;
    let carol_db = dir.path().join("carol.db");
    let carol = world.stored(&carol_db, 1).await;
    let dave = world.session_on(2).await; // unadmitted different device!

    let gid = alice.node.create(world.settings()).unwrap();

    // 1. Targeted invite for Bob rejects Carol and admits Bob once.
    let for_bob = alice.node.invite(&gid.0, INVITE_VALID, Some(&bob.node.key().0)).await.unwrap();
    let err = carol.node.join(&for_bob, None).await.unwrap_err();
    assert!(format!("{err:#}").contains("another member"), "{err:#}");
    assert_eq!(bob.node.join(&for_bob, None).await.unwrap(), gid);

    // 2. Reusing a used invite fails with "unknown, used or expired".
    let err = carol.node.join(&for_bob, None).await.unwrap_err();
    assert!(format!("{err:#}").contains("unknown, used or expired"), "{err:#}");

    // 3. Already-member rejected.
    let fresh = alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    let err = bob.node.join(&fresh, None).await.unwrap_err();
    assert!(format!("{err:#}").contains("in that group already"), "{err:#}");

    // 4. Invite that expires after creation is refused by the inviter and scrubs joiner's KeyPackage.
    let started = std::time::Instant::now();
    let expired = alice.node.invite(&gid.0, 2_000, None).await.unwrap();
    let wait = Duration::from_millis(2_200).saturating_sub(started.elapsed());
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
    let err = carol.node.join(&expired, None).await.unwrap_err();
    assert!(format!("{err:#}").contains("unknown, used or expired"), "{err:#}");

    // 5. Non-admin (Bob on same device is admin because device 1 is admin; let's add Dave via admin Alice first,
    //    so Dave is a non-admin, and verify Dave cannot admit an unadmitted device Erin!).
    let for_dave = alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert_eq!(dave.node.join(&for_dave, None).await.unwrap(), gid);
    assert!(!alice.node.admin(&gid.0, &dave.node.key().0).unwrap());

    let erin = world.session_on(3).await; // unadmitted device 3
    let daves_invite = dave.node.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    let err = erin.node.join(&daves_invite, None).await.unwrap_err();
    assert!(format!("{err:#}").contains("neither admitted nor an admin"), "{err:#}");

    // Once admin Alice admits device 3, Erin CAN join through non-admin Dave!
    let erin_dev = Bytes(SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes().to_vec());
    alice.node.change_settings(&gid.0, |s| s.admitted.push(erin_dev.clone())).await.unwrap();
    dave.node.caught_up(&gid.0).await.unwrap();
    let daves_invite2 = dave.node.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert_eq!(erin.node.join(&daves_invite2, None).await.unwrap(), gid);

    // 6. Invite dies when inviter leaves!
    // Shut down other peers first so none of them remove Dave (causing Dave to forget the group & unsubscribe from
    // `dying_invite`'s join tag) before Carol sends her join request and receives Dave's `"inviter left"` refusal.
    for s in [alice, bob, erin] {
        s.node.shutdown().await.unwrap();
    }
    let dying_invite = dave.node.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    dave.node.leave(&gid.0).unwrap();
    let err = carol.node.join(&dying_invite, None).await.unwrap_err();
    assert!(format!("{err:#}").contains("inviter left"), "{err:#}");

    for s in [carol, dave] {
        s.node.shutdown().await.unwrap();
    }
    // Verify Carol's refused joins left zero `node/joining/` keys in SQLite!
    let db = SqliteProvider::open(&carol_db).unwrap();
    assert!(db.list_prefix(b"node/joining/").unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn held_leave_take_leaves_and_remove_others() {
    let world = World::new();
    let mut alice = world.session_on(1).await;
    let mut bob = world.session_on(2).await;
    let mut carol = world.session_on(2).await;

    let gid = alice.node.create(world.settings()).unwrap();
    // Sole member leaving forgets the group immediately.
    let solo = alice.node.create(world.settings()).unwrap();
    assert!(alice.node.leave(&solo.0).unwrap().is_none());
    assert!(!alice.node.groups().contains(&solo));

    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();
    carol.node.caught_up(&gid.0).await.unwrap();

    // Non-admin Carol can remove Bob using Bob's leave via `leave()` once cut keeps it (all active entitled hold).
    assert!(bob.node.leave(&gid.0).unwrap().is_some());
    assert!(bob.node.leaving(&gid.0));
    alice.until(|e| matches!(e, Event::Left { member, .. } if member.key == bob.node.key()).then_some(())).await;
    bob.node.read_group(&gid.0).await.ok();
    bob.until(|e| matches!(e, Event::Removed { group, .. } if group == gid).then_some(())).await;

    // `remove_others` removes remaining members in one commit.
    alice.node.remove_others(&gid.0).await.unwrap();
    assert_eq!(alice.node.members(&gid.0).unwrap().len(), 1);
    carol.node.read_group(&gid.0).await.ok();
    carol.until(|e| matches!(e, Event::Removed { group, .. } if group == gid).then_some(())).await;

    for s in [alice, bob, carol] {
        s.node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn intros_reupload_on_add_and_passive_presence_tracks_activity() {
    let world = World::new();
    let alice = world.session().await;
    let bob = world.session().await;
    let carol = world.session().await;

    let gid = alice.node.create(world.settings()).unwrap();
    assert!(alice.node.set_intro(&gid.0, Some("x".repeat(MAX_INTRO + 1))).is_err());
    alice.node.set_intro(&gid.0, Some("alice here".into())).unwrap();
    assert_eq!(alice.node.intros(&gid.0).unwrap().get(&alice.node.key()).map(String::as_str), Some("alice here"));

    // Bob joins AFTER Alice set her intro: Alice re-uploads her active intro on the new epoch (`!added.is_empty()`).
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    eventually("Bob receives Alice's re-uploaded intro", || {
        bob.node.intros(&gid.0).unwrap().get(&alice.node.key()).map(String::as_str) == Some("alice here")
    })
    .await;

    // Passive presence tracks last_seen with `connected == false` (4A).
    let presence = bob.node.presence(&gid.0).unwrap();
    let alice_seen = presence.iter().find(|(m, _)| m.key == alice.node.key()).and_then(|(_, s)| *s);
    assert!(alice_seen.is_some_and(|s| s.at > 0 && !s.connected), "passive last_seen must be populated with connected=false");
    let self_seen = presence.iter().find(|(m, _)| m.key == bob.node.key()).and_then(|(_, s)| *s);
    assert!(self_seen.is_none(), "self has None presence");

    // Carol joins later and also sees Alice's intro.
    carol.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    eventually("Carol receives Alice's intro", || {
        carol.node.intros(&gid.0).unwrap().get(&alice.node.key()).map(String::as_str) == Some("alice here")
    })
    .await;

    for s in [alice, bob, carol] {
        s.node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn send_pinned_guards_recipients_and_chat_works_when_service_down() {
    let world = World::new();
    let alice = world.session().await;
    let mut bob = world.session().await;

    let gid = alice.node.create(world.settings()).unwrap();
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();

    // Pinned send succeeds when pinned matches Bob.
    let m1 = alice.node.send_pinned(&gid.0, &message("pinned-ok"), None, Some(from_ref(&bob.node.key()))).await.unwrap();
    bob.until(|e| matches!(e, Event::Message(m) if m.id == m1).then_some(())).await;

    // Pinned send with wrong recipient fails with SendError::Pinned.
    let err = alice.node.send_pinned(&gid.0, &message("bad-pin"), None, Some(&[Bytes(vec![9; 32])])).await.unwrap_err();
    assert!(matches!(err.downcast_ref::<SendError>(), Some(SendError::Pinned(_))), "{err:#}");

    // Take membership service offline:
    world.service_down.store(true, Ordering::SeqCst);

    // Pinned send MUST fail closed with SendError::Unverified!
    let err = alice.node.send_pinned(&gid.0, &message("unverified"), None, Some(from_ref(&bob.node.key()))).await.unwrap_err();
    assert!(matches!(err.downcast_ref::<SendError>(), Some(SendError::Unverified(_))), "{err:#}");

    // Ordinary send STILL works while membership service is down (within STALE) and delivers over S&F!
    let m2 = alice.node.send(&gid.0, &message("works-offline-p1"), None).await.unwrap();
    bob.until(|e| matches!(e, Event::Message(m) if m.id == m2).then_some(())).await;

    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn redact_and_atomic_forget_scrub_leave_no_residual_keys() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let alice = world.stored(&alice_db, 1).await;
    let bob = world.session().await;

    let gid = alice.node.create(world.settings()).unwrap();
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();

    let id = alice.node.send(&gid.0, &message("secret text"), None).await.unwrap();
    alice.node.redact(&gid.0, &id.0, json!({ "type": "message", "content": "[redacted]" })).unwrap();
    assert_eq!(alice.node.message(&gid.0, &id.0).unwrap().unwrap().payload["content"], "[redacted]");

    // Remove Bob, then Alice leaves alone -> atomic `forget()` scrubs every prefix for `gid`!
    alice.node.remove_others(&gid.0).await.unwrap();
    assert!(alice.node.leave(&gid.0).unwrap().is_none());
    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();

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
        let rows = db.list_prefix(prefix).unwrap();
        assert!(rows.is_empty(), "expected prefix {:?} empty after forget, found {} rows", String::from_utf8_lossy(prefix), rows.len());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn single_url_mailbox_delivers_and_fails_over_via_settings() {
    let world = World::new();
    let url1 = "https://sf1.single.example";
    let url2 = "https://sf2.single.example";
    let c1 = world.add_carrier(url1);
    let c2 = world.add_carrier(url2);

    let alice = world.session().await;
    let mut bob = world.session().await;

    let settings = Settings {
        carrier: Some(Carrier::Mailbox { url: url1.into(), rest: Default::default() }),
        ..world.settings()
    };
    let gid = alice.node.create(settings).unwrap();
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();

    let m1 = alice.node.send(&gid.0, &message("on-sf1"), None).await.unwrap();
    bob.until(|e| matches!(e, Event::Message(m) if m.id == m1).then_some(())).await;
    assert!(c1.item_count() >= 1 && c2.item_count() == 0, "group writes strictly to its consensus-bound single carrier");

    // Admin commits failover to carrier 2 -> subsequent messages flow over carrier 2!
    alice
        .node
        .change_settings(&gid.0, |s| {
            s.carrier = Some(Carrier::Mailbox { url: url2.into(), rest: Default::default() });
        })
        .await
        .unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();
    assert_eq!(alice.node.carrier(&gid.0).unwrap(), url2);
    assert_eq!(bob.node.carrier(&gid.0).unwrap(), url2);

    let m2 = alice.node.send(&gid.0, &message("via-sf2"), None).await.unwrap();
    bob.until(|e| matches!(e, Event::Message(m) if m.id == m2).then_some(())).await;
    assert!(c2.item_count() >= 1);

    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn what_a_member_sends_alone_retires_after_ack_and_reaches_no_joiner() {
    let world = World::new();
    let alice = world.session().await;
    let bob = world.session().await;

    let gid = alice.node.create(world.settings()).unwrap();
    let solo_msg = alice.node.send(&gid.0, &message("alone"), None).await.unwrap();
    eventually("Alice's outbox retires after carrier ACK", || alice.node.only_here(&gid.0).unwrap().is_empty()).await;

    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();
    assert!(bob.node.message(&gid.0, &solo_msg.0).unwrap().is_none(), "pre-join message must not reach joiner");

    alice.node.shutdown().await.unwrap();
    bob.node.shutdown().await.unwrap();
}

/// Round 8 Astra H4: Valid non-chat application payloads (`{"type":"receipt","value":1}`) delivered before
/// self-removal `forget()` MUST be preserved in `PersistedNotification::Removed.final_messages` across a crash
/// before the consumer marks them shown!
#[tokio::test(flavor = "multi_thread")]
async fn r8_astra_h4_non_chat_application_payload_preserved_in_final_messages() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");

    let alice = world.session().await;
    let bob = world.stored(&bob_db, 2).await;
    let bob_key = bob.node.key();

    let gid = alice.node.create(world.settings()).unwrap();
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();
    bob.node.shutdown().await.unwrap();
    drop(bob);

    // While Bob is stopped, Alice sends a custom non-control application payload and removes Bob.
    let receipt = json!({ "type": "receipt", "value": 1 });
    let receipt_id = alice.node.send(&gid.0, &receipt, None).await.unwrap();
    eventually("Alice's receipt upload confirms", || alice.node.only_here(&gid.0).unwrap().is_empty()).await;
    assert!(alice.node.remove(&gid.0, from_ref(&bob_key)).await.unwrap());

    // Bob restarts, catches up and commits forget(), then stops BEFORE ACKing `Event::Removed`.
    let mut bob2 = world.stored(&bob_db, 2).await;
    let first_ev_id = bob2
        .until(|e| match e {
            Event::Removed { event_id, group, final_messages, .. } if group == gid => {
                assert!(
                    final_messages.iter().any(|m| m.id == receipt_id && m.payload == receipt),
                    "Astra R8 H4: non-chat application payload must be in final_messages: {final_messages:?}"
                );
                Some(event_id)
            }
            _ => None,
        })
        .await;
    assert!(first_ev_id >= 1);
    bob2.node.shutdown().await.unwrap();
    drop(bob2);

    // Reopen Bob after simulated crash before consumer read/ACK: durable notification MUST replay `receipt`!
    let mut bob3 = world.stored(&bob_db, 2).await;
    bob3.until(|e| match e {
        Event::Removed { event_id, group, final_messages, .. } if group == gid && event_id == first_ev_id => {
            assert!(
                final_messages.iter().any(|m| m.id == receipt_id && m.payload == receipt),
                "Astra R8 H4: replayed Event::Removed after crash must still carry receipt payload: {final_messages:?}"
            );
            Some(())
        }
        _ => None,
    })
    .await;
    bob3.node.ack_notification(first_ev_id).unwrap();

    alice.node.shutdown().await.unwrap();
    bob3.node.shutdown().await.unwrap();
}

/// Round 9 Neon M1 / Astra R8 M7: Unshown `final_messages` on `Event::Removed` MUST be stored individually under
/// `node/notify_msg/<event_id_be>/<idx_be>` inside the forget savepoint (leaving `node/notify/<event_id_be>` compact),
/// replay in exact delivery order across restart, remain backward-compatible with legacy inline `final_messages`, and
/// be completely removed by `ack_notification(event_id)`.
#[tokio::test(flavor = "multi_thread")]
async fn r9_neon_m1_final_messages_stored_per_row_and_cleaned_on_ack() {
    let world = World::new();
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");

    let alice = world.session().await;
    let bob = world.stored(&bob_db, 2).await;
    let bob_key = bob.node.key();

    let gid = alice.node.create(world.settings()).unwrap();
    bob.node.join(&alice.node.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.node.caught_up(&gid.0).await.unwrap();
    bob.node.caught_up(&gid.0).await.unwrap();
    bob.node.shutdown().await.unwrap();
    drop(bob);

    // Send 3 messages of ~6 KiB each while Bob is offline: each individually < 10 KiB, combined > 18 KiB.
    let p1 = json!({ "type": "chat", "text": format!("m1:{}", "A".repeat(6000)) });
    let p2 = json!({ "type": "chat", "text": format!("m2:{}", "B".repeat(6000)) });
    let p3 = json!({ "type": "chat", "text": format!("m3:{}", "C".repeat(6000)) });
    let id1 = alice.node.send(&gid.0, &p1, None).await.unwrap();
    let id2 = alice.node.send(&gid.0, &p2, None).await.unwrap();
    let id3 = alice.node.send(&gid.0, &p3, None).await.unwrap();
    eventually("Alice's 3 messages confirm", || alice.node.only_here(&gid.0).unwrap().is_empty()).await;
    assert!(alice.node.remove(&gid.0, from_ref(&bob_key)).await.unwrap());

    // Simulate a strict single-row BLOB ceiling (10 KiB) on `node/notify/*` and `node/notify_msg/*`:
    // the old single-blob `PersistedNotification::Removed` (~19 KiB) would fail with SQLITE_TOOBIG and wedge forget.
    {
        let conn = rusqlite::Connection::open(&bob_db).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER cap_notify_blob
             BEFORE INSERT ON lmk
             WHEN length(NEW.value) > 10000
               AND (substr(NEW.key, 1, 12) = CAST('node/notify/' AS BLOB)
                 OR substr(NEW.key, 1, 16) = CAST('node/notify_msg/' AS BLOB))
             BEGIN
                 SELECT RAISE(ABORT, 'SQLITE_TOOBIG simulated');
             END;",
        )
        .unwrap();
    }

    // Bob restarts, delivers the 3 unshown messages, and commits forget() cleanly under the 10 KiB row cap.
    let mut bob2 = world.stored(&bob_db, 2).await;
    let (ev_id, first_msgs) = bob2
        .until(|e| match e {
            Event::Removed { event_id, group, final_messages, .. } if group == gid => {
                Some((event_id, final_messages))
            }
            _ => None,
        })
        .await;
    assert!(ev_id >= 1);
    let expected_ids = vec![id1.clone(), id2.clone(), id3.clone()];
    assert_eq!(
        first_msgs.iter().map(|m| m.id.clone()).collect::<Vec<_>>(),
        expected_ids,
        "initial Event::Removed must deliver all 3 final messages in exact order"
    );
    bob2.node.shutdown().await.unwrap();
    drop(bob2);

    // Inspect SQLite directly: `node/notify/<id>` is compact (no inline payloads) and 3 per-message rows exist.
    {
        let provider = SqliteProvider::open(&bob_db).unwrap();
        assert!(lmk_node::has_pending_notifications(&provider).unwrap());
        let notify_key = [b"node/notify/".as_slice(), &ev_id.to_be_bytes()].concat();
        let notify_raw = provider.get(&notify_key).unwrap().expect("node/notify row must exist");
        assert!(
            notify_raw.len() < 1024,
            "node/notify/<id> must stay compact metadata, got {} bytes",
            notify_raw.len()
        );
        let notify_json: serde_json::Value = serde_json::from_slice(&notify_raw).unwrap();
        assert!(
            notify_json.get("final_messages").is_none(),
            "new node/notify/<id> writes must omit inline final_messages: {notify_json}"
        );
        let msg_prefix = [b"node/notify_msg/".as_slice(), &ev_id.to_be_bytes(), b"/"].concat();
        let msg_rows = provider.list_prefix(&msg_prefix).unwrap();
        assert_eq!(msg_rows.len(), 3, "expected 3 individual node/notify_msg rows");
    }

    // Reopen Bob without ACKing: replay MUST reconstruct all 3 messages in exact order.
    let mut bob3 = world.stored(&bob_db, 2).await;
    let replayed_msgs = bob3
        .until(|e| match e {
            Event::Removed { event_id, group, final_messages, .. } if group == gid && event_id == ev_id => {
                Some(final_messages)
            }
            _ => None,
        })
        .await;
    assert_eq!(
        replayed_msgs.iter().map(|m| m.id.clone()).collect::<Vec<_>>(),
        expected_ids,
        "replayed Event::Removed must restore all 3 per-row final messages in exact order"
    );
    assert_eq!(replayed_msgs[0].payload, p1);
    assert_eq!(replayed_msgs[1].payload, p2);
    assert_eq!(replayed_msgs[2].payload, p3);

    // ACK deletes BOTH `node/notify/<id>` and all `node/notify_msg/<id>/*` rows atomically.
    bob3.node.ack_notification(ev_id).unwrap();
    bob3.node.shutdown().await.unwrap();
    drop(bob3);

    {
        let provider = SqliteProvider::open(&bob_db).unwrap();
        assert!(!lmk_node::has_pending_notifications(&provider).unwrap());
        assert!(provider.list_prefix(b"node/notify/").unwrap().is_empty());
        assert!(provider.list_prefix(b"node/notify_msg/").unwrap().is_empty());

        // Backward-compat check: a legacy inline `PersistedNotification::Removed` row replays cleanly too.
        let legacy_eid = ev_id + 1;
        let legacy_msg = &replayed_msgs[0];
        let legacy_row = json!({
            "kind": "removed",
            "event_id": legacy_eid,
            "group": gid,
            "by": null,
            "not_kept": [],
            "leave": null,
            "parent": null,
            "final_messages": [legacy_msg],
            "final_reply_to_me": []
        });
        let legacy_key = [b"node/notify/".as_slice(), &legacy_eid.to_be_bytes()].concat();
        provider.put(&legacy_key, &serde_json::to_vec(&legacy_row).unwrap()).unwrap();
    }

    let mut bob4 = world.stored(&bob_db, 2).await;
    let legacy_eid = ev_id + 1;
    let legacy_replayed = bob4
        .until(|e| match e {
            Event::Removed { event_id, group, final_messages, .. } if group == gid && event_id == legacy_eid => {
                Some(final_messages)
            }
            _ => None,
        })
        .await;
    assert_eq!(legacy_replayed.len(), 1);
    assert_eq!(legacy_replayed[0].id, id1);
    bob4.node.ack_notification(legacy_eid).unwrap();

    alice.node.shutdown().await.unwrap();
    bob4.node.shutdown().await.unwrap();
}
