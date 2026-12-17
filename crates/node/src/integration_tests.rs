//! End-to-end integration tests for `lmk-node` sharing the in-process `TestNet` + `MockCarrier` harness.

use std::collections::VecDeque;
use std::path::Path;
use std::slice::from_ref;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::Signer;
use lmk_carrier::{CarrierError, Cursor, EnvelopeCarrier, MemoryCarrier};
use lmk_core::group::Invited;
use lmk_core::provider::SqliteProvider;
use lmk_membership::Refused;
use lmk_proto::clock::corrected;
use lmk_proto::links::Invite;
use lmk_proto::membership::{Answer as MembershipAnswer, Refusal, refusal_message};
use lmk_proto::peer::MAX_INTRO;
use lmk_proto::{Answer, Bytes, hybrid};
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::test_support::{
    MockCarrier, TestNet, admit_dev, dev_key, eventually as wait_for, exec_sql, msg, shutdown_all, wait_event, wait_id,
    wait_msg,
};
use crate::{Event, INVITE_VALID, Node, SendError, has_pending_notifications};

const WAIT: Duration = Duration::from_secs(30);

type SignedWire = ([u8; 32], [u8; 32], [u8; 64], Vec<u8>);

async fn send_txt(node: &Node, gid: &Bytes, text: &str) -> Bytes {
    node.send(&gid.0, &msg(text), None).await.unwrap()
}

async fn eventually(what: &str, cond: impl FnMut() -> bool) {
    wait_for(what, WAIT, cond).await;
}

async fn wait_send_failed(rx: &mut UnboundedReceiver<Event>, gid: &Bytes, id: &Bytes, needle: &str) {
    wait_event(rx, WAIT, |e| match e {
        Event::SendFailed { group, id: mid, reason, .. } if group == *gid && mid == *id => {
            assert!(reason.contains(needle), "{reason}");
            Some(())
        }
        _ => None,
    })
    .await;
}

fn assert_no_warnings(rx: &mut UnboundedReceiver<Event>) {
    while let Ok(ev) = rx.try_recv() {
        assert!(!matches!(ev, Event::Warning { .. }), "unexpected warning: {ev:?}");
    }
}

fn read_outbox(db_path: &Path) -> Vec<(Value, Vec<u8>)> {
    let db = SqliteProvider::open(db_path).unwrap();
    let (metas, wires) = (db.list_prefix(b"node/outbox_meta/").unwrap(), db.list_prefix(b"node/outbox_wire/").unwrap());
    assert_eq!(metas.len(), wires.len());
    metas.into_iter().zip(wires).map(|((_, mv), (_, wv))| {
        assert!(!std::str::from_utf8(&mv).unwrap().contains("write_sk"));
        (serde_json::from_slice(&mv).unwrap(), wv)
    }).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn chat_causal_order_pinned_offline_service_and_removal() {
    let net = TestNet::new();
    let ((alice, mut a_ev), (bob, mut b_ev), (carol, mut c_ev)) =
        (net.start_mem(1).await, net.start_mem(2).await, net.start_mem(3).await);

    let gid = alice.create(net.settings()).unwrap();
    let solo = send_txt(&alice, &gid, "alone").await;
    eventually("Alice solo outbox retires", || alice.only_here(&gid.0).unwrap().is_empty()).await;

    let link = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert_eq!(bob.join(&link, None).await.unwrap(), gid);
    wait_event(&mut a_ev, WAIT, |e| matches!(e, Event::Joined { member, .. } if member.key == bob.key()).then_some(())).await;
    assert!(bob.message(&gid.0, &solo.0).unwrap().is_none(), "pre-join msg must not reach joiner");

    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for n in [&alice, &bob, &carol] { n.caught_up(&gid.0).await.unwrap(); }

    let a1 = send_txt(&alice, &gid, "one").await;
    let got_a1 = wait_id(&mut b_ev, WAIT, &a1).await;
    assert_eq!((got_a1.payload["content"].as_str(), got_a1.sender.key), (Some("one"), alice.key()));
    bob.mark_shown(&gid.0, from_ref(&a1)).unwrap();
    assert!(bob.shown(&gid.0, &a1.0).unwrap());
    let b1 = bob.send(&gid.0, &msg("two"), Some(&a1.0)).await.unwrap();
    assert_eq!(wait_id(&mut a_ev, WAIT, &b1).await.reply_to.as_ref(), Some(&a1));

    let c1 = wait_event(&mut c_ev, WAIT, |e| match e { Event::Message(m) => Some(m), _ => None }).await;
    let c2 = wait_event(&mut c_ev, WAIT, |e| match e { Event::Message(m) => Some(m), _ => None }).await;
    assert_eq!((c1.id, c2.id), (a1, b1), "Carol must deliver causally: a1 before b1");

    // Pinned send succeeds on exact recipient set, rejects wrong recipient, and fails closed when P1 is down
    // while ordinary chat still delivers over S&F.
    let pin_ok = alice.send_pinned(&gid.0, &msg("pinned"), None, Some(&[bob.key(), carol.key()])).await.unwrap();
    wait_id(&mut b_ev, WAIT, &pin_ok).await;
    let err = alice.send_pinned(&gid.0, &msg("bad"), None, Some(&[Bytes(vec![9; 32])])).await.unwrap_err();
    assert!(matches!(err.downcast_ref::<SendError>(), Some(SendError::Pinned(_))), "{err:#}");

    net.service_down.store(true, Ordering::SeqCst);
    let err = alice.send_pinned(&gid.0, &msg("unverified"), None, Some(&[bob.key()])).await.unwrap_err();
    assert!(matches!(err.downcast_ref::<SendError>(), Some(SendError::Unverified(_))), "{err:#}");
    let p1_down = send_txt(&alice, &gid, "works-offline-p1").await;
    wait_id(&mut b_ev, WAIT, &p1_down).await;
    net.service_down.store(false, Ordering::SeqCst);

    eventually("Alice only_here clears", || alice.only_here(&gid.0).unwrap().is_empty()).await;
    eventually("Bob only_here clears", || bob.only_here(&gid.0).unwrap().is_empty()).await;

    assert!(alice.remove(&gid.0, from_ref(&bob.key())).await.unwrap());
    wait_event(&mut a_ev, WAIT, |e| matches!(e, Event::Left { member, .. } if member.key == bob.key()).then_some(())).await;
    let _ = bob.read_group(&gid.0).await;
    wait_event(&mut b_ev, WAIT, |e| matches!(e, Event::Removed { group, by: Some(by), .. } if group == gid && by.key == alice.key()).then_some(())).await;
    assert!(!bob.groups().contains(&gid));
    shutdown_all([alice, bob, carol]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn inviter_only_invite_rules_leaves_intros_and_forget_scrub() {
    let net = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice_db, carol_db) = (dir.path().join("alice.db"), dir.path().join("carol.db"));
    let ((alice, mut a_ev), (bob, mut b_ev)) = (net.start_db(&alice_db, 1).await, net.start_mem(1).await);
    let (carol, dave, erin) = (net.start_db(&carol_db, 1).await.0, net.start_mem(2).await.0, net.start_mem(3).await.0);

    let solo = alice.create(net.settings()).unwrap();
    assert!(alice.leave(&solo.0).unwrap().is_none() && !alice.groups().contains(&solo));

    let gid = alice.create(net.settings()).unwrap();
    assert!(alice.set_intro(&gid.0, Some("x".repeat(MAX_INTRO + 1))).is_err());
    alice.set_intro(&gid.0, Some("alice here".into())).unwrap();

    // 1. Targeted invite, reuse refusal, already-member refusal, expired refusal.
    let for_bob = alice.invite(&gid.0, INVITE_VALID, Some(&bob.key().0)).await.unwrap();
    assert!(format!("{:#}", carol.join(&for_bob, None).await.unwrap_err()).contains("another member"));
    assert_eq!(bob.join(&for_bob, None).await.unwrap(), gid);
    assert!(format!("{:#}", carol.join(&for_bob, None).await.unwrap_err()).contains("unknown, used or expired"));
    let fresh = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert!(format!("{:#}", bob.join(&fresh, None).await.unwrap_err()).contains("in that group already"));

    let t0 = std::time::Instant::now();
    let expired = alice.invite(&gid.0, 1_500, None).await.unwrap();
    let wait = Duration::from_millis(1_700).saturating_sub(t0.elapsed());
    if !wait.is_zero() { tokio::time::sleep(wait).await; }
    assert!(format!("{:#}", carol.join(&expired, None).await.unwrap_err()).contains("unknown, used or expired"));

    // Intro re-upload on Add + passive presence tracking (`connected = false`).
    eventually("Bob gets Alice intro", || {
        bob.intros(&gid.0).unwrap().get(&alice.key()).map(String::as_str) == Some("alice here")
    }).await;
    let presence = bob.presence(&gid.0).unwrap();
    assert!(presence.iter().find(|(m, _)| m.key == alice.key()).and_then(|(_, s)| *s).is_some_and(|s| s.at > 0 && !s.connected));
    assert!(presence.iter().find(|(m, _)| m.key == bob.key()).and_then(|(_, s)| *s).is_none());

    // 2. Non-admin device admission rule + admitting device 3 + dying invite on inviter leave.
    assert_eq!(dave.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap(), gid);
    assert!(!alice.admin(&gid.0, &dave.key().0).unwrap());
    let daves_inv = dave.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert!(format!("{:#}", erin.join(&daves_inv, None).await.unwrap_err()).contains("neither admitted nor an admin"));

    alice.change_settings(&gid.0, |s| s.admitted.push(erin.key())).await.unwrap();
    dave.caught_up(&gid.0).await.unwrap();
    assert_eq!(erin.join(&dave.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap(), gid);

    assert!(bob.leave(&gid.0).unwrap().is_some() && bob.leaving(&gid.0));
    wait_event(&mut a_ev, WAIT, |e| matches!(e, Event::Left { member, .. } if member.key == bob.key()).then_some(())).await;
    let _ = bob.read_group(&gid.0).await;
    wait_event(&mut b_ev, WAIT, |e| matches!(e, Event::Removed { group, .. } if group == gid).then_some(())).await;

    let id = send_txt(&alice, &gid, "secret").await;
    alice.redact(&gid.0, &id.0, json!({ "type": "message", "content": "[redacted]" })).unwrap();
    assert_eq!(alice.message(&gid.0, &id.0).unwrap().unwrap().payload["content"], "[redacted]");

    shutdown_all([bob, erin, alice]).await;
    let dying = dave.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    dave.leave(&gid.0).unwrap();
    assert!(format!("{:#}", carol.join(&dying, None).await.unwrap_err()).contains("inviter left"));
    shutdown_all([carol, dave]).await;

    let alice = net.start_db(&alice_db, 1).await.0;
    alice.remove_others(&gid.0).await.unwrap();
    assert!(alice.members(&gid.0).unwrap().len() == 1 && alice.leave(&gid.0).unwrap().is_none());
    alice.shutdown().await.unwrap();

    assert!(SqliteProvider::open(&carol_db).unwrap().list_prefix(b"node/joining/").unwrap().is_empty());
    let db = SqliteProvider::open(&alice_db).unwrap();
    for prefix in [
        b"node/carrier/epoch/".as_slice(), b"node/carrier/cursor/", b"node/carrier/unopened/",
        b"node/outbox_meta/", b"node/outbox_wire/", b"node/admitting/", b"node/invite_sk/",
        b"node/message/", b"node/seq/", b"node/delivered/", b"node/commit/",
    ] {
        assert!(db.list_prefix(prefix).unwrap().is_empty(), "prefix {:?} not scrubbed", String::from_utf8_lossy(prefix));
    }
}

/// Non-chat application payloads and large unshown `final_messages` are stored per-row under
/// `node/notify_msg/<event_id_be>/<idx_be>` (respecting 10 KiB row cap), replay in exact order across crash,
/// remain backward-compatible with legacy inline `final_messages`, and clean up atomically on `ack_notification`.
#[tokio::test(flavor = "multi_thread")]
async fn final_messages_non_chat_per_row_storage_replay_and_legacy_compat() {
    let net = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let (alice, bob) = (net.start_mem(1).await.0, net.start_db(&bob_db, 2).await.0);
    let bob_key = bob.key();
    let gid = net.join_pair(&alice, &bob).await;
    bob.shutdown().await.unwrap();

    let receipt = json!({ "type": "receipt", "value": 1 });
    let p2 = json!({ "type": "chat", "text": format!("m2:{}", "B".repeat(6000)) });
    let p3 = json!({ "type": "chat", "text": format!("m3:{}", "C".repeat(6000)) });
    let (id1, id2, id3) = (
        alice.send(&gid.0, &receipt, None).await.unwrap(),
        alice.send(&gid.0, &p2, None).await.unwrap(),
        alice.send(&gid.0, &p3, None).await.unwrap(),
    );
    eventually("Alice's 3 msgs confirm", || alice.only_here(&gid.0).unwrap().is_empty()).await;
    assert!(alice.remove(&gid.0, from_ref(&bob_key)).await.unwrap());

    exec_sql(
        &bob_db,
        "CREATE TRIGGER cap_notify_blob BEFORE INSERT ON lmk
         WHEN length(NEW.value) > 10000
           AND (substr(NEW.key, 1, 12) = CAST('node/notify/' AS BLOB)
             OR substr(NEW.key, 1, 16) = CAST('node/notify_msg/' AS BLOB))
         BEGIN SELECT RAISE(ABORT, 'SQLITE_TOOBIG simulated'); END;",
    );

    let (bob2, mut ev2) = net.start_db(&bob_db, 2).await;
    let (ev_id, msgs) = wait_event(&mut ev2, WAIT, |e| match e {
        Event::Removed { event_id, group, final_messages, .. } if group == gid => Some((event_id, final_messages)),
        _ => None,
    }).await;
    let expected = vec![id1.clone(), id2, id3];
    assert_eq!(msgs.iter().map(|m| m.id.clone()).collect::<Vec<_>>(), expected);
    assert_eq!(msgs[0].payload, receipt);
    bob2.shutdown().await.unwrap();

    {
        let p = SqliteProvider::open(&bob_db).unwrap();
        assert!(has_pending_notifications(&p).unwrap());
        let raw = p.get(&[b"node/notify/".as_slice(), &ev_id.to_be_bytes()].concat()).unwrap().unwrap();
        assert!(raw.len() < 1024 && serde_json::from_slice::<Value>(&raw).unwrap().get("final_messages").is_none());
        assert_eq!(p.list_prefix(&[b"node/notify_msg/".as_slice(), &ev_id.to_be_bytes(), b"/"].concat()).unwrap().len(), 3);
    }

    let (bob3, mut ev3) = net.start_db(&bob_db, 2).await;
    let replayed = wait_event(&mut ev3, WAIT, |e| match e {
        Event::Removed { event_id, group, final_messages, .. } if group == gid && event_id == ev_id => Some(final_messages),
        _ => None,
    }).await;
    assert_eq!(replayed.iter().map(|m| m.id.clone()).collect::<Vec<_>>(), expected);
    assert_eq!((&replayed[0].payload, &replayed[1].payload, &replayed[2].payload), (&receipt, &p2, &p3));
    bob3.ack_notification(ev_id).unwrap();
    bob3.shutdown().await.unwrap();

    let legacy_eid = ev_id + 1;
    {
        let p = SqliteProvider::open(&bob_db).unwrap();
        assert!(!has_pending_notifications(&p).unwrap());
        assert!(p.list_prefix(b"node/notify/").unwrap().is_empty() && p.list_prefix(b"node/notify_msg/").unwrap().is_empty());
        let legacy_row = json!({
            "kind": "removed", "event_id": legacy_eid, "group": gid,
            "by": null, "not_kept": [], "leave": null, "parent": null,
            "final_messages": [&replayed[0]], "final_reply_to_me": []
        });
        p.put(&[b"node/notify/".as_slice(), &legacy_eid.to_be_bytes()].concat(), &serde_json::to_vec(&legacy_row).unwrap()).unwrap();
    }

    let (bob4, mut ev4) = net.start_db(&bob_db, 2).await;
    let legacy = wait_event(&mut ev4, WAIT, |e| match e {
        Event::Removed { event_id, group, final_messages, .. } if group == gid && event_id == legacy_eid => Some(final_messages),
        _ => None,
    }).await;
    assert_eq!((legacy.len(), &legacy[0].id), (1, &id1));
    bob4.ack_notification(legacy_eid).unwrap();
    shutdown_all([alice, bob4]).await;
}

/// Crash-safe inviter-only async admission + forged Refused rejection + inviter crash across rule `expires`.
#[tokio::test(flavor = "multi_thread")]
async fn crash_safe_async_admission_forged_refusal_and_rule_expiry_recovery() {
    let net = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice_db, bob_db) = (dir.path().join("alice.db"), dir.path().join("bob.db"));

    // 1. Offline inviter + forged Refused on join_resp_tag + joiner crash recovery.
    let alice = net.start_db(&alice_db, 1).await.0;
    let gid = alice.create(net.settings()).unwrap();
    let invite = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    let invite_hash: [u8; 32] = Invited::new(Bytes(invite.by.to_vec()), invite.joined, &invite.secret)
        .hash(&invite.group).0.try_into().unwrap();
    let key_ch = hybrid::key_keys(&invite.group, &invite_hash, &invite.invite_pk);
    eventually("Alice published invite key", || net.carrier.tag_item_count(&key_ch.tag) == 1).await;
    alice.shutdown().await.unwrap();

    let bob = net.start_db(&bob_db, 2).await.0;
    let (bob_cl, inv_cl) = (bob.clone(), invite.clone());
    let join_task = tokio::spawn(async move { bob_cl.join(&inv_cl, None).await });
    let req_ch = hybrid::request_keys(&invite.group, &invite_hash, &invite.invite_pk);
    eventually("Bob uploaded SfJoinRequest", || net.carrier.tag_item_count(&req_ch.tag) >= 1).await;

    let page = net.carrier.pull(&req_ch.tag, &Cursor::empty(), 10).await.unwrap();
    let attempt = hybrid::id(&page.items[0].wire[1..1121]);
    let resp_ch = hybrid::response_keys(&invite.group, &invite_hash, &invite.invite_pk, &attempt);
    let forged = serde_json::to_vec(&Answer::<lmk_proto::peer::Admitted>::Refused { refused: "forged".into() }).unwrap();
    let wire = hybrid::seal_response(&resp_ch.tag, &invite.invite_pk, &attempt, &[9; 32], &forged).unwrap();
    net.carrier.put(&resp_ch.tag, &resp_ch.write_sk, wire).await.unwrap();

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!join_task.is_finished(), "forged Refused must never abort join");
    join_task.abort();
    bob.shutdown().await.unwrap();

    let alice = net.start_db(&alice_db, 1).await.0;
    eventually("Alice published Admitted", || net.carrier.tag_item_count(&resp_ch.tag) >= 2).await;
    let (bob, mut b_ev) = net.start_db(&bob_db, 2).await;
    eventually("Bob auto-completed durable join", || bob.groups().contains(&gid)).await;
    alice.caught_up(&gid.0).await.unwrap();
    send_txt(&alice, &gid, "welcome-after-crash").await;
    wait_msg(&mut b_ev, WAIT, "welcome-after-crash").await;
    shutdown_all([alice, bob]).await;

    // 2. Inviter crashes between `/append` and `/read` apply, then restarts past rule `expires` -> still delivers Welcome!
    let alice2_db = dir.path().join("alice2.db");
    let (block_read, appended) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let alice_cfg = |block: Arc<AtomicBool>, app: Arc<AtomicBool>| {
        let base = net.post();
        let mut cfg = net.config(1);
        cfg.post = Arc::new(move |dom, route, body| {
            let (base, block, app) = (base.clone(), block.clone(), app.clone());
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

    let alice = net.start_db_cfg(&alice2_db, alice_cfg(block_read, appended.clone())).await.0;
    let (carol, mut c_ev) = net.start_mem(3).await;
    let gid2 = alice.create(net.settings()).unwrap();
    let inv2 = alice.invite(&gid2.0, 1_500, None).await.unwrap();
    let carol_cl = carol.clone();
    let carol_join = tokio::spawn(async move { carol_cl.join(&inv2, None).await });
    eventually("Alice appended Add commit", || appended.load(Ordering::SeqCst)).await;
    alice.shutdown().await.unwrap();
    assert!(SqliteProvider::open(&alice2_db).unwrap().list_prefix(b"node/admitting/").unwrap().is_empty());
    tokio::time::sleep(Duration::from_millis(1_800)).await;

    let alice = net.start_db_cfg(&alice2_db, alice_cfg(Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)))).await.0;
    assert_eq!(tokio::time::timeout(WAIT, carol_join).await.unwrap().unwrap().unwrap(), gid2);
    alice.caught_up(&gid2.0).await.unwrap();
    send_txt(&alice, &gid2, "survived-crash-past-expiry").await;
    wait_msg(&mut c_ev, WAIT, "survived-crash-past-expiry").await;
    shutdown_all([alice, carol]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn low_order_invite_and_expired_pending_join_recovery() {
    let net = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice_db, bob_db) = (dir.path().join("alice.db"), dir.path().join("bob.db"));
    let alice = net.start_db(&alice_db, 1).await.0;
    let gid = alice.create(net.settings()).unwrap();
    let good_invite = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();

    let mut bad = Invite { hybrid: false, ..good_invite.clone() };
    (bad.invite_pk, bad.secret) = ([0u8; 32], [0xAA; 16]);
    let bob = net.start_db(&bob_db, 1).await.0;
    assert!(bob.join(&bad, None).await.is_err());
    bob.shutdown().await.unwrap();
    assert!(SqliteProvider::open(&bob_db).unwrap().list_prefix(b"node/joining/").unwrap().is_empty());

    alice.shutdown().await.unwrap();
    async fn park_joining(net: &TestNet, db_p: &Path, inv: Invite, mutate: impl FnOnce(&SqliteProvider, &[u8], Value)) {
        let bob = net.start_db(db_p, 1).await.0;
        let bn = bob.clone();
        let jt = tokio::spawn(async move { bn.join(&inv, None).await });
        eventually("PendingJoin persisted", || SqliteProvider::open(db_p).unwrap().list_prefix(b"node/joining/").unwrap().len() == 1).await;
        jt.abort();
        bob.shutdown().await.unwrap();
        let db = SqliteProvider::open(db_p).unwrap();
        let (k, v) = db.list_prefix(b"node/joining/").unwrap().remove(0);
        mutate(&db, &k, serde_json::from_slice(&v).unwrap());
    }

    let dummy = Invite {
        hybrid: true,
        secret: [0xBB; 16], domain: net.domain.clone(), key: net.public, group: [0xCC; 16],
        by: good_invite.by, joined: 0, invite_pk: good_invite.invite_pk, carrier: Some(net.default_url()),
    };
    park_joining(&net, &bob_db, dummy, |db, k, mut val| {
        val["expires"] = json!(corrected() + 300);
        val["created_local_ms"] = json!(crate::now().saturating_sub(24 * 3600 * 1000 - 300));
        db.put(k, &serde_json::to_vec(&val).unwrap()).unwrap();
    }).await;
    let bob = net.start_db(&bob_db, 1).await.0;
    eventually("polling sweeps expired PendingJoin", || SqliteProvider::open(&bob_db).unwrap().list_prefix(b"node/joining/").unwrap().is_empty()).await;
    bob.shutdown().await.unwrap();

    park_joining(&net, &bob_db, good_invite.clone(), |db, k, mut val| {
        val["expires"] = json!(corrected().saturating_sub(10_000));
        val["created_local_ms"] = json!(crate::now().saturating_sub(24 * 3600 * 1000 + 10_000));
        db.put(k, &serde_json::to_vec(&val).unwrap()).unwrap();
        let mut poisoned = val;
        poisoned["invite_pk"] = json!(vec![0u8; 32]);
        poisoned["expires"] = json!(corrected() + 60_000);
        poisoned["created_local_ms"] = json!(crate::now());
        db.put(&[b"node/joining/".as_slice(), &[0u8; 32]].concat(), &serde_json::to_vec(&poisoned).unwrap()).unwrap();
    }).await;
    net.carrier.wipe();

    let (alice, bob) = (net.start_db(&alice_db, 1).await.0, net.start_db(&bob_db, 1).await.0);
    assert_eq!(bob.join(&good_invite, None).await.unwrap(), gid);
    shutdown_all([alice, bob]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_commit_appended_later_merges_and_admits_without_copied_warning() {
    let net = TestNet::new();
    let lies = Arc::new(Mutex::new(VecDeque::<Refusal>::new()));
    let mut alice_cfg = net.config(1);
    {
        let (base, sk, q) = (net.post(), net.service_sk.clone(), lies.clone());
        alice_cfg.post = Arc::new(move |dom, route, body| {
            let (base, sk) = (base.clone(), sk.clone());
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
    let ((alice, mut a_ev), (bob, mut b_ev)) = (net.start_cfg(alice_cfg).await, net.start_mem(1).await);
    let gid = alice.create(net.settings()).unwrap();

    lies.lock().unwrap().push_back(Refusal::Busy);
    let link = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert_eq!(bob.join(&link, None).await.unwrap(), gid);
    for n in [&alice, &bob] { n.caught_up(&gid.0).await.unwrap(); }

    let extra = dev_key(77);
    lies.lock().unwrap().push_back(Refusal::Policy);
    let err = alice.change_settings(&gid.0, |s| s.admitted.push(extra.clone())).await.unwrap_err();
    assert!(matches!(err.downcast_ref::<Refused>(), Some(Refused(Refusal::Policy))), "{err:#}");
    for n in [&alice, &bob] { n.caught_up(&gid.0).await.unwrap(); }

    send_txt(&alice, &gid, "after-refused").await;
    wait_msg(&mut b_ev, WAIT, "after-refused").await;
    send_txt(&bob, &gid, "bob-ack-f23").await;
    wait_msg(&mut a_ev, WAIT, "bob-ack-f23").await;
    assert_no_warnings(&mut a_ev);
    assert_no_warnings(&mut b_ev);
    shutdown_all([alice, bob]).await;
}

/// Paused virtual clock: >10 s slow multi-page `EvictPull` paginates from page 1's cursor, delivers every message
/// once in order, and emits zero `Event::Lost`.
#[tokio::test(start_paused = true)]
async fn slow_multipage_evict_pull_exceeding_10s_delivers_all_with_zero_lost() {
    let net = TestNet::new();
    let url1 = "https://sf1.f32.example";
    let shared_mem = MemoryCarrier::new();
    let (alice_carrier, bob_carrier) = (MockCarrier::wrap(shared_mem.clone()), MockCarrier::wrap(shared_mem.clone()));

    let gated_tag: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
    let (gate_enabled, page1_delayed, retiring_drained) =
        (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let recorded_cursors = Arc::new(Mutex::new(Vec::<u64>::new()));

    {
        let (inner, gt, ge, rec, del, dr) = (shared_mem.clone(), gated_tag.clone(), gate_enabled.clone(), recorded_cursors.clone(), page1_delayed.clone(), retiring_drained.clone());
        bob_carrier.set_async_pull_hook(Some(Arc::new(move |tag, cursor, limit| {
            let gated = ge.load(Ordering::SeqCst) && gt.lock().unwrap().is_some_and(|t| t == tag);
            let (inner, rec, del, dr) = (inner.clone(), rec.clone(), del.clone(), dr.clone());
            Box::pin(async move {
                if !gated { return None; }
                rec.lock().unwrap().push(cursor.as_u64().unwrap_or(0));
                if !del.swap(true, Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(10_500)).await;
                    let page = inner.pull(&tag, &cursor, 1).await;
                    if let Ok(ref p) = page { assert_eq!((p.items.len(), p.has_more), (1, true)); }
                    return Some(page);
                }
                let page = inner.pull(&tag, &cursor, limit).await;
                if page.as_ref().is_ok_and(|p| !p.has_more) { dr.store(true, Ordering::SeqCst); }
                Some(page)
            })
        })));
    }
    {
        let (gt, ge) = (gated_tag.clone(), gate_enabled.clone());
        *bob_carrier.watch_filter.lock().unwrap() = Some(Arc::new(move |tags| {
            let g = if ge.load(Ordering::SeqCst) { *gt.lock().unwrap() } else { None };
            tags.iter().filter(|(t, _)| g.is_none_or(|x| x != *t)).cloned().collect()
        }));
    }

    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let alice = net.start_cfg(net.config_single_mock(1, url1, alice_carrier.clone())).await.0;
    let bob = net.start_db_cfg(&bob_db, net.config_single_mock(2, url1, bob_carrier.clone())).await.0;
    let gid = net.open_group(&alice, net.mailbox_settings(url1), &[&bob]).await;
    bob.shutdown().await.unwrap();

    let c0 = shared_mem.item_count();
    let id1 = send_txt(&alice, &gid, "slow-evict-page-1").await;
    eventually("page-1 landed", || shared_mem.item_count() > c0).await;
    let retiring_tag = alice_carrier.put_log.lock().unwrap().last().unwrap().0;

    let c1 = shared_mem.item_count();
    let id2 = send_txt(&alice, &gid, "slow-evict-page-2").await;
    eventually("page-2 landed", || shared_mem.item_count() > c1).await;

    for seed in [91u8, 92u8] { admit_dev(&alice, &gid.0, seed).await; }
    let c2 = shared_mem.item_count();
    let id3 = send_txt(&alice, &gid, "post-evict-head-msg").await;
    eventually("head msg landed", || shared_mem.item_count() > c2).await;

    *gated_tag.lock().unwrap() = Some(retiring_tag);
    gate_enabled.store(true, Ordering::SeqCst);

    let (bob, mut b_ev) = net.start_db_cfg(&bob_db, net.config_single_mock(2, url1, bob_carrier)).await;
    tokio::time::timeout(WAIT, bob.caught_up(&gid.0)).await.unwrap().unwrap();
    eventually("retiring drained", || retiring_drained.load(Ordering::SeqCst)).await;

    let marker = send_txt(&alice, &gid, "evict-barrier").await;
    let targets = [id1.clone(), id2.clone(), id3.clone()];
    let (mut delivered, mut lost) = (Vec::new(), 0usize);
    wait_event(&mut b_ev, WAIT, |e| match e {
        Event::Message(m) if m.id == marker => Some(()),
        Event::Message(m) if targets.contains(&m.id) => { delivered.push(m.id); None }
        Event::Lost(_) => { lost += 1; None }
        _ => None,
    }).await;

    assert_eq!((lost, delivered), (0, vec![id1, id2, id3]));
    let cursors = recorded_cursors.lock().unwrap().clone();
    assert!(cursors.len() >= 2 && cursors[1] > cursors[0], "expected paginated cursors: {cursors:?}");
    shutdown_all([alice, bob]).await;
}

/// Durable outbox crash resume (exact wire bytes, zero resealing/write_sk), cross-epoch 429 ordering,
/// offline-to-offline delivery, and carrier dropbox wipe cursor reset.
#[tokio::test(flavor = "multi_thread")]
async fn durable_outbox_crash_resume_429_ordering_offline_and_wipe() {
    let net = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice_db, bob_db) = (dir.path().join("alice.db"), dir.path().join("bob.db"));
    let (alice, (bob, mut b_ev)) = (net.start_db(&alice_db, 1).await.0, net.start_db(&bob_db, 2).await);
    let gid = net.join_pair(&alice, &bob).await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Crash-safe durable outbox resumes exact persisted wire bytes (zero resealing, zero write_sk stored).
    net.mock.set_offline(true);
    let mut ids = Vec::new();
    for i in 1..=3 { ids.push(send_txt(&alice, &gid, &format!("crash-safe-{i}")).await); }
    assert_eq!(alice.only_here(&gid.0).unwrap().len(), 3);
    alice.shutdown().await.unwrap();

    let expected_wires: Vec<([u8; 32], Vec<u8>)> = read_outbox(&alice_db).into_iter()
        .map(|(v, wv)| (serde_json::from_value(v["tag"].clone()).unwrap(), wv)).collect();
    assert_eq!(expected_wires.len(), 3);

    net.mock.put_log.lock().unwrap().clear();
    net.mock.set_offline(false);
    let alice = net.start_db(&alice_db, 1).await.0;
    let mut rec = Vec::new();
    wait_event(&mut b_ev, WAIT, |e| match e { Event::Message(m) => { rec.push(m.id); (rec.len() == 3).then_some(()) } _ => None }).await;
    assert_eq!(rec, ids);
    eventually("Alice outbox empty", || alice.only_here(&gid.0).unwrap().is_empty()).await;

    let mut matched: Vec<_> = net.mock.put_log.lock().unwrap().iter().filter(|p| expected_wires.contains(p)).cloned().collect();
    matched.dedup();
    assert_eq!(matched, expected_wires, "exact persisted ciphertext bytes in order, zero resealing");

    // 2. Cross-epoch 429 retry preserves `(epoch, seq)` ordering on single URL.
    let rem_429 = Arc::new(AtomicUsize::new(2));
    net.mock.set_put_hook(Some({
        let rem = rem_429.clone();
        Arc::new(move |_, _| {
            rem.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1)).ok()
                .map(|_| CarrierError::RateLimited { retry_after: Some(Duration::from_millis(250)) })
        })
    }));
    let m_old = send_txt(&alice, &gid, "epoch-e-429").await;
    admit_dev(&alice, &gid.0, 33).await;
    let m_new = send_txt(&alice, &gid, "epoch-e+1-after").await;
    bob.caught_up(&gid.0).await.unwrap();

    let mut rec2 = Vec::new();
    wait_event(&mut b_ev, WAIT, |e| match e { Event::Message(m) => { rec2.push(m.id); (rec2.len() == 2).then_some(()) } _ => None }).await;
    assert_eq!((rec2, rem_429.load(Ordering::SeqCst)), (vec![m_old, m_new], 0));
    net.mock.set_put_hook(None);

    // 3. Offline-to-offline delivery + dropbox wipe resets cursors for post-wipe seq 1.
    bob.shutdown().await.unwrap();
    let offline_id = send_txt(&alice, &gid, "offline-hello").await;
    eventually("Alice outbox retires offline", || alice.only_here(&gid.0).unwrap().is_empty()).await;
    assert!(alice.message(&gid.0, &offline_id.0).unwrap().is_some());
    alice.shutdown().await.unwrap();

    let (bob, mut b_ev) = net.start_db(&bob_db, 2).await;
    wait_msg(&mut b_ev, WAIT, "offline-hello").await;
    let alice = net.start_db(&alice_db, 1).await.0;
    alice.caught_up(&gid.0).await.unwrap();
    assert_ne!(net.carrier.store_epoch(), net.carrier.wipe());
    send_txt(&alice, &gid, "post-wipe-seq-1").await;
    wait_msg(&mut b_ev, WAIT, "post-wipe-seq-1").await;
    shutdown_all([alice, bob]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v028_03_and_13_stale_outbox_fails_closed_and_ordinary_leave_recovers() {
    let net = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let alice_db = dir.path().join("alice.db");
    let ((alice, mut a_ev), bob, carol) = (net.start_db(&alice_db, 1).await, net.start_mem(2).await.0, net.start_mem(3).await.0);
    for n in [&alice, &bob, &carol] { n.set_evict_wait_ms(300); }

    let gid = net.join_all(&alice, &[&bob, &carol]).await;
    let (bob_key, carol_key) = (bob.key(), carol.key());
    alice.change_settings(&gid.0, |s| s.admins.push(bob_key.clone())).await.unwrap();
    for n in [&alice, &bob, &carol] { n.caught_up(&gid.0).await.unwrap(); }
    while a_ev.try_recv().is_ok() {}

    // Part A (live): PUTs blocked across e -> e+1 (retained) -> e+2 (evicted -> Event::SendFailed).
    net.mock.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("block puts".into())))));
    let live_id = send_txt(&alice, &gid, "live-stale").await;
    assert_eq!(alice.only_here(&gid.0).unwrap().len(), 1);
    admit_dev(&bob, &gid.0, 41).await;
    alice.caught_up(&gid.0).await.unwrap();
    assert_eq!(alice.only_here(&gid.0).unwrap().len(), 1);
    bob.remove(&gid.0, from_ref(&carol_key)).await.unwrap();
    alice.caught_up(&gid.0).await.unwrap();

    wait_send_failed(&mut a_ev, &gid, &live_id, "upload unconfirmed before epoch closed").await;
    assert!(alice.only_here(&gid.0).unwrap().is_empty());
    carol.shutdown().await.unwrap();

    // Part B (startup 2 epochs behind `/heads`): 0 PUTs to evicted tag, fails closed with Event::SendFailed.
    let startup_id = send_txt(&alice, &gid, "startup-stale").await;
    alice.shutdown().await.unwrap();
    let evicted_tag: [u8; 32] = serde_json::from_value(read_outbox(&alice_db)[0].0["tag"].clone()).unwrap();

    net.mock.set_put_hook(None);
    for seed in [43u8, 44u8] { admit_dev(&bob, &gid.0, seed).await; }
    let evicted_puts = Arc::new(AtomicUsize::new(0));
    net.mock.set_put_hook(Some({
        let c = evicted_puts.clone();
        Arc::new(move |tag, _| { if *tag == evicted_tag { c.fetch_add(1, Ordering::SeqCst); } None })
    }));

    let (alice, mut a_ev) = net.start_db(&alice_db, 1).await;
    alice.set_evict_wait_ms(300);
    wait_send_failed(&mut a_ev, &gid, &startup_id, "upload unconfirmed before epoch closed").await;
    assert_eq!(evicted_puts.load(Ordering::SeqCst), 0, "startup /heads hold must prevent evicted-tag PUTs");
    assert!(alice.only_here(&gid.0).unwrap().is_empty());

    // Part C (#13): Ordinary leave whose upload stalls across 2 epochs re-issues cleanly on recovery!
    let ak = alice.key();
    net.mock.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::RateLimited { retry_after: Some(Duration::from_secs(1)) }))));
    assert!(alice.leave(&gid.0).unwrap().is_some());
    for seed in [51u8, 52u8] { admit_dev(&bob, &gid.0, seed).await; }
    alice.caught_up(&gid.0).await.unwrap();
    net.mock.set_put_hook(None);
    eventually("Bob removes Alice", || !bob.members(&gid.0).unwrap().iter().any(|m| m.key == ak)).await;
    eventually("Alice forgets group", || !alice.groups().contains(&gid)).await;
    shutdown_all([alice, bob]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v028_04_and_10_final_seqs_silence_and_send_after_expire() {
    let net = TestNet::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice_db, bob_db, carol_db) = (dir.path().join("alice.db"), dir.path().join("bob.db"), dir.path().join("carol.db"));
    let (alice, bob, carol) = (net.start_db(&alice_db, 1).await.0, net.start_db(&bob_db, 2).await.0, net.start_db(&carol_db, 3).await.0);
    let gid = net.join_all(&alice, &[&bob, &carol]).await;
    carol.shutdown().await.unwrap();

    let m1 = send_txt(&bob, &gid, "bob-before-removal").await;
    eventually("Alice got m1", || alice.message(&gid.0, &m1.0).unwrap().is_some()).await;

    net.mock.set_put_hook(Some(Arc::new(|_, _| Some(CarrierError::Transport("hold".into())))));
    let (m2, m3) = (send_txt(&bob, &gid, "bob-exceeds-final").await, send_txt(&bob, &gid, "bob-post-removal").await);
    let bob_key = bob.key();
    bob.shutdown().await.unwrap();

    let staged: Vec<SignedWire> = read_outbox(&bob_db).into_iter().map(|(v, wv)| {
        let sig: Bytes = serde_json::from_value(v["put_sig"].clone()).unwrap();
        (serde_json::from_value(v["tag"].clone()).unwrap(), serde_json::from_value(v["write_pk"].clone()).unwrap(), sig.0.try_into().unwrap(), wv)
    }).collect();

    net.mock.set_put_hook(None);
    alice.remove(&gid.0, from_ref(&bob_key)).await.unwrap();
    let (t2, pk2, s2, w2) = &staged[0];
    net.carrier.put_signed(t2, pk2, s2, w2.clone()).await.unwrap();

    let (carol, mut c_ev) = net.start_db(&carol_db, 3).await;
    wait_msg(&mut c_ev, WAIT, "bob-before-removal").await;
    carol.caught_up(&gid.0).await.unwrap();
    assert!(carol.message(&gid.0, &m1.0).unwrap().is_some());
    assert!(carol.message(&gid.0, &m2.0).unwrap().is_none() && alice.message(&gid.0, &m2.0).unwrap().is_none());

    let (t3, pk3, s3, w3) = &staged[1];
    net.carrier.put_signed(t3, pk3, s3, w3.clone()).await.unwrap();
    let a_msg = send_txt(&alice, &gid, "after-bob-removed").await;
    wait_msg(&mut c_ev, WAIT, "after-bob-removed").await;
    assert!(carol.message(&gid.0, &m3.0).unwrap().is_none() && alice.message(&gid.0, &m3.0).unwrap().is_none());

    // #10: Backdate Alice's stored Records past 7-day carry so `expire()` deletes them; `send()` still works via `own_last`!
    eventually("Alice outbox retired", || alice.only_here(&gid.0).unwrap().is_empty()).await;
    alice.shutdown().await.unwrap();
    {
        let db = SqliteProvider::open(&alice_db).unwrap();
        for (k, raw) in db.list_prefix(&[b"node/message/".as_slice(), gid.0.as_slice(), b"/"].concat()).unwrap() {
            let mut v: Value = serde_json::from_slice(&raw).unwrap();
            if let Some(at) = v["delivered"]["at"].as_u64() {
                v["delivered"]["at"] = json!(at.saturating_sub(8 * 86_400 * 1000));
                db.put(&k, &serde_json::to_vec(&v).unwrap()).unwrap();
            }
        }
    }
    let (alice, mut a_ev) = net.start_db(&alice_db, 1).await;
    eventually("expire deletes a_msg", || alice.message(&gid.0, &a_msg.0).unwrap().is_none()).await;
    let a_next = send_txt(&alice, &gid, "after-expire").await;
    wait_msg(&mut c_ev, WAIT, "after-expire").await;
    assert_eq!(carol.message(&gid.0, &a_next.0).unwrap().unwrap().seq, carol.message(&gid.0, &a_msg.0).unwrap().unwrap().seq + 1);
    assert_no_warnings(&mut a_ev);
    shutdown_all([alice, carol]).await;
}
