use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lmk_carrier::{CarrierError, Cursor, EnvelopeCarrier, MemoryCarrier};
use lmk_core::group::{Change, Session};
use lmk_core::provider::SqliteProvider;
use lmk_proto::group::{Carrier, Leaf, Settings};
use lmk_proto::head::Head;
use lmk_proto::held::Header;
use lmk_proto::sf::{self, EpochMoved};
use tokio::time::{Instant, sleep, timeout};

use super::*;
use crate::test_support::{MockCarrier, TestNet, eventually, stop_node_tasks};
use crate::{INVITE_VALID, Node};

fn seal_manual(node: &Node, gid: &Bytes, seq: u64, epoch: u64, prev: Option<(Bytes, u64)>, text: &str) -> (Bytes, Vec<u8>) {
    let mut st = node.inner.lock();
    let author = Bytes(st.me().to_vec());
    let joined = st.group(&gid.0).unwrap().mls.joined(&author.0).unwrap();
    let header = Header {
        group: gid.clone(),
        author,
        joined,
        seq,
        epoch,
        epoch_seq: seq,
        prior_epoch: 0,
        prev,
        deps: vec![],
        reply_to: None,
        payload: serde_json::json!({ "type": "message", "content": text }),
    };
    let pt = header.encode();
    let State { provider, session, groups, .. } = &mut *st;
    let ct = groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &pt).unwrap();
    (Bytes(lmk_proto::held::id(&pt).to_vec()), ct)
}

#[tokio::test(flavor = "multi_thread")]
async fn copied_session_and_commit_membership_events() {
    let net = TestNet::new();
    // 1. Copied session warns and stops using the group (`Event::Removed { by: None, leave: None }`).
    {
        let (node, mut events) = net.start_mem(9).await;
        let gid = node.create(net.settings()).unwrap();
        {
            let mut st = node.inner.lock();
            let mut copy = core::Group::load(&st.provider, &gid.0).unwrap();
            let carrier = copy.carrier().to_owned();
            let commit = copy.commit(&st.provider, &st.session, Change { carrier, ..Change::default() }).unwrap();
            let (pos, ep) = { let g = st.group(&gid.0).unwrap(); (g.rec.position, g.mls.epoch()) };
            assert!(!node.inner.judge(&mut st, &gid.0, pos + 1, &commit.entry).unwrap());
            assert_eq!((st.group(&gid.0).unwrap().rec.position, st.group(&gid.0).unwrap().mls.epoch()), (pos, ep));
        }
        let warn = timeout(Duration::from_secs(5), events.recv()).await.unwrap().unwrap();
        assert!(matches!(warn, Event::Warning { group: Some(g), text } if g == gid && text.contains("copy of this session")));
        let rem = timeout(Duration::from_secs(5), events.recv()).await.unwrap().unwrap();
        assert!(matches!(rem, Event::Removed { group, by: None, leave: None, .. } if group == gid));
        assert!(!node.groups().contains(&gid));
        node.shutdown().await.unwrap();
    }

    // 2. Commit membership events (`Joined`, `Left`, `Removed`) emit in the step that applies the commit.
    let alice = net.start_mem(1).await.0;
    let bob = net.start_mem(2).await.0;
    let carol = net.start_mem(3).await.0;
    let dave = net.start_mem(4).await.0;
    let gid = alice.create(net.settings()).unwrap();
    for peer in [&bob, &carol] {
        peer.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    }
    for n in [&alice, &bob, &carol] {
        n.caught_up(&gid.0).await.unwrap();
    }
    stop_node_tasks(&bob).await;
    stop_node_tasks(&carol).await;

    let kp = { let st = dave.inner.lock(); st.session.key_package(&st.provider).unwrap() };
    let carol_key = carol.key();
    let log = bob.log(&gid.0).unwrap();
    alice
        .inner
        .commit(&gid.0, |_, g| {
            let remove = g.mls.members().into_iter().filter(|m| m.key == carol_key.0).map(|m| m.index).collect();
            Ok(Some(Change { add: vec![kp.clone()], invite: Some(core::Invited::new(Bytes(vec![1; 32]), 0, &[1; 16])), remove, ..Change::default() }))
        })
        .await
        .unwrap();
    let commit = alice.inner.lock().entry(&log.0, 1).unwrap().unwrap();
    {
        let mut st = bob.inner.lock();
        let (cur, pos, url) = { let g = st.group(&gid.0).unwrap(); (g.mls.epoch(), g.rec.position, g.mls.carrier().to_owned()) };
        let tok = bob.inner.carrier.store_epoch_gen(&url).token().unwrap();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(pos + 1, cur.saturating_sub(1), &url, tok);
        st.group_mut(&gid.0).unwrap().evict.mark_drained(pos + 1, cur, &url, tok);
        assert!(bob.inner.judge(&mut st, &gid.0, pos + 1, &commit).unwrap());
        assert!(matches!(&st.events[..], [Event::Joined { member: j, .. }, Event::Left { member: l, .. }] if j.key == dave.key() && l.key == carol_key));
    }

    alice.remove(&gid.0, std::slice::from_ref(&bob.key())).await.unwrap();
    let removal = alice.inner.lock().entry(&bob.log(&gid.0).unwrap().0, 1).unwrap().unwrap();
    {
        let mut st = bob.inner.lock();
        let (cur, pos, url) = { let g = st.group(&gid.0).unwrap(); (g.mls.epoch(), g.rec.position, g.mls.carrier().to_owned()) };
        let tok = bob.inner.carrier.store_epoch_gen(&url).token().unwrap();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(pos + 1, cur.saturating_sub(1), &url, tok);
        st.group_mut(&gid.0).unwrap().evict.mark_drained(pos + 1, cur, &url, tok);
        assert!(!bob.inner.judge(&mut st, &gid.0, pos + 1, &removal).unwrap());
        assert!(!st.groups.contains_key(&gid.0));
        assert!(matches!(&st.events[..], [Event::Removed { by: Some(by), .. }] if by.key == alice.key()));
    }
    for n in [alice, bob, carol, dave] {
        n.shutdown().await.unwrap();
    }
}

/// Evict state machine & wait bounds: waiting commit keeps past-window unopened ciphertexts; uniform 30 s bound;
/// shared per-URL `catchup_since` across failing commits while healthy Carrier B stays unaffected; `on_epoch_applied()`
/// clears `drained` markers & non-failed `catchup_since`; stale-position completions discarded strictly.
#[tokio::test(flavor = "multi_thread")]
async fn evict_state_machine_wait_bounds_and_past_window_preservation() {
    // 1. Pure `Evict` state-machine unit invariants.
    let mut evict = Evict::default();
    let (ua, ub) = (vec!["https://a.example".to_owned()], vec!["https://b.example".to_owned()]);
    let tok = Some(GenToken::test_dummy());
    assert_eq!(evict.arm(1_000, EVICT_WAIT_MS, 5, &ua, &[]), ArmOutcome::Emit(1_000 + EVICT_WAIT_MS));
    assert_eq!(evict.arm(10_000, EVICT_WAIT_MS, 5, &ua, &[]), ArmOutcome::AlreadyInFlight);
    evict.pull_done(5);
    assert!(!evict.merge_outcomes(5, vec![EvictOutcome { epoch: 1, carrier_url: ua[0].clone(), ok: false, token: None }], &ua, 15_000));
    evict.arm_retry_backoff(15_000, Some(5_000));
    let wake = evict.next_wakeup().unwrap();
    assert!((20_000..=1_000 + EVICT_WAIT_MS).contains(&wake));
    assert_eq!(evict.arm(16_000, EVICT_WAIT_MS, 5, &ua, &[]), ArmOutcome::WaitingBackoff);
    assert!(!evict.should_poll_advance(16_000) && evict.should_poll_advance(wake));
    // Stale position-4 outcome discarded without mutating active backoff or `catchup_since`.
    assert!(!evict.merge_outcomes(4, vec![EvictOutcome { epoch: 1, carrier_url: ua[0].clone(), ok: true, token: tok }], &[], 16_000));
    assert_eq!(evict.next_wakeup(), Some(wake));
    assert!(evict.catchup_since.contains_key(&ua[0]));

    assert_eq!(evict.arm(wake, EVICT_WAIT_MS, 5, &ua, &[]), ArmOutcome::Emit(1_000 + EVICT_WAIT_MS));
    assert!(evict.merge_outcomes(5, vec![EvictOutcome { epoch: 2, carrier_url: ub[0].clone(), ok: true, token: tok }], &[], wake));
    assert!(evict.is_drained(5, 2) && !evict.is_drained(5, 3));
    evict.on_epoch_applied();
    assert!(!evict.is_waiting() && !evict.is_drained(5, 2) && !evict.is_drained(6, 2));
    // Exhausted url_a times out immediately on next commit, while healthy url_b still emits a fresh pull!
    assert_eq!(evict.arm(1_000 + EVICT_WAIT_MS, EVICT_WAIT_MS, 6, &ua, &[]), ArmOutcome::TimedOut);
    assert_eq!(evict.arm(1_000 + EVICT_WAIT_MS, EVICT_WAIT_MS, 7, &ub, &[]), ArmOutcome::Emit(1_000 + 2 * EVICT_WAIT_MS));
    // Outbox-only wait without timeout does not pollute `catchup_since`.
    let mut ev2 = Evict::default();
    assert_eq!(ev2.arm(100_000, EVICT_WAIT_MS, 1, &[], &ua), ArmOutcome::WaitingBackoff);
    assert!(!ev2.catchup_since.contains_key(&ua[0]));

    // 2. Node-level `cleared()`: keeps past-window unopened ciphertexts, enforces 30 s bound, shares `catchup_since`.
    let net = TestNet::new();
    let alice = net.start_mem(9).await.0;
    let bob = net.start_mem(9).await.0;
    let gid = net.join_pair(&bob, &alice).await;
    let ep = alice.epoch(&gid.0).unwrap();
    let (id501, past) = seal_manual(&alice, &gid, 501, ep, Some((Bytes(vec![0; 32]), ep)), "501");
    let (_, first) = seal_manual(&alice, &gid, 1, ep, None, "1");
    let dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap();
    stop_node_tasks(&alice).await;
    stop_node_tasks(&bob).await;

    let mut st = bob.inner.lock();
    bob.inner.take(&mut st, &gid.0, vec![past]).unwrap();
    assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1);
    st.advance_mono_ms(60_000);
    let pos = st.group(&gid.0).unwrap().rec.position + 1;
    assert!(!bob.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
    assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 1);
    bob.inner.take(&mut st, &gid.0, vec![first]).unwrap();
    assert!(st.record(&gid.0, &id501.0).unwrap().is_some());

    let url = st.group(&gid.0).unwrap().mls.carrier().to_owned();
    let now_m = st.mono_ms();
    st.group_mut(&gid.0).unwrap().evict.merge_outcomes(pos, vec![], std::slice::from_ref(&url), now_m);
    st.advance_mono_ms(EVICT_WAIT_MS - 1_000);
    assert!(!bob.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
    st.advance_mono_ms(1_000);
    assert!(bob.inner.cleared(&mut st, &gid.0, pos, false, false, false, &[]).unwrap());
    // F36: subsequent commit shares `catchup_since` and clears immediately without stalling another 30 s!
    assert!(bob.inner.cleared(&mut st, &gid.0, pos + 1, false, false, false, &[]).unwrap());
    // Astra H9: clearing catchup still attempts bounded EvictPull regardless of transition age.
    st.group_mut(&gid.0).unwrap().evict.clear_catchup();
    assert!(!bob.inner.cleared(&mut st, &gid.0, pos, true, false, false, &[]).unwrap());
    drop(st);
    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// 0.28 Mandatory #9 + R1 Neon H1/Opus M3: Eviction never underflows `0 -> 1`, moves intra-epoch (incl. `given_up`)
/// and cross-epoch `prior_epoch <= e_evicted` gaps into `author.lost` & `rec.lost` (while skipping retained `e+1`
/// and ended authors), unions `author.lost` into `Message.missing`, and finalizes `!baseline_exact` joiner authors
/// from `epoch_bases[e' <= e_evicted]` before pruning so gating floor never collapses to 0.
#[tokio::test(flavor = "multi_thread")]
async fn eviction_deterministic_lost_missing_union_and_joiner_floor() {
    let net = TestNet::new();
    let alice = net.start_mem(1).await.0;
    let bob = net.start_mem(2).await.0;
    let carol = net.start_mem(3).await.0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for n in [&alice, &bob, &carol] {
        n.caught_up(&gid.0).await.unwrap();
        stop_node_tasks(n).await;
    }

    let (ak, bk, ck) = (alice.key(), bob.key(), carol.key());
    let mems = alice.inner.read_state().group(&gid.0).unwrap().mls.memberships().to_vec();
    let bj = mems.iter().find(|m| m.key == bk).unwrap().joined;
    let cj = mems.iter().find(|m| m.key == ck).unwrap().joined;
    let aj = mems.iter().find(|m| m.key == ak).unwrap().joined;
    let carrier = alice.carrier(&gid.0).unwrap();
    let mk_applied = |ms: Vec<lmk_proto::held::Membership>| core::Applied {
        by: 0, added: vec![], removed: vec![], gone: false, own: false, updated: false,
        admission: None, carrier: carrier.clone(), memberships: ms, final_seqs: vec![],
    };

    // Part A: `0 -> 1` no-op; `1 -> 2` evicts epoch 0 -> marks [1, 3] lost (not 4), ignores ended Carol, reports in `Message.missing`.
    {
        let mut st = alice.inner.lock();
        {
            let b = st.group_mut(&gid.0).unwrap().author_mut(&bk.0, bj).unwrap();
            b.baseline = 0;
            b.baseline_exact = true;
            b.epoch_bases.insert(0, (0, 0));
            b.epoch_opened.insert(0, [2u64].into_iter().collect());
            b.held.insert(2);
            b.known = 2;
        }
        alice.inner.sync_memberships_and_evict_lost(&mut st, &gid.0, &mk_applied(mems.clone()), 0).unwrap();
        assert!(st.group(&gid.0).unwrap().rec.lost.is_empty());

        {
            let g = st.group_mut(&gid.0).unwrap();
            let b = g.author_mut(&bk.0, bj).unwrap();
            b.given_up.insert(1);
            b.epoch_bases.insert(1, (3, 0));
            b.epoch_opened.insert(1, [2u64].into_iter().collect());
            b.held.insert(5);
            b.known = 5;
            let c = g.author_mut(&ck.0, cj).unwrap();
            c.baseline = 0;
            c.baseline_exact = true;
            c.epoch_bases.insert(0, (0, 0));
            c.epoch_opened.insert(0, [2u64].into_iter().collect());
            c.held.insert(2);
            c.known = 2;
        }
        let no_carol: Vec<_> = mems.iter().filter(|m| m.key != ck).cloned().collect();
        alice.inner.sync_memberships_and_evict_lost(&mut st, &gid.0, &mk_applied(no_carol), 1).unwrap();
        let g = st.group(&gid.0).unwrap();
        let b = g.author(&bk.0, bj).unwrap();
        assert!(b.lost.contains(1) && b.lost.contains(3) && !b.lost.contains(4));
        assert!(!b.epoch_bases.contains_key(&0) && b.epoch_bases.contains_key(&1));
        assert!(g.author(&ck.0, cj).unwrap().ended && g.author(&ck.0, cj).unwrap().lost.is_empty());
        assert!(g.rec.lost.iter().any(|l| l.key == bk && l.seqs.contains(1) && l.seqs.contains(3) && !l.seqs.contains(4)));
        assert!(!g.rec.lost.iter().any(|l| l.key == ck));

        {
            let b = st.group_mut(&gid.0).unwrap().author_mut(&bk.0, bj).unwrap();
            b.delivered.insert(2);
            b.delivered.insert(4);
        }
        let rec5 = crate::held::Record {
            id: Bytes(vec![0x55; 32]),
            header: Header {
                group: gid.clone(), author: bk.clone(), joined: bj, seq: 5, epoch: 1, epoch_seq: 2,
                prior_epoch: 0, prev: Some((Bytes(vec![0x44; 32]), 1)), deps: vec![], reply_to: None,
                payload: serde_json::json!({ "type": "message", "content": "after-evict" }),
            },
            opened: crate::now(), released_deps: vec![], send_failed: false, delivered: None,
        };
        alice.inner.deliver_in(&mut st, &gid.0, rec5).unwrap();
        assert_eq!(st.message(&gid.0, &[0x55; 32]).unwrap().unwrap().missing, vec![Seqs { key: bk.clone(), joined: bj, seqs: [1u64, 3].into_iter().collect() }]);
    }

    // Part B (Neon H1/Opus M3): Evicting epoch 6 finalizes Carol's `!baseline_exact` Alice record from `epoch_bases[6]`.
    {
        let mut st = carol.inner.lock();
        {
            let g = st.group_mut(&gid.0).unwrap();
            g.rec.since = 5;
            let a = g.author_mut(&ak.0, aj).unwrap();
            a.baseline = 0;
            a.baseline_exact = false;
            a.epoch_bases.clear();
            a.epoch_opened.clear();
            a.epoch_bases.insert(6, (41, 5));
            a.epoch_opened.insert(6, [1u64].into_iter().collect());
            a.held.insert(42);
            a.delivered.insert(42);
            a.known = 42;
        }
        carol.inner.sync_memberships_and_evict_lost(&mut st, &gid.0, &mk_applied(mems), 7).unwrap();
        let a = st.group(&gid.0).unwrap().author(&ak.0, aj).unwrap();
        assert!(a.baseline_exact && a.baseline == 40 && a.gating_floor(5) == 40 && a.lost == Ranges::range(41, 41) && a.through(42, 5));
    }
    for n in [alice, bob, carol] {
        n.shutdown().await.unwrap();
    }
}

/// R1 Astra C1 + R2 Astra H1/H2/Neon H1/L3: `apply()` savepoint rolls back atomically on injected SQLite failures
/// across Welcome (`node/commit/`), `node/log/`, `node/logs`, and `node/group/` (leaving zero phantom logs in `st.logs`,
/// preserving `self_rotate`, allowing sibling group commits & reopen), and recovers via public `caught_up()`.
#[tokio::test(flavor = "multi_thread")]
async fn apply_savepoint_rollback_and_caught_up_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("alice.db");
    let net = TestNet::new();
    let alice = Node::start(SqliteProvider::open(&db).unwrap(), net.config(1)).await.unwrap().0;
    let bob = net.start_mem(2).await.0;
    let gid1 = alice.create(net.settings()).unwrap();
    let gid2 = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid1.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    alice.change_settings(&gid1.0, |s| s.admins.push(bob.key())).await.unwrap();
    alice.caught_up(&gid1.0).await.unwrap();
    bob.caught_up(&gid1.0).await.unwrap();
    stop_node_tasks(&alice).await;

    // 1. Welcome write (`node/commit/`) and `node/log/` roll back cleanly.
    let joiner_prov = SqliteProvider::open(":memory:".as_ref()).unwrap();
    let joiner_sess = Session::create(&joiner_prov, |_| Leaf { device: None }).unwrap();
    let kp = joiner_sess.key_package(&joiner_prov).unwrap();
    let (entry, log_b, pos_b, ep_b) = {
        let mut st = alice.inner.lock();
        let g = st.group(&gid2.0).unwrap();
        let (lb, pb, eb, c) = (g.rec.log.clone(), g.rec.position, g.mls.epoch(), g.mls.carrier().to_owned());
        let State { provider, session, groups, .. } = &mut *st;
        let me = Bytes(session.key().to_vec());
        let commit = groups.get_mut(&gid2.0).unwrap().mls.commit(provider, session, Change {
            add: vec![kp], invite: Some(core::Invited { by: me, joined: 0, used: Bytes(vec![7; 32]) }), carrier: c, ..Change::default()
        }).unwrap();
        (commit.entry, lb, pb, eb)
    };
    let cap = alice.inner.read_state().capability(&log_b.0).unwrap();
    alice.inner.clients.client(&alice.settings(&gid2.0).unwrap().membership).unwrap().append(&cap, std::slice::from_ref(&entry)).await.unwrap();

    let trig = rusqlite::Connection::open(&db).unwrap();
    trig.execute_batch(
        "CREATE TRIGGER f_wel BEFORE INSERT ON lmk WHEN SUBSTR(NEW.key,1,12)=X'6e6f64652f636f6d6d69742f' BEGIN SELECT RAISE(ABORT,'wel fail'); END;",
    ).unwrap();
    assert!(format!("{:#}", alice.inner.read(&log_b.0).await.unwrap_err()).contains("wel fail"));
    {
        let st = alice.inner.read_state();
        assert_eq!((st.group(&gid2.0).unwrap().mls.epoch(), st.group(&gid2.0).unwrap().rec.position), (ep_b, pos_b));
        assert!(SqliteProvider::open(&db).unwrap().get(&commit_key(&gid2.0, ep_b)).unwrap().is_none());
    }
    trig.execute_batch(
        "DROP TRIGGER f_wel; CREATE TRIGGER f_log BEFORE INSERT ON lmk WHEN SUBSTR(NEW.key,1,9)=X'6e6f64652f6c6f672f' BEGIN SELECT RAISE(ABORT,'log fail'); END;",
    ).unwrap();
    assert!(format!("{:#}", alice.inner.advance(&mut alice.inner.lock(), &gid2.0).unwrap_err()).contains("log fail"));
    trig.execute_batch("DROP TRIGGER f_log;").unwrap();
    alice.inner.advance(&mut alice.inner.lock(), &gid2.0).unwrap();
    assert_eq!(alice.epoch(&gid2.0).unwrap(), ep_b + 1);

    // 2. `b"node/logs"` and `node/group/` roll back with zero phantom logs & restored `self_rotate`.
    let dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[81; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid1.0, |s| s.admitted.push(dev.clone())).await.unwrap();
    let (ep1_b, logs_b, log1_b) = {
        let mut st = alice.inner.lock();
        let g = st.group_mut(&gid1.0).unwrap();
        g.self_rotate = true;
        let (ep, pos, url, lb) = (g.mls.epoch(), g.rec.position + 1, g.mls.carrier().to_owned(), g.rec.log.0.clone());
        let tok = alice.inner.carrier.store_epoch_gen(&url).token().unwrap();
        if let Some(prev) = ep.checked_sub(1) { g.evict.mark_drained(pos, prev, &url, tok); }
        (ep, st.logs.len(), lb)
    };
    trig.execute_batch("CREATE TRIGGER f_logs BEFORE INSERT ON lmk WHEN NEW.key=X'6e6f64652f6c6f6773' BEGIN SELECT RAISE(ABORT,'logs fail'); END;").unwrap();
    assert!(format!("{:#}", alice.inner.read(&log1_b).await.unwrap_err()).contains("logs fail"));
    assert_eq!(alice.inner.read_state().logs.len(), logs_b);
    assert!(alice.inner.read_state().group(&gid1.0).unwrap().self_rotate);

    let rec_hex = crate::hex(&crate::rec_key(&gid1.0)).to_uppercase();
    trig.execute_batch(&format!("DROP TRIGGER f_logs; CREATE TRIGGER f_rec BEFORE INSERT ON lmk WHEN hex(NEW.key)='{rec_hex}' BEGIN SELECT RAISE(ABORT,'rec fail'); END;")).unwrap();
    assert!(format!("{:#}", alice.inner.advance(&mut alice.inner.lock(), &gid1.0).unwrap_err()).contains("rec fail"));
    assert_eq!(alice.inner.read_state().logs.len(), logs_b);
    trig.execute_batch("DROP TRIGGER f_rec;").unwrap();
    alice.shutdown().await.unwrap();

    // 3. Reopen & test public `caught_up()` recovery after `apply()` rollback without private `advance()` or restart!
    let alice2 = Node::start(SqliteProvider::open(&db).unwrap(), net.config(1)).await.unwrap().0;
    alice2.caught_up(&gid1.0).await.unwrap();
    assert_eq!(alice2.epoch(&gid1.0).unwrap(), ep1_b + 1);
    let ep_pb = alice2.epoch(&gid1.0).unwrap();
    let lb2 = alice2.inner.read_state().group(&gid1.0).unwrap().rec.log.0.clone();
    let lb2_hex = crate::hex(&crate::logs::log_key(&lb2)).to_uppercase();
    trig.execute_batch(&format!(
        "CREATE TRIGGER f_b BEFORE INSERT ON lmk WHEN SUBSTR(NEW.key,1,9)=X'6e6f64652f6c6f672f' AND hex(NEW.key)!='{lb2_hex}' BEGIN SELECT RAISE(ABORT,'part b'); END;"
    )).unwrap();
    let dev3 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[83; 32]).verifying_key().to_bytes().to_vec());
    bob.change_settings(&gid1.0, |s| s.admitted.push(dev3.clone())).await.unwrap();
    let _ = alice2.inner.read(&lb2).await;
    eventually("unapplied entry stored", Duration::from_secs(5), || {
        let st = alice2.inner.read_state();
        st.held_to(&gid1.0).unwrap() > st.group(&gid1.0).unwrap().rec.position
    })
    .await;
    trig.execute_batch("DROP TRIGGER f_b;").unwrap();
    timeout(Duration::from_secs(5), alice2.caught_up(&gid1.0)).await.unwrap().unwrap();
    assert_eq!(alice2.epoch(&gid1.0).unwrap(), ep_pb + 1);
    alice2.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
}

/// R1 Astra H3 + R2 Astra H7/Opus L-N8/Neon M3: Removal quiescence drains buffered `epoch_seq = 501 <= final_seq`
/// while dropping `502 > final_seq`; non-admin removal builds `removed_bounds` strictly from `removed_keys` so a
/// surviving peer with a held `Control::Leave` is untouched!
#[tokio::test(flavor = "multi_thread")]
async fn removal_quiescence_final_seqs_and_strict_removed_keys() {
    let net = TestNet::new();
    let alice = net.start_mem(1).await.0;
    let bob = net.start_mem(2).await.0;
    let carol = net.start_mem(3).await.0;
    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for n in [&alice, &bob, &carol] {
        n.caught_up(&gid.0).await.unwrap();
        stop_node_tasks(n).await;
    }

    let ep = alice.epoch(&gid.0).unwrap();
    let (bk, ck) = (bob.key(), carol.key());
    let cj = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&ck.0).unwrap();
    let (b_id501, b_ct501) = seal_manual(&bob, &gid, 501, ep, Some((Bytes(vec![1; 32]), ep)), "b501");
    let (b_id502, b_ct502) = seal_manual(&bob, &gid, 502, ep, Some((Bytes(vec![2; 32]), ep)), "b502");
    let (c_id501, c_ct501) = seal_manual(&carol, &gid, 501, ep, Some((Bytes(vec![3; 32]), ep)), "c501");
    let carol_leave = { let st = carol.inner.read_state(); st.group(&gid.0).unwrap().mls.leave(&st.session).unwrap() };

    // Admin Alice removes Bob with `final_seqs = [(bob, 501)]` while Carol ALSO has a held Leave ->
    // Bob:501 opens, Bob:502 drops, and surviving Carol:501 stays untouched in `unopened_meta`!
    {
        let mut st = alice.inner.lock();
        alice.inner.take(&mut st, &gid.0, vec![b_ct501, b_ct502, c_ct501]).unwrap();
        assert_eq!(st.group(&gid.0).unwrap().unopened_meta.len(), 3);
        st.group_mut(&gid.0).unwrap().rec.leaves.push((ck.clone(), cj, 10, carol_leave));
        let bob_idx = st.group(&gid.0).unwrap().mls.members().into_iter().find(|m| m.key == bk.0).unwrap().index;
        let carrier = st.group(&gid.0).unwrap().mls.carrier().to_owned();
        let commit = {
            let State { provider, session, groups, .. } = &mut *st;
            groups.get_mut(&gid.0).unwrap().mls.commit(provider, session, Change {
                remove: vec![bob_idx], carrier: carrier.clone(), final_seqs: vec![(bk.clone(), 501)], ..Change::default()
            }).unwrap()
        };
        let pos = st.group(&gid.0).unwrap().rec.position + 1;
        let tok = alice.inner.carrier.store_epoch_gen(&carrier).token().unwrap();
        st.group_mut(&gid.0).unwrap().evict.mark_drained(pos, ep, &carrier, tok);
        if let Some(prev) = ep.checked_sub(1) { st.group_mut(&gid.0).unwrap().evict.mark_drained(pos, prev, &carrier, tok); }
        assert!(alice.inner.apply(&mut st, &gid.0, pos, &commit.entry, true, false, false, vec![bk.clone()], vec![(bk.clone(), 501)]).unwrap());
        assert!(st.record(&gid.0, &b_id501.0).unwrap().is_some(), "501 <= final_seq must open");
        assert!(st.record(&gid.0, &b_id502.0).unwrap().is_none(), "502 > final_seq must drop");
        assert!(st.record(&gid.0, &c_id501.0).unwrap().is_none(), "surviving Carol must not drain");
        assert!(st.group(&gid.0).unwrap().unopened_meta.contains_key(&(ck.clone(), cj, 501)));
        assert!(st.group(&gid.0).unwrap().author(&ck.0, cj).unwrap().epoch_skipped.is_empty());
    }
    for n in [alice, bob, carol] {
        n.shutdown().await.unwrap();
    }
}

/// R6 Astra H1 + B-L1 + R3/R4/R5: 35 forged `EpochMoved` hints never fence or clear `log.verified`; a genuine
/// `EpochMoved` hint in the SAME carrier page as excluded seq 12 and excluded `Control::Lost` fences BEFORE page
/// delivery (never emitting seq 12 or `Event::Lost`); stale pre-hint `/heads` answer is caught by `seen_heads`;
/// unblocking Plane 1 catches up, purges excluded records, and delivers allowed seq 11!
#[tokio::test(flavor = "multi_thread")]
async fn epoch_moved_forged_flood_same_page_fence_and_stale_heads() {
    let net = TestNet::new();
    let alice = net.start_mem(1).await.0;

    let bob_p1 = Arc::new(AtomicBool::new(false));
    let bob_carrier = MockCarrier::wrap(net.carrier.clone());
    let mut bob_cfg = net.config_with_mock(2, bob_carrier.clone());
    bob_cfg.post = net.post_gated(bob_p1.clone());
    let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap().0;

    let carol_p1 = Arc::new(AtomicBool::new(false));
    let carol_carrier = MockCarrier::wrap(net.carrier.clone());
    let mut carol_cfg = net.config_with_mock(3, carol_carrier.clone());
    carol_cfg.post = net.post_gated(carol_p1.clone());
    let (carol, mut carol_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), carol_cfg).await.unwrap();

    let gid = alice.create(net.settings()).unwrap();
    bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for n in [&alice, &bob, &carol] {
        n.caught_up(&gid.0).await.unwrap();
    }
    carol.inner.refresh(&gid.0, crate::logs::Check::Strict).await.unwrap();

    // 1. B-L1: Flood 35 forged `EpochMoved` hints while Carol's Plane 1 is down -> NEVER fences Carol!
    let e_start = carol.epoch(&gid.0).unwrap();
    let (log_e_id, log_e_svc, log_e_cap, ec, log_len) = {
        let st = carol.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        let lid = g.rec.log.0.clone();
        (lid.clone(), g.mls.settings().membership, st.capability(&lid).unwrap(), g.epochs[&e_start].clone(), st.logs[&lid].length())
    };
    let ckey = crate::carrier::keys::cursor_key(&gid.0, e_start, &ec.carrier_url);
    let cur0 = crate::get::<u64>(&carol.inner.read_state().provider, &ckey).unwrap().unwrap_or(0);
    carol_p1.store(true, Ordering::SeqCst);
    let log_ref: [u8; 32] = log_e_id.as_slice().try_into().unwrap();
    for i in 1..=35u64 {
        let forged = EpochMoved { epoch: e_start + 1, head: Head { log_ref, length: log_len + i, hash: [i as u8; 32], time: crate::now(), sig: Bytes(vec![0xAA; 64]) } };
        let w = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_EPOCH_MOVED, &serde_json::to_vec(&forged).unwrap()).unwrap();
        let (wpk, psig) = sf::put_signature_bytes(&ec.keys.write_sk, &ec.keys.tag, &w);
        net.carrier.put_signed(&ec.keys.tag, &wpk, &psig, w).await.unwrap();
    }
    eventually("35 forged hints pulled", Duration::from_secs(10), || {
        crate::get::<u64>(&carol.inner.read_state().provider, &ckey).unwrap().unwrap_or(0) >= cur0 + 35
    })
    .await;
    assert!(carol.inner.read_state().group(&gid.0).unwrap().at_log_head);
    assert!(!carol.inner.read_state().group(&gid.0).unwrap().rec.catchup_fenced);
    assert!(carol.send(&gid.0, &serde_json::json!({ "type": "message", "content": "carol-1" }), None).await.is_ok());

    // Unblock Carol's P1 briefly to capture a genuine pre-hint `/heads` response at length 0.
    carol_p1.store(false, Ordering::SeqCst);
    let (bk, ck) = (bob.key(), carol.key());
    let cj = carol.inner.read_state().group(&gid.0).unwrap().mls.joined(&ck.0).unwrap();
    for i in 1..=10u64 {
        bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": format!("m-{i}") }), None).await.unwrap();
    }
    eventually("10 bob msgs delivered", Duration::from_secs(10), || {
        alice.messages(&gid.0).unwrap().len() >= 11 && carol.messages(&gid.0).unwrap().len() >= 10 && carol.only_here(&gid.0).unwrap().is_empty()
    })
    .await;
    while carol_events.try_recv().is_ok() {}
    let asked_before = Instant::now();
    let stale_head = carol.inner.clients.client(&log_e_svc).unwrap().heads(&[log_e_cap]).await.unwrap().pop().unwrap();

    // 2. Suspend Carol (P1 + carrier), Bob sends allowed seq 11 -> Alice gets seq 11, then partition Bob & Alice removes Bob!
    carol_p1.store(true, Ordering::SeqCst);
    carol_carrier.set_blocked(true);
    sleep(Duration::from_millis(5)).await;
    let id11 = bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": "seq-11-ok" }), None).await.unwrap();
    eventually("Alice got seq 11", Duration::from_secs(10), || {
        alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id11) && bob.only_here(&gid.0).unwrap().is_empty()
    })
    .await;

    bob_p1.store(true, Ordering::SeqCst);
    bob_carrier.set_blocked(true);
    let items_before = net.carrier.tag_item_count(&ec.keys.tag);
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bk)).await.unwrap());
    eventually("EpochMoved uploaded", Duration::from_secs(5), || net.carrier.tag_item_count(&ec.keys.tag) > items_before).await;

    // Bob seals excluded seq 12 (chat) + seq 13 (`Control::Lost`) and uploads them right AFTER Alice's `EpochMoved`!
    let id12 = bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": "seq-12-excluded" }), None).await.unwrap();
    {
        let mut st = bob.inner.lock();
        let lost = lmk_proto::group::Control::Lost { lost: vec![Seqs { key: ck.clone(), joined: cj, seqs: Ranges::range(1, 1) }] };
        bob.inner.send_from_duties(&mut st, &gid.0, &serde_json::to_value(lost).unwrap()).unwrap();
    }
    bob_carrier.set_blocked(false);
    eventually("Bob uploaded excluded 12+13", Duration::from_secs(5), || bob.only_here(&gid.0).unwrap().is_empty()).await;

    // Resume Carol's CARRIER FIRST while P1 stays blocked -> same page contains EpochMoved + seq 11 + excluded 12/13!
    {
        let mut st = carol.inner.lock();
        let m = st.mono_ms();
        st.group_mut(&gid.0).unwrap().next_heads_check_at = m + 900_000;
        st.quiet = true;
    }
    carol_carrier.set_blocked(false);
    eventually("Carol pulled page & fenced", Duration::from_secs(5), || {
        let st = carol.inner.read_state();
        let g = st.group(&gid.0).unwrap();
        g.rec.authors.iter().find(|a| a.key == bk).is_some_and(|a| a.held.contains(12)) && !g.at_log_head
    })
    .await;
    assert!(carol.inner.read_state().logs[&log_e_id].behind_seen() && carol.inner.read_state().logs[&log_e_id].verified.is_none());
    while let Ok(ev) = carol_events.try_recv() {
        assert!(!matches!(ev, Event::Message(ref m) if m.id == id12), "excluded seq 12 delivered!");
        assert!(!matches!(ev, Event::Lost(_)), "excluded Control::Lost emitted!");
    }

    // Stale pre-hint `/heads` answer MUST NOT flip `at_log_head = true` or trigger contradiction.
    {
        let mut st = carol.inner.lock();
        let _ = carol.inner.evaluate_head_answer(&mut st, &log_e_id, asked_before, stale_head, true).unwrap();
        assert!(!st.group(&gid.0).unwrap().at_log_head && !st.logs[&log_e_id].contradicted);
    }

    // Unblock Carol's P1 -> catches up, purges excluded 12/13, delivers allowed seq 11!
    carol_p1.store(false, Ordering::SeqCst);
    timeout(Duration::from_secs(10), carol.caught_up(&gid.0)).await.unwrap().unwrap();
    assert_eq!(carol.epoch(&gid.0).unwrap(), e_start + 1);
    while let Ok(ev) = carol_events.try_recv() {
        assert!(!matches!(ev, Event::Message(ref m) if m.id == id12));
        assert!(!matches!(ev, Event::Lost(_)));
    }
    let stored: Vec<Bytes> = carol.messages(&gid.0).unwrap().into_iter().map(|m| m.id).collect();
    assert!(stored.contains(&id11) && !stored.contains(&id12));
    for n in [alice, bob, carol] {
        n.shutdown().await.unwrap();
    }
}

/// R10 H1 + R11 Neon M1/Astra M6 + Astra 6.2: Persisted `rec.catchup_fenced = true` (from verified `EpochMoved` OR
/// delayed Welcome) survives restart to block `send()` and defer `set_intro()` (zero old-epoch leaks), SQLite failure
/// while clearing `catchup_fenced` keeps fence & `pre_startup_outbox` intact, and Plane 1 recovery clears cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn catchup_fenced_survives_restart_defers_intro_and_clear_save_failure() {
    let dir = tempfile::tempdir().unwrap();
    let carol_db = dir.path().join("carol.db");
    let net = TestNet::new();
    let alice = net.start_mem(1).await.0;
    let bob = net.start_mem(2).await.0;
    let p1_block = Arc::new(AtomicBool::new(true));
    let carol_cfg = || { let mut c = net.config(3); c.post = net.post_gated(p1_block.clone()); c };

    let gid = net.join_pair(&alice, &bob).await;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), carol_cfg()).await.unwrap().0;
    carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    let e_wel = carol.epoch(&gid.0).unwrap();
    let tag_wel = carol.inner.read_state().group(&gid.0).unwrap().epochs[&e_wel].keys.tag;
    assert!(carol.inner.read_state().group(&gid.0).unwrap().rec.catchup_fenced);

    // Alice removes Bob while Carol's P1 is down; clear `tag_wel` to prove zero old-epoch leaks after Carol restarts!
    let b0 = net.carrier.tag_item_count(&tag_wel);
    assert!(alice.remove(&gid.0, std::slice::from_ref(&bob.key())).await.unwrap());
    let e_after = alice.epoch(&gid.0).unwrap();
    eventually("EpochMoved landed", Duration::from_secs(10), || net.carrier.tag_item_count(&tag_wel) > b0).await;
    bob.shutdown().await.unwrap();
    net.carrier.evict_tag(&tag_wel);

    // Restart Carol while P1 stays down -> `send()` fails closed AND `set_intro()` leaks 0 bytes onto `tag_wel`!
    carol.shutdown().await.unwrap();
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), carol_cfg()).await.unwrap().0;
    assert!(carol.inner.read_state().group(&gid.0).unwrap().rec.catchup_fenced);
    assert!(carol.send(&gid.0, &serde_json::json!({ "type": "message", "content": "blocked" }), None).await.is_err());
    carol.set_intro(&gid.0, Some("deferred-secret-intro".into())).unwrap();
    sleep(Duration::from_millis(150)).await;
    assert!(net.carrier.pull(&tag_wel, &Cursor::from_u64(0), 100).await.unwrap().items.is_empty());

    // Astra 6.2: SQLite failure when clearing `catchup_fenced` keeps fence, `pre_startup_outbox`, & `verified = None` intact!
    stop_node_tasks(&carol).await;
    let log_id = carol.inner.read_state().group(&gid.0).unwrap().rec.log.0.clone();
    {
        let mut st = carol.inner.lock();
        st.group_mut(&gid.0).unwrap().initial_head_checked = false;
        st.logs.get_mut(&log_id).unwrap().verified = None;
        st.pre_startup_outbox.insert((gid.0.clone(), e_wel, 1));
        st.carrier_out.clear();
    }
    let conn = rusqlite::Connection::open(&carol_db).unwrap();
    let rec_hex = crate::hex(&crate::rec_key(&gid.0)).to_uppercase();
    conn.execute_batch(&format!("CREATE TRIGGER f_clr BEFORE INSERT ON lmk WHEN hex(NEW.key)='{rec_hex}' BEGIN SELECT RAISE(ABORT,'clr fail'); END;")).unwrap();
    {
        let mut st = carol.inner.lock();
        let asked = Instant::now();
        assert!(st.mark_initial_head_checked_at(&gid.0, Some(asked)).is_err());
        assert!(st.mark_verified(&log_id, asked).is_err());
        let g = st.group(&gid.0).unwrap();
        assert!(g.rec.catchup_fenced && !g.head_ready() && st.logs[&log_id].verified.is_none());
        assert!(st.pre_startup_outbox.contains(&(gid.0.clone(), e_wel, 1)) && st.carrier_out.is_empty());
    }
    conn.execute_batch("DROP TRIGGER f_clr;").unwrap();
    carol.shutdown().await.unwrap();

    // Unblock P1 -> Carol catches up to `e_after`, clears `catchup_fenced`, delivers deferred intro ONLY under new epoch!
    p1_block.store(false, Ordering::SeqCst);
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), carol_cfg()).await.unwrap().0;
    let ck = carol.key();
    eventually("Carol caught up & delivered deferred intro", Duration::from_secs(15), || {
        carol.epoch(&gid.0).unwrap() >= e_after
            && !carol.inner.read_state().group(&gid.0).unwrap().rec.catchup_fenced
            && alice.intros(&gid.0).unwrap().get(&ck).map(String::as_str) == Some("deferred-secret-intro")
    })
    .await;
    assert!(net.carrier.pull(&tag_wel, &Cursor::from_u64(0), 100).await.unwrap().items.is_empty());

    // Clean restart with P1 down again -> offline send within STALE succeeds!
    carol.shutdown().await.unwrap();
    p1_block.store(true, Ordering::SeqCst);
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), carol_cfg()).await.unwrap().0;
    let ok_id = carol.send(&gid.0, &serde_json::json!({ "type": "message", "content": "clean-offline" }), None).await.unwrap();
    eventually("Alice got clean offline send", Duration::from_secs(10), || alice.messages(&gid.0).unwrap().iter().any(|m| m.id == ok_id)).await;
    alice.shutdown().await.unwrap();
    carol.shutdown().await.unwrap();
}

/// R5 Astra M7 + R6 Astra H3 + Neon R6 L1 + R6 Astra M2: Transient `node/delivered/` & `node/notify/` errors during
/// self-removal survive restart alongside healthy `gid2`, deliver final messages (including previously ended Bob's
/// allowed seq 2 behind missing seq 1!) BEFORE forgetting, and preserve `Event::Removed { by: Some(alice) }`.
#[tokio::test(flavor = "multi_thread")]
async fn self_removal_delivery_and_forget_retry_across_restart_and_ended_author() {
    let dir = tempfile::tempdir().unwrap();
    let carol_db = dir.path().join("carol.db");
    let net = TestNet::new();
    let alice = net.start_mem(1).await.0;
    let bob = net.start_mem(2).await.0;
    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;

    let gid1 = alice.create(net.settings()).unwrap();
    let gid2 = alice.create(net.settings()).unwrap();
    // Carol joins BEFORE Bob so Bob starts with `baseline_exact = true, baseline = 0`.
    carol.join(&alice.invite(&gid1.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    bob.join(&alice.invite(&gid1.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    carol.join(&alice.invite(&gid2.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
    for g in [&gid1, &gid2] {
        alice.caught_up(&g.0).await.unwrap();
        carol.caught_up(&g.0).await.unwrap();
    }
    bob.caught_up(&gid1.0).await.unwrap();
    assert!(!carol.inner.read_state().group(&gid2.0).unwrap().deliver_retry_needed);

    let (ak, bk, ck) = (alice.key(), bob.key(), carol.key());
    let bj = carol.inner.read_state().group(&gid1.0).unwrap().mls.joined(&bk.0).unwrap();
    let ep_e = carol.epoch(&gid1.0).unwrap();
    let tag_e = carol.inner.read_state().group(&gid1.0).unwrap().epochs[&ep_e].keys.tag;
    carol.shutdown().await.unwrap();

    // Bob sends seq 1 (evicted from carrier!) + seq 2 (kept so Carol holds seq 2 behind missing seq 1).
    let b1 = bob.send(&gid1.0, &serde_json::json!({ "type": "message", "content": "b1-drop" }), None).await.unwrap();
    eventually("Alice got b1", Duration::from_secs(5), || alice.messages(&gid1.0).unwrap().iter().any(|m| m.id == b1) && bob.only_here(&gid1.0).unwrap().is_empty()).await;
    net.carrier.evict_tag(&tag_e);
    let b2 = bob.send(&gid1.0, &serde_json::json!({ "type": "message", "content": "b2-keep" }), None).await.unwrap();
    eventually("Alice got b2", Duration::from_secs(5), || alice.messages(&gid1.0).unwrap().iter().any(|m| m.id == b2) && bob.only_here(&gid1.0).unwrap().is_empty()).await;

    let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap().0;
    eventually("Carol holds b2 behind missing b1", Duration::from_secs(5), || {
        carol.inner.read_state().group(&gid1.0).unwrap().author(&bk.0, bj).is_some_and(|a| a.held.contains(2) && !a.delivered.contains(2))
    })
    .await;
    carol.shutdown().await.unwrap();

    // 3-commit sequence while Carol is offline: remove Bob (`final_seq=2`), ordinary update, Alice final msg + remove Carol!
    assert!(alice.remove(&gid1.0, std::slice::from_ref(&bk)).await.unwrap());
    let d1 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[95; 32]).verifying_key().to_bytes().to_vec());
    assert!(alice.change_settings(&gid1.0, |s| s.admitted.push(d1.clone())).await.unwrap());
    let msg_final = alice.send(&gid1.0, &serde_json::json!({ "type": "message", "content": "final-a" }), None).await.unwrap();
    eventually("final-a uploaded", Duration::from_secs(5), || alice.only_here(&gid1.0).unwrap().is_empty()).await;
    assert!(alice.remove(&gid1.0, std::slice::from_ref(&ck)).await.unwrap());

    // Inject transient `node/delivered/` error -> Carol persists inactive `gid1` without forgetting!
    let conn = rusqlite::Connection::open(&carol_db).unwrap();
    conn.execute_batch("CREATE TRIGGER f_del BEFORE INSERT ON lmk WHEN substr(NEW.key,1,15)=CAST('node/delivered/' AS BLOB) BEGIN SELECT RAISE(ABORT,'del fail'); END;").unwrap();
    let (carol, _) = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    eventually("inactive gid1 persisted", Duration::from_secs(10), || {
        carol.inner.read_state().groups.get(&gid1.0).is_some_and(|g| !g.mls.active() && g.deliver_retry_needed)
    })
    .await;
    carol.shutdown().await.unwrap();

    // Swap trigger to `node/notify/` and restart Carol -> `Node::start()` MUST succeed without `UseAfterEviction`,
    // deliver BOTH Bob's allowed seq 2 (with missing [1], zero Lost for ended Bob) AND Alice's `msg_final`, then on
    // trigger drop forget `gid1` with `by: Some(alice)` while keeping healthy `gid2` operational!
    conn.execute_batch(
        "DROP TRIGGER f_del; CREATE TRIGGER f_not BEFORE INSERT ON lmk WHEN substr(NEW.key,1,12)=CAST('node/notify/' AS BLOB) BEGIN SELECT RAISE(ABORT,'not fail'); END;",
    ).unwrap();
    let (carol, mut c_ev) = Node::start(SqliteProvider::open(&carol_db).unwrap(), net.config(3)).await.unwrap();
    let (mut got_b2, mut got_final, mut bob_lost) = (None, false, false);
    timeout(Duration::from_secs(10), async {
        while got_b2.is_none() || !got_final {
            match c_ev.recv().await.unwrap() {
                Event::Message(m) if m.group == gid1 && m.id == b2 => got_b2 = Some(m),
                Event::Message(m) if m.group == gid1 && m.id == msg_final => got_final = true,
                Event::Lost(l) if l.group == gid1 && l.messages.iter().any(|m| m.from.key == bk) => bob_lost = true,
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    assert!(got_b2.unwrap().missing.iter().any(|s| s.key == bk && s.seqs.contains(1)) && !bob_lost);
    assert!(carol.inner.read_state().groups.contains_key(&gid1.0));

    conn.execute_batch("DROP TRIGGER f_not;").unwrap();
    let mut saw_removed = false;
    timeout(Duration::from_secs(10), async {
        while let Some(ev) = c_ev.recv().await {
            if let Event::Removed { group, by, .. } = ev && group == gid1 {
                saw_removed = by.as_ref().is_some_and(|m| m.key == ak);
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(saw_removed && !carol.inner.read_state().groups.contains_key(&gid1.0));

    let g2_msg = alice.send(&gid2.0, &serde_json::json!({ "type": "message", "content": "gid2-ok" }), None).await.unwrap();
    eventually("gid2 healthy", Duration::from_secs(10), || carol.messages(&gid2.0).unwrap().iter().any(|m| m.id == g2_msg)).await;
    assert!(!carol.inner.read_state().group(&gid2.0).unwrap().deliver_retry_needed);
    for n in [alice, bob, carol] {
        n.shutdown().await.unwrap();
    }
}

/// R6 Opus M1/Neon M1/Astra M7 + R10 H2/M3: Retiring own outbox row unblocking `EvictPull` immediately follows
/// `ReadGroup` to deliver `e+1`; failed hint `/read` resets `next_heads_check_at`; consecutive removals on the SAME
/// URL where Commit 1 has a failing prior tag STILL pull healthy `tag_{e+1}` on Commit 2!
#[tokio::test(flavor = "multi_thread")]
async fn outbox_unblock_follows_read_group_and_mixed_pass_prior_tag_fail() {
    // 1. Retiring own outbox unblocking `EvictPull` follows `ReadGroup`; failed hint `/read` recovers via heads timer.
    {
        let net = TestNet::new();
        let alice = net.start_mem(1).await.0;
        let bob_mock = MockCarrier::wrap(net.carrier.clone());
        let fail_reads = Arc::new(AtomicUsize::new(0));
        let mut bob_cfg = net.config_with_mock(2, bob_mock.clone());
        {
            let base = net.post();
            let fr = fail_reads.clone();
            bob_cfg.post = Arc::new(move |d, r, b| {
                let base = base.clone();
                let fail = r == "/read" && fr.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_ok();
                Box::pin(async move { if fail { anyhow::bail!("transient /read") } else { base(d, r, b).await } })
            });
        }
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap().0;
        let carol = net.start_mem(3).await.0;
        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        for n in [&alice, &bob, &carol] { n.caught_up(&gid.0).await.unwrap(); }
        let ck = carol.key();
        carol.shutdown().await.unwrap();

        let e0 = bob.epoch(&gid.0).unwrap();
        { let mut st = bob.inner.lock(); let m = st.mono_ms(); st.group_mut(&gid.0).unwrap().next_heads_check_at = m + 900_000; st.quiet = true; }
        bob_mock.set_puts_blocked(true);
        bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": "bob-hold" }), None).await.unwrap();
        assert!(alice.remove(&gid.0, std::slice::from_ref(&ck)).await.unwrap());
        eventually("Bob waiting on own outbox", Duration::from_secs(5), || {
            let st = bob.inner.read_state();
            let g = st.group(&gid.0).unwrap();
            let pos = g.rec.position + 1;
            g.mls.epoch() == e0 && g.evict.is_waiting() && g.evict.is_drained(pos, e0) && g.evict.is_drained(pos, e0.saturating_sub(1))
        })
        .await;
        let m_e1 = alice.send(&gid.0, &serde_json::json!({ "type": "message", "content": "e1-msg" }), None).await.unwrap();
        bob_mock.set_puts_blocked(false);
        eventually("Bob followed ReadGroup & delivered e1", Duration::from_secs(5), || {
            bob.epoch(&gid.0).unwrap() == e0 + 1 && bob.inner.read_state().group(&gid.0).unwrap().at_log_head && bob.messages(&gid.0).unwrap().iter().any(|m| m.id == m_e1)
        })
        .await;

        // Failed hint `/read` resets `next_heads_check_at` so `heads_safety_loop` recovers promptly!
        { let mut st = bob.inner.lock(); let m = st.mono_ms(); st.group_mut(&gid.0).unwrap().next_heads_check_at = m + 900_000; st.quiet = true; }
        fail_reads.store(1, Ordering::SeqCst);
        let d2 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[92; 32]).verifying_key().to_bytes().to_vec());
        alice.change_settings(&gid.0, |s| s.admitted.push(d2.clone())).await.unwrap();
        let m_e2 = alice.send(&gid.0, &serde_json::json!({ "type": "message", "content": "e2-msg" }), None).await.unwrap();
        eventually("heads_safety_loop recovered after failed hint read", Duration::from_secs(10), || {
            bob.epoch(&gid.0).unwrap() == e0 + 2 && bob.inner.read_state().group(&gid.0).unwrap().at_log_head && bob.messages(&gid.0).unwrap().iter().any(|m| m.id == m_e2)
        })
        .await;
        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    // 2. R10 H2/M3: Consecutive removals on SAME URL with failing `tag_prev` on Commit 1 STILL pull healthy `tag_1` on Commit 2!
    {
        let dir = tempfile::tempdir().unwrap();
        let carol_db = dir.path().join("carol.db");
        let net = TestNet::new();
        let url = "https://same-carrier.r10.example".to_owned();
        let shared = MemoryCarrier::new();
        let carol_mock = MockCarrier::wrap(shared.clone());
        let fail_tag: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
        let fail_active = Arc::new(AtomicBool::new(false));
        {
            let ft = fail_tag.clone();
            let fa = fail_active.clone();
            carol_mock.set_pull_hook(Some(Arc::new(move |tag, _, _| {
                (fa.load(Ordering::SeqCst) && ft.lock().unwrap().is_some_and(|t| t == *tag))
                    .then(|| Err(CarrierError::Transport("prior tag failing".into())))
            })));
        }
        let mk_cfg = |seed: u8, c: Arc<dyn EnvelopeCarrier>| {
            let mut cfg = net.config(seed);
            let base = cfg.carriers.clone();
            let u = url.clone();
            cfg.carriers = Arc::new(move |t: &str| if t == u { Ok(c.clone()) } else { (base)(t) });
            cfg
        };
        let sh_arc: Arc<dyn EnvelopeCarrier> = Arc::new(shared);
        let c_arc: Arc<dyn EnvelopeCarrier> = Arc::new(carol_mock);
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), mk_cfg(1, sh_arc.clone())).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), mk_cfg(2, sh_arc.clone())).await.unwrap().0;
        let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), mk_cfg(3, c_arc.clone())).await.unwrap().0;
        let dave = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), mk_cfg(4, sh_arc)).await.unwrap().0;

        let gid = alice.create(Settings { carrier: Some(Carrier::Mailbox { url: url.clone(), rest: Default::default() }), ..net.settings() }).unwrap();
        for p in [&bob, &carol, &dave] { p.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap(); }
        for n in [&alice, &bob, &carol, &dave] { n.caught_up(&gid.0).await.unwrap(); }
        let ep_prev = carol.epoch(&gid.0).unwrap();
        *fail_tag.lock().unwrap() = Some(carol.inner.read_state().group(&gid.0).unwrap().epochs[&ep_prev].keys.tag);
        let d92 = Bytes(ed25519_dalek::SigningKey::from_bytes(&[92; 32]).verifying_key().to_bytes().to_vec());
        alice.change_settings(&gid.0, |s| s.admitted.push(d92.clone())).await.unwrap();
        for n in [&alice, &bob, &carol, &dave] { n.caught_up(&gid.0).await.unwrap(); }
        let ep_cur = carol.epoch(&gid.0).unwrap();
        let (bk, dk) = (bob.key(), dave.key());
        carol.shutdown().await.unwrap();

        alice.remove(&gid.0, std::slice::from_ref(&bk)).await.unwrap();
        dave.caught_up(&gid.0).await.unwrap();
        let dave_ok = dave.send(&gid.0, &serde_json::json!({ "type": "message", "content": "dave-tag-e1" }), None).await.unwrap();
        eventually("Alice got dave_ok", Duration::from_secs(10), || alice.messages(&gid.0).unwrap().iter().any(|m| m.id == dave_ok)).await;
        alice.remove(&gid.0, std::slice::from_ref(&dk)).await.unwrap();
        let ep_2 = alice.epoch(&gid.0).unwrap();

        fail_active.store(true, Ordering::SeqCst);
        let carol = Node::start(SqliteProvider::open(&carol_db).unwrap(), mk_cfg(3, c_arc)).await.unwrap().0;
        eventually("Commit 1 drained healthy tag_cur", Duration::from_secs(10), || {
            let st = carol.inner.read_state();
            let g = st.group(&gid.0).unwrap();
            let pos = g.rec.position + 1;
            g.mls.epoch() == ep_cur && g.evict.is_drained(pos, ep_cur) && !g.evict.is_drained(pos, ep_prev) && g.evict.is_waiting_at(pos) && !g.evict.is_in_flight()
        })
        .await;
        carol.inner.mono.advance(EVICT_WAIT_MS + 1_000);
        carol.inner.poke.notify_one();
        eventually("Commit 2 pulled healthy tag_1 & delivered dave_ok", Duration::from_secs(15), || {
            carol.epoch(&gid.0).unwrap() >= ep_2 && carol.messages(&gid.0).unwrap().iter().any(|m| m.id == dave_ok)
        })
        .await;
        for n in [alice, bob, carol, dave] { n.shutdown().await.unwrap(); }
    }
}
