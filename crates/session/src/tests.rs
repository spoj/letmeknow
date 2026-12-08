//! Session processes in one test process, each in a home of its own (sessions may share one), talking to a local
//! dual-plane `lmk-serve` backend (`TestBackend`) over HTTPS with a self-signed certificate.

use anyhow::Result;
use lmk_carrier::{EgressPolicy, parse_proxy_url, root_store_from_pem};
use lmk_membership::client::{DirectorySource, ResolvedDirectory};
use lmk_proto::directory::Directory;
use lmk_testing::{TestBackend, free_port};
use n0_future::boxed::BoxFuture;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};
use tokio::sync::{mpsc, oneshot};

use crate::cli::{Command, Request, session_dir};
use crate::session::Config;

const WAIT: Duration = Duration::from_secs(60);

struct World {
    _backend: TestBackend,
    network: crate::Network,
    root: tempfile::TempDir,
    domain: String,
    key: String,
}

async fn world(test: &str) -> World {
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_test_writer().try_init();
    let root = tempfile::Builder::new().prefix(&format!("lmk-session-{test}-")).tempdir().unwrap();
    let backend = TestBackend::start().await;
    let domain = backend.domain().to_owned();
    let key = hex::encode(backend.directory().unwrap().key);
    let roots = root_store_from_pem(Some(backend.ca_pem().as_bytes())).unwrap();
    let network = crate::Network::with_roots(root.path(), roots, EgressPolicy::AllowLoopback, None).unwrap();
    World { _backend: backend, network, root, domain, key }
}

struct Agent {
    name: String,
    home: PathBuf,
    fp: String,
    events: mpsc::UnboundedReceiver<String>,
    stop: Option<oneshot::Sender<()>>,
    done: Option<tokio::task::JoinHandle<()>>,
    ready: Value,
    told: BTreeSet<String>,
}

impl World {
    async fn start(&self, name: &str) -> Agent {
        self.start_in(name, name).await
    }

    async fn start_in(&self, home: &str, name: &str) -> Agent {
        self.launch(self.config(home, name), usize::MAX).await
    }

    async fn start_new(&self, home: &str) -> Agent {
        let dir = crate::new_session(&self.root.path().join(home)).unwrap();
        self.start_in(home, &dir.file_name().unwrap().to_string_lossy()).await
    }

    fn device(&self, home: &str) -> Value {
        let key = crate::device(&self.root.path().join(home)).unwrap();
        json!({ "fp": lmk_node::fp(key.verifying_key().as_bytes()) })
    }

    fn config(&self, home: &str, name: &str) -> Config {
        Config {
            dir: session_dir(&self.root.path().join(home), name).unwrap(),
            device: self.root.path().join(home),
            membership: self.domain.clone(),
            detached: false,
        }
    }

    async fn open_session(&self, config: Config) -> (crate::session::Session, mpsc::UnboundedReceiver<lmk_node::Event>) {
        self.open_session_with_carriers(config, self.network.carriers.clone()).await
    }

    async fn open_session_with_carriers(
        &self,
        config: Config,
        carriers: lmk_node::CarrierFactory,
    ) -> (crate::session::Session, mpsc::UnboundedReceiver<lmk_node::Event>) {
        let db = crate::store::open(&config.dir.join("session.db")).unwrap();
        let provider = lmk_core::provider::SqliteProvider::open(&config.dir.join("session.db")).unwrap();
        let node_config = lmk_node::Config {
            home: config.membership.clone(),
            post: self.network.post.clone(),
            resolve: self.network.resolve.clone(),
            carriers,
            device: crate::device(&config.device).unwrap(),
        };
        let (node, events) = lmk_node::Node::start(provider, node_config).await.unwrap();
        let held = Arc::new(crate::lock::SessionLock::try_acquire(&config.dir).unwrap());
        let membership = lmk_proto::group::Service::Serve { key: lmk_proto::Bytes(hex::decode(&self.key).unwrap()), domain: self.domain.clone(), rest: Default::default() };
        (crate::session::Session::open(config, db, node, held, membership).await.unwrap(), events)
    }

    async fn launch(&self, config: Config, messages: usize) -> Agent {
        let home = config.dir.parent().unwrap().parent().unwrap().to_path_buf();
        let name = config.dir.file_name().unwrap().to_string_lossy().into_owned();
        let (out, events) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel::<()>();
        let (network, at) = (self.network.clone(), home.clone());
        let done = tokio::task::spawn_local(async move {
            let mut written = 0;
            let print = move |line: String| {
                if serde_json::from_str::<Value>(&line).unwrap()["type"] == "message" {
                    written += 1;
                    if written > messages {
                        return Err(std::io::ErrorKind::BrokenPipe.into());
                    }
                }
                drop(out.send(line));
                Ok(())
            };
            crate::listen(config, &at, network, print, async { drop(stopped.await) }).await.unwrap();
        });
        let mut agent = Agent { name, home, fp: String::new(), events, stop: Some(stop), done: Some(done), ready: Value::Null, told: BTreeSet::new() };
        let ready = agent.expect("ready").await;
        assert!(keys(&ready).is_superset(&keys(&json!({ "type": 0, "fp": 0, "bin": 0, "membership": 0 }))), "{ready}");
        agent.fp = ready["fp"].as_str().unwrap().into();
        agent.ready = ready;
        agent
    }
}

impl Agent {
    async fn cmd(&self, args: &[&str]) -> Result<Value> {
        let home = self.home.to_str().unwrap();
        let base = ["letmeknow", "--home", home, "--session", self.name.as_str()];
        let cli = crate::cli::parse(base.iter().chain(args))?;
        let Command::Request(request) = cli.command else { panic!("not a request") };
        crate::cli::call(&self.home, &self.name, request).await
    }

    async fn expect(&mut self, kind: &str) -> Value {
        self.expect_any(&[kind]).await
    }

    fn log(&self) -> Vec<String> {
        let log = std::fs::read_to_string(session_dir(&self.home, &self.name).unwrap().join("log.jsonl")).unwrap_or_default();
        log.lines().map(str::to_owned).collect()
    }

    fn log_values(&self) -> Vec<Value> {
        self.log().into_iter().filter_map(|l| serde_json::from_str(&l).ok()).collect()
    }

    async fn told(&mut self, kinds: &[&str]) -> Value {
        let start = std::time::Instant::now();
        loop {
            for line in self.log() {
                let event: Value = serde_json::from_str(&line).unwrap();
                if kinds.iter().any(|kind| event["type"] == *kind) && self.told.insert(line) {
                    return event;
                }
            }
            assert!(start.elapsed() < WAIT, "{}: no {kinds:?} event", self.name);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn expect_any(&mut self, kinds: &[&str]) -> Value {
        loop {
            let Ok(line) = tokio::time::timeout(WAIT, self.events.recv()).await else {
                panic!("{}: no {kinds:?} event; status: {:?}", self.name, self.cmd(&["groups"]).await);
            };
            let event: Value = serde_json::from_str(&line.unwrap()).unwrap();
            if kinds.iter().any(|kind| event["type"] == *kind) {
                return event;
            }
        }
    }

    async fn printed(&mut self) -> Vec<Value> {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut printed = Vec::new();
        while let Ok(line) = self.events.try_recv() {
            printed.push(serde_json::from_str(&line).unwrap());
        }
        printed
    }

    async fn stop(&mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        self.done.take().unwrap().await.unwrap();
    }
}

fn keys(value: &Value) -> BTreeSet<String> {
    value.as_object().unwrap().keys().cloned().collect()
}

fn local<F: std::future::Future>(test: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    tokio::task::LocalSet::new().block_on(&runtime, test)
}

async fn pair(world: &World) -> (Agent, Agent, String) {
    let mut alice = world.start("alice").await;
    let bob = world.start("bob").await;
    let invite = alice.cmd(&["invite"]).await.unwrap();
    assert_eq!(keys(&invite), keys(&json!({ "link": 0, "group": 0, "expires": 0 })));
    let link = invite["link"].as_str().unwrap();
    assert!(link.starts_with("https://letmeknow.dev/i#17."));
    let joined = bob.cmd(&["join", link]).await.unwrap();
    assert_eq!(joined["group"], invite["group"]);
    assert_eq!(joined["members"].as_array().unwrap().len() + joined["offline"].as_u64().unwrap_or(0) as usize, 2);
    let event = alice.told(&["joined"]).await;
    assert_eq!((&event["member"], &event["by"]), (&json!(bob.fp), &json!("you")));
    (alice, bob, invite["group"].as_str().unwrap().to_owned())
}

fn holding(dir: &Path, secret: &str) -> Vec<PathBuf> {
    ["session.db", "session.db-wal", "log.jsonl"]
        .map(|name| dir.join(name))
        .into_iter()
        .filter(|path| std::fs::read(path).unwrap_or_default().windows(secret.len()).any(|w| w == secret.as_bytes()))
        .collect()
}

async fn until(ask: impl AsyncFn() -> Value, accept: impl Fn(&Value) -> bool) -> Value {
    let end = std::time::Instant::now() + WAIT;
    loop {
        let answer = ask().await;
        if accept(&answer) || std::time::Instant::now() > end {
            return answer;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_notify_empty(db_path: &Path) {
    let p = db_path.to_path_buf();
    let empty = until(
        || async {
            let prov = lmk_core::provider::SqliteProvider::open(&p).unwrap();
            json!(prov.list_prefix(b"node/notify/").unwrap().is_empty())
        },
        |v| v.as_bool() == Some(true),
    )
    .await;
    assert_eq!(empty, json!(true), "node/notify/* did not drain");
}

async fn drive_until_removed(world: &World, config: Config) -> lmk_node::Event {
    let (raw_session, mut raw_events) = world.open_session(config).await;
    let ev = loop {
        let e = tokio::time::timeout(WAIT, raw_events.recv()).await.unwrap().unwrap();
        if matches!(e, lmk_node::Event::Removed { .. }) {
            break e;
        }
    };
    drop(raw_events);
    raw_session.shutdown().await;
    drop(raw_session);
    ev
}

fn attached(agent: &Agent) -> (mpsc::UnboundedReceiver<Value>, tokio::task::JoinHandle<Result<()>>) {
    let (out, printed) = mpsc::unbounded_channel();
    let (home, name) = (agent.home.clone(), agent.name.clone());
    let reading = tokio::task::spawn_local(async move {
        crate::cli::attach(&home, &name, |line| {
            drop(out.send(serde_json::from_str(&line).unwrap()));
            Ok(())
        })
        .await
    });
    (printed, reading)
}

async fn read(printed: &mut mpsc::UnboundedReceiver<Value>) -> Value {
    tokio::time::timeout(WAIT, printed.recv()).await.expect("a line").expect("the reader runs")
}

async fn add_and_remove(world: &World, alice: &mut Agent, group: &str) {
    let mut dave = world.start("dave").await;
    let link = alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap();
    dave.cmd(&["join", link["link"].as_str().unwrap()]).await.unwrap();
    alice.told(&["joined"]).await;
    alice.cmd(&["remove", &dave.fp]).await.unwrap();
    dave.told(&["removed"]).await;
    dave.stop().await;
}

struct GatedWatchCarrier {
    inner: Arc<dyn lmk_carrier::EnvelopeCarrier>,
}

impl lmk_carrier::EnvelopeCarrier for GatedWatchCarrier {
    fn put_signed<'a>(&'a self, tag: &'a [u8; 32], write_pk: &'a [u8; 32], sig: &'a [u8; 64], wire: Vec<u8>) -> lmk_carrier::BoxFuture<'a, Result<Option<String>, lmk_carrier::CarrierError>> {
        self.inner.put_signed(tag, write_pk, sig, wire)
    }
    fn pull<'a>(&'a self, tag: &'a [u8; 32], cursor: &'a lmk_carrier::Cursor, limit: usize) -> lmk_carrier::BoxFuture<'a, Result<lmk_carrier::PullPage, lmk_carrier::CarrierError>> {
        self.inner.pull(tag, cursor, limit)
    }
    fn watch<'a>(&'a self, _tags: &'a [([u8; 32], lmk_carrier::Cursor)], timeout: Duration) -> lmk_carrier::BoxFuture<'a, Result<lmk_carrier::WatchResult, lmk_carrier::CarrierError>> {
        Box::pin(async move {
            tokio::time::sleep(timeout).await;
            Ok(lmk_carrier::WatchResult { ready: Vec::new(), store_epoch: None })
        })
    }
}

fn watch_muted_carriers(inner: lmk_node::CarrierFactory) -> lmk_node::CarrierFactory {
    Arc::new(move |url: &str| Ok(Arc::new(GatedWatchCarrier { inner: inner(url)? }) as Arc<dyn lmk_carrier::EnvelopeCarrier>))
}

// 1. Core messaging: wakeups, log ordering, truncation, 16 MiB cap, reply_to control filtering,
// private/long-name attachments, redaction/scrubbing, malformed peer payloads, and offline causal catch-up.
#[test]
fn messaging_wakeups_attachments_truncation_and_scrubbing() {
    local(async {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let world = world("msg-core").await;
        let (mut alice, mut bob, group) = pair(&world).await;
        {
            let db = rusqlite::Connection::open(session_dir(&alice.home, "alice").unwrap().join("session.db")).unwrap();
            db.busy_timeout(lmk_core::provider::BUSY).unwrap();
            let raw: Vec<u8> = db.query_row("SELECT value FROM lmk WHERE key >= ?1 AND key < ?2", [b"node/message/".as_slice(), b"node/message0".as_slice()], |r| r.get(0)).unwrap();
            let ctrl_id: lmk_proto::Bytes = serde_json::from_value(serde_json::from_slice::<Value>(&raw).unwrap()["id"].clone()).unwrap();
            assert!(alice.cmd(&["send", "--reply-to", &hex::encode(&ctrl_id.0), "no"]).await.unwrap_err().to_string().contains("no message"));
        }

        assert!(alice.ready["log"].as_str().unwrap().ends_with("log.jsonl"));

        // Oversized message refused.
        let big = "x".repeat(16 << 20);
        assert!(alice.cmd(&["send", "--to", &bob.fp, &big]).await.unwrap_err().to_string().contains("members take"));

        // Non-waking message goes to log only; addressed --to wakes with ["you"] and short id.
        let sent = bob.cmd(&["send", "the build is green"]).await.unwrap();
        assert!(sent["id"].is_string() && sent.get("pos").is_none());
        assert!(alice.printed().await.iter().all(|e| e["type"] != "message"));
        let first = alice.told(&["message"]).await;
        assert_eq!((first["content"].as_str(), first.get("to")), (Some("the build is green"), None));

        bob.cmd(&["send", "--to", &alice.fp, "can you deploy?"]).await.unwrap();
        let second = alice.expect("message").await;
        assert_eq!((second["content"].as_str(), &second["to"], second["from"].as_str()), (Some("can you deploy?"), &json!(["you"]), Some(bob.fp.as_str())));
        assert_eq!(keys(&second), keys(&json!({ "type": 0, "group": 0, "id": 0, "seq": 0, "from": 0, "to": 0, "content": 0, "sent_at": 0, "at": 0 })));
        assert_eq!(alice.told(&["message"]).await, second);
        assert_eq!(second["seq"].as_u64(), first["seq"].as_u64().map(|s| s + 1));
        assert_eq!((second["group"].as_str(), second["id"].as_str().unwrap().len()), (Some(group.as_str()), crate::short::ID));

        // --reply-to wakes original sender and accepts prefix.
        let id = second["id"].as_str().unwrap();
        alice.cmd(&["send", "--reply-to", &id[..4], "on it"]).await.unwrap();
        assert_eq!(bob.expect("message").await["reply_to"], id);

        // --urgent wakes peer, never wakes sender.
        alice.cmd(&["send", "--urgent", "deploying"]).await.unwrap();
        assert_eq!(bob.expect("message").await["content"], "deploying");
        assert!(alice.printed().await.iter().all(|e| e["type"] != "message"));

        // Long message prints cut with `truncated: true`, logged whole.
        let long_text = "中".repeat(crate::short::CONTENT);
        bob.cmd(&["send", "--to", &alice.fp, &long_text]).await.unwrap();
        let printed_long = alice.expect("message").await;
        assert_eq!((printed_long["content"].as_str().unwrap(), &printed_long["truncated"]), (&long_text[..long_text.floor_char_boundary(crate::short::CONTENT)], &json!(true)));
        let logged_long = alice.told(&["message"]).await;
        assert_eq!((logged_long["content"].as_str(), logged_long.get("truncated")), (Some(long_text.as_str()), None));

        // Private 0600 attachment + long filename suffix + scrubbing (secret only in log/file, sender keeps own).
        let secret_txt = "the vault code is 7-tangerine-42";
        bob.cmd(&["send", "--to", &alice.fp, secret_txt]).await.unwrap();
        assert_eq!(alice.expect("message").await["content"], secret_txt);
        alice.cmd(&["groups"]).await.unwrap();
        let alice_dir = session_dir(&alice.home, "alice").unwrap();
        assert_eq!(holding(&alice_dir, secret_txt), vec![alice_dir.join("log.jsonl")]);

        let secret_att = "the vault key is 9-apricot-71";
        let encoded_att = URL_SAFE_NO_PAD.encode(secret_att);
        let long_name = format!("{}.txt", "a".repeat(250));
        let att_file = world.root.path().join(&long_name);
        std::fs::write(&att_file, secret_att).unwrap();
        let sent_att = bob.cmd(&["send", "--to", &alice.fp, "--attach", att_file.to_str().unwrap(), "the key"]).await.unwrap();
        let got_att = alice.expect("message").await;
        assert_eq!((got_att["id"].as_str(), got_att["attachment"]["name"].as_str()), (sent_att["id"].as_str(), Some(long_name.as_str())));
        let saved_att = Path::new(got_att["attachment"]["path"].as_str().unwrap());
        assert!(saved_att.to_str().unwrap().ends_with("aaa.txt"));
        assert_eq!(std::fs::read_to_string(saved_att).unwrap(), secret_att);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(saved_att).unwrap().permissions().mode() & 0o777, 0o600);
        }
        alice.cmd(&["send", "--reply-to", got_att["id"].as_str().unwrap(), "got it"]).await.unwrap();
        assert_eq!(bob.expect("message").await["content"], "got it");
        assert!(holding(&alice_dir, &encoded_att).is_empty() && holding(&alice_dir, secret_att).is_empty());
        assert!(!holding(&session_dir(&bob.home, "bob").unwrap(), &encoded_att).is_empty());

        // Malformed peer payload (`to` / `attachment` wrong shape) shows without them and survives restart.
        let mallory_link = alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap().to_owned();
        let (mallory, _mev) = lmk_node::Node::start(
            lmk_core::provider::SqliteProvider::open(":memory:".as_ref()).unwrap(),
            lmk_node::Config {
                home: world.domain.clone(), post: world.network.post.clone(),
                resolve: world.network.resolve.clone(), carriers: world.network.carriers.clone(),
                device: ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
            },
        ).await.unwrap();
        let mgid = mallory.join(&lmk_proto::links::Invite::parse(&mallory_link).unwrap(), None).await.unwrap();
        mallory.send(&mgid.0, &json!({ "type": "message", "content": "malformed-ok", "to": "all", "attachment": { "name": 7 } }), None).await.unwrap();
        let got_mal = until(|| async { json!(alice.log_values()) }, |v| v.as_array().unwrap().iter().any(|e| e["content"] == "malformed-ok")).await;
        let mal_ev = got_mal.as_array().unwrap().iter().find(|e| e["content"] == "malformed-ok").unwrap();
        assert!(mal_ev.get("to").is_none() && mal_ev.get("attachment").is_none());
        mallory.shutdown().await.unwrap();

        // Offline causal delivery + `sent_at` timestamp + scrub on removal.
        bob.stop().await;
        let before = lmk_node::now();
        let m1 = alice.cmd(&["send", "--urgent", "offline-1"]).await.unwrap()["id"].clone();
        let m2 = alice.cmd(&["send", "--urgent", "offline-2"]).await.unwrap()["id"].clone();
        let mut bob = world.start("bob").await;
        let g1 = bob.expect("message").await;
        let g2 = bob.expect("message").await;
        assert_eq!([g1["id"].clone(), g2["id"].clone()], [m1, m2]);
        assert!(g1.get("missing").is_none() && g2.get("missing").is_none());
        let sent_at = g1["sent_at"].as_str().unwrap();
        assert!(crate::short::iso(before).as_str() <= sent_at && sent_at <= crate::short::iso(lmk_node::now()).as_str());

        alice.cmd(&["remove", &bob.fp]).await.unwrap();
        bob.told(&["removed"]).await;
        assert!(holding(&session_dir(&bob.home, "bob").unwrap(), secret_txt).is_empty());
        alice.cmd(&["leave", "--end"]).await.unwrap();
        let log = until(|| async { json!(alice.log()) }, |l| l.as_array().unwrap().iter().all(|s| !s.as_str().unwrap().contains(r#""type":"message""#))).await;
        assert!(log.as_array().unwrap().iter().all(|l| !l.as_str().unwrap().contains(&group) || l.as_str().unwrap().contains(r#""type":"removed""#)));
    });
}

// 2. Membership, groups, intro, admins/admitted devices, invite --for, send --only,
// remove --device, and stopped-admin catchup before removal.
#[test]
fn membership_admins_devices_intro_invite_for_and_send_only() {
    local(async {
        let world = world("membership-all").await;
        let (mut alice, mut bob, group) = pair(&world).await;

        let (alices, bobs) = (world.device("alice"), world.device("bob"));
        assert_ne!(alices["fp"], bobs["fp"]);

        // `groups` filtering, unknown group error, and `intro` validation/propagation/clear.
        let other = alice.cmd(&["invite"]).await.unwrap()["group"].as_str().unwrap().to_owned();
        assert_eq!(alice.cmd(&["groups"]).await.unwrap()["groups"].as_array().unwrap().len(), 2);
        assert_eq!(alice.cmd(&["groups", &format!("--group={}", &group[..8])]).await.unwrap()["groups"][0]["group"], group);
        assert!(alice.cmd(&["groups", "--group", "nope"]).await.unwrap_err().to_string().contains("unknown group nope"));
        alice.cmd(&["leave", &format!("--group={}", &other[..8])]).await.unwrap();

        assert!(alice.cmd(&["intro", &"x".repeat(281)]).await.unwrap_err().to_string().contains("at most 280 bytes"));
        assert_eq!(alice.cmd(&["intro", "budget agent"]).await.unwrap()["intro"], "budget agent");
        let intro_of = |m: &Value, fp: &str| m["members"].as_array().unwrap().iter().find(|x| x["fp"] == fp).map(|x| x["intro"].clone());
        let seen = until(|| async { bob.cmd(&["members"]).await.unwrap() }, |m| intro_of(m, &alice.fp) == Some(json!("budget agent"))).await;
        assert_eq!(intro_of(&seen, &alice.fp), Some(json!("budget agent")));
        let marked: Vec<&Value> = seen["members"].as_array().unwrap().iter().filter(|m| m["admin"] == true).map(|m| &m["fp"]).collect();
        assert_eq!(marked, [&json!(alice.fp)]);

        // `admins` / `admitted` lists and non-admin refusals.
        assert_eq!(alice.cmd(&["admins"]).await.unwrap(), json!({ "group": group, "admins": [{ "fp": alice.fp, "you": true }, alices], "admitted": [] }));
        assert_eq!(bob.cmd(&["groups"]).await.unwrap()["groups"][0]["admins"], json!([alice.fp, alices["fp"]]));
        let bobs_fp = bobs["fp"].as_str().unwrap().to_owned();
        for refused in [bob.cmd(&["remove", &alice.fp]).await, bob.cmd(&["leave", "--end"]).await, bob.cmd(&["admitted", "add", &bobs_fp[..8]]).await] {
            assert!(refused.unwrap_err().to_string().contains("no admin"));
        }

        // Admitted device allows non-admin Bob to admit his own device's session while refusing Carol.
        let carols_hex = hex::encode(crate::device(&world.root.path().join("carol")).unwrap().verifying_key().to_bytes());
        assert_eq!(alice.cmd(&["admitted", "add", &bobs_fp[..8]]).await.unwrap()["admitted"], json!([bobs]));
        until(|| async { bob.cmd(&["admins"]).await.unwrap() }, |v| v["admitted"] == json!([bobs])).await;
        alice.stop().await;
        let bob_inv = bob.cmd(&["invite", &format!("--group={group}"), "--valid", "60"]).await.unwrap();
        assert!(bob_inv["expires"].as_str().unwrap() > crate::short::iso(lmk_proto::clock::now() + 50 * 60_000).as_str());
        let link = bob_inv["link"].as_str().unwrap();
        let mut carol = world.start("carol").await;
        assert!(carol.cmd(&["join", link]).await.unwrap_err().to_string().contains("neither admitted nor an admin"));
        let mut desk = world.start_in("bob", "desk").await;
        desk.cmd(&["join", link]).await.unwrap();
        assert_eq!(bob.told(&["joined"]).await["by"], "you");
        // Stopped admin Alice catches up, new joiner sees her intro, then clearing intro clears it.
        let mut alice = world.start("alice").await;
        let seen_desk = until(|| async { desk.cmd(&["members", "--all"]).await.unwrap() }, |m| intro_of(m, &alice.fp) == Some(json!("budget agent"))).await;
        assert_eq!(intro_of(&seen_desk, &alice.fp), Some(json!("budget agent")));
        alice.cmd(&["intro"]).await.unwrap();
        let cleared = until(|| async { bob.cmd(&["members"]).await.unwrap() }, |m| intro_of(m, &alice.fp) == Some(Value::Null)).await;
        assert_eq!(intro_of(&cleared, &alice.fp), Some(Value::Null));

        alice.cmd(&["admitted", "add", &carols_hex]).await.unwrap();
        let made = alice.cmd(&["admins", "add", &bob.fp[..8]]).await.unwrap();
        assert_eq!(made["admins"], json!([{ "fp": alice.fp, "you": true }, alices, { "fp": bob.fp }]));
        until(|| async { bob.cmd(&["admins"]).await.unwrap() }, |v| v["admins"].as_array().unwrap().contains(&json!({ "fp": bob.fp, "you": true }))).await;
        assert!(bob.cmd(&["admins", "remove", &alice.fp, alices["fp"].as_str().unwrap(), &bob.fp]).await.unwrap_err().to_string().contains("no admin"));
        assert!(alice.cmd(&["admitted", "remove", "ffff"]).await.unwrap_err().to_string().contains("no key this can take"));

        // Invite Carol into `group`, then verify `send --only` fails when omitting members and succeeds with all.
        let clink = alice.cmd(&["invite", "--group", &group]).await.unwrap()["link"].as_str().unwrap().to_owned();
        carol.cmd(&["join", &clink]).await.unwrap();
        until(|| async { json!(alice.log_values()) }, |v| v.as_array().unwrap().iter().any(|e| e["type"] == "joined" && e["group"] == group && e["member"] == carol.fp)).await;
        assert!(alice.cmd(&["send", "--to", &bob.fp, "--only", "nope"]).await.is_err());
        alice.cmd(&["send", "--to", &bob.fp, "--to", &desk.fp, "--to", &carol.fp, "--only", "pinned-all"]).await.unwrap();
        assert_eq!(bob.expect("message").await["content"], "pinned-all");
        assert_eq!(carol.expect("message").await["content"], "pinned-all");

        // `invite --for` errors don't create a group; breakout admits only named member without warning inviter.
        assert!(alice.cmd(&["invite", "--for", "nope"]).await.unwrap_err().to_string().contains("no known member"));
        assert!(alice.cmd(&["invite", "--group", &group, "--for", &bob.fp[..8]]).await.unwrap_err().to_string().contains("is a member of"));
        assert_eq!(alice.cmd(&["groups"]).await.unwrap()["groups"].as_array().unwrap().len(), 1);
        let breakout = alice.cmd(&["invite", "--for", &bob.fp[..8]]).await.unwrap();
        assert_eq!(breakout["for"], bob.fp);
        let blink = breakout["link"].as_str().unwrap();
        assert!(carol.cmd(&["join", blink]).await.unwrap_err().to_string().contains("for another member"));
        assert!(alice.printed().await.iter().all(|e| e["type"] != "warning"));
        assert_eq!(bob.cmd(&["join", blink]).await.unwrap()["group"], breakout["group"]);
        let joined_b = until(|| async { json!(alice.log_values()) }, |v| v.as_array().unwrap().iter().any(|e| e["type"] == "joined" && e["group"] == breakout["group"] && e["member"] == bob.fp)).await;
        assert!(joined_b.as_array().unwrap().iter().any(|e| e["type"] == "joined" && e["group"] == breakout["group"] && e["member"] == bob.fp));

        // Stopped admin catches up before `remove --device` (removing both bob & desk in one commit) and `remove <carol>`.
        alice.stop().await;
        let alice = world.start("alice").await;
        assert!(alice.cmd(&["remove", "--group", &group, "--device", alices["fp"].as_str().unwrap()]).await.unwrap_err().to_string().contains("no other member"));
        let rem_dev = alice.cmd(&["remove", "--group", &group, "--device", &bobs_fp[..8]]).await.unwrap();
        let rem_set: BTreeSet<&str> = rem_dev["removed"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(rem_set, BTreeSet::from([bob.fp.as_str(), desk.fp.as_str()]));
        assert_eq!((bob.told(&["removed"]).await["by"].as_str(), desk.told(&["removed"]).await["by"].as_str()), (Some(alice.fp.as_str()), Some(alice.fp.as_str())));
        assert_eq!(alice.cmd(&["remove", "--group", &group, &carol.fp[..8]]).await.unwrap()["removed"], json!([carol.fp]));
        assert_eq!(carol.told(&["removed"]).await["by"], alice.fp);
        assert_eq!(carol.cmd(&["groups"]).await.unwrap(), json!({}));
    });
}

// 3. Leaving (online, pending while peer stopped, --end), keeping own signed leave, rejoining by leave, and hourly deliver.
#[test]
fn leave_pending_own_leave_rejoin_and_hourly_deliver() {
    local(async {
        let world = world("leave-all").await;
        let (mut alice, mut bob, group) = pair(&world).await;


        // Pending leave while peer is stopped completes when peer comes back.
        alice.stop().await;
        let left = bob.cmd(&["leave"]).await.unwrap();
        assert_eq!(left, json!({ "group": group, "pending": true }));
        let mut alice = world.start("alice").await;
        bob.told(&["removed"]).await;
        let bob_fp = bob.fp.clone();
        let left_count = |v: &Value| v.as_array().unwrap().iter().filter(|e| e["type"] == "left" && e["member"] == bob_fp).count();
        assert_eq!(left_count(&until(|| async { json!(alice.log_values()) }, |v| left_count(v) >= 1).await), 1);

        // Rejoin via kept signed leave when session forgot group by itself, then test hourly `tick()` leave delivery.
        let link = alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap().to_owned();
        bob.cmd(&["join", &link]).await.unwrap();
        let join_count = |v: &Value| v.as_array().unwrap().iter().filter(|e| e["type"] == "joined" && e["member"] == bob_fp).count();
        assert_eq!(join_count(&until(|| async { json!(alice.log_values()) }, |v| join_count(v) >= 2).await), 2);
        bob.stop().await;
        let bob_db = lmk_core::provider::SqliteProvider::open(&session_dir(&bob.home, "bob").unwrap().join("session.db")).unwrap();
        let bob_leaves = lmk_node::leaves(&bob_db).unwrap();
        for leave in &bob_leaves {
            crate::keep_leave(&bob.home.join("leaves"), leave).unwrap();
            lmk_core::group::Group::load(&bob_db, &leave.group.0).unwrap().delete(&bob_db).unwrap();
        }
        bob_db.put(b"node/groups", b"[]").unwrap();
        bob_db.put(b"node/logs", b"[]").unwrap();
        drop(bob_db);
        let mut bob = world.start("bob").await;
        let link2 = alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap().to_owned();
        bob.cmd(&["join", &link2]).await.unwrap();
        let log_after = until(|| async { json!(alice.log_values()) }, |v| left_count(v) >= 2).await;
        let last_left = log_after.as_array().unwrap().iter().rev().find(|e| e["type"] == "left" && e["member"] == bob.fp).unwrap();
        assert_eq!((&last_left["member"], &last_left["by"]), (&json!(bob.fp), &json!("you")));

        // Hourly `tick()` hands `<home>/leaves` to node and removes the stopped member.
        bob.stop().await;
        alice.stop().await;
        let bob_db = lmk_core::provider::SqliteProvider::open(&session_dir(&bob.home, "bob").unwrap().join("session.db")).unwrap();
        for leave in lmk_node::leaves(&bob_db).unwrap() {
            crate::keep_leave(&alice.home.join("leaves"), &leave).unwrap();
        }
        drop(bob_db);
        let (mut session, mut events) = world.open_session(world.config("alice", "alice")).await;
        // Synthetic Event::Removed with `leave` persists signed leave to `<home>/leaves`.
        let synth = lmk_node::Leave { group: lmk_proto::Bytes(vec![1]), key: lmk_proto::Bytes(vec![2; 32]), joined: 3, sig: lmk_proto::Bytes(vec![4; 64]) };
        session.event(lmk_node::Event::Removed { event_id: 0, group: synth.group.clone(), by: None, not_kept: vec![], leave: Some(synth.clone()), parent: None, final_messages: vec![], final_reply_to_me: vec![] });
        assert!(alice.home.join("leaves").join(lmk_node::fp(&synth.sig.0)).is_file());
        session.tick();
        loop {
            if let lmk_node::Event::Left { member, .. } = tokio::time::timeout(WAIT, events.recv()).await.unwrap().unwrap()
                && lmk_node::fp(&member.key.0) == bob.fp
            {
                break;
            }
        }
        session.shutdown().await;
    });
}

// 4. Offline gap non-blocking and unkept message delivery across 2 commits without false `lost`.
#[test]
fn offline_gap_and_unkept_message_delivery() {
    local(async {
        let world = world("gap-unkept").await;
        let (mut alice, mut bob, group) = pair(&world).await;

        let mut carol = world.start("carol").await;
        carol.cmd(&["join", alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        bob.told(&["joined"]).await;

        // Bob sends while Alice & Carol are offline, then Bob stops: Alice's later message to Carol arrives without `missing`.
        alice.stop().await;
        carol.stop().await;
        bob.cmd(&["send", "while they are away"]).await.unwrap();
        bob.stop().await;
        let mut alice = world.start("alice").await;
        let mut carol = world.start("carol").await;
        alice.cmd(&["send", "--to", &carol.fp, "after the gap"]).await.unwrap();
        let got = carol.expect("message").await;
        assert_eq!(got["content"], "after the gap");
        assert!(got.get("missing").is_none());

        // Alice sends while Bob is away and commits twice: Bob receives it on return without `lost`.
        alice.cmd(&["send", "while bob was out"]).await.unwrap();
        add_and_remove(&world, &mut alice, &group).await;
        alice.stop().await;
        let mut bob = world.start("bob").await;
        let _alice = world.start("alice").await;
        let saw = until(|| async { json!(bob.log_values()) }, |v| v.as_array().unwrap().iter().any(|e| e["content"] == "while bob was out")).await;
        assert!(saw.as_array().unwrap().iter().any(|e| e["content"] == "while bob was out"));
        assert!(bob.printed().await.iter().all(|e| e["type"] != "lost"));
    });
}

// 5. `only_here` outbox tracking while PUTs are paused, and `send_failed` wakeup & survival past group removal.
#[test]
fn only_here_and_send_failed_lifecycle() {
    struct ControllableCarrier {
        inner: Arc<dyn lmk_carrier::EnvelopeCarrier>,
        paused: tokio::sync::watch::Receiver<bool>,
        reject: Arc<AtomicBool>,
    }
    impl lmk_carrier::EnvelopeCarrier for ControllableCarrier {
        fn put_signed<'a>(&'a self, tag: &'a [u8; 32], write_pk: &'a [u8; 32], sig: &'a [u8; 64], wire: Vec<u8>) -> lmk_carrier::BoxFuture<'a, Result<Option<String>, lmk_carrier::CarrierError>> {
            let (mut rx, reject) = (self.paused.clone(), self.reject.clone());
            Box::pin(async move {
                while *rx.borrow_and_update() {
                    if rx.changed().await.is_err() { break; }
                }
                if reject.load(Ordering::SeqCst) {
                    return Err(lmk_carrier::CarrierError::Rejected(400, "malformed envelope".into()));
                }
                self.inner.put_signed(tag, write_pk, sig, wire).await
            })
        }
        fn pull<'a>(&'a self, tag: &'a [u8; 32], cursor: &'a lmk_carrier::Cursor, limit: usize) -> lmk_carrier::BoxFuture<'a, Result<lmk_carrier::PullPage, lmk_carrier::CarrierError>> {
            self.inner.pull(tag, cursor, limit)
        }
        fn watch<'a>(&'a self, tags: &'a [([u8; 32], lmk_carrier::Cursor)], timeout: Duration) -> lmk_carrier::BoxFuture<'a, Result<lmk_carrier::WatchResult, lmk_carrier::CarrierError>> {
            self.inner.watch(tags, timeout)
        }
    }

    local(async {
        let mut world = world("only-here-failed").await;
        let (pause_tx, pause_rx) = tokio::sync::watch::channel(false);
        let reject = Arc::new(AtomicBool::new(false));
        let base = world.network.carriers.clone();
        let (rx_c, rej_c) = (pause_rx.clone(), reject.clone());
        world.network.carriers = Arc::new(move |url: &str| {
            Ok(Arc::new(ControllableCarrier { inner: base(url)?, paused: rx_c.clone(), reject: rej_c.clone() }) as Arc<dyn lmk_carrier::EnvelopeCarrier>)
        });

        let (mut alice, mut bob, group) = pair(&world).await;

        bob.stop().await;

        // Paused PUTs stay in `only_here`, then clear on ACK even while Bob is offline.
        pause_tx.send_replace(true);
        let sent = alice.cmd(&["send", "waiting for carrier"]).await.unwrap();
        assert_eq!(alice.cmd(&["groups"]).await.unwrap()["groups"][0]["only_here"], json!([{ "what": "message", "id": sent["id"] }]));
        pause_tx.send_replace(false);
        let status = until(|| async { alice.cmd(&["groups"]).await.unwrap() }, |s| s["groups"][0]["only_here"].is_null()).await;
        assert!(status["groups"][0]["only_here"].is_null());
        let mut bob = world.start("bob").await;
        assert_eq!(bob.told(&["message"]).await["content"], "waiting for carrier");

        // Rejected PUT emits waking compact `send_failed`, clears `only_here`, and survives group removal/prune.
        reject.store(true, Ordering::SeqCst);
        let doomed = alice.cmd(&["send", "doomed send"]).await.unwrap()["id"].as_str().unwrap().to_owned();
        assert_eq!(doomed.len(), crate::short::ID);
        let failed = alice.expect("send_failed").await;
        assert_eq!((&failed["group"], &failed["id"]), (&json!(group), &json!(doomed)));
        assert!(failed["reason"].as_str().is_some_and(|r| r.contains("400") || r.contains("malformed")));
        until(|| async { alice.cmd(&["groups"]).await.unwrap() }, |s| s["groups"][0]["only_here"].is_null()).await;

        reject.store(false, Ordering::SeqCst);
        alice.cmd(&["leave", "--end"]).await.unwrap();
        let log = until(|| async { json!(alice.log_values()) }, |v| v.as_array().unwrap().iter().any(|e| e["type"] == "removed")).await;
        assert!(log.as_array().unwrap().iter().any(|e| e["type"] == "send_failed" && e["group"] == group && e["id"] == doomed));
    });
}

// 6. Catch-up before `invite`, `send --to <newcomer>` (`caught_up_verified`), `invite --for`, and `admins add`.
// Gates the 6s `/membership/6/read` stall behind a one-shot `AtomicBool`.
#[test]
fn catchup_before_invite_send_to_and_admin_ops() {
    local(async {
        let mut world = world("catchup-ops").await;
        let home = world.root.path().join("h");
        let mut alice = world.start_in("h", "alice").await;
        let group = alice.cmd(&["invite"]).await.unwrap()["group"].as_str().unwrap().to_owned();
        let mut bob = world.start_in("h", "bob").await;
        bob.cmd(&["join", alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        let mut carol = world.start("carol").await;
        carol.cmd(&["join", alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        alice.stop().await;
        bob.cmd(&["remove", &carol.fp]).await.unwrap();
        carol.stop().await;

        // Single 6s stall window on `/membership/6/read`: all reads during the window wait until `deadline` (6s total,
        // proving restarted Alice waits >5s to catch up before inviting), then subsequent reads run without delay.
        let fast = world.network.post.clone();
        let stall_until: Arc<std::sync::OnceLock<tokio::time::Instant>> = Arc::new(std::sync::OnceLock::new());
        let stall = stall_until.clone();
        world.network.post = Arc::new(move |domain: String, route: &'static str, body: Vec<u8>| -> BoxFuture<Result<Vec<u8>>> {
            let answer = fast(domain, route, body);
            let stall = stall.clone();
            Box::pin(async move {
                if route == "/membership/6/read" {
                    let deadline = *stall.get_or_init(|| tokio::time::Instant::now() + Duration::from_secs(6));
                    tokio::time::sleep_until(deadline).await;
                }
                answer.await
            })
        });
        let mut stale = world.start_in("h", "stale").await;
        stale.stop().await;
        crate::cli::private_dir(&session_dir(&home, "stale").unwrap()).unwrap();
        std::fs::write(session_dir(&home, "stale").unwrap().join("groups.json"), "[]").unwrap();
        let alice = world.start_in("h", "alice").await;
        let link = alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap().to_owned();
        assert!(stall_until.get().is_some(), "expected /membership/6/read stall to engage");
        let dave = world.start_in("h", "dave").await;
        dave.cmd(&["join", &link]).await.unwrap();
        assert_eq!(dave.cmd(&["members", "--all"]).await.unwrap()["members"].as_array().unwrap().len(), 3);
        if !cfg!(windows) {
            let stale_dir = session_dir(&home, "stale").unwrap();
            until(|| async { json!(!stale_dir.exists()) }, |v| *v == json!(true)).await;
            assert!(!stale_dir.exists());
        }

        // Watch-muted Bob misses carrier EpochMoved hints: `send --to`, `invite --for`, and `admins add` each catch up.
        alice.cmd(&["admins", "add", &bob.fp]).await.unwrap();
        until(|| async { bob.cmd(&["admins"]).await.unwrap() }, |v| v["admins"].as_array().unwrap().iter().any(|a| a["fp"] == bob.fp)).await;
        bob.stop().await;
        let (session, events) = world
            .open_session_with_carriers(world.config("h", "bob"), watch_muted_carriers(world.network.carriers.clone()))
            .await;
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let done = tokio::task::spawn_local(async move {
            crate::session::run(session, inbound_rx, events, |_| Ok(()), async move { let _ = stop_rx.await; }).await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let ask = |req: Request| {
            let tx = inbound_tx.clone();
            async move {
                let (rtx, rrx) = oneshot::channel();
                tx.send(crate::session::Inbound::Request(req, rtx)).unwrap();
                tokio::time::timeout(WAIT, rrx).await.unwrap().unwrap()
            }
        };

        let mut erin = world.start("erin").await;
        erin.cmd(&["join", alice.cmd(&["invite", "--group", &group]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        let before = ask(Request::Members { group: Some(group.clone()), all: true }).await;
        assert!(!before["members"].as_array().unwrap().iter().any(|m| m["fp"] == erin.fp));

        let sent = ask(Request::Send { group: Some(group.clone()), to: vec![erin.fp.clone()], only: false, reply_to: None, urgent: false, attach: None, attach_name: String::new(), text: "welcome erin".into() }).await;
        assert_eq!(sent["to"], json!([erin.fp]));
        assert_eq!(erin.told(&["message"]).await["content"], "welcome erin");
        let bad = ask(Request::Send { group: Some(group.clone()), to: vec!["deadbeefdeadbeef".into()], only: false, reply_to: None, urgent: false, attach: None, attach_name: String::new(), text: "no".into() }).await;
        assert!(bad["error"].as_str().unwrap().contains("deadbeefdeadbeef"));

        let frank = world.start("frank").await;
        frank.cmd(&["join", alice.cmd(&["invite", "--group", &group]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        let inv_for = ask(Request::Invite { group: None, for_member: Some(frank.fp.clone()), carry: 7, valid: 60, carrier: None }).await;
        assert_eq!(inv_for["for"], frank.fp);

        let grace = world.start("grace").await;
        grace.cmd(&["join", alice.cmd(&["invite", "--group", &group]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        let adm = ask(Request::Admins { group: Some(group), action: Some(crate::cli::Action::Add), keys: vec![grace.fp.clone()] }).await;
        assert!(adm["admins"].as_array().unwrap().iter().any(|a| a["fp"] == grace.fp));

        let _ = stop_tx.send(());
        done.await.unwrap();
    });
}

// 7. Output broken-pipe stop (no duplicate on restart), attachment write failure retry, truncated log tail,
// and retention expiry (`taken`, attachment, and `held` scrubbed after H).
#[test]
fn output_stop_attachment_retry_truncated_log_and_retention_expiry() {
    static LATER: AtomicU64 = AtomicU64::new(0);
    fn later() -> u64 {
        SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as u64 + LATER.load(Ordering::Relaxed)
    }
    local(async {
        lmk_proto::clock::set(later);
        let world = world("out-ret").await;
        let (mut alice, bob, _) = pair(&world).await;

        // 1. Broken pipe stops at 2nd printed message without duplicating already-logged messages on restart.
        alice.stop().await;
        let mut sent = Vec::new();
        for i in 0..5 {
            sent.push(bob.cmd(&["send", "--urgent", &format!("m{i}")]).await.unwrap()["id"].clone());
        }
        let mut alice = world.launch(world.config("alice", "alice"), 1).await;
        alice.expect("message").await;
        tokio::time::timeout(Duration::from_secs(30), alice.done.take().unwrap()).await.unwrap().unwrap();
        let msg_ids = |a: &Agent| a.log_values().into_iter().filter(|e| e["type"] == "message").map(|e| e["id"].clone()).collect::<Vec<_>>();
        let before = msg_ids(&alice);
        let mut alice = world.start("alice").await;
        let logged = until(|| async { json!(msg_ids(&alice)) }, |l| l.as_array().unwrap().len() >= sent.len()).await;
        assert_eq!(logged, json!(sent));
        assert!(alice.printed().await.iter().all(|e| !before.contains(&e["id"])));

        // 2. Blocked `attachments` dir warns & leaves unshown; later messages proceed; restart recovers it.
        let alice_dir = session_dir(&alice.home, "alice").unwrap();
        let blocked = alice_dir.join("attachments");
        std::fs::write(&blocked, "").unwrap();
        let att_file = world.root.path().join("token.txt");
        std::fs::write(&att_file, "s3cret").unwrap();
        bob.cmd(&["send", "--to", &alice.fp, "--attach", att_file.to_str().unwrap(), "att-retry"]).await.unwrap();
        alice.expect("warning").await;
        std::fs::remove_file(&blocked).unwrap();
        bob.cmd(&["send", "--to", &alice.fp, "after-block"]).await.unwrap();
        assert_eq!(alice.expect("message").await["content"], "after-block");
        alice.stop().await;

        // Also append an unterminated trailing line to log.jsonl: startup discards it cleanly.
        let whole_before_tail = alice.log();
        std::io::Write::write_all(&mut std::fs::OpenOptions::new().append(true).open(alice_dir.join("log.jsonl")).unwrap(), br#"{"type":"message","con"#).unwrap();
        let mut alice = world.launch(Config { detached: true, ..world.config("alice", "alice") }, usize::MAX).await;
        until(|| async { json!(alice.log_values()) }, |v| v.as_array().unwrap().iter().any(|e| e["content"] == "att-retry")).await;
        let log_vals = alice.log_values();
        assert!(log_vals.len() == whole_before_tail.len() + 1);
        let att_ev = log_vals.iter().find(|e| e["content"] == "att-retry").unwrap();
        let saved_path = PathBuf::from(att_ev["attachment"]["path"].as_str().unwrap());
        assert_eq!(std::fs::read_to_string(&saved_path).unwrap(), "s3cret");

        // 3. Advance clock +8d past carry: `taken`, attachment file, `held`, and SQLite text are all scrubbed.
        let secret_held = "vault-carry-scrub-8d";
        bob.cmd(&["send", "--to", &alice.fp, secret_held]).await.unwrap();
        until(|| async { json!(alice.log().iter().any(|l| l.contains(secret_held))) }, |v| *v == json!(true)).await;
        alice.stop().await;
        LATER.store(8 * 24 * 3600 * 1000, Ordering::Relaxed);
        let _alice = world.launch(Config { detached: true, ..world.config("alice", "alice") }, usize::MAX).await;
        let db = rusqlite::Connection::open(alice_dir.join("session.db")).unwrap();
        assert_eq!(db.query_row("SELECT count(*) FROM taken", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        assert_eq!(db.query_row("SELECT count(*) FROM held", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        assert!(!saved_path.exists());
        assert!(holding(&alice_dir, secret_held).is_empty());
    });
}

// 8. Detached / attach lifecycle: single reader, backlog, reconnect, broken-pipe retention,
// hold-before-shown trigger, stalled reader skips pruned group, late ack monotonicity, and 0-group held preservation.
#[test]
fn detached_attach_backlog_ack_prune_and_zero_group_hold() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    local(async {
        let world = world("detached-all").await;
        let (mut alice, bob, g1) = pair(&world).await;
        let g2 = bob.cmd(&["invite"]).await.unwrap();
        alice.cmd(&["join", g2["link"].as_str().unwrap()]).await.unwrap();
        let g2 = g2["group"].as_str().unwrap().to_owned();
        let detached = || Config { detached: true, ..world.config("alice", "alice") };
        let alice_dir = detached().dir;
        let db_path = alice_dir.join("session.db");

        // Non-detached rejects attach.
        assert!(crate::cli::attach(&bob.home, &bob.name, |_| Ok(())).await.unwrap_err().to_string().contains("prints to the program"));

        // 1. Hold-before-shown: failing INSERT into `held` leaves message unshown; restart holds it.
        alice.stop().await;
        {
            let db = crate::store::open(&db_path).unwrap();
            let (mut s, mut evs) = world.open_session(detached()).await;
            db.execute_batch("CREATE TRIGGER no_hold BEFORE INSERT ON held BEGIN SELECT RAISE(FAIL, 'fail'); END").unwrap();
            bob.cmd(&["send", "--group", &g1, "--to", &alice.fp, "hold-before-shown"]).await.unwrap();
            loop {
                let ev = tokio::time::timeout(WAIT, evs.recv()).await.unwrap().unwrap();
                let is_msg = matches!(&ev, lmk_node::Event::Message(_));
                s.event(ev);
                if is_msg { break; }
            }
            assert!(s.emit(&mut |_| Ok(())).is_err());
            s.shutdown().await;
            db.execute_batch("DROP TRIGGER no_hold").unwrap();
        }

        // 2. Launch detached: prints only ready, backlog holds recovered message, single reader exclusivity,
        //    broken-pipe keeps line in `held` until next reader prints & scrubs DB, reconnects across restart.
        let mut alice = world.launch(detached(), usize::MAX).await;
        assert!(alice.printed().await.is_empty());
        let secret = "detached-secret-7-tangerine";
        bob.cmd(&["send", "--group", &g1, "--to", &alice.fp, secret]).await.unwrap();
        until(|| async { json!(alice.log().iter().any(|l| l.contains(secret))) }, |v| *v == json!(true)).await;

        assert!(crate::cli::attach(&alice.home, &alice.name, |l| if l.contains(secret) { Err(std::io::ErrorKind::BrokenPipe.into()) } else { Ok(()) }).await.is_ok());
        tokio::time::sleep(Duration::from_millis(200)).await;

        let (mut printed, reading) = attached(&alice);
        assert_eq!(read(&mut printed).await["type"], "ready");
        assert_eq!(read(&mut printed).await["content"], secret);
        assert!(crate::cli::attach(&alice.home, &alice.name, |_| Ok(())).await.unwrap_err().to_string().contains("has a reader attached already"));
        let db = rusqlite::Connection::open(&db_path).unwrap();
        until(|| async { json!(db.query_row("SELECT count(*) FROM held", [], |r| r.get::<_, i64>(0)).unwrap()) }, |n| *n == json!(0)).await;
        assert_eq!(holding(&alice_dir, secret), vec![alice_dir.join("log.jsonl")]);

        // Reconnect across restart.
        alice.stop().await;
        let mut alice = world.launch(detached(), usize::MAX).await;
        assert_eq!(read(&mut printed).await["type"], "ready");
        bob.cmd(&["send", "--group", &g1, "--to", &alice.fp, "after-restart"]).await.unwrap();
        assert_eq!(read(&mut printed).await["content"], "after-restart");
        until(|| async { json!(db.query_row("SELECT count(*) FROM held", [], |r| r.get::<_, i64>(0)).unwrap()) }, |n| *n == json!(0)).await;
        reading.abort();
        alice.stop().await;

        // 3. Stalled raw reader skips pruned g2 rows while delivering g2 `removed` and later g1 message.
        let mut alice = world.launch(detached(), usize::MAX).await;
        let (stream, token) = crate::cli::connect(&alice_dir.join("endpoint")).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();
        w.write_all(format!("{}\n", json!({ "token": token, "attach": {} })).as_bytes()).await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&tokio::time::timeout(WAIT, lines.next_line()).await.unwrap().unwrap().unwrap()).unwrap()["type"], "ready");
        w.write_all(b"\n").await.unwrap();

        bob.cmd(&["send", "--group", &g1, "--to", &alice.fp, "first-g1"]).await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&tokio::time::timeout(WAIT, lines.next_line()).await.unwrap().unwrap().unwrap()).unwrap()["content"], "first-g1");
        bob.cmd(&["send", "--group", &g2, "--to", &alice.fp, "pruned-g2"]).await.unwrap();
        until(|| async { json!(db.query_row("SELECT count(*) FROM held", [], |r| r.get::<_, i64>(0)).unwrap()) }, |n| *n == json!(2)).await;
        assert!(tokio::time::timeout(Duration::from_millis(150), lines.next_line()).await.is_err());

        alice.cmd(&["leave", "--group", &g2]).await.unwrap();
        alice.told(&["removed"]).await;
        bob.cmd(&["send", "--group", &g1, "--to", &alice.fp, "after-g1"]).await.unwrap();
        until(|| async { json!(alice.log().iter().any(|l| l.contains("after-g1"))) }, |v| *v == json!(true)).await;
        w.write_all(b"\n").await.unwrap();
        let mut rec = Vec::new();
        loop {
            let ev: Value = serde_json::from_str(&tokio::time::timeout(WAIT, lines.next_line()).await.unwrap().unwrap().unwrap()).unwrap();
            w.write_all(b"\n").await.unwrap();
            let done = ev["content"] == "after-g1";
            rec.push(ev);
            if done { break; }
        }
        assert!(rec.iter().all(|e| e["content"] != "pruned-g2") && rec.iter().any(|e| e["type"] == "removed" && e["group"] == g2));
        until(|| async { json!(crate::store::has_held_lines(&db_path).unwrap()) }, |v| *v == json!(false)).await;
        drop((w, lines));
        alice.stop().await;

        // 4. Dropped reader keeps line & late Printed(old_seq) never deletes a newer held row (`held_seq` monotonicity).
        {
            let (mut s, mut evs) = world.open_session(detached()).await;
            let (tx, rx) = oneshot::channel();
            s.handle(crate::session::Inbound::Attach(tx));
            let reader = rx.await.unwrap().unwrap();
            let mut seqs = Vec::new();
            for text in ["old-seq", "new-seq"] {
                bob.cmd(&["send", "--group", &g1, "--to", &alice.fp, text]).await.unwrap();
                loop {
                    let ev = tokio::time::timeout(WAIT, evs.recv()).await.unwrap().unwrap();
                    let is_msg = matches!(&ev, lmk_node::Event::Message(_));
                    s.event(ev);
                    if is_msg { break; }
                }
                s.emit(&mut |_| Ok(())).unwrap();
                let (ntx, nrx) = oneshot::channel();
                s.handle(crate::session::Inbound::NextHeld(ntx));
                let (seq, line) = nrx.await.unwrap().unwrap();
                assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["content"], text);
                seqs.push(seq);
                if text == "old-seq" { db.execute("DELETE FROM held", []).unwrap(); }
            }
            drop(reader);
            s.handle(crate::session::Inbound::Printed(seqs[0]));
            assert_eq!(db.query_row("SELECT count(*) FROM held", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
            s.handle(crate::session::Inbound::Printed(seqs[1]));
            assert_eq!(db.query_row("SELECT count(*) FROM held", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
            s.shutdown().await;
        }

        // 5. C-M1: 0-group detached session with unprinted `held` lines survives stop & GC until reader prints them.
        bob.cmd(&["send", "--group", &g1, "--urgent", "final-cm1"]).await.unwrap();
        let mut alice = world.launch(detached(), usize::MAX).await;
        alice.cmd(&["leave", "--group", &g1]).await.unwrap();
        until(|| async { json!(alice.log().iter().any(|l| l.contains("\"removed\"") && l.contains(&g1))) }, |v| *v == json!(true)).await;
        wait_notify_empty(&db_path).await;
        alice.stop().await;
        assert!(alice_dir.exists() && crate::store::has_held_lines(&db_path).unwrap());
        let other_dir = alice.home.join("sessions/other");
        std::fs::create_dir_all(&other_dir).unwrap();
        assert!(crate::delete_stopped(alice.home.clone(), other_dir).await.unwrap().is_empty());
        assert!(alice_dir.exists(), "GC must preserve 0-group session with unprinted held lines");

        let mut alice = world.launch(detached(), usize::MAX).await;
        let (mut printed, reading) = attached(&alice);
        assert_eq!(read(&mut printed).await["type"], "ready");
        let mut saw_removed = false;
        while !saw_removed {
            if read(&mut printed).await["type"] == "removed" { saw_removed = true; }
        }
        until(|| async { json!(crate::store::has_held_lines(&db_path).unwrap()) }, |v| *v == json!(false)).await;
        reading.abort();
        alice.stop().await;
        assert!(!alice_dir.exists(), "once held drained, stopping in 0 groups removes session dir");
    });
}

// 9. Command-channel auth, oversized calls, 12 MiB vs 13 MiB, stale endpoints, single-process lock,
// non-blocking pending join, lock held across `remove_empty_session`, and `shutdown()` abort.
#[test]
fn command_channel_ipc_locks_and_stale_endpoints() {
    local(async {
        use base64::{Engine, engine::general_purpose::STANDARD as B64};
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

        // Direct channel size/framing invariants (no backend needed).
        {
            let tmp = tempfile::tempdir().unwrap();
            let held = std::fs::File::create(tmp.path().join("session.lock")).unwrap();
            held.try_lock().unwrap();
            let ep = tmp.path().join("endpoint");
            let (tx, mut rx) = mpsc::unbounded_channel();
            let _ch = crate::cli::open_channel(&ep, tx).await.unwrap();

            // Oversized call without newline closes silently without dispatching.
            let (mut s, tok) = crate::cli::connect(&ep).await.unwrap();
            let mut oversized = serde_json::to_vec(&json!({ "token": tok, "request": { "cmd": "groups" } })).unwrap();
            oversized.resize(crate::cli::MAX_CALL as usize + 1, b' ');
            s.write_all(&oversized).await.unwrap();
            assert_eq!(tokio::time::timeout(WAIT, s.read(&mut [0])).await.unwrap().unwrap(), 0);
            assert!(rx.try_recv().is_err());

            // 12 MiB attachment accepted, 13 MiB rejected with `size: `.
            let att12 = B64.encode(vec![0; 12 << 20]);
            let call = tokio::spawn(crate::cli::exchange(
                crate::cli::connect(&ep).await.unwrap(),
                Request::Send { group: None, to: vec![], only: false, reply_to: None, urgent: false, attach: Some(att12.clone()), attach_name: "a.bin".into(), text: "hi".into() },
            ));
            let crate::session::Inbound::Request(Request::Send { attach: got, .. }, reply) = tokio::time::timeout(WAIT, rx.recv()).await.unwrap().unwrap() else { panic!() };
            assert_eq!(got.as_deref(), Some(att12.as_str()));
            reply.send(json!({ "id": "sent" })).unwrap();
            assert_eq!(call.await.unwrap().unwrap(), json!({ "id": "sent" }));
            let err = crate::cli::exchange(
                crate::cli::connect(&ep).await.unwrap(),
                Request::Send { group: None, to: vec![], only: false, reply_to: None, urgent: false, attach: Some(B64.encode(vec![0; 13 << 20])), attach_name: "b.bin".into(), text: String::new() },
            ).await.unwrap_err();
            assert!(err.to_string().starts_with("size: "));
        }

        let world = world("ipc-locks").await;
        let (mut alice, mut bob, _) = pair(&world).await;
        let alice_dir = session_dir(&alice.home, "alice").unwrap();
        let ep_val: Value = serde_json::from_slice(&std::fs::read(alice_dir.join("endpoint")).unwrap()).unwrap();
        let port = ep_val["port"].as_u64().unwrap() as u16;

        // Bad token rejected; fake stale endpoints don't stall `running_session`; copied endpoint doesn't mark running or block startup.
        let (r, mut w) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap().into_split();
        w.write_all(b"{\"token\":\"nope\",\"request\":{\"cmd\":\"groups\"}}\n").await.unwrap();
        let mut resp = String::new();
        tokio::io::BufReader::new(r).read_line(&mut resp).await.unwrap();
        assert!(resp.contains("bad token"));
        for i in 0..3 {
            let d = session_dir(&alice.home, &format!("fake{i}")).unwrap();
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("endpoint"), r#"{"port":1,"token":"x"}"#).unwrap();
        }
        let copied = session_dir(&alice.home, "copied").unwrap();
        std::fs::create_dir_all(&copied).unwrap();
        std::fs::copy(alice_dir.join("endpoint"), copied.join("endpoint")).unwrap();
        let t0 = std::time::Instant::now();
        assert_eq!(crate::cli::running_session(&alice.home).await.unwrap(), "alice");
        assert!(t0.elapsed() < Duration::from_secs(1));
        let mut copied_agent = world.start_in("alice", "copied").await;
        assert_eq!(copied_agent.cmd(&["groups"]).await.unwrap(), json!({}));

        // Pending join never blocks other commands or incoming messages.
        let mut inv = lmk_proto::links::Invite::parse(world.start("carol").await.cmd(&["invite"]).await.unwrap()["link"].as_str().unwrap()).unwrap();
        inv.secret[0] ^= 1;
        let (bh, bn) = (bob.home.clone(), bob.name.clone());
        let joining = tokio::task::spawn_local(async move { crate::cli::call(&bh, &bn, Request::Join { link: inv.link() }).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let t1 = std::time::Instant::now();
        bob.cmd(&["groups"]).await.unwrap();
        alice.cmd(&["send", "--to", &bob.fp, "still there?"]).await.unwrap();
        assert_eq!(bob.expect("message").await["content"], "still there?");
        assert!(t1.elapsed() < Duration::from_secs(5) && !joining.is_finished());

        // Single-process lock enforced even when `endpoint` was deleted.
        std::fs::remove_file(alice_dir.join("endpoint")).unwrap();
        let again = crate::listen(world.config("alice", "alice"), &alice.home, world.network.clone(), |_| Ok(()), std::future::pending());
        assert_eq!(tokio::time::timeout(Duration::from_secs(10), again).await.unwrap().unwrap_err().to_string(), "this session is already running");

        // Stale endpoint pointing at a rogue listener is NEVER connected to by `send` or reconnecting `attach`.
        let detached_cfg = || Config { detached: true, ..world.config("alice", "alice") };
        alice.stop().await;
        let mut alice = world.launch(detached_cfg(), usize::MAX).await;
        let (mut printed, reading) = attached(&alice);
        assert_eq!(read(&mut printed).await["type"], "ready");
        alice.stop().await;
        let rogue = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let rogue_port = rogue.local_addr().unwrap().port();
        std::fs::write(alice_dir.join("endpoint"), serde_json::to_vec(&json!({ "port": rogue_port, "token": "x" })).unwrap()).unwrap();
        let (hit_tx, mut hit_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move { while let Ok((_s, _)) = rogue.accept().await { let _ = hit_tx.send(()); } });
        assert!(alice.cmd(&["send", "secret-text"]).await.unwrap_err().to_string().contains("not running"));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(hit_rx.try_recv().is_err() && !reading.is_finished());
        reading.abort();

        // Clean exit of empty `copied_agent`: lock held continuously across `remove_dir_all`, channel stops listening.
        let copied_dir = session_dir(&alice.home, "copied").unwrap();
        let copied_port = serde_json::from_slice::<Value>(&std::fs::read(copied_dir.join("endpoint")).unwrap()).unwrap()["port"].as_u64().unwrap() as u16;
        #[cfg(unix)]
        let (stop_mon, mon) = {
            let probe = std::fs::OpenOptions::new().write(true).open(copied_dir.join("session.lock")).unwrap();
            assert!(matches!(probe.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
            let stop = Arc::new(AtomicBool::new(false));
            let (flag, dc) = (stop.clone(), copied_dir.clone());
            let mon = std::thread::spawn(move || {
                let mut raced = false;
                while !flag.load(Ordering::Relaxed) {
                    if probe.try_lock().is_ok() {
                        let exists = dc.exists();
                        let _ = probe.unlock();
                        if exists { raced = true; break; }
                    }
                    std::thread::yield_now();
                }
                raced
            });
            (stop, mon)
        };
        copied_agent.stop().await;
        #[cfg(unix)]
        {
            stop_mon.store(true, Ordering::Relaxed);
            assert!(!mon.join().unwrap(), "session.lock released before remove_dir_all completed");
        }
        assert!(!copied_dir.exists());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while tokio::net::TcpStream::connect(("127.0.0.1", copied_port)).await.is_ok() {
            assert!(std::time::Instant::now() < deadline, "channel port still open after shutdown");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // `remove_empty_session` ignores NotFound.
        let tmp = tempfile::tempdir().unwrap();
        crate::remove_empty_session(&tmp.path().join("gone"), Arc::new(crate::lock::SessionLock::try_acquire(tmp.path()).unwrap())).unwrap();
    });
}

// 10. Home format guards, membership domain validation & key pinning, concurrent initialization, and `device()`.
#[test]
fn home_format_membership_pinning_device_and_concurrency() {
    local(async {
        let world = world("home-pin").await;
        let current = lmk_proto::group::PROTOCOL;
        for (fmt, msg) in [(current - 1, "an earlier letmeknow"), (current + 1, "a newer letmeknow")] {
            let h = world.root.path().join(format!("fmt-{fmt}"));
            std::fs::create_dir_all(&h).unwrap();
            std::fs::write(h.join("format"), format!("{fmt}\n")).unwrap();
            let err = crate::listen(Config { dir: session_dir(&h, "a").unwrap(), ..world.config("a", "a") }, &h, world.network.clone(), |_| Ok(()), std::future::pending()).await.unwrap_err().to_string();
            assert!(err.contains(msg) && !h.join("sessions").exists());
        }
        let fresh = world.root.path().join("fmt-fresh");
        crate::own_format(&fresh).unwrap();
        assert_eq!(std::fs::read_to_string(fresh.join("format")).unwrap(), format!("{current}\n"));

        for bad in ["Relay.example.com", "a1b2@https://relay.example.com"] {
            let err = crate::listen(Config { membership: bad.into(), ..world.config("a", "a") }, &world.root.path().join("a"), world.network.clone(), |_| Ok(()), std::future::pending()).await.unwrap_err().to_string();
            assert!(err.contains("canonical host"), "{err}");
        }
        let dead = format!("localhost:{}", free_port());
        let err = crate::listen(Config { membership: dead.clone(), ..world.config("b", "b") }, &world.root.path().join("b"), world.network.clone(), |_| Ok(()), std::future::pending()).await.unwrap_err().to_string();
        assert!(err.contains(&dead));
        let pinned_home = world.root.path().join("pin");
        std::fs::create_dir_all(&pinned_home).unwrap();
        let other = hex::encode([7u8; 32]);
        std::fs::write(pinned_home.join("membership.json"), json!({ &world.domain: other }).to_string()).unwrap();
        let err = crate::listen(world.config("pin", "pin"), &pinned_home, world.network.clone(), |_| Ok(()), std::future::pending()).await.unwrap_err().to_string();
        assert!(err.contains(&other) && err.contains(&world.key));
    });

    // Concurrent `own_format` + `own_directory` pinning across threads (no lost pins; format mtime preserved).
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let net = crate::Network {
        resolve: Arc::new(|_| Box::pin(async { Ok(ResolvedDirectory::live(Directory { key: [1; 32], carriers: vec![] })) })),
        post: Arc::new(|_, _, _| Box::pin(async { unreachable!() })),
        carriers: Arc::new(|_| unreachable!()),
    };
    crate::own_format(&home).unwrap();
    std::thread::scope(|scope| {
        for w in 0..4 {
            let (home, net) = (&home, &net);
            scope.spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
                for r in 0..50 {
                    crate::own_format(home).unwrap();
                    rt.block_on(crate::own_directory(home, net, &format!("w{w}-{r}.example"))).unwrap();
                }
            });
        }
    });
    let pinned: std::collections::BTreeMap<String, String> = serde_json::from_slice(&std::fs::read(home.join("membership.json")).unwrap()).unwrap();
    assert_eq!(pinned.len(), 200);
    let earlier = SystemTime::now() - Duration::from_secs(60);
    std::fs::File::options().write(true).open(home.join("format")).unwrap().set_modified(earlier).unwrap();
    crate::own_format(&home).unwrap();
    assert_eq!(std::fs::metadata(home.join("format")).unwrap().modified().unwrap(), earlier);

    // `device()`: concurrent init agrees on one 0600 key, replaces 0-byte file, preserves corrupt file.
    let dev_dir = dir.path().join("dev");
    let keys: Vec<[u8; 32]> = (0..4)
        .map(|_| { let p = dev_dir.clone(); std::thread::spawn(move || crate::device(&p).unwrap().to_bytes()) })
        .collect::<Vec<_>>().into_iter().map(|t| t.join().unwrap()).collect();
    assert!(keys.windows(2).all(|w| w[0] == w[1]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dev_dir.join("device.json")).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let zero_dir = dir.path().join("zero");
    std::fs::create_dir_all(&zero_dir).unwrap();
    std::fs::write(zero_dir.join("device.json"), b"").unwrap();
    let generated = crate::device(&zero_dir).unwrap();
    assert_eq!(crate::device(&zero_dir).unwrap().to_bytes(), generated.to_bytes());
    let corrupt_dir = dir.path().join("corrupt");
    std::fs::create_dir_all(&corrupt_dir).unwrap();
    std::fs::write(corrupt_dir.join("device.json"), br#"{"secret":"#).unwrap();
    assert!(crate::device(&corrupt_dir).is_err());
    assert_eq!(std::fs::read(corrupt_dir.join("device.json")).unwrap(), br#"{"secret":"#);
}

// 11. Directory cache: domain validation, 10m RAM cache, single-flight RETRY dedup, atomic private disk write,
// OfflineFallback (including `0.28.5` `fetched_at_ms` & builtin), and pre-GET `started_at` on delayed HTTPS reply.
#[tokio::test(flavor = "multi_thread")]
async fn directory_cache_ram_offline_fallback_and_delayed_fetch() {
    use std::io::{Read, Write};
    let root = tempfile::tempdir().unwrap();
    let cache = root.path().join("directories");
    std::fs::write(root.path().join("escape.json"), serde_json::to_vec(&Directory { key: [0xee; 32], carriers: vec![] }).unwrap()).unwrap();

    let calls = Arc::new(AtomicU32::new(0));
    let key_byte = Arc::new(AtomicU32::new(1));
    let fetch: lmk_membership::client::Resolve = {
        let (calls, kb) = (calls.clone(), key_byte.clone());
        Arc::new(move |domain: String| -> BoxFuture<anyhow::Result<ResolvedDirectory>> {
            let (calls, kb) = (calls.clone(), kb.clone());
            Box::pin(async move {
                let n = calls.fetch_add(1, Ordering::Relaxed);
                if domain == "down.example" {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    anyhow::bail!("{domain} is down");
                }
                let _ = n;
                Ok(ResolvedDirectory::live(Directory { key: [kb.load(Ordering::Relaxed) as u8; 32], carriers: vec![] }))
            })
        })
    };

    let resolve = crate::cached(cache.clone(), fetch.clone());
    for bad in ["../escape", "a/b.example", "127.0.0.1", "Relay.Example"] {
        assert!(resolve(bad.into()).await.is_err());
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert!(!cache.exists());

    // First fetch -> Live; second in same process -> RAM cache hit (no extra fetch).
    let first = resolve("relay.example.com".into()).await.unwrap();
    let second = resolve("relay.example.com".into()).await.unwrap();
    assert_eq!((first.dir.key, first.source, second.source, calls.load(Ordering::Relaxed)), ([1; 32], DirectorySource::Live, DirectorySource::Live, 1));
    let file = cache.join("relay.example.com.json");
    #[cfg(unix)]
    let first_ino = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        assert_eq!(std::fs::metadata(&cache).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::metadata(&file).unwrap().ino()
    };

    // Fresh process refetches atomically (new inode).
    key_byte.store(2, Ordering::Relaxed);
    let refetched = crate::cached(cache.clone(), fetch.clone())("relay.example.com".into()).await.unwrap();
    assert_eq!((refetched.dir.key, refetched.source), ([2; 32], DirectorySource::Live));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_ne!(std::fs::metadata(&file).unwrap().ino(), first_ino);
    }

    // Concurrent failing fetches dedup to 1 call within RETRY; disk `0.28.5` JSON & builtin answer as OfflineFallback.
    let before_down = calls.load(Ordering::Relaxed);
    let (a, b, c) = tokio::join!(resolve("down.example".into()), resolve("down.example".into()), resolve("down.example".into()));
    assert!(a.unwrap_err().to_string().contains("is down"));
    assert!(b.unwrap_err().to_string().contains("less than a minute ago") && c.unwrap_err().to_string().contains("less than a minute ago"));
    assert_eq!(calls.load(Ordering::Relaxed), before_down + 1);

    let v0285 = json!({ "key": hex::encode([3u8; 32]), "carriers": ["https://c.example"], "fetched_at_ms": 1_700_000_000_000u64 });
    std::fs::write(cache.join("v0285.example.json"), serde_json::to_vec(&v0285).unwrap()).unwrap();
    let down: lmk_membership::client::Resolve = Arc::new(|d| Box::pin(async move { anyhow::bail!("{d} down") }));
    let off = crate::cached(cache.clone(), down);
    let fb = off("v0285.example".into()).await.unwrap();
    assert_eq!((fb.dir.key, fb.dir.carriers, fb.source, fb.verified_at), ([3; 32], vec!["https://c.example".into()], DirectorySource::OfflineFallback, 0));
    let bi = off(lmk_proto::links::DOMAIN.into()).await.unwrap();
    assert_eq!((bi.dir, bi.source, bi.verified_at), (Directory::builtin(), DirectorySource::OfflineFallback, 0));

    // Pre-GET `started_at` on delayed HTTPS GET response (Astra R8 M6).
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let srv_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec())], rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap()).unwrap(),
    );
    let dir_a = Directory { key: [0x44; 32], carriers: vec!["https://a.example".into()] };
    let body = serde_json::to_vec(&dir_a).unwrap();
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    let (go_tx, go_rx) = std::sync::mpsc::channel();
    let srv = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let mut conn = rustls::ServerConnection::new(srv_cfg).unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
        let _ = tls.read(&mut [0u8; 1024]);
        let _ = seen_tx.send(());
        let _ = go_rx.recv();
        let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        tls.write_all(hdr.as_bytes()).unwrap();
        tls.write_all(&body).unwrap();
        tls.flush().unwrap();
    });
    let tls = lmk_carrier::build_tls_config(Some(certified.cert.pem().as_bytes())).unwrap();
    let fetcher = crate::fetch(lmk_carrier::HttpTransport::new(tls, EgressPolicy::AllowLoopback, None).unwrap(), Duration::from_secs(5));
    let task = tokio::spawn(async move { fetcher(format!("localhost:{port}")).await });
    tokio::task::spawn_blocking(move || seen_rx.recv().unwrap()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    let t_retired = lmk_proto::clock::now();
    tokio::time::sleep(Duration::from_millis(40)).await;
    let _ = go_tx.send(());
    let resolved = task.await.unwrap().unwrap();
    srv.join().unwrap();
    assert_eq!((resolved.dir, resolved.source), (dir_a, DirectorySource::Live));
    assert!(resolved.verified_at < t_retired);
}

// 12. Carrier failover (`carrier <url>` / `carrier directory`), offline/builtin fallback non-reversion,
// live rollback, and split-host offline fallback bootstrap.
#[test]
fn carrier_switch_offline_fallback_non_revert_and_split_host() {
    local(async {
        let root = tempfile::Builder::new().prefix("lmk-carrier-all-").tempdir().unwrap();
        let backend_a = TestBackend::start().await;
        let backend_b = TestBackend::start().await;
        let carrier_c = TestBackend::start_carrier_only().await;
        let hub = TestBackend::start_membership_only(Some(carrier_c.carrier_url().to_owned())).await;
        let (domain, svc_key) = (backend_a.domain().to_owned(), backend_a.directory().unwrap().key);
        let (url_a, url_b, url_c) = (format!("https://{}", backend_a.domain()), format!("https://{}", backend_b.domain()), carrier_c.carrier_url().to_owned());

        let ca = format!("{}\n{}\n{}\n{}", backend_a.ca_pem(), backend_b.ca_pem(), carrier_c.ca_pem(), hub.ca_pem());
        let base_net = crate::Network::with_roots(root.path(), root_store_from_pem(Some(ca.as_bytes())).unwrap(), EgressPolicy::AllowLoopback, None).unwrap();
        let live_dir: Arc<std::sync::Mutex<Result<Directory, String>>> = Arc::new(std::sync::Mutex::new(Ok(Directory { key: svc_key, carriers: vec![url_a.clone()] })));
        let make_net = |cache_name: &str, live: Arc<std::sync::Mutex<Result<Directory, String>>>| {
            let fetch: lmk_membership::client::Resolve = Arc::new(move |_| {
                let r = live.lock().unwrap().clone();
                Box::pin(async move { r.map(ResolvedDirectory::live).map_err(|m| anyhow::anyhow!("{m}")) })
            });
            crate::Network { resolve: crate::cached(root.path().join(cache_name), fetch), post: base_net.post.clone(), carriers: base_net.carriers.clone() }
        };

        // 1. Explicit `carrier` inspect / non-admin refusal / mailbox switch / directory switch / offline non-reversion / live rollback.
        let mut world = World { _backend: backend_a, network: make_net("alice-dirs", live_dir.clone()), root: tempfile::Builder::new().prefix("lmk-c-w1-").tempdir().unwrap(), domain: domain.clone(), key: hex::encode(svc_key) };
        let mut alice = world.start("alice").await;
        world.network = make_net("bob-dirs", live_dir.clone());
        let mut bob = world.start("bob").await;
        let inv = alice.cmd(&["invite"]).await.unwrap();
        let group = inv["group"].as_str().unwrap().to_owned();
        bob.cmd(&["join", inv["link"].as_str().unwrap()]).await.unwrap();
        alice.told(&["joined"]).await;

        assert_eq!(alice.cmd(&["carrier"]).await.unwrap(), json!({ "group": group, "carrier": url_a, "mode": "directory" }));
        assert!(bob.cmd(&["carrier", &url_b]).await.unwrap_err().to_string().contains("no admin"));
        assert_eq!(alice.cmd(&["carrier", &url_b]).await.unwrap(), json!({ "group": group, "carrier": url_b, "mode": "mailbox" }));
        until(|| async { bob.cmd(&["carrier"]).await.unwrap() }, |v| v["carrier"] == url_b).await;
        alice.cmd(&["send", "--to", &bob.fp, "over-b"]).await.unwrap();
        assert_eq!(bob.expect("message").await["content"], "over-b");
        assert_eq!(alice.cmd(&["carrier", "directory"]).await.unwrap(), json!({ "group": group, "carrier": url_a, "mode": "directory" }));
        until(|| async { bob.cmd(&["carrier"]).await.unwrap() }, |v| v["carrier"] == url_a).await;

        // Promote Bob to admin, migrate directory A -> B, then restart Bob offline (disk cache still has A): must NOT revert B -> A!
        alice.cmd(&["admins", "add", &bob.fp]).await.unwrap();
        until(|| async { bob.cmd(&["admins"]).await.unwrap() }, |v| v["admins"].as_array().unwrap().contains(&json!({ "fp": bob.fp, "you": true }))).await;
        *live_dir.lock().unwrap() = Ok(Directory { key: svc_key, carriers: vec![url_b.clone()] });
        alice.stop().await;
        world.network = make_net("alice-dirs", live_dir.clone());
        let mut alice = world.start("alice").await;
        until(|| async { alice.cmd(&["carrier"]).await.unwrap() }, |v| v["carrier"] == url_b).await;
        until(|| async { bob.cmd(&["carrier"]).await.unwrap() }, |v| v["carrier"] == url_b).await;

        bob.stop().await;
        *live_dir.lock().unwrap() = Err("offline".into());
        world.network = make_net("bob-dirs", live_dir.clone());
        let mut bob = world.start("bob").await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(bob.cmd(&["carrier"]).await.unwrap()["carrier"], url_b);

        // Builtin fallback never reverts a `relay.letmeknow.dev` group on `url_b`.
        {
            let down: lmk_membership::client::Resolve = Arc::new(|d| Box::pin(async move { anyhow::bail!("{d} down") }));
            let bi_res = crate::cached(root.path().join("bi-empty"), down);
            let (node, _ev) = lmk_node::Node::start(
                lmk_core::provider::SqliteProvider::open(":memory:".as_ref()).unwrap(),
                lmk_node::Config { home: lmk_proto::links::DOMAIN.into(), post: base_net.post.clone(), resolve: bi_res.clone(), carriers: base_net.carriers.clone(), device: ed25519_dalek::SigningKey::from_bytes(&[77; 32]) },
            ).await.unwrap();
            node.note_directory(lmk_proto::links::DOMAIN, &ResolvedDirectory::live(Directory { key: Directory::builtin().key, carriers: vec![url_b.clone()] }));
            let gid_b = node.create(lmk_proto::group::Settings { protocol: lmk_proto::group::PROTOCOL, carry: 7, update: lmk_proto::group::UPDATE, membership: crate::letmeknow_dev(), carrier: Some(lmk_proto::group::Carrier::Directory), admins: vec![], admitted: vec![], subgroup: None }).unwrap();
            node.note_directory(lmk_proto::links::DOMAIN, &bi_res(lmk_proto::links::DOMAIN.into()).await.unwrap());
            assert_eq!(node.carrier(&gid_b.0).unwrap(), url_b);
            node.shutdown().await.unwrap();
        }

        // Genuine live rollback B -> A succeeds.
        bob.stop().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        *live_dir.lock().unwrap() = Ok(Directory { key: svc_key, carriers: vec![url_a.clone()] });
        world.network = make_net("bob-dirs", live_dir.clone());
        let mut bob = world.start("bob").await;
        until(|| async { bob.cmd(&["carrier"]).await.unwrap() }, |v| v["carrier"] == url_a).await;
        alice.stop().await;
        bob.stop().await;

        // 2. Split-host offline fallback bootstrap: S2 starts while `.well-known` is down and creates/invites on external `carrier_c`.
        let hub_key = hub.directory().unwrap().key;
        let hub_dom = hub.domain().to_owned();
        let hub_live = Arc::new(std::sync::Mutex::new(Ok(Directory { key: hub_key, carriers: vec![url_c.clone()] })));
        let mut split_world = World { _backend: hub, network: make_net("split-dirs", hub_live.clone()), root: tempfile::Builder::new().prefix("lmk-c-w2-").tempdir().unwrap(), domain: hub_dom, key: hex::encode(hub_key) };
        let mut s1 = split_world.start("s1").await;
        *hub_live.lock().unwrap() = Err("offline".into());
        split_world.network = make_net("split-dirs", hub_live.clone());
        let mut s2 = split_world.start("s2").await;
        let inv_c = s2.cmd(&["invite"]).await.unwrap();
        let gid_c = inv_c["group"].as_str().unwrap().to_owned();
        assert_eq!(s2.cmd(&["carrier", "--group", &gid_c]).await.unwrap()["carrier"], url_c);
        assert_eq!(lmk_proto::links::Invite::parse(inv_c["link"].as_str().unwrap()).unwrap().carrier.as_deref(), Some(url_c.as_str()));
        split_world.network = make_net("split-dirs", hub_live);
        let mut joiner = split_world.start("joiner").await;
        joiner.cmd(&["join", inv_c["link"].as_str().unwrap()]).await.unwrap();
        s2.told(&["joined"]).await;
        joiner.cmd(&["send", "--group", &gid_c, "over-split"]).await.unwrap();
        assert_eq!(s2.told(&["message"]).await["content"], "over-split");
        s1.stop().await; s2.stop().await; joiner.stop().await;
        drop((backend_b, carrier_c));
    });
}

// 13. `sessions` listing, stale `groups.json` vs live `session.db`, GC behind/last-cover/tie-break/corrupt/unopened/WAL,
// and end-to-end 7d-behind leave rescue + removal + ended-leave cleanup.
#[test]
fn sessions_listing_and_gc_lifecycle() {
    local(async {
        let world = world("sessions-gc").await;
        let mut alice = world.start("alice").await;
        let mut bob = world.start_new("bob").await;
        let group = alice.cmd(&["invite"]).await.unwrap()["group"].as_str().unwrap().to_owned();
        bob.cmd(&["join", alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        world.start_new("bob").await.stop().await; // empty stopped session removed
        let mut desk = world.start_new("bob").await;
        desk.cmd(&["join", alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        let bob_fp = bob.fp.clone();
        let desk_fp = desk.fp.clone();
        let check_listed = |desk_running: bool| {
            let mut v = vec![json!({ "fp": bob_fp, "running": true, "groups": [group] }), json!({ "fp": desk_fp, "groups": [group] })];
            if desk_running { v[1]["running"] = json!(true); }
            v.sort_by(|a, b| a["fp"].as_str().cmp(&b["fp"].as_str()));
            json!({ "sessions": v })
        };
        let list_no_ts = || async {
            let mut l = crate::sessions(&bob.home).await.unwrap();
            for s in l["sessions"].as_array_mut().unwrap() {
                let at = s.as_object_mut().unwrap().remove("last_ran").unwrap();
                assert!(at.as_str().unwrap().starts_with(&crate::short::iso(lmk_proto::clock::now())[..13]));
            }
            l
        };
        assert_eq!(until(list_no_ts, |v| *v == check_listed(true)).await, check_listed(true));
        desk.stop().await;
        assert_eq!(list_no_ts().await, check_listed(false));

        // Stale `groups.json = []` does not delete a session whose `session.db` still has a group.
        let alice_dir = session_dir(&alice.home, "alice").unwrap();
        std::fs::write(alice_dir.join("groups.json"), "[]").unwrap();
        alice.stop().await;
        assert!(alice_dir.exists());
        crate::delete_stopped(alice.home.clone(), session_dir(&alice.home, "next").unwrap()).await.unwrap();
        assert!(alice_dir.exists());
        bob.stop().await;

        // End-to-end 7d-behind GC rescues signed leave, sibling removes it, joiner deletes ended leave.
        #[cfg(not(windows))]
        {
            let home = world.root.path().join("h");
            let mut a = world.start_in("h", "a").await;
            let inv = a.cmd(&["invite"]).await.unwrap();
            let gflag = format!("--group={}", inv["group"].as_str().unwrap());
            let mut b = world.start_in("h", "b").await;
            b.cmd(&["join", inv["link"].as_str().unwrap()]).await.unwrap();
            let mut c = world.start_in("h", "c").await;
            c.cmd(&["join", a.cmd(&["invite", &gflag]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
            b.stop().await;
            c.stop().await;
            let b_dir = session_dir(&home, "b").unwrap();
            std::fs::File::options().write(true).open(b_dir.join("groups.json")).unwrap().set_modified(SystemTime::now() - Duration::from_secs(8 * 24 * 3600)).unwrap();
            let leaves = || std::fs::read_dir(home.join("leaves")).map_or(0, |d| d.count());
            let d = world.start_in("h", "d").await;
            until(|| async { json!(leaves()) }, |n| *n == json!(1)).await;
            assert!(!b_dir.exists() && leaves() == 1);
            let c = world.start_in("h", "c").await;
            let left = a.told(&["left"]).await;
            assert_eq!((&left["member"], &left["by"]), (&json!(b.fp), &json!(c.fp)));
            d.cmd(&["join", a.cmd(&["invite", &gflag]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
            assert_eq!(leaves(), 0);
        }

        // Pure filesystem GC scenarios: behind, last cover, tie-break, corrupt/unreadable, db-only, killed WAL, unopened/.new-*.
        // Anchor `newest` at `now + 10d` so `missing-meta` (whose `dir` mtime is `now`) is `>= 7d` behind cross-OS without backdating dirs.
        let home = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let day_secs = |d: u64| Duration::from_secs(d * 24 * 3600);
        let at_offset = |days_behind_newest: u64| (now + day_secs(10)) - day_secs(days_behind_newest);
        let mk = |name: &str, days_behind: u64, g_json: Option<&str>, sub_json: Option<&str>, in_db: &str| {
            let d = home.path().join("sessions").join(name);
            std::fs::create_dir_all(&d).unwrap();
            let p = lmk_core::provider::SqliteProvider::open(&d.join("session.db")).unwrap();
            lmk_node::create(&p).unwrap();
            p.put(b"node/groups", in_db.as_bytes()).unwrap();
            drop(p);
            std::fs::write(d.join("session.lock"), "").unwrap();
            if let Some(g) = g_json { std::fs::write(d.join("groups.json"), g).unwrap(); }
            if let Some(s) = sub_json { std::fs::write(d.join("subgroups.json"), s).unwrap(); }
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                std::fs::File::options().write(true).open(e.path()).unwrap().set_modified(at_offset(days_behind)).unwrap();
            }
            d
        };
        let mk_real = |name: &str, days_behind: u64| -> (PathBuf, String) {
            let d = home.path().join("sessions").join(name);
            std::fs::create_dir_all(&d).unwrap();
            let p = lmk_core::provider::SqliteProvider::open(&d.join("session.db")).unwrap();
            lmk_node::create(&p).unwrap();
            let sess = lmk_core::group::Session::load(&p).unwrap();
            let settings = lmk_proto::group::Settings { protocol: lmk_proto::group::PROTOCOL, carry: 7, update: lmk_proto::group::UPDATE, membership: crate::letmeknow_dev(), carrier: Some(lmk_proto::group::Carrier::Directory), admins: vec![], admitted: vec![], subgroup: None };
            let mls = lmk_core::group::Group::create(&p, &sess, &settings, "https://relay.letmeknow.dev").unwrap();
            let gid_b64 = serde_json::to_value(lmk_proto::Bytes(mls.id().to_vec())).unwrap().as_str().unwrap().to_owned();
            let gs = serde_json::to_string(&vec![gid_b64.clone()]).unwrap();
            p.put(b"node/groups", gs.as_bytes()).unwrap();
            drop(p);
            std::fs::write(d.join("session.lock"), "").unwrap();
            std::fs::write(d.join("groups.json"), &gs).unwrap();
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                std::fs::File::options().write(true).open(e.path()).unwrap().set_modified(at_offset(days_behind)).unwrap();
            }
            (d, gid_b64)
        };

        let (covered_old, gid_a) = mk_real("covered-old", 10);
        let ga_json = serde_json::to_string(&vec![gid_a.clone()]).unwrap();
        let newest = mk("newest", 0, Some(&ga_json), None, &ga_json);
        let not_behind = mk("not-behind", 6, Some(&ga_json), None, &ga_json);
        let last_cover = mk("last-cover", 20, Some(&serde_json::to_string(&vec![&gid_a, &"BBBB".into()]).unwrap()), None, &serde_json::to_string(&vec![&gid_a, &"BBBB".into()]).unwrap());
        let running_dir = mk("running", 20, Some(&ga_json), None, &ga_json);
        let held_running = std::fs::File::options().write(true).open(running_dir.join("session.lock")).unwrap();
        held_running.try_lock().unwrap();
        let empty = mk("empty", 20, Some("[]"), None, "[]");
        let gone_crash = mk(".gone-crashed", 0, Some(&ga_json), None, "[]");
        let missing_meta = mk("missing-meta", 10, None, None, &ga_json);
        let corrupt_g = mk("corrupt-g", 10, Some("{bad"), None, "[]");
        let corrupt_sub = mk("corrupt-sub", 10, Some(&ga_json), Some("{bad"), &ga_json);
        let db_only = mk("db-only", 10, Some(&ga_json), None, &serde_json::to_string(&vec![gid_a, "DDDD".into()]).unwrap());
        let corrupt_cover = mk("corrupt-cover", 1, Some("{bad"), None, r#"["CCCC"]"#);
        let needs_cover = mk("needs-cover", 10, Some(r#"["CCCC"]"#), None, r#"["CCCC"]"#);
        let (tie_a, gid_t) = mk_real("tie-a", 10);
        let gt_json = serde_json::to_string(&vec![gid_t]).unwrap();
        let tie_b = mk("tie-b", 10, Some(&gt_json), None, &gt_json);
        let tie_t = at_offset(10);
        for d in [&tie_a, &tie_b] {
            std::fs::File::options().write(true).open(d.join("groups.json")).unwrap().set_modified(tie_t).unwrap();
        }
        // Killed session with active WAL: GC recovery must not bump `groups.json` `last_ran`.
        let scratch = tempfile::tempdir().unwrap();
        let killed = home.path().join("sessions/killed");
        std::fs::create_dir_all(&killed).unwrap();
        let kdb = lmk_core::provider::SqliteProvider::open(&scratch.path().join("session.db")).unwrap();
        lmk_node::create(&kdb).unwrap();
        kdb.put(b"node/groups", br#"["EEEE"]"#).unwrap();
        for f in ["session.db", "session.db-wal"] { std::fs::copy(scratch.path().join(f), killed.join(f)).unwrap(); }
        drop(kdb);
        std::fs::write(killed.join("groups.json"), r#"["EEEE"]"#).unwrap();
        std::fs::File::options().write(true).open(killed.join("groups.json")).unwrap().set_modified(at_offset(3)).unwrap();

        let warnings = crate::delete_stopped(home.path().to_owned(), session_dir(home.path(), "own").unwrap()).await.unwrap();
        assert_eq!(warnings, Vec::<String>::new());
        drop(held_running);
        for (d, kept) in [
            (&newest, true), (&not_behind, true), (&last_cover, true), (&running_dir, true),
            (&missing_meta, true), (&corrupt_g, true), (&corrupt_sub, true), (&db_only, true),
            (&corrupt_cover, true), (&needs_cover, true), (&tie_b, true), (&killed, true),
            (&covered_old, false), (&empty, false), (&gone_crash, false), (&tie_a, false),
        ] {
            assert_eq!(d.exists(), kept, "{d:?}");
        }
        assert!(crate::last_ran(&not_behind).is_some_and(|r| r < at_offset(5)));
        assert!(crate::last_ran(&killed).is_some_and(|r| r < at_offset(2)));

        // Unopened `new_session` and `.new-*` dirs kept `<7d` (no `session.lock`) and deleted `>=7d`.
        let h2 = tempfile::tempdir().unwrap();
        let anchor = crate::new_session(h2.path()).unwrap();
        {
            let p = lmk_core::provider::SqliteProvider::open(&anchor.join("session.db")).unwrap();
            p.put(b"node/groups", br#"["AAAA"]"#).unwrap();
        }
        let starting = crate::new_session(h2.path()).unwrap();
        let making = h2.path().join("sessions/.new-00000001");
        std::fs::create_dir_all(&making).unwrap();
        std::fs::write(making.join("session.db"), "").unwrap();
        std::fs::write(anchor.join("groups.json"), r#"["AAAA"]"#).unwrap();
        std::fs::File::options().write(true).open(anchor.join("groups.json")).unwrap().set_modified(now + Duration::from_secs(6 * 24 * 3600)).unwrap();
        assert!(crate::delete_stopped(h2.path().to_owned(), session_dir(h2.path(), "own").unwrap()).await.unwrap().is_empty());
        assert!(starting.exists() && !starting.join("session.lock").exists() && making.exists());
        std::fs::File::options().write(true).open(anchor.join("groups.json")).unwrap().set_modified(now + Duration::from_secs(8 * 24 * 3600)).unwrap();
        assert!(crate::delete_stopped(h2.path().to_owned(), session_dir(h2.path(), "own").unwrap()).await.unwrap().is_empty());
        assert!(!starting.exists() && !making.exists() && anchor.exists());
    });
}

// 14. `prune`: missing `log.jsonl`, batched `>500` `held` rows in `BEGIN IMMEDIATE..COMMIT`,
// malformed `log.jsonl`/`held`/`<home>/leaves` skipped without blocking, and compact `1e9` `Event::Lost`.
#[test]
fn prune_batching_missing_log_malformed_and_compact_lost() {
    local(async {
        let world = world("prune-mal").await;
        let (alice, mut bob, group) = pair(&world).await;
        let carol = world.start_in("bob", "carol").await;
        carol.cmd(&["join", alice.cmd(&["invite", "--group", &group]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        bob.stop().await;

        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        let log_path = bob_dir.join("log.jsonl");
        let gone_gid = lmk_proto::Bytes(vec![0xbb; 16]);
        let gone_b64 = serde_json::to_value(&gone_gid).unwrap().as_str().unwrap().to_owned();
        let now_iso = crate::short::iso(lmk_proto::clock::now());

        // 1. Missing `log.jsonl`: `prune` still cleans `held` & scrubs SQLite without creating `log.jsonl`.
        let (mut session, _ev) = world.open_session(Config { detached: true, ..world.config("bob", "bob") }).await;
        let db = crate::store::open(&db_path).unwrap();
        let exp_s = "expired-secret-no-log";
        let gone_s = "gone-secret-no-log";
        let failed_l = json!({ "type": "send_failed", "group": gone_b64, "at": now_iso }).to_string();
        let fresh_l = json!({ "type": "message", "at": now_iso, "content": "fresh-keep" }).to_string();
        db.execute("DELETE FROM held", []).unwrap();
        for (seq, l) in [
            (1i64, json!({ "type": "message", "at": "2000-01-01T00:00:00Z", "content": exp_s }).to_string()),
            (2, json!({ "type": "message", "group": gone_b64, "at": now_iso, "content": gone_s }).to_string()),
            (3, failed_l.clone()),
            (4, fresh_l.clone()),
        ] {
            db.execute("INSERT INTO held (seq, line) VALUES (?, ?)", rusqlite::params![seq, l]).unwrap();
        }
        let _ = std::fs::remove_file(&log_path);
        session.prune(Some(&gone_gid)).unwrap();
        assert!(!log_path.exists());
        let rem: Vec<String> = db.prepare("SELECT line FROM held ORDER BY seq").unwrap().query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(rem, vec![failed_l.clone(), fresh_l.clone()]);
        assert!(holding(&bob_dir, exp_s).is_empty() && holding(&bob_dir, gone_s).is_empty());

        // 2. Streaming `log.jsonl` (incl. malformed JSON, invalid UTF-8, truncated tail) + 1,250 batched `held` rows.
        let mut raw_log = Vec::new();
        for l in [
            json!({ "type": "message", "at": "2000-01-01T00:00:00Z", "content": "old" }).to_string().into_bytes(),
            b"{bad-json".to_vec(),
            b"bad-\xff-utf8".to_vec(),
            fresh_l.as_bytes().to_vec(),
            json!({ "type": "message", "group": gone_b64, "at": now_iso, "content": "gone" }).to_string().into_bytes(),
            failed_l.as_bytes().to_vec(),
        ] {
            raw_log.extend_from_slice(&l);
            raw_log.push(b'\n');
        }
        raw_log.extend_from_slice(b"{\"cut-\xff");
        std::fs::write(&log_path, &raw_log).unwrap();

        let mut expected_seqs = Vec::new();
        db.execute_batch("BEGIN IMMEDIATE; DELETE FROM held;").unwrap();
        {
            let mut stmt = db.prepare("INSERT INTO held (seq, line) VALUES (?, ?)").unwrap();
            for seq in 1..=1250i64 {
                let l = match seq % 3 {
                    0 => { expected_seqs.push(seq); json!({ "type": "message", "at": now_iso, "content": format!("k{seq}") }).to_string() }
                    1 => json!({ "type": "message", "group": gone_b64, "at": now_iso, "content": "g" }).to_string(),
                    _ => if seq == 2 { "{bad-held".into() } else { json!({ "type": "message", "at": "2000-01-01T00:00:00Z", "content": "o" }).to_string() },
                };
                stmt.execute(rusqlite::params![seq, l]).unwrap();
            }
        }
        db.execute_batch("COMMIT;").unwrap();
        session.prune(Some(&gone_gid)).unwrap();
        assert_eq!(std::fs::read_to_string(&log_path).unwrap().lines().collect::<Vec<_>>(), vec![fresh_l.as_str(), failed_l.as_str()]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let rem_seqs: Vec<i64> = db.prepare("SELECT seq FROM held ORDER BY seq").unwrap().query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(rem_seqs, expected_seqs);

        // 3. Compact 1e9 `Event::Lost` interval rendering.
        let real_gid = session.node_for_test().groups()[0].clone();
        session.event(lmk_node::Event::Lost(lmk_node::Lost {
            group: real_gid,
            member: lmk_node::Member { key: session.node_for_test().key(), device: None },
            messages: vec![lmk_node::LostOf { from: lmk_node::Member { key: lmk_proto::Bytes(vec![0xEF; 32]), device: None }, joined: 1, seqs: lmk_proto::ranges::Ranges::range(2, 999_999_999), ids: vec![] }],
        }));
        session.emit(&mut |_| Ok(())).unwrap();
        let lost_line = std::fs::read_to_string(&log_path).unwrap().lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).find(|v| v["type"] == "lost").unwrap();
        assert_eq!(lost_line["messages"][0]["seqs"], json!([[2, 999_999_999]]));
        session.shutdown().await;
        drop((session, db));

        // 4. Malformed file in `<home>/leaves` does not block Carol from applying Bob's valid signed leave.
        let leaves_dir = bob.home.join("leaves");
        crate::cli::private_dir(&leaves_dir).unwrap();
        std::fs::write(leaves_dir.join("corrupt-leave"), b"{not-a-leave").unwrap();
        let bob_leave = lmk_node::leaves(&lmk_core::provider::SqliteProvider::open(&db_path).unwrap()).unwrap().into_iter().next().unwrap();
        crate::keep_leave(&leaves_dir, &bob_leave).unwrap();
        carol.cmd(&["invite"]).await.unwrap();
        until(|| async {
            let m = carol.cmd(&["members", "--group", &group, "--all"]).await.unwrap();
            json!(!m["members"].as_array().unwrap().iter().any(|x| x["fp"] == bob.fp))
        }, |v| *v == json!(true)).await;
    });
}

// 15. Crash-replay & `Event::Removed` ordering: post-forget crash delivers `[final_messages, removed]` once
// (waking attached & detached with `to: ["you"]` & `reply_to`), wipes pre-removal attachments while retaining
// final attachments until `KEEP`, and idempotently deduplicates mid-emit crash & torn final newline!
#[test]
fn crash_replay_removal_ordering_and_final_messages() {
    local(async {
        let world = world("crash-replay").await;
        let (alice, mut bob, group) = pair(&world).await;
        let g2 = bob.cmd(&["invite"]).await.unwrap()["group"].as_str().unwrap().to_owned();

        // Pre-removal attachment & Bob's own message (for final `--reply-to`).
        let pre_att = world.root.path().join("pre.bin");
        std::fs::write(&pre_att, b"pre-payload").unwrap();
        alice.cmd(&["send", "--group", &group, "--urgent", "--attach", pre_att.to_str().unwrap(), "pre-msg"]).await.unwrap();
        let pre_path = PathBuf::from(bob.expect("message").await["attachment"]["path"].as_str().unwrap());
        assert!(pre_path.is_file());
        let bob_msg_id = bob.cmd(&["send", "--group", &group, "bob-origin"]).await.unwrap()["id"].as_str().unwrap().to_owned();
        until(|| async { json!(alice.log()) }, |v| v.to_string().contains("bob-origin")).await;
        bob.stop().await;

        // While Bob is stopped, Alice sends final `--to` (with attachment) + `--reply-to` + removes Bob.
        let fin_att = world.root.path().join("fin.bin");
        std::fs::write(&fin_att, b"final-payload").unwrap();
        alice.cmd(&["send", "--group", &group, "--to", &bob.fp, "--attach", fin_att.to_str().unwrap(), "final-to"]).await.unwrap();
        alice.cmd(&["send", "--group", &group, "--reply-to", &bob_msg_id, "final-reply"]).await.unwrap();
        alice.cmd(&["remove", "--group", &group, &bob.fp]).await.unwrap();

        // Raw node commits `forget()` & persists `node/notify/*` + `node/notify_msg/*` without consuming in `Session`.
        let lmk_node::Event::Removed { event_id: rem_eid, final_messages, final_reply_to_me, .. } =
            drive_until_removed(&world, world.config("bob", "bob")).await
        else { panic!() };
        assert!(rem_eid >= 1 && final_messages.len() == 2 && final_reply_to_me.len() == 1);

        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        let log_path = bob_dir.join("log.jsonl");
        let saved_notify = {
            let p = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
            let mut rows = p.list_prefix(b"node/notify/").unwrap();
            rows.extend(p.list_prefix(b"node/notify_msg/").unwrap());
            rows
        };

        // 1. Restart attached: delivers `[final-to, final-reply, removed]` in exact order with `to: ["you"]`,
        //    deletes pre-removal attachment, keeps final attachment, updates groups.json to `[g2]`.
        let mut bob2 = world.launch(world.config("bob", "bob"), usize::MAX).await;
        wait_notify_empty(&db_path).await;
        let printed = bob2.printed().await;
        let i_to = printed.iter().position(|v| v["content"] == "final-to").unwrap();
        let i_rep = printed.iter().position(|v| v["content"] == "final-reply").unwrap();
        let i_rem = printed.iter().position(|v| v["type"] == "removed" && v["group"] == group).unwrap();
        assert!(i_to < i_rep && i_rep < i_rem && printed[i_to]["to"] == json!(["you"]));
        let final_att_path = PathBuf::from(printed[i_to]["attachment"]["path"].as_str().unwrap());
        assert!(!pre_path.exists() && std::fs::read(&final_att_path).unwrap() == b"final-payload");
        assert_eq!(bob2.cmd(&["groups"]).await.unwrap()["groups"][0]["group"], g2);
        assert_eq!(crate::sessions(&bob.home).await.unwrap()["sessions"][0]["groups"], json!([g2]));
        bob2.stop().await;

        // 2. Simulate crash between `emit()` (with torn trailing newline!) and `ack_notification()`:
        //    restore `node/notify*`, append torn `"removed"` without `\n`, restart detached ->
        //    idempotent `complete_forget` + re-emit leaves ZERO duplicates in `log.jsonl` and `held`!
        {
            let p = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
            for (k, v) in &saved_notify { p.put(k, v).unwrap(); }
            let torn = serde_json::to_string(&json!({ "type": "removed", "group": group, "at": crate::short::iso(lmk_proto::clock::now()), "event_id": rem_eid })).unwrap();
            std::io::Write::write_all(&mut std::fs::OpenOptions::new().append(true).open(&log_path).unwrap(), torn.as_bytes()).unwrap();
        }
        let mut bob3 = world.launch(Config { detached: true, ..world.config("bob", "bob") }, usize::MAX).await;
        wait_notify_empty(&db_path).await;
        let logs = bob3.log_values();
        assert_eq!(logs.iter().filter(|v| v["content"] == "final-to").count(), 1);
        assert_eq!(logs.iter().filter(|v| v["content"] == "final-reply").count(), 1);
        assert_eq!(logs.iter().filter(|v| v["type"] == "removed" && v["group"] == group).count(), 1);
        assert!(std::fs::read_to_string(&log_path).unwrap().ends_with('\n'));
        let held: Vec<Value> = rusqlite::Connection::open(&db_path).unwrap()
            .prepare("SELECT line FROM held ORDER BY seq").unwrap()
            .query_map([], |r| r.get::<_, String>(0)).unwrap()
            .map(|r| serde_json::from_str(&r.unwrap()).unwrap()).collect();
        let h_to = held.iter().position(|v| v["content"] == "final-to").unwrap();
        let h_rep = held.iter().position(|v| v["content"] == "final-reply").unwrap();
        let h_rem = held.iter().position(|v| v["type"] == "removed" && v["group"] == group).unwrap();
        assert!(h_to < h_rep && h_rep < h_rem && held.iter().filter(|v| v["type"] == "removed").count() == 1);
        bob3.stop().await;

        // 3. Age departed group's `taken` row past `KEEP` (7d) -> `forget_old()` deletes final attachment & empty dir.
        let old_ms = lmk_proto::clock::now().saturating_sub(8 * 24 * 3600 * 1000);
        rusqlite::Connection::open(&db_path).unwrap().execute("UPDATE taken SET at = ?1", [old_ms]).unwrap();
        let mut bob4 = world.launch(world.config("bob", "bob"), usize::MAX).await;
        assert!(!final_att_path.exists() && !final_att_path.parent().unwrap().exists());
        bob4.stop().await;
    });
}

// 16. Transient faults during `Event::Removed` (`keep_leave` unwritable, Unix parent-dir sync,
// unwritable `attachments/<gid>` in `complete_forget`, blocked `groups.json`, and final attachment write error).
#[test]
fn removal_transient_faults_and_keep_leave_guard() {
    local(async {
        use lmk_core::provider::SqliteProvider;
        use lmk_proto::Bytes;

        // 1. Failed `keep_leave` sets `ack_allowed = false` (preserving `node/notify/*`); recovery ACKs with 1 `removed` line.
        {
            let home = tempfile::tempdir().unwrap();
            let sdir = home.path().join("sessions/s1");
            std::fs::create_dir_all(&sdir).unwrap();
            let leaves_path = home.path().join("leaves");
            std::fs::write(&leaves_path, b"not-a-dir").unwrap();
            let db_path = sdir.join("session.db");
            let leave = lmk_node::Leave { group: Bytes(vec![0x77; 16]), key: Bytes(vec![0x88; 32]), joined: 2, sig: Bytes(vec![0x99; 64]) };
            let eid = 42u64;
            {
                let p = SqliteProvider::open(&db_path).unwrap();
                lmk_node::create(&p).unwrap();
                let mut k = b"node/notify/".to_vec();
                k.extend_from_slice(&eid.to_be_bytes());
                p.put(&k, &serde_json::to_vec(&json!({"kind":"removed","event_id":eid,"group":Bytes(vec![0x77;16]),"by":Value::Null,"not_kept":[],"leave":leave,"parent":Value::Null})).unwrap()).unwrap();
            }
            let (node, _ev) = lmk_node::Node::start(
                SqliteProvider::open(&db_path).unwrap(),
                lmk_node::Config {
                    home: "relay.example.com".into(),
                    post: Arc::new(|_, _, _| Box::pin(async { anyhow::bail!("offline") })),
                    resolve: Arc::new(|_| Box::pin(async { Ok(ResolvedDirectory::live(Directory { key: [1; 32], carriers: vec![] })) })),
                    carriers: Arc::new(|_| anyhow::bail!("offline")),
                    device: crate::device(&home.path().join("device")).unwrap(),
                },
            ).await.unwrap();
            let mut s = crate::session::Session::open(
                Config { dir: sdir.clone(), device: home.path().join("device"), membership: "relay.example.com".into(), detached: false },
                crate::store::open(&db_path).unwrap(), node, Arc::new(crate::lock::SessionLock::try_acquire(&sdir).unwrap()),
                lmk_proto::group::Service::Serve { key: Bytes(vec![1; 32]), domain: "relay.example.com".into(), rest: Default::default() },
            ).await.unwrap();
            let mk_ev = || lmk_node::Event::Removed { event_id: eid, group: Bytes(vec![0x77; 16]), by: None, not_kept: vec![], leave: Some(leave.clone()), parent: None, final_messages: vec![], final_reply_to_me: vec![] };

            let mut printed = Vec::new();
            s.event(mk_ev());
            assert!(s.emit(&mut |l| { printed.push(l); Ok(()) }).unwrap());
            assert!(printed.iter().any(|l| l.contains("keeping this session's leave")));
            assert!(lmk_node::has_pending_notifications(&SqliteProvider::open(&db_path).unwrap()).unwrap());

            std::fs::remove_file(&leaves_path).unwrap();
            s.event(mk_ev());
            assert!(s.emit(&mut |_| Ok(())).unwrap());
            assert!(!lmk_node::has_pending_notifications(&SqliteProvider::open(&db_path).unwrap()).unwrap());
            let parsed: lmk_node::Leave = serde_json::from_slice(&std::fs::read(leaves_path.join(lmk_node::fp(&leave.sig.0))).unwrap()).unwrap();
            assert_eq!(parsed, leave);
            let rem_count = std::fs::read_to_string(sdir.join("log.jsonl")).unwrap().lines().filter(|l| serde_json::from_str::<Value>(l).is_ok_and(|v| v["type"] == "removed")).count();
            assert_eq!(rem_count, 1);
            s.shutdown().await;
        }

        // Unix: `keep_leave` unconditionally fsyncs `<home>` even when `leaves/` already exists.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tmp = tempfile::tempdir().unwrap();
            let h = tmp.path().join("wx");
            let ldir = h.join("leaves");
            std::fs::create_dir_all(&ldir).unwrap();
            let leave = lmk_node::Leave { group: Bytes(vec![1; 16]), key: Bytes(vec![2; 32]), joined: 1, sig: Bytes(vec![3; 64]) };
            std::fs::set_permissions(&h, std::fs::Permissions::from_mode(0o300)).unwrap();
            let open_fails = std::fs::File::open(&h).is_err();
            let res = crate::keep_leave(&ldir, &leave);
            std::fs::set_permissions(&h, std::fs::Permissions::from_mode(0o700)).unwrap();
            if open_fails { assert!(res.is_err()); }
            crate::keep_leave(&ldir, &leave).unwrap();
        }

        // 2. Transient faults in `complete_forget` (unwritable old attachment), `write_groups` (blocked `groups.json`),
        //    and final attachment #1 save all keep `node/notify/*` un-acked and preserve `[msg1, msg2, removed]` order on recovery!
        let world = world("rem-faults").await;
        let (alice, mut bob, group) = pair(&world).await;
        bob.cmd(&["invite"]).await.unwrap();
        let old_att = world.root.path().join("old.bin");
        std::fs::write(&old_att, b"old").unwrap();
        alice.cmd(&["send", "--group", &group, "--urgent", "--attach", old_att.to_str().unwrap(), "old-msg"]).await.unwrap();
        bob.expect("message").await;
        bob.stop().await;

        let fin_att = world.root.path().join("fin1.bin");
        std::fs::write(&fin_att, b"fin1").unwrap();
        alice.cmd(&["send", "--group", &group, "--urgent", "--attach", fin_att.to_str().unwrap(), "fin-1"]).await.unwrap();
        alice.cmd(&["send", "--group", &group, "--urgent", "fin-2"]).await.unwrap();
        alice.cmd(&["remove", "--group", &group, &bob.fp]).await.unwrap();

        let lmk_node::Event::Removed { group: removed_gid, .. } = drive_until_removed(&world, world.config("bob", "bob")).await else { panic!() };
        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        let att_dir = bob_dir.join("attachments").join(hex::encode(&removed_gid.0));
        let groups_json = bob_dir.join("groups.json");

        // Fault A (Unix): non-writable `att_dir` fails `complete_forget`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&att_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            if std::fs::remove_dir_all(&att_dir).is_err() {
                let (mut s, mut evs) = world.open_session(Config { detached: true, ..world.config("bob", "bob") }).await;
                let ev = loop { let e = tokio::time::timeout(WAIT, evs.recv()).await.unwrap().unwrap(); if matches!(e, lmk_node::Event::Removed { .. }) { break e; } };
                s.event(ev);
                s.emit(&mut |_| Ok(())).unwrap();
                s.shutdown().await;
                assert!(lmk_node::has_pending_notifications(&SqliteProvider::open(&db_path).unwrap()).unwrap());
            }
            std::fs::set_permissions(&att_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        // Fault B: directory at `groups.json` fails `write_groups()`.
        {
            let (mut s, mut evs) = world.open_session(Config { detached: true, ..world.config("bob", "bob") }).await;
            std::fs::remove_file(&groups_json).unwrap();
            std::fs::create_dir(&groups_json).unwrap();
            let ev = loop { let e = tokio::time::timeout(WAIT, evs.recv()).await.unwrap().unwrap(); if matches!(e, lmk_node::Event::Removed { .. }) { break e; } };
            s.event(ev);
            s.emit(&mut |_| Ok(())).unwrap();
            s.shutdown().await;
            std::fs::remove_dir(&groups_json).unwrap();
            assert!(lmk_node::has_pending_notifications(&SqliteProvider::open(&db_path).unwrap()).unwrap());
            let held_fin: i64 = rusqlite::Connection::open(&db_path).unwrap().query_row("SELECT count(*) FROM held WHERE line LIKE '%fin-1%'", [], |r| r.get(0)).unwrap();
            assert_eq!(held_fin, 0);
        }

        // Fault C: file blocking `attachments/` fails final msg #1 attachment save -> msg #2 & removed MUST NOT log!
        {
            let (mut s, mut evs) = world.open_session(Config { detached: true, ..world.config("bob", "bob") }).await;
            let _ = std::fs::remove_dir_all(bob_dir.join("attachments"));
            std::fs::write(bob_dir.join("attachments"), b"blocker").unwrap();
            let ev = loop { let e = tokio::time::timeout(WAIT, evs.recv()).await.unwrap().unwrap(); if matches!(e, lmk_node::Event::Removed { .. }) { break e; } };
            s.event(ev);
            s.emit(&mut |_| Ok(())).unwrap();
            s.shutdown().await;
            std::fs::remove_file(bob_dir.join("attachments")).unwrap();
            assert!(lmk_node::has_pending_notifications(&SqliteProvider::open(&db_path).unwrap()).unwrap());
            let log_txt = std::fs::read_to_string(bob_dir.join("log.jsonl")).unwrap_or_default();
            assert!(!log_txt.contains("fin-2") && !log_txt.contains("\"type\":\"removed\""));
        }

        // Recovery: restart detached -> delivers `[fin-1, fin-2, removed]` in exact order and ACKs!
        let mut bob2 = world.launch(Config { detached: true, ..world.config("bob", "bob") }, usize::MAX).await;
        wait_notify_empty(&db_path).await;
        let logs = bob2.log_values();
        let i1 = logs.iter().position(|v| v["content"] == "fin-1").unwrap();
        let i2 = logs.iter().position(|v| v["content"] == "fin-2").unwrap();
        let ir = logs.iter().position(|v| v["type"] == "removed" && v["group"] == group).unwrap();
        assert!(i1 < i2 && i2 < ir);
        bob2.stop().await;
    });
}

// 17. Tor/proxy plane isolation (fail-closed proxy URLs, distinct `lmk-p1-*`/`lmk-p2-*` RFC 1929 usernames on the wire),
// Plane 1 proxied SSRF blocking, and Plane 1 `https_post`/`fetch` body bounds + `404 -> Unsupported`.
#[tokio::test]
async fn tor_proxy_ssrf_and_plane1_bounds() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let home = tempfile::tempdir().unwrap();
    for bad in ["socks5://127.0.0.1:9050", "socks4://127.0.0.1:9050", "socks4a://127.0.0.1:9050", ":::bad:::"] {
        assert!(crate::Network::from_env(home.path(), Some(bad), EgressPolicy::PublicOnly).is_err(), "{bad}");
    }
    assert!(crate::Network::from_env(home.path(), Some("socks5h://127.0.0.1:9050"), EgressPolicy::PublicOnly).is_ok());

    // `plane_proxies`: distinct credentials for credential-less socks5h, redacted Debug, preserves explicit & HTTP proxies.
    assert_eq!(crate::plane_proxies(None).unwrap(), (None, None));
    let base = parse_proxy_url(Some("socks5h://127.0.0.1:9050")).unwrap().unwrap();
    let (p1, p2) = crate::plane_proxies(Some(&base)).unwrap();
    let (u1, u2) = (url::Url::parse(p1.as_ref().unwrap().as_str()).unwrap(), url::Url::parse(p2.as_ref().unwrap().as_str()).unwrap());
    assert!(u1.username().starts_with("lmk-p1-") && u2.username().starts_with("lmk-p2-") && u1.username() != u2.username());
    assert_eq!((u1.password(), u2.password()), (Some("x"), Some("x")));
    let dbg = format!("{:?}", p1.unwrap());
    assert!(!dbg.contains(":x@") && dbg.contains("redacted"));
    for raw in ["socks5h://alice:secret@127.0.0.1:9050", "http://127.0.0.1:8118"] {
        let px = parse_proxy_url(Some(raw)).unwrap().unwrap();
        assert_eq!(crate::plane_proxies(Some(&px)).unwrap(), (Some(px.clone()), Some(px)));
    }

    // Wire-level SOCKS5 server verifying distinct RFC 1929 creds + ATYP=0x03 across Plane 1 & Plane 2.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let observed = Arc::new(std::sync::Mutex::new(Vec::<(String, String, String)>::new()));
    let obs_srv = observed.clone();
    let socks_srv = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 2];
            s.read_exact(&mut hdr).await.unwrap();
            let mut methods = vec![0u8; hdr[1] as usize];
            s.read_exact(&mut methods).await.unwrap();
            assert!(hdr[0] == 0x05 && methods.contains(&0x02));
            s.write_all(&[0x05, 0x02]).await.unwrap();
            let mut ah = [0u8; 2];
            s.read_exact(&mut ah).await.unwrap();
            let mut uname = vec![0u8; ah[1] as usize];
            s.read_exact(&mut uname).await.unwrap();
            let plen = s.read_u8().await.unwrap() as usize;
            let mut pw = vec![0u8; plen];
            s.read_exact(&mut pw).await.unwrap();
            s.write_all(&[0x01, 0x00]).await.unwrap();
            let mut rh = [0u8; 4];
            s.read_exact(&mut rh).await.unwrap();
            assert_eq!(rh[3], 0x03, "socks5h must send ATYP=0x03 domain");
            let dlen = s.read_u8().await.unwrap() as usize;
            let mut dom = vec![0u8; dlen];
            s.read_exact(&mut dom).await.unwrap();
            s.read_exact(&mut [0u8; 2]).await.unwrap();
            obs_srv.lock().unwrap().push((String::from_utf8(uname).unwrap(), String::from_utf8(pw).unwrap(), String::from_utf8(dom).unwrap()));
            let _ = s.write_all(&[0x05, 0x05, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        }
    });
    let px = parse_proxy_url(Some(&format!("socks5h://127.0.0.1:{port}"))).unwrap().unwrap();
    let net = crate::Network::with_roots(home.path(), lmk_carrier::root_store_from_pem(None).unwrap(), EgressPolicy::PublicOnly, Some(&px)).unwrap();

    // Proxied Plane 1 SSRF blocks before touching proxy.
    for blocked in ["localhost:8443", "metadata.google.internal", "printer.local", "169.254.169.254"] {
        assert!((net.resolve)(blocked.into()).await.is_err());
        assert!((net.post)(blocked.into(), "/membership/6/heads", b"{}".to_vec()).await.is_err());
    }
    let _ = (net.resolve)("plane1.example.com".into()).await;
    let _ = (net.carriers)("https://plane2.example.com").unwrap().pull(&[0x11; 32], &lmk_carrier::Cursor::empty(), 1).await;
    tokio::time::timeout(Duration::from_secs(3), socks_srv).await.unwrap().unwrap();
    {
        let seen = observed.lock().unwrap();
        assert!(seen.len() == 2 && seen[0].0.starts_with("lmk-p1-") && seen[1].0.starts_with("lmk-p2-") && seen[0].0 != seen[1].0);
        assert_eq!((seen[0].1.as_str(), seen[0].2.as_str(), seen[1].1.as_str(), seen[1].2.as_str()), ("x", "plane1.example.com", "x", "plane2.example.com"));
    }

    // Plane 1 `https_post` & `fetch`: oversized Content-Length / chunked rejected; 404 -> `Unsupported`.
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut tls_srv = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
        .with_single_cert(vec![rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec())], rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()))).unwrap();
    tls_srv.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_srv = Arc::new(tls_srv);
    let tcp_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_port = tcp_l.local_addr().unwrap().port();
    let chunked = |sz: usize| {
        let mut r = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{sz:x}\r\n").into_bytes();
        r.resize(r.len() + sz, b'a');
        r.extend_from_slice(b"\r\n0\r\n\r\n");
        r
    };
    let responses = vec![
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", lmk_proto::membership::MAX_BODY + 1).into_bytes(),
        chunked(lmk_proto::membership::MAX_BODY + 1),
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", lmk_proto::directory::MAX_BYTES + 1).into_bytes(),
        chunked(lmk_proto::directory::MAX_BYTES + 1),
    ];
    let srv_th = std::thread::spawn(move || {
        use std::io::{Read, Write};
        for resp in responses {
            let (mut tcp, _) = tcp_l.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(tls_srv.clone()).unwrap();
            let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
            let _ = stream.read(&mut [0u8; 1024]);
            let _ = stream.write_all(&resp);
            let _ = stream.flush();
            conn.send_close_notify();
            let _ = conn.write_tls(&mut tcp);
        }
    });
    let roots = root_store_from_pem(Some(certified.cert.pem().as_bytes())).unwrap();
    let net_tls = crate::Network::with_roots(home.path(), roots.clone(), EgressPolicy::AllowLoopback, None).unwrap();
    let dom = format!("localhost:{tls_port}");
    assert!((net_tls.post)(dom.clone(), "/membership/6/heads", b"{}".to_vec()).await.unwrap_err().to_string().contains("more than a reply"));
    assert!((net_tls.post)(dom.clone(), "/membership/6/heads", b"{}".to_vec()).await.unwrap_err().to_string().contains("more than a reply"));
    assert!((net_tls.post)(dom.clone(), "/membership/6/heads", b"{}".to_vec()).await.unwrap_err().is::<lmk_membership::Unsupported>());
    assert!((net_tls.resolve)(dom.clone()).await.unwrap_err().to_string().contains("at most 64 KB"));
    let direct_fetch = crate::fetch(lmk_carrier::HttpTransport::new(lmk_carrier::build_tls_config_from_roots(roots).unwrap(), EgressPolicy::AllowLoopback, None).unwrap(), Duration::from_secs(5));
    assert!(direct_fetch(dom).await.unwrap_err().to_string().contains("at most 64 KB"));
    srv_th.join().unwrap();
}

// 18. `serve` config wiring & carrier-only mode (no `membership.db`, refuses `--initialize`, `/health` & `404`).
#[tokio::test(flavor = "multi_thread")]
async fn serve_carrier_only_and_config_wiring() {
    let Command::Serve(serve_cfg) = crate::cli::parse([
        "letmeknow", "serve", "--domain", "relay.example.com", "--state", "/tmp/st",
        "--sources", "32768", "--max-connections", "1024", "--max-connections-per-ip", "16",
    ]).unwrap().command else { panic!() };
    let (cfg, init) = crate::build_serve_config(*serve_cfg).unwrap();
    assert!(!init && cfg.max_connections == 1_024 && cfg.max_connections_per_ip == 16);
    assert_eq!((cfg.membership.unwrap().sources, cfg.carrier.unwrap().sources), (32_768, 32_768));

    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert_p, key_p) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    std::fs::write(&cert_p, certified.cert.pem()).unwrap();
    std::fs::write(&key_p, certified.signing_key.serialize_pem()).unwrap();

    for (args, needle) in [
        (vec!["--membership=false", "--carrier=false"], "at least one"),
        (vec!["--membership=false", "--carrier=true", "--initialize"], "membership"),
    ] {
        let mut full = vec!["letmeknow", "serve", "--domain", "localhost", "--state", state.to_str().unwrap()];
        full.extend(args);
        let Command::Serve(s) = crate::cli::parse(full).unwrap().command else { panic!() };
        assert!(crate::serve(*s).await.unwrap_err().to_string().contains(needle));
    }

    let (https_port, http_port) = (free_port(), free_port());
    let Command::Serve(s) = crate::cli::parse([
        "letmeknow", "serve", "--domain", "localhost", "--https-port", &https_port.to_string(),
        "--http-port", &http_port.to_string(), "--state", state.to_str().unwrap(),
        "--membership=false", "--carrier=true", "--cert", cert_p.to_str().unwrap(), "--key", key_p.to_str().unwrap(),
    ]).unwrap().command else { panic!() };
    let mut task = tokio::spawn(crate::serve(*s));
    tokio::time::timeout(Duration::from_secs(10), async {
        while tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, https_port)).await.is_err() {
            if task.is_finished() { (&mut task).await.unwrap().unwrap(); }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.unwrap();
    let client = lmk_carrier::build_http_client(lmk_carrier::build_tls_config(Some(certified.cert.pem().as_bytes())).unwrap(), EgressPolicy::AllowLoopback, None).unwrap();
    let health: Value = serde_json::from_slice(&client.get(format!("https://localhost:{https_port}/health")).send().await.unwrap().bytes().await.unwrap()).unwrap();
    assert_eq!((&health["membership"], &health["roles"]["membership"], &health["roles"]["carrier"]), (&Value::Null, &json!(false), &json!(true)));
    assert_eq!(client.get(format!("https://localhost:{https_port}/.well-known/letmeknow.json")).send().await.unwrap().status().as_u16(), 404);
    assert!(!state.join("membership.db").exists());
    task.abort();
    let _ = task.await;
}

// 19. Live `0.28.5` upgrade compatibility: existing `session.db` carrying `acked_notify` & `pending_forget` tables
// (with rows) + `<home>/directories/<domain>.json` carrying `fetched_at_ms` open, chat, prune, and GC cleanly.
#[test]
fn v0285_existing_session_db_and_directory_cache_upgrade() {
    local(async {
        let world = world("v0285-upgrade").await;
        let (mut alice, mut bob, group) = pair(&world).await;

        bob.stop().await;

        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        // Seed legacy 0.28.5 tables & rows in `session.db` and `fetched_at_ms` in `<home>/directories/<domain>.json`.
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch("
                CREATE TABLE IF NOT EXISTS pending_forget (gid BLOB PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS acked_notify (event_id INTEGER PRIMARY KEY);
                INSERT OR IGNORE INTO pending_forget (gid) VALUES (X'01020304');
                INSERT OR IGNORE INTO acked_notify (event_id) VALUES (77);
            ").unwrap();
        }
        let dir_cache = bob.home.join("directories");
        std::fs::create_dir_all(&dir_cache).unwrap();
        let v0285_dir = json!({
            "key": world.key,
            "carriers": [format!("https://{}", world.domain)],
            "fetched_at_ms": 1_700_000_000_000u64,
        });
        std::fs::write(dir_cache.join(format!("{}.json", world.domain.replace(':', "_"))), serde_json::to_vec(&v0285_dir).unwrap()).unwrap();

        // Offline fallback parses the 0.28.5 directory file cleanly.
        let down: lmk_membership::client::Resolve = Arc::new(|d| Box::pin(async move { anyhow::bail!("{d} down") }));
        let fb = crate::cached(dir_cache, down)(world.domain.clone()).await.unwrap();
        assert_eq!((fb.source, fb.verified_at), (DirectorySource::OfflineFallback, 0));

        // Bob reopens his 0.28.5 `session.db`, exchanges messages, and cleanly handles removal + GC.
        let mut bob = world.start("bob").await;
        alice.cmd(&["send", "--group", &group, "--to", &bob.fp, "after-upgrade"]).await.unwrap();
        assert_eq!(bob.expect("message").await["content"], "after-upgrade");
        alice.cmd(&["remove", "--group", &group, &bob.fp]).await.unwrap();
        bob.told(&["removed"]).await;
        bob.stop().await;
        assert!(!bob_dir.exists(), "upgraded 0.28.5 session cleans up on empty exit");
        alice.stop().await;
    });
}

// 20. A stopped session that ran last of a subgroup (`subgroups.json`) is deleted when another covers the parent.
#[tokio::test]
async fn delete_stopped_ignores_subgroups_when_checking_last() {
    let home = tempfile::tempdir().unwrap();
    let old = session_dir(home.path(), "old").unwrap();
    let kept = session_dir(home.path(), "kept").unwrap();
    let newer = session_dir(home.path(), "newer").unwrap();
    for (dir, in_db) in [(&old, "[]"), (&kept, r#"["AAAA","BBBB"]"#), (&newer, r#"["AAAA"]"#)] {
        std::fs::create_dir_all(dir).unwrap();
        let db = lmk_core::provider::SqliteProvider::open(&dir.join("session.db")).unwrap();
        lmk_node::create(&db).unwrap();
        db.put(b"node/groups", in_db.as_bytes()).unwrap();
        std::fs::write(dir.join("session.lock"), "").unwrap();
    }
    std::fs::write(old.join("groups.json"), r#"["AAAA","CCCC"]"#).unwrap();
    std::fs::write(old.join("subgroups.json"), r#"["CCCC"]"#).unwrap();
    std::fs::write(kept.join("groups.json"), r#"["AAAA","BBBB"]"#).unwrap();
    std::fs::write(newer.join("groups.json"), r#"["AAAA"]"#).unwrap();
    let ago = SystemTime::now() - Duration::from_secs(10 * 24 * 3600);
    for dir in [&old, &kept] {
        std::fs::File::options().write(true).open(dir.join("groups.json")).unwrap().set_modified(ago).unwrap();
    }
    assert!(crate::delete_stopped(home.path().to_owned(), session_dir(home.path(), "next").unwrap()).await.unwrap().is_empty());
    assert!(!old.exists() && kept.exists() && newer.exists());
}
