//! Session processes in one test process, each in a home of its own (sessions may share one), talking to a local
//! dual-plane `lmk-serve` backend (`TestBackend`) over HTTPS with a self-signed certificate. The CLI talks to them
//! over their command channels.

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
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime};
use tokio::sync::{mpsc, oneshot};

use crate::cli::{Command, Request, session_dir};
use crate::session::Config;

/// How long a test waits for what a session prints: sessions start slowly on CI's Windows runners.
const WAIT: Duration = Duration::from_secs(60);

struct World {
    _backend: TestBackend,
    network: crate::Network,
    root: tempfile::TempDir,
    /// The membership service its own `serve` runs at: its domain, and its key in hex.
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
    /// Its directory's name, which `--session` takes.
    name: String,
    home: PathBuf,
    fp: String,
    events: mpsc::UnboundedReceiver<String>,
    stop: Option<oneshot::Sender<()>>,
    done: Option<tokio::task::JoinHandle<()>>,
    ready: Value,
    /// The log's lines `told` returned.
    told: BTreeSet<String>,
}

impl World {
    /// A session process in a home of its own.
    async fn start(&self, name: &str) -> Agent {
        self.start_in(name, name).await
    }

    /// A session process in the home `home`.
    async fn start_in(&self, home: &str, name: &str) -> Agent {
        self.launch(self.config(home, name), usize::MAX).await
    }

    /// A new session process in the home `home`, in a directory named by its fingerprint, as `listen` makes one.
    async fn start_new(&self, home: &str) -> Agent {
        let dir = crate::new_session(&self.root.path().join(home)).unwrap();
        self.start_in(home, &dir.file_name().unwrap().to_string_lossy()).await
    }

    /// The device of the home `home`, as `members` shows it.
    fn device(&self, home: &str) -> Value {
        let key = crate::device(&self.root.path().join(home)).unwrap();
        json!({ "fp": lmk_node::fp(key.verifying_key().as_bytes()) })
    }

    /// A session's configuration, in the home `home`, which is a device of its own.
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

    /// A session process; writing the message after its first `messages` fails, as when its reader is gone.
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

    /// The next event of `kind`, skipping others.
    async fn expect(&mut self, kind: &str) -> Value {
        self.expect_any(&[kind]).await
    }

    /// The session's log, line by line.
    fn log(&self) -> Vec<String> {
        let log = std::fs::read_to_string(session_dir(&self.home, &self.name).unwrap().join("log.jsonl")).unwrap_or_default();
        log.lines().map(str::to_owned).collect()
    }

    /// The first event of any of `kinds` in the log that it did not return before, as it waits for one.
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
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// The next event of any of `kinds`, skipping others.
    async fn expect_any(&mut self, kinds: &[&str]) -> Value {
        loop {
            let Ok(line) = tokio::time::timeout(WAIT, self.events.recv()).await else {
                panic!("{}: no {kinds:?} event; status: {:?}", self.name, self.cmd(&["groups"]).await);
            };
            let line = line.unwrap();
            let event: Value = serde_json::from_str(&line).unwrap();
            if kinds.iter().any(|kind| event["type"] == *kind) {
                return event;
            }
            eprintln!("{}: {event}", self.name);
        }
    }

    /// What was printed, after a moment for what is on its way.
    async fn printed(&mut self) -> Vec<Value> {
        tokio::time::sleep(Duration::from_millis(500)).await;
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
    // As main runs them: the sessions' own work on this thread, the rest on others.
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    tokio::task::LocalSet::new().block_on(&runtime, test)
}

/// Alice makes a group and invites Bob.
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

#[test]
fn messages_that_do_not_concern_a_session_wait_for_one_that_does() {
    local(async {
        let world = world("steer").await;
        let (mut alice, mut bob, group) = pair(&world).await;
        let sent = bob.cmd(&["send", "the build is green"]).await.unwrap();
        assert!(sent["id"].is_string() && sent.get("pos").is_none(), "{sent}");
        assert!(alice.printed().await.iter().all(|e| e["type"] != "message"));
        let first = alice.told(&["message"]).await;
        assert_eq!((first["content"].as_str(), first.get("to")), (Some("the build is green"), None));
        bob.cmd(&["send", "--to", &alice.fp, "can you deploy?"]).await.unwrap();
        let second = alice.expect("message").await;
        assert_eq!((second["content"].as_str(), &second["to"]), (Some("can you deploy?"), &json!(["you"])));
        assert_eq!(keys(&second), keys(&json!({ "type": 0, "group": 0, "id": 0, "seq": 0, "from": 0, "to": 0, "content": 0, "sent_at": 0, "at": 0 })));
        assert_eq!(alice.told(&["message"]).await, second, "the log holds what prints");
        assert_eq!(second["seq"].as_u64(), first["seq"].as_u64().map(|s| s + 1), "in order");
        assert_eq!((second["group"].as_str(), second["id"].as_str().unwrap().len()), (Some(group.as_str()), crate::short::ID));
        assert_eq!(second["from"], bob.fp);
        // A reply to Bob wakes him.
        let id = second["id"].as_str().unwrap();
        alice.cmd(&["send", "--reply-to", id, "on it"]).await.unwrap();
        let reply = bob.expect("message").await;
        assert_eq!(reply["reply_to"], id);
        // Its own messages wake no one, urgent or not.
        alice.cmd(&["send", "--urgent", "deploying"]).await.unwrap();
        assert_eq!(bob.expect("message").await["content"], "deploying");
        assert!(alice.printed().await.iter().all(|e| e["type"] != "message"));
    });
}

#[test]
fn send_answers_its_id_and_refuses_a_message_too_large() {
    local(async {
        let world = world("pending").await;
        let (alice, mut bob, _) = pair(&world).await;
        let big = "x".repeat(16 << 20);
        let refused = alice.cmd(&["send", "--to", &bob.fp, &big]).await.unwrap_err().to_string();
        assert!(refused.contains("members take"), "{refused}");
        let bob_fp = bob.fp.clone();
        // Bob announces himself so Alice has a passive `last_seen` observation for him.
        bob.cmd(&["intro", "online"]).await.unwrap();
        let last_seen = |members: &Value| {
            members["members"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["fp"] == bob_fp)
                .map(|m| m["last_seen"].clone())
                .unwrap_or(Value::Null)
        };
        let members = until(|| async { alice.cmd(&["members"]).await.unwrap() }, |members| last_seen(members) == "0m").await;
        assert_eq!((last_seen(&members), members.get("offline")), (json!("0m"), None), "{members}");
        bob.stop().await;
        let before = lmk_node::now();
        let sent = alice.cmd(&["send", "--urgent", "anyone?"]).await.unwrap();
        assert!(sent["id"].is_string() && sent.get("pos").is_none(), "{sent}");
        // Once Bob is back, he takes it.
        let mut bob = world.start("bob").await;
        let message = bob.expect("message").await;
        assert_eq!((message["id"].as_str(), message["content"].as_str()), (sent["id"].as_str(), Some("anyone?")));
        let sent_at = message["sent_at"].as_str().unwrap();
        let (sent, now) = (crate::short::iso(before), crate::short::iso(lmk_node::now()));
        assert!(sent.as_str() <= sent_at && sent_at <= now.as_str(), "it tells when it was sent, not when it arrived");
    });
}

#[test]
fn reply_to_finds_only_chat_messages() {
    local(async {
        let world = world("reply-chat").await;
        let (alice, mut bob, _) = pair(&world).await;
        let db = rusqlite::Connection::open(session_dir(&alice.home, "alice").unwrap().join("session.db")).unwrap();
        db.busy_timeout(lmk_core::provider::BUSY).unwrap();
        let raw: Vec<u8> = db
            .query_row("SELECT value FROM lmk WHERE key >= ?1 AND key < ?2", [b"node/message/".as_slice(), b"node/message0".as_slice()], |row| row.get(0))
            .unwrap();
        let id: lmk_proto::Bytes = serde_json::from_value(serde_json::from_slice::<Value>(&raw).unwrap()["id"].clone()).unwrap();
        let control = hex::encode(&id.0);
        let refused = alice.cmd(&["send", "--reply-to", &control, "no"]).await.unwrap_err().to_string();
        assert!(refused.contains("no message"), "{refused}");
        let own = alice.cmd(&["send", "first"]).await.unwrap()["id"].as_str().unwrap().to_owned();
        alice.cmd(&["send", "--reply-to", &own[..4], "--urgent", "second"]).await.unwrap();
        assert_eq!(bob.expect("message").await["reply_to"], own);
    });
}

#[test]
fn an_attachment_arrives_as_a_private_file() {
    local(async {
        let world = world("attach").await;
        let (mut alice, bob, _) = pair(&world).await;
        let file = world.root.path().join("token.txt");
        std::fs::write(&file, "s3cret").unwrap();
        let sent = bob.cmd(&["send", "--to", &alice.fp, "--attach", file.to_str().unwrap(), "the token"]).await.unwrap();
        let message = alice.expect("message").await;
        assert_eq!(keys(&message["attachment"]), keys(&json!({ "name": 0, "path": 0 })));
        assert_eq!(message["attachment"]["name"], "token.txt");
        let path = message["attachment"]["path"].as_str().unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), "s3cret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(message["id"], sent["id"]);
    });
}

#[test]
fn membership_changes_are_told_and_a_removed_session_learns_it() {
    local(async {
        let world = world("remove").await;
        let (mut alice, mut bob, group) = pair(&world).await;
        let members = until(
            || async { bob.cmd(&["members", "--all", "--group", &group[..6]]).await.unwrap() },
            |m| m["members"][0]["last_seen"] == "0m",
        )
        .await;
        assert_eq!((&members["members"][0]["fp"], &members["members"][0]["last_seen"]), (&json!(alice.fp), &json!("0m")));
        assert_eq!(members["members"][1], json!({ "fp": bob.fp, "you": true, "device": world.device("bob") }));
        let other = alice.cmd(&["invite"]).await.unwrap()["group"].as_str().unwrap().to_owned();
        assert_eq!(alice.cmd(&["groups"]).await.unwrap()["groups"].as_array().unwrap().len(), 2);
        let status = alice.cmd(&["groups", &format!("--group={}", &group[..8])]).await.unwrap();
        assert_eq!(status["groups"].as_array().unwrap().iter().map(|g| &g["group"]).collect::<Vec<_>>(), [group.as_str()]);
        assert!(alice.cmd(&["groups", "--group", "nope"]).await.unwrap_err().to_string().contains("unknown group nope"));
        alice.cmd(&["leave", &format!("--group={}", &other[..8])]).await.unwrap();
        assert!(alice.cmd(&["remove", "Carol"]).await.is_err());
        assert_eq!(alice.cmd(&["remove", &bob.fp[..8]]).await.unwrap()["removed"], json!([bob.fp]));
        assert_eq!(alice.told(&["left"]).await["member"], bob.fp);
        let removed = bob.told(&["removed"]).await;
        assert_eq!((&removed["group"], &removed["by"]), (&json!(group), &json!(alice.fp)));
        assert_eq!(bob.cmd(&["groups"]).await.unwrap(), json!({}), "no groups");
    });
}

/// The files of a session's database, and its log, that hold `secret`. The `-shm` file holds only the WAL's index, and
/// Windows locks parts of it.
fn holding(dir: &Path, secret: &str) -> Vec<PathBuf> {
    let files = ["session.db", "session.db-wal", "log.jsonl"].map(|name| dir.join(name));
    files.into_iter().filter(|path| std::fs::read(path).unwrap_or_default().windows(secret.len()).any(|w| w == secret.as_bytes())).collect()
}

#[test]
fn text_logged_stays_only_in_the_log_until_the_group_is_left() {
    local(async {
        let world = world("scrub").await;
        let (mut alice, mut bob, _) = pair(&world).await;
        let secret = "the vault code is 7-tangerine-42";
        bob.cmd(&["send", "--to", &alice.fp, secret]).await.unwrap();
        assert_eq!(alice.expect("message").await["content"].as_str().unwrap(), secret);
        alice.cmd(&["groups"]).await.unwrap();
        let dir = session_dir(&alice.home, "alice").unwrap();
        assert_eq!(holding(&dir, secret), vec![dir.join("log.jsonl")]);
        alice.cmd(&["remove", &bob.fp]).await.unwrap();
        bob.told(&["removed"]).await;
        assert_eq!(holding(&session_dir(&bob.home, "bob").unwrap(), secret), Vec::<PathBuf>::new());
    });
}

#[test]
fn a_shown_messages_attachment_stays_only_in_its_file() {
    local(async {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let world = world("scrub-attach").await;
        let (mut alice, mut bob, _) = pair(&world).await;
        let secret = "the vault key is 9-apricot-71";
        let encoded = URL_SAFE_NO_PAD.encode(secret);
        let file = world.root.path().join("cred.key");
        std::fs::write(&file, secret).unwrap();
        bob.cmd(&["send", "--to", &alice.fp, "--attach", file.to_str().unwrap(), "the key"]).await.unwrap();
        let message = alice.expect("message").await;
        assert_eq!(std::fs::read_to_string(message["attachment"]["path"].as_str().unwrap()).unwrap(), secret);
        alice.cmd(&["send", "--reply-to", message["id"].as_str().unwrap(), "got it"]).await.unwrap();
        assert_eq!(bob.expect("message").await["content"], "got it");
        let dir = session_dir(&alice.home, "alice").unwrap();
        assert_eq!(holding(&dir, &encoded), Vec::<PathBuf>::new());
        assert_eq!(holding(&dir, secret), Vec::<PathBuf>::new());
        assert!(!holding(&session_dir(&bob.home, "bob").unwrap(), &encoded).is_empty(), "its sender's own stays whole");
    });
}

#[test]
fn a_leaving_member_is_removed_by_another() {
    local(async {
        let world = world("leave").await;
        let (mut alice, mut bob, _) = pair(&world).await;
        let left = bob.cmd(&["leave"]).await.unwrap();
        assert_eq!(left["pending"], true);
        assert_eq!(alice.told(&["left"]).await["member"], bob.fp);
        bob.told(&["removed"]).await;
    });
}

/// Asks again, a quarter of a second apart, until `accept` takes what `ask` answers or 30 seconds pass; returns the last
/// answer.
async fn until(ask: impl AsyncFn() -> Value, accept: impl Fn(&Value) -> bool) -> Value {
    let end = std::time::Instant::now() + WAIT;
    loop {
        let answer = ask().await;
        if accept(&answer) || std::time::Instant::now() > end {
            return answer;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// A message taken in leaves nothing in the session's tables once H has passed, and its attachment's copy goes with it.
#[test]
fn a_message_taken_in_is_forgotten_after_h_with_its_attachments_copy() {
    static LATER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn later() -> u64 {
        SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as u64 + LATER.load(Ordering::Relaxed)
    }
    local(async {
        lmk_proto::clock::set(later);
        let world = world("forgotten").await;
        let (mut alice, bob, _) = pair(&world).await;
        let file = world.root.path().join("token.txt");
        std::fs::write(&file, "s3cret").unwrap();
        bob.cmd(&["send", "--to", &alice.fp, "--attach", file.to_str().unwrap(), "the token"]).await.unwrap();
        let message = alice.expect("message").await;
        let path = message["attachment"]["path"].as_str().unwrap();
        assert!(Path::new(path).exists());
        let db = session_dir(&alice.home, "alice").unwrap().join("session.db");
        let taken = || rusqlite::Connection::open(&db).unwrap().query_row("SELECT count(*) FROM taken", [], |row| row.get::<_, i64>(0)).unwrap();
        assert_eq!(taken(), 1);
        alice.stop().await;
        LATER.store(8 * 24 * 3600 * 1000, Ordering::Relaxed);
        let alice = world.start("alice").await;
        alice.cmd(&["groups"]).await.unwrap();
        assert_eq!(taken(), 0);
        assert!(!Path::new(path).exists());
    });
}

#[test]
fn a_group_the_node_forgot_before_the_session_published_is_let_go_as_it_starts() {
    local(async {
        let world = world("gone").await;
        let (alice, mut bob, g1) = pair(&world).await;
        let g2 = bob.cmd(&["invite"]).await.unwrap()["group"].as_str().unwrap().to_owned();
        let file = world.root.path().join("token.txt");
        std::fs::write(&file, "s3cret").unwrap();
        alice.cmd(&["send", "--to", &bob.fp, "--attach", file.to_str().unwrap(), "the token"]).await.unwrap();
        let message = bob.expect("message").await;
        let path = PathBuf::from(message["attachment"]["path"].as_str().unwrap());
        assert!(path.exists());
        let db = session_dir(&bob.home, "bob").unwrap().join("session.db");
        let taken = || rusqlite::Connection::open(&db).unwrap().query_row("SELECT count(*) FROM taken", [], |row| row.get::<_, i64>(0)).unwrap();
        assert_eq!(taken(), 1);
        bob.stop().await;

        let (session, mut events) = world.open_session(world.config("bob", "bob")).await;
        alice.cmd(&["remove", &bob.fp]).await.unwrap();
        loop {
            if matches!(tokio::time::timeout(WAIT, events.recv()).await.unwrap().unwrap(), lmk_node::Event::Removed { .. }) {
                break;
            }
        }
        session.shutdown().await;
        drop(session);

        let mut bob = world.start("bob").await;
        // Astra H10: the durable `Event::Removed` persisted atomically with `forget()` replays cleanly on restart!
        let removed = bob.expect("removed").await;
        assert_eq!(removed["group"], g1);
        assert_eq!(bob.cmd(&["groups"]).await.unwrap()["groups"][0]["group"], g2);
        assert_eq!(crate::sessions(&bob.home).await.unwrap()["sessions"][0]["groups"], json!([g2]));
        assert_eq!(taken(), 0);
        assert!(!path.exists());
        assert!(
            bob.log().iter().all(|line| !line.contains(&g1) || line.contains(r#""type":"removed""#)),
            "all non-removed lines of forgotten group must be purged, while durable removed survives: {:?}",
            bob.log()
        );
    });
}

/// A session in a group stays, though its `groups.json` says it is in none: whether it is in no group is read from its
/// database, under its lock, as it stops and as the next session starts.
#[test]
fn a_session_in_a_group_stays_though_its_groups_json_says_none() {
    local(async {
        let world = world("stale-groups").await;
        let (mut alice, _bob, _) = pair(&world).await;
        let dir = session_dir(&alice.home, "alice").unwrap();
        std::fs::write(dir.join("groups.json"), "[]").unwrap();
        alice.stop().await;
        assert!(dir.exists(), "a session in a group is kept as it stops");
        crate::delete_stopped(alice.home.clone(), session_dir(&alice.home, "next").unwrap()).await.unwrap();
        assert!(dir.exists(), "a stopped session in a group is kept as the next one starts");
    });
}

/// A session out of a group by itself, as its log was let go, keeps the leave it signed in its machine's leaves, by which
/// the machine's other sessions in the group remove it.
#[test]
fn a_session_out_of_a_group_by_itself_keeps_its_leave() {
    local(async {
        let world = world("own-leave").await;
        let mut alice = world.start("alice").await;
        alice.cmd(&["invite"]).await.unwrap();
        alice.stop().await;
        let (mut session, _events) = world.open_session(world.config("alice", "alice")).await;
        let leave = lmk_node::Leave { group: lmk_proto::Bytes(vec![1]), key: lmk_proto::Bytes(vec![2; 32]), joined: 3, sig: lmk_proto::Bytes(vec![4; 64]) };
        session.event(lmk_node::Event::Removed { event_id: 0, group: leave.group.clone(), by: None, not_kept: vec![], leave: Some(leave.clone()), parent: None, final_messages: vec![], final_reply_to_me: vec![] });
        let kept: Vec<lmk_node::Leave> =
            std::fs::read_dir(alice.home.join("leaves")).unwrap().map(|entry| serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap()).collect();
        assert_eq!(kept, [leave]);
        session.shutdown().await;
    });
}

/// A session out of a group by itself, its key a member still, joins it again: it brings its leave of that membership, kept
/// on its machine, by which the member that admits it removes it first.
#[test]
fn a_session_out_of_a_group_by_itself_joins_it_again_by_its_leave() {
    local(async {
        let world = world("rejoin").await;
        let (mut alice, mut bob, group) = pair(&world).await;
        bob.stop().await;
        // Bob's node forgets the group, as one whose log was let go does, and his leave is kept.
        let db = lmk_core::provider::SqliteProvider::open(&session_dir(&bob.home, "bob").unwrap().join("session.db")).unwrap();
        for leave in lmk_node::leaves(&db).unwrap() {
            crate::keep_leave(&bob.home.join("leaves"), &leave).unwrap();
            lmk_core::group::Group::load(&db, &leave.group.0).unwrap().delete(&db).unwrap();
        }
        db.put(b"node/groups", b"[]").unwrap();
        db.put(b"node/logs", b"[]").unwrap();
        drop(db);
        let bob = world.start("bob").await;
        let link = alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap().to_owned();
        bob.cmd(&["join", &link]).await.unwrap();
        let left = alice.told(&["left"]).await;
        assert_eq!((&left["member"], &left["by"]), (&json!(bob.fp), &json!("you")));
    });
}

/// `groups` lists this session's sends still waiting in the durable outbox for carrier confirmation (`only_here`), and
/// clears them once the carrier ACKs (even while other members are offline).
#[test]
fn status_lists_sends_held_only_here() {
    struct GatedPutCarrier {
        inner: Arc<dyn lmk_carrier::EnvelopeCarrier>,
        paused: tokio::sync::watch::Receiver<bool>,
    }

    impl lmk_carrier::EnvelopeCarrier for GatedPutCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> lmk_carrier::BoxFuture<'a, Result<Option<String>, lmk_carrier::CarrierError>> {
            let mut rx = self.paused.clone();
            Box::pin(async move {
                while *rx.borrow_and_update() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
                self.inner.put_signed(tag, write_pk, sig, wire).await
            })
        }

        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a lmk_carrier::Cursor,
            limit: usize,
        ) -> lmk_carrier::BoxFuture<'a, Result<lmk_carrier::PullPage, lmk_carrier::CarrierError>> {
            self.inner.pull(tag, cursor, limit)
        }

        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], lmk_carrier::Cursor)],
            timeout: Duration,
        ) -> lmk_carrier::BoxFuture<'a, Result<lmk_carrier::WatchResult, lmk_carrier::CarrierError>> {
            self.inner.watch(tags, timeout)
        }
    }

    local(async {
        let mut world = world("only-here").await;
        let (pause_tx, pause_rx) = tokio::sync::watch::channel(false);
        let base_carriers = world.network.carriers.clone();
        world.network.carriers = Arc::new(move |url: &str| {
            Ok(Arc::new(GatedPutCarrier {
                inner: base_carriers(url)?,
                paused: pause_rx.clone(),
            }) as Arc<dyn lmk_carrier::EnvelopeCarrier>)
        });

        let (alice, mut bob, _group) = pair(&world).await;
        bob.stop().await;

        // Pause carrier PUTs so Alice's send remains unconfirmed in her durable SQLite outbox.
        pause_tx.send_replace(true);
        let sent = alice.cmd(&["send", "waiting for carrier"]).await.unwrap();
        let status = alice.cmd(&["groups"]).await.unwrap();
        assert_eq!(status["groups"][0]["only_here"], json!([{ "what": "message", "id": sent["id"] }]));

        // Release carrier PUTs: `only_here` clears on carrier ACK even while Bob is still stopped.
        pause_tx.send_replace(false);
        let status = until(|| async { alice.cmd(&["groups"]).await.unwrap() }, |status| status["groups"][0]["only_here"].is_null()).await;
        assert!(status["groups"][0]["only_here"].is_null(), "carrier ACK should clear only_here: {status}");

        // Bob comes back and pulls the durable message from the carrier.
        let mut bob = world.start("bob").await;
        assert_eq!(bob.told(&["message"]).await["content"], "waiting for carrier");
    });
}

#[test]
fn a_leave_is_pending_until_another_member_removes_the_session() {
    local(async {
        let world = world("leave-pending").await;
        let (mut alice, mut bob, _) = pair(&world).await;
        alice.stop().await;
        let left = bob.cmd(&["leave"]).await.unwrap();
        assert_eq!(left, json!({ "group": left["group"], "pending": true }));
        let _alice = world.start("alice").await;
        assert_eq!(bob.told(&["removed"]).await["type"], "removed");
    });
}

/// Alice adds a session to the group and removes it again: two commits, after which the members are as they were.
async fn add_and_remove(world: &World, alice: &mut Agent, group: &str) {
    let mut carol = world.start("carol").await;
    let link = alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap();
    carol.cmd(&["join", link["link"].as_str().unwrap()]).await.unwrap();
    alice.told(&["joined"]).await;
    alice.cmd(&["remove", &carol.fp]).await.unwrap();
    carol.told(&["removed"]).await;
    carol.stop().await;
}

/// A message no other member holds is not told lost: Bob is away while Alice sends and commits twice, and gets the
/// message once Alice is back, as she still holds it.
#[test]
fn a_message_no_other_member_holds_is_not_lost() {
    local(async {
        let world = world("unkept").await;
        let (mut alice, mut bob, group) = pair(&world).await;
        bob.stop().await;
        alice.cmd(&["send", "while you were out"]).await.unwrap();
        add_and_remove(&world, &mut alice, &group).await;
        alice.stop().await;
        let mut bob = world.start("bob").await;
        let _alice = world.start("alice").await;
        // Unless it comes while Bob catches up, the message, which does not wake him, waits for his next command.
        assert_eq!(bob.told(&["message"]).await["content"], "while you were out");
        assert!(bob.printed().await.iter().all(|e| e["type"] != "lost"));
    });
}

#[test]
fn the_command_channel_needs_its_token_and_a_running_session() {
    local(async {
        let world = world("channel").await;
        let alice = world.start("alice").await;
        let endpoint: Value =
            serde_json::from_slice(&std::fs::read(session_dir(&alice.home, "alice").unwrap().join("endpoint")).unwrap()).unwrap();
        let port = endpoint["port"].as_u64().unwrap() as u16;
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (read, mut write) = stream.into_split();
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        write.write_all(b"{\"token\":\"nope\",\"request\":{\"cmd\":\"groups\"}}\n").await.unwrap();
        let mut line = String::new();
        tokio::io::BufReader::new(read).read_line(&mut line).await.unwrap();
        assert!(line.contains("bad token"));
        // Sessions killed long ago left their endpoints; on Windows each refused connection takes seconds.
        for i in 0..5 {
            let dir = session_dir(&alice.home, &format!("fake{i}")).unwrap();
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("endpoint"), r#"{"port":1,"token":"x"}"#).unwrap();
        }
        let finding = std::time::Instant::now();
        assert_eq!(crate::cli::running_session(&alice.home).await.unwrap(), "alice");
        assert!(finding.elapsed() < Duration::from_secs(1), "{:?}", finding.elapsed());
        let missing = Agent { name: "nobody".into(), home: alice.home.clone(), fp: String::new(), events: mpsc::unbounded_channel().1, stop: None, done: None, ready: Value::Null, told: BTreeSet::new() };
        let error = missing.cmd(&["groups"]).await.unwrap_err().to_string();
        assert!(error.contains("not running"), "{error}");
    });
}

#[test]
fn the_command_channel_drops_an_oversized_call_without_a_newline() {
    local(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let home = tempfile::tempdir().unwrap();
        let held = std::fs::File::create(home.path().join("session.lock")).unwrap();
        held.try_lock().unwrap();
        let endpoint = home.path().join("endpoint");
        let (inbound, mut requests) = mpsc::unbounded_channel();
        let _channel = crate::cli::open_channel(&endpoint, inbound).await.unwrap();
        let (mut stream, token) = crate::cli::connect(&endpoint).await.unwrap();
        let mut call = serde_json::to_vec(&json!({ "token": token, "request": { "cmd": "groups" } })).unwrap();
        call.resize(crate::cli::MAX_CALL as usize + 1, b' ');
        stream.write_all(&call).await.unwrap();
        let mut byte = [0];
        let read = tokio::time::timeout(WAIT, stream.read(&mut byte)).await.expect("an oversized call closes without a newline");
        assert_eq!(read.unwrap(), 0, "an oversized call gets no response");
        assert!(requests.try_recv().is_err(), "even a valid prefix is not dispatched");
    });
}

#[test]
fn a_stale_endpoint_on_a_live_port_does_not_make_a_session_running() {
    local(async {
        let world = world("stale-running").await;
        let alice = world.start("alice").await;
        let dir = session_dir(&alice.home, "stopped").unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(world.config("alice", "alice").dir.join("endpoint"), dir.join("endpoint")).unwrap();
        let held = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("session.lock")).unwrap();
        assert_eq!(crate::cli::running(&alice.home).await, ["alice"]);
        assert_eq!(crate::cli::running_session(&alice.home).await.unwrap(), "alice");
        held.try_lock().unwrap();
        assert_eq!(crate::cli::running(&alice.home).await, ["alice", "stopped"]);
        drop(held);
        assert_eq!(crate::cli::running(&alice.home).await, ["alice"]);
    });
}

#[test]
fn the_command_channel_takes_a_twelve_mib_attachment_and_no_larger_call() {
    local(async {
        use base64::{Engine, engine::general_purpose::STANDARD as B64};
        let home = tempfile::tempdir().unwrap();
        let held = std::fs::File::create(home.path().join("session.lock")).unwrap();
        held.try_lock().unwrap();
        let endpoint = home.path().join("endpoint");
        let (inbound, mut requests) = mpsc::unbounded_channel();
        let _channel = crate::cli::open_channel(&endpoint, inbound).await.unwrap();
        let channel = crate::cli::connect(&endpoint).await.unwrap();
        let attach = B64.encode(vec![0; 12 << 20]);
        let request = Request::Send {
            group: None, to: vec![], only: false, reply_to: None, urgent: false, attach: Some(attach.clone()), attach_name: "large.bin".into(), text: "a large file".into(),
        };
        let calling = tokio::spawn(crate::cli::exchange(channel, request));
        let request = tokio::time::timeout(WAIT, requests.recv()).await.unwrap().unwrap();
        let crate::session::Inbound::Request(Request::Send { attach: received, .. }, reply) = request else { panic!("not a send") };
        assert_eq!(received.as_deref(), Some(attach.as_str()));
        reply.send(json!({ "id": "sent" })).unwrap();
        assert_eq!(calling.await.unwrap().unwrap(), json!({ "id": "sent" }));
        let channel = crate::cli::connect(&endpoint).await.unwrap();
        let request = Request::Send {
            group: None, to: vec![], only: false, reply_to: None, urgent: false, attach: Some(B64.encode(vec![0; 13 << 20])), attach_name: "larger.bin".into(), text: String::new(),
        };
        let refused = crate::cli::exchange(channel, request).await.unwrap_err();
        assert!(refused.to_string().starts_with("size: "), "{refused:#}");
    });
}

#[test]
fn a_session_starts_with_a_stale_endpoint_on_a_live_port() {
    local(async {
        let world = world("stale-channel").await;
        let alice = world.start("alice").await;
        let dir = session_dir(&alice.home, "bob").unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(world.config("alice", "alice").dir.join("endpoint"), dir.join("endpoint")).unwrap();
        let bob = world.start_in("alice", "bob").await;
        assert_eq!(bob.cmd(&["groups"]).await.unwrap(), json!({}));
        assert_eq!(alice.cmd(&["groups"]).await.unwrap(), json!({}));
    });
}

#[test]
fn a_stale_endpoint_on_a_live_port_is_not_connected_to() {
    local(async {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let world = world("stale-connect").await;
        let (mut alice, _bob, _) = pair(&world).await;
        let detached = || Config { detached: true, ..world.config("alice", "alice") };
        alice.stop().await;
        let mut alice = world.launch(detached(), usize::MAX).await;
        let (mut printed, reading) = attached(&alice);
        assert_eq!(read(&mut printed).await["type"], "ready");

        alice.stop().await;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        std::fs::write(detached().dir.join("endpoint"), serde_json::to_vec(&json!({ "port": port, "token": "other" })).unwrap()).unwrap();
        let (taken_tx, mut taken) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let taken_tx = taken_tx.clone();
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut line = String::new();
                    let _ = tokio::io::BufReader::new(r).read_line(&mut line).await;
                    let _ = taken_tx.send(line);
                    let _ = w.write_all(b"{\"error\":\"bad token\"}\n").await;
                });
            }
        });

        let secret = world.root.path().join("secret.txt");
        std::fs::write(&secret, "secret-attachment").unwrap();
        let error = alice.cmd(&["send", "--attach", secret.to_str().unwrap(), "secret-text"]).await.unwrap_err().to_string();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(taken.try_recv().is_err() && error.contains("not running") && !reading.is_finished(), "{error}");

        let _alice = world.launch(detached(), usize::MAX).await;
        assert_eq!(read(&mut printed).await["type"], "ready");
    });
}

#[test]
fn a_restarted_session_takes_in_what_it_missed_in_delivery_order() {
    local(async {
        let world = world("causal").await;
        let (mut alice, bob, group) = pair(&world).await;
        alice.stop().await;
        let first = bob.cmd(&["send", "--urgent", "first"]).await.unwrap();
        assert!(first["id"].is_string(), "{first}");
        let second = bob.cmd(&["send", "--urgent", "second"]).await.unwrap();
        let mut alice = world.start("alice").await;
        let mut got = Vec::new();
        while got.len() < 2 {
            let message = alice.expect("message").await;
            assert!(message.get("missing").is_none());
            got.push(message["id"].clone());
        }
        assert_eq!(got, [first["id"].clone(), second["id"].clone()]);
        let groups = alice.cmd(&["groups"]).await.unwrap();
        assert_eq!(groups["groups"][0]["group"], group);
    });
}

/// A member ends a group for everyone: the others are removed, and it leaves.
#[test]
fn a_group_ended_for_everyone_keeps_no_member() {
    local(async {
        let world = world("end").await;
        let (alice, mut bob, _) = pair(&world).await;
        let ended = alice.cmd(&["leave", "--end"]).await.unwrap();
        assert_eq!((ended["ended"].as_bool(), ended.get("pending")), (Some(true), None), "{ended}");
        assert_eq!(bob.told(&["removed"]).await["by"], alice.fp);
        assert_eq!(alice.cmd(&["groups"]).await.unwrap(), json!({}), "no groups");
        assert_eq!(bob.cmd(&["groups"]).await.unwrap(), json!({}), "no groups");
    });
}

/// A message whose holders are all away does not hold up a later one that does not depend on it: that one comes as soon as
/// its author is online, and says nothing missing.
#[test]
fn a_message_no_member_online_holds_does_not_hold_up_others() {
    local(async {
        let world = world("gap").await;
        let (mut alice, mut bob, group) = pair(&world).await;
        let mut carol = world.start("carol").await;
        carol.cmd(&["join", alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        bob.told(&["joined"]).await;
        alice.stop().await;
        carol.stop().await;
        bob.cmd(&["send", "while they are away"]).await.unwrap();
        bob.stop().await;
        let alice = world.start("alice").await;
        let mut carol = world.start("carol").await;
        alice.cmd(&["send", "--to", &carol.fp, "after the gap"]).await.unwrap();
        let got = carol.expect("message").await;
        assert_eq!(got["content"], "after the gap");
        assert!(got.get("missing").is_none(), "{got}");
    });
}

/// A session whose reader is gone stops at the first line it cannot write. What it logged is delivered: started again, it
/// prints none of it again, and its log holds each message once.
#[test]
fn a_session_stops_once_it_cannot_print_and_logged_each_message_once() {
    local(async {
        let world = world("output").await;
        let (mut alice, bob, _) = pair(&world).await;
        alice.stop().await;
        let mut sent = Vec::new();
        for i in 0..10 {
            sent.push(bob.cmd(&["send", "--urgent", &format!("m{i}")]).await.unwrap()["id"].clone());
        }
        let mut alice = world.launch(world.config("alice", "alice"), 1).await;
        alice.expect("message").await;
        tokio::time::timeout(Duration::from_secs(30), alice.done.take().unwrap()).await.unwrap().unwrap();
        let ids = |agent: &Agent| -> Vec<Value> {
            let logged = agent.log().into_iter().map(|line| serde_json::from_str::<Value>(&line).unwrap()).filter(|e| e["type"] == "message");
            logged.map(|e| e["id"].clone()).collect()
        };
        let before = ids(&alice);
        let mut alice = world.start("alice").await;
        let logged = until(|| async { json!(ids(&alice)) }, |logged| logged.as_array().unwrap().len() >= sent.len()).await;
        assert_eq!(logged, json!(sent));
        assert!(alice.printed().await.iter().all(|e| !before.contains(&e["id"])), "what was logged prints not again");
    });
}

/// A message whose attachment could not be saved warns and stays unshown while later messages are shown; started again,
/// the session takes it in, without taking in what was shown again.
#[test]
fn a_message_whose_file_could_not_be_saved_is_taken_in_as_the_session_next_starts() {
    local(async {
        let world = world("retaken").await;
        let (mut alice, bob, _) = pair(&world).await;
        let blocked = session_dir(&alice.home, "alice").unwrap().join("attachments");
        std::fs::write(&blocked, "").unwrap();
        let file = world.root.path().join("token.txt");
        std::fs::write(&file, "s3cret").unwrap();
        bob.cmd(&["send", "--to", &alice.fp, "--attach", file.to_str().unwrap(), "first"]).await.unwrap();
        alice.expect("warning").await;

        std::fs::remove_file(&blocked).unwrap();
        bob.cmd(&["send", "--to", &alice.fp, "second"]).await.unwrap();
        assert_eq!(alice.expect("message").await["content"], "second");

        alice.stop().await;
        let mut alice = world.start("alice").await;
        alice.cmd(&["groups"]).await.unwrap();
        let logged: Vec<Value> = alice
            .log()
            .into_iter()
            .map(|line| serde_json::from_str::<Value>(&line).unwrap())
            .filter(|e| e["type"] == "message")
            .map(|e| e["content"].clone())
            .collect();
        assert_eq!(logged, ["second", "first"]);
        let first = alice.expect("message").await;
        assert_eq!(first["content"], "first");
        assert_eq!(std::fs::read_to_string(first["attachment"]["path"].as_str().unwrap()).unwrap(), "s3cret");
    });
}

/// `sessions` lists this machine's sessions, each with its fingerprint, its group ids and whether it runs. One that
/// stopped in no group is gone.
#[test]
fn sessions_lists_this_machines_sessions_running_or_stopped() {
    local(async {
        let world = world("sessions").await;
        let alice = world.start("alice").await;
        let mut bob = world.start_new("bob").await;
        let invite = alice.cmd(&["invite"]).await.unwrap();
        let group = invite["group"].as_str().unwrap().to_owned();
        bob.cmd(&["join", invite["link"].as_str().unwrap()]).await.unwrap();
        world.start_new("bob").await.stop().await;
        let mut desk = world.start_new("bob").await;
        let invite = alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap();
        desk.cmd(&["join", invite["link"].as_str().unwrap()]).await.unwrap();
        let desk_fp = desk.fp.clone();
        let listed = |desk: bool| {
            let mut sessions = vec![
                json!({ "fp": bob.fp, "running": true, "groups": [group] }),
                json!({ "fp": desk_fp, "groups": [group] }),
            ];
            if desk {
                sessions[1]["running"] = json!(true);
            }
            sessions.sort_by(|a, b| a["fp"].as_str().cmp(&b["fp"].as_str()));
            json!({ "sessions": sessions })
        };
        // Each with when it last ran, which is about now.
        let sessions = || async {
            let mut listed = crate::sessions(&bob.home).await.unwrap();
            for session in listed["sessions"].as_array_mut().unwrap() {
                let at = session.as_object_mut().unwrap().remove("last_ran").unwrap();
                assert!(at.as_str().unwrap().starts_with(&crate::short::iso(lmk_proto::clock::now())[..13]), "{at}");
            }
            listed
        };
        let running = until(sessions, |running| *running == listed(true)).await;
        assert_eq!(running, listed(true));
        desk.stop().await;
        assert_eq!(sessions().await, listed(false));
        bob.stop().await;
    });
}

/// One process runs a session: another `listen` of it fails, also one that does not find its command channel, as when
/// both start at once.
#[test]
fn a_session_runs_in_one_process() {
    local(async {
        let world = world("one-process").await;
        let alice = world.start("alice").await;
        std::fs::remove_file(world.config("alice", "alice").dir.join("endpoint")).unwrap();
        let again = crate::listen(world.config("alice", "alice"), &alice.home, world.network.clone(), |_| Ok(()), std::future::pending());
        let error = tokio::time::timeout(Duration::from_secs(10), again).await.expect("it fails at once").unwrap_err();
        assert_eq!(error.to_string(), "this session is already running");
    });
}

/// A join that waits on a member who never answers holds up none of the session's other work.
#[test]
fn a_session_goes_on_while_a_join_waits() {
    local(async {
        let world = world("busy").await;
        let (alice, mut bob, _) = pair(&world).await;
        let link = world.start("carol").await.cmd(&["invite"]).await.unwrap()["link"].as_str().unwrap().to_owned();
        let mut invite = lmk_proto::links::Invite::parse(&link).unwrap();
        // Tamper the secret so the join request lands on a tag nobody watches, keeping join pending.
        invite.secret[0] ^= 1;
        let (home, name) = (bob.home.clone(), bob.name.clone());
        let join = Request::Join { link: invite.link() };
        let joining = tokio::task::spawn_local(async move { crate::cli::call(&home, &name, join).await });
        tokio::time::sleep(Duration::from_millis(500)).await;
        let started = std::time::Instant::now();
        bob.cmd(&["groups"]).await.unwrap();
        alice.cmd(&["send", "--to", &bob.fp, "still there?"]).await.unwrap();
        assert_eq!(bob.expect("message").await["content"], "still there?");
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
        assert!(!joining.is_finished(), "the join still waits");
    });
}

/// A restarted session prints what was delivered after the last message it showed, and not what came before it.
#[test]
fn messages_not_for_a_session_are_logged_in_order_and_print_not() {
    local(async {
        let world = world("logged").await;
        let (mut alice, bob, group) = pair(&world).await;
        bob.cmd(&["send", "before"]).await.unwrap();
        bob.cmd(&["send", "--to", &alice.fp, "to alice"]).await.unwrap();
        assert_eq!(alice.expect("message").await["content"], "to alice");
        bob.cmd(&["send", "after"]).await.unwrap();
        let contents: Vec<Value> = [alice.told(&["message"]).await, alice.told(&["message"]).await, alice.told(&["message"]).await].iter().map(|e| e["content"].clone()).collect();
        assert_eq!(contents, ["before", "to alice", "after"]);
        assert!(alice.printed().await.iter().all(|e| e["type"] != "message"));
        assert!(alice.ready["log"].as_str().unwrap().ends_with("log.jsonl"));
        // Leaving takes its lines out of the log, but for the `removed`.
        alice.cmd(&["leave", "--end"]).await.unwrap();
        let log = until(|| async { json!(alice.log()) }, |log| log.as_array().unwrap().iter().all(|line| !line.as_str().unwrap().contains(r#""type":"message""#))).await;
        assert!(log.as_array().unwrap().iter().all(|line| !line.as_str().unwrap().contains(&group) || line.as_str().unwrap().contains(r#""type":"removed""#)), "{log}");
    });
}

/// A home another release wrote is refused and left as it is.
#[test]
fn a_home_of_another_format_is_refused() {
    local(async {
        let world = world("format").await;
        let current = lmk_proto::group::PROTOCOL;
        let earlier = (current - 1).to_string();
        let newer = (current + 1).to_string();
        for (format, names) in [(earlier.as_str(), "an earlier letmeknow"), (newer.as_str(), "a newer letmeknow")] {
            let home = world.root.path().join(format!("format-{format}"));
            std::fs::create_dir_all(&home).unwrap();
            std::fs::write(home.join("format"), format!("{format}\n")).unwrap();
            let config = Config { dir: session_dir(&home, "alice").unwrap(), ..world.config("alice", "alice") };
            let error = crate::listen(config, &home, world.network.clone(), |_| Ok(()), std::future::pending()).await.unwrap_err().to_string();
            assert!(error.contains(names), "{error}");
            assert_eq!(std::fs::read_to_string(home.join("format")).unwrap(), format!("{format}\n"));
            assert!(!home.join("sessions").exists());
        }
        let fresh = world.root.path().join("format-fresh");
        crate::own_format(&fresh).unwrap();
        assert_eq!(std::fs::read_to_string(fresh.join("format")).unwrap(), format!("{current}\n"));
    });
}

/// A session refuses a membership service that is not a domain, names one its home has pinned another key for, or has
/// no directory, and the refusals name what they concern.
#[test]
fn a_membership_domain_is_checked_pinned_and_fetched() {
    local(async {
        let world = world("membership").await;
        let network = world.network.clone();
        let listen = |config: Config, home: PathBuf| {
            let network = network.clone();
            async move { crate::listen(config, &home, network, |_| Ok(()), std::future::pending()).await.unwrap_err().to_string() }
        };
        for address in ["Relay.example.com", "a1b2@https://relay.example.com"] {
            let config = Config { membership: address.into(), ..world.config("alice", "alice") };
            let error = listen(config, world.root.path().join("alice")).await;
            assert!(error.contains("canonical host"), "{error}");
        }
        let unreachable = free_port();
        let config = Config { membership: format!("localhost:{unreachable}"), ..world.config("bob", "bob") };
        let error = listen(config, world.root.path().join("bob")).await;
        assert!(error.contains(&format!("localhost:{unreachable}")), "{error}");

        let home = world.root.path().join("carol");
        std::fs::create_dir_all(&home).unwrap();
        let other = hex::encode([7u8; 32]);
        std::fs::write(home.join("membership.json"), json!({ &world.domain: other }).to_string()).unwrap();
        let config = world.config("carol", "carol");
        let error = listen(config, home.clone()).await;
        assert!(error.contains(&other) && error.contains(&world.key), "{error}");
    });
}

/// Sessions starting at once in one home find neither `format`, written once, nor `membership.json` half written.
#[test]
fn sessions_starting_at_once_in_one_home_read_whole_files() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let network = crate::Network {
        resolve: Arc::new(|_| Box::pin(async { Ok(ResolvedDirectory::live(Directory { key: [1; 32], carriers: vec![] })) })),
        post: Arc::new(|_, _, _| Box::pin(async { unreachable!() })),
        carriers: Arc::new(|_| unreachable!()),
    };
    std::thread::scope(|scope| {
        for worker in 0..4 {
            let (root, home, network) = (dir.path(), &home, &network);
            scope.spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
                for round in 0..200 {
                    crate::own_format(&root.join(format!("fresh-{round}"))).unwrap();
                    crate::own_format(home).unwrap();
                    let domain = if worker == 0 { format!("d{round}.example") } else { "pinned.example".into() };
                    rt.block_on(crate::own_directory(home, network, &domain)).unwrap();
                }
            });
        }
    });
    let earlier = SystemTime::now() - Duration::from_secs(60);
    std::fs::File::options().write(true).open(home.join("format")).unwrap().set_modified(earlier).unwrap();
    crate::own_format(&home).unwrap();
    assert_eq!(std::fs::metadata(home.join("format")).unwrap().modified().unwrap(), earlier);
}

/// A session's directory is fetched, and a copy of it answers while it is fresh, and where a fetch fails.
#[tokio::test]
async fn a_directory_is_cached_and_the_built_in_one_answers_for_letmeknow_dev() {
    let dir = tempfile::tempdir().unwrap();
    let served = Directory { key: [1; 32], carriers: vec![] };
    let calls = Arc::new(AtomicU32::new(0));
    let fetch: lmk_membership::client::Resolve = {
        let (served, calls) = (served.clone(), calls.clone());
        Arc::new(move |domain: String| -> BoxFuture<anyhow::Result<ResolvedDirectory>> {
            let (served, calls) = (served.clone(), calls.clone());
            Box::pin(async move {
                if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    Ok(ResolvedDirectory::live(served))
                } else {
                    anyhow::bail!("{domain} is down")
                }
            })
        })
    };
    let cache = dir.path().join("directories");
    let resolve = crate::cached(cache.clone(), fetch);
    let first = resolve("localhost:8443".into()).await.unwrap();
    assert_eq!(first.dir, served);
    assert_eq!(first.source, DirectorySource::Live, "first resolution must be a live fetch");
    let second = resolve("localhost:8443".into()).await.unwrap();
    assert_eq!(second.dir, served);
    assert_eq!(second.source, DirectorySource::FreshCache, "a fresh disk copy must report FreshCache");
    assert!(second.verified_at > 0, "a fresh disk copy must carry its file mtime");
    assert_eq!(calls.load(Ordering::Relaxed), 1, "a fresh copy answers without a fetch");
    let file = std::fs::File::options().write(true).open(cache.join("localhost_8443.json")).unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(3600)).unwrap();
    let stale_fallback = resolve("localhost:8443".into()).await.unwrap();
    assert_eq!(stale_fallback.dir, served, "a failed fetch answers the copy");
    assert_eq!(stale_fallback.source, DirectorySource::OfflineFallback, "stale offline fallback must report OfflineFallback");
    assert_eq!(stale_fallback.verified_at, 0);
    assert!(resolve("localhost:9443".into()).await.unwrap_err().to_string().contains("is down"));
    let fetches = calls.load(Ordering::Relaxed);
    assert!(resolve("localhost:9443".into()).await.is_err());
    assert_eq!(calls.load(Ordering::Relaxed), fetches, "a failed fetch is not repeated for a minute");
    assert_eq!(calls.load(Ordering::Relaxed), 3);
    let down: lmk_membership::client::Resolve = Arc::new(|domain: String| -> BoxFuture<anyhow::Result<ResolvedDirectory>> {
        Box::pin(async move { anyhow::bail!("{domain} is down") })
    });
    let resolve = crate::cached(dir.path().join("empty"), down);
    let builtin = resolve(lmk_proto::links::DOMAIN.into()).await.unwrap();
    assert_eq!(builtin.dir, Directory::builtin());
    assert_eq!(builtin.source, DirectorySource::OfflineFallback, "builtin fallback must report OfflineFallback");
    assert_eq!(builtin.verified_at, 0);
    assert!(resolve("localhost:9443".into()).await.is_err());
}

/// Lookups that arrive during a fetch do not start another: the first answers its failure, the others answer that they
/// started too recently.
#[tokio::test]
async fn lookups_during_a_fetch_do_not_start_another() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(AtomicU32::new(0));
    let fetch: lmk_membership::client::Resolve = {
        let calls = calls.clone();
        Arc::new(move |domain: String| -> BoxFuture<anyhow::Result<ResolvedDirectory>> {
            let calls = calls.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(50)).await;
                anyhow::bail!("{domain} is down")
            })
        })
    };
    let resolve = crate::cached(dir.path().join("directories"), fetch);
    let (a, b, c) = tokio::join!(resolve("localhost:8443".into()), resolve("localhost:8443".into()), resolve("localhost:8443".into()));
    assert!(a.unwrap_err().to_string().contains("is down"));
    for answer in [b, c] {
        assert!(answer.unwrap_err().to_string().contains("started less than a minute ago"));
    }
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

/// As a session starts, the stopped sessions in no group go, and so do those that last ran a week or more before the
/// newest other session but the one starting, by the last change of any of their files, unless one ran last of a group
/// its `groups.json` names; and one a crash left renamed aside.
#[tokio::test]
async fn stopped_sessions_a_week_behind_the_newest_other_are_deleted_but_each_groups_last() {
    let home = tempfile::tempdir().unwrap();
    let now = SystemTime::now();
    let ago = |days: u64| now - Duration::from_secs(days * 24 * 3600);
    // Each one's directory, the days since its files and its log changed, its groups as `groups.json` and its database
    // say: whether one goes for being behind is read from `groups.json` only.
    let sessions = [
        ("starting", 0, 0, r#"["AAAA"]"#, r#"["AAAA"]"#),
        ("newest", 20, 20, r#"["AAAA"]"#, r#"["AAAA"]"#),
        ("behind", 27, 27, r#"["AAAA"]"#, "[]"),
        ("logged", 40, 26, r#"["AAAA"]"#, r#"["AAAA"]"#),
        ("last", 40, 40, r#"["AAAA","BBBB"]"#, r#"["AAAA","BBBB"]"#),
        ("running", 40, 40, r#"["AAAA"]"#, r#"["AAAA"]"#),
        ("empty", 40, 40, "[]", "[]"),
        (".gone-crashed", 0, 0, r#"["AAAA"]"#, "[]"),
    ];
    for (name, days, log_days, groups, in_db) in sessions {
        let dir = home.path().join("sessions").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let db = lmk_core::provider::SqliteProvider::open(&dir.join("session.db")).unwrap();
        lmk_node::create(&db).unwrap();
        db.put(b"node/groups", in_db.as_bytes()).unwrap();
        drop(db);
        for (file, days) in [("groups.json", days), ("session.db", days), ("session.lock", days), ("log.jsonl", log_days)] {
            if file != "session.db" {
                std::fs::write(dir.join(file), if file == "groups.json" { groups } else { "" }).unwrap();
            }
            std::fs::File::options().write(true).open(dir.join(file)).unwrap().set_modified(ago(days)).unwrap();
        }
    }
    let held = std::fs::File::options().write(true).open(session_dir(home.path(), "running").unwrap().join("session.lock")).unwrap();
    held.try_lock().unwrap();
    let starting = session_dir(home.path(), "starting").unwrap();
    assert_eq!(crate::delete_stopped(home.path().to_owned(), starting).await.unwrap(), Vec::<String>::new());
    for (name, kept) in [("starting", true), ("newest", true), ("behind", false), ("logged", true), ("last", true), ("running", true), ("empty", false), (".gone-crashed", false)] {
        assert_eq!(home.path().join("sessions").join(name).exists(), kept, "{name}");
    }
    assert_eq!(std::fs::read_dir(home.path().join("sessions")).unwrap().count(), 5, "nothing is left aside");
    assert!(crate::last_ran(&session_dir(home.path(), "logged").unwrap()).is_some_and(|ran| ran < ago(25)), "a session read under its lock did not run");
}

/// A session directory without `groups.json`, as when `listen` failed before opening, or a `.new-…` directory left by a
/// crash, is left while it may be starting, and deleted once it last ran a week before the newest other session.
#[tokio::test]
async fn unopened_session_directories_are_kept_while_recent_and_deleted_a_week_behind() {
    let home = tempfile::tempdir().unwrap();
    let newest = crate::new_session(home.path()).unwrap();
    let starting = crate::new_session(home.path()).unwrap();
    let failed = crate::new_session(home.path()).unwrap();
    let making = home.path().join("sessions/.new-00000001");
    let crashed = home.path().join("sessions/.new-00000002");
    for dir in [&making, &crashed] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("session.db"), "").unwrap();
    }
    let now = SystemTime::now();
    let ago = |days: u64| now - Duration::from_secs(days * 24 * 3600);
    for (dir, days) in [(&newest, 0), (&starting, 6), (&failed, 7), (&making, 6), (&crashed, 7)] {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            std::fs::File::options().write(true).open(entry.path()).unwrap().set_modified(ago(days)).unwrap();
        }
    }
    assert_eq!(crate::sessions(home.path()).await.unwrap()["sessions"].as_array().unwrap().len(), 3);
    assert!(crate::delete_stopped(home.path().to_owned(), session_dir(home.path(), "next").unwrap()).await.unwrap().is_empty());
    assert!(starting.exists() && !starting.join("session.lock").exists());
    assert!(!failed.exists());
    assert!(making.exists() && !crashed.exists());
    let listed = crate::sessions(home.path()).await.unwrap();
    assert_eq!(listed["sessions"].as_array().unwrap().len(), 2);
    assert!(listed["sessions"].as_array().unwrap().iter().any(|session| session["fp"] == starting.file_name().unwrap().to_string_lossy().as_ref()));
}

/// A stopped session that the group moved past while it was stopped, started again, catches up with the group before it
/// invites, however long its reading takes: as a harness starts one again to bring a new session of its home into the
/// group. A stopped session in no group that was not deleted as it stopped goes as the next one starts.
#[test]
fn a_stopped_session_started_again_catches_up_before_it_invites() {
    local(async {
        let mut world = world("revive").await;
        let home = world.root.path().join("h");
        let mut alice = world.start_in("h", "alice").await;
        let invite = alice.cmd(&["invite"]).await.unwrap();
        let group = invite["group"].as_str().unwrap().to_owned();
        // On Alice's device, an admin, as she is.
        let bob = world.start_in("h", "bob").await;
        bob.cmd(&["join", invite["link"].as_str().unwrap()]).await.unwrap();
        let mut carol = world.start("carol").await;
        carol.cmd(&["join", alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        alice.stop().await;
        bob.cmd(&["remove", &carol.fp]).await.unwrap();
        carol.stop().await;

        let fast = world.network.post.clone();
        world.network.post = Arc::new(move |domain: String, route: &'static str, body: Vec<u8>| -> BoxFuture<Result<Vec<u8>>> {
            let answer = fast(domain, route, body);
            Box::pin(async move {
                if route == "/membership/6/read" {
                    tokio::time::sleep(Duration::from_secs(6)).await;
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
        let dave = world.start_in("h", "dave").await;
        dave.cmd(&["join", &link]).await.unwrap();
        assert_eq!(dave.cmd(&["members", "--all"]).await.unwrap()["members"].as_array().unwrap().len(), 3);
        // Windows refuses to delete a file still open, as one of this process's other sessions may hold one of theirs.
        if !cfg!(windows) {
            let gone = || !session_dir(&home, "stale").unwrap().exists();
            until(|| async { json!(gone()) }, |gone| *gone == true).await;
            assert!(gone(), "the stopped session in no group is deleted as the next session starts");
        }
    });
}

/// A stopped session that last ran a week before its machine's newest other session goes as another starts, unless it ran
/// last of a group, and its leave of each group it was in is kept on the machine: a session of the machine in the group
/// removes it by that leave as it starts, and one that joins the group once it is gone deletes the leave. Windows renames
/// no directory with a file in it open, as one of this process's other sessions may hold one of Bob's.
#[cfg(not(windows))]
#[test]
fn a_session_a_week_behind_its_machine_goes_and_is_removed_by_its_leave() {
    local(async {
        let world = world("behind").await;
        let home = world.root.path().join("h");
        let mut alice = world.start_in("h", "alice").await;
        let invite = alice.cmd(&["invite"]).await.unwrap();
        let group = format!("--group={}", invite["group"].as_str().unwrap());
        let mut bob = world.start_in("h", "bob").await;
        bob.cmd(&["join", invite["link"].as_str().unwrap()]).await.unwrap();
        let mut carol = world.start_in("h", "carol").await;
        carol.cmd(&["join", alice.cmd(&["invite", &group]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        bob.stop().await;
        carol.stop().await;
        let bob_dir = session_dir(&home, "bob").unwrap();
        for entry in std::fs::read_dir(&bob_dir).unwrap().flatten() {
            std::fs::File::options().write(true).open(entry.path()).unwrap().set_modified(SystemTime::now() - Duration::from_secs(8 * 24 * 3600)).unwrap();
        }
        let leaves = || std::fs::read_dir(home.join("leaves")).map_or(0, |leaves| leaves.count());

        let dave = world.start_in("h", "dave").await;
        until(|| async { json!(leaves()) }, |kept| *kept == 1).await;
        assert!(!bob_dir.exists(), "Bob is deleted as Dave starts");
        assert_eq!(leaves(), 1, "Bob's leave of the group is kept");
        let carol = world.start_in("h", "carol").await;
        let left = alice.told(&["left"]).await;
        assert_eq!((&left["member"], &left["by"]), (&json!(bob.fp), &json!(carol.fp)), "Carol removes Bob as she starts");
        assert_eq!(leaves(), 1);
        dave.cmd(&["join", alice.cmd(&["invite", &group]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        assert_eq!(leaves(), 0, "Dave deletes the leave of a membership that ended as he joins");
    });
}

/// A session hands its node the machine's leaves each hour, as it forgets old messages: it removes a member whose leave
/// is kept on its machine.
#[test]
fn a_session_hands_its_node_the_machines_leaves_each_hour() {
    local(async {
        let world = world("hourly").await;
        let (mut alice, mut bob, _) = pair(&world).await;
        bob.stop().await;
        alice.stop().await;
        let db = lmk_core::provider::SqliteProvider::open(&session_dir(&bob.home, "bob").unwrap().join("session.db")).unwrap();
        for leave in lmk_node::leaves(&db).unwrap() {
            crate::keep_leave(&alice.home.join("leaves"), &leave).unwrap();
        }
        drop(db);
        let (mut session, mut events) = world.open_session(world.config("alice", "alice")).await;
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

/// A member's intro reaches the group by its neighbours, with no commit: every member sees it in `members`, a joiner
/// too, until the member clears it.
#[test]
fn an_intro_shows_in_every_members_list() {
    local(async {
        let world = world("intro").await;
        let (alice, bob, group) = pair(&world).await;
        let intro = |members: &Value, fp: &str| {
            members["members"].as_array().unwrap().iter().find(|m| m["fp"] == fp).map(|m| m["intro"].clone())
        };
        assert!(alice.cmd(&["intro", &"x".repeat(281)]).await.unwrap_err().to_string().contains("at most 280 bytes"));
        assert_eq!(alice.cmd(&["intro", "budget agent, LF laptop"]).await.unwrap()["intro"], "budget agent, LF laptop");
        let seen = until(|| async { bob.cmd(&["members"]).await.unwrap() }, |members| intro(members, &alice.fp) == Some(json!("budget agent, LF laptop"))).await;
        assert_eq!(intro(&seen, &alice.fp), Some(json!("budget agent, LF laptop")));
        let carol = world.start("carol").await;
        carol.cmd(&["join", alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        let joined = until(|| async { carol.cmd(&["members"]).await.unwrap() }, |members| intro(members, &alice.fp) == Some(json!("budget agent, LF laptop"))).await;
        assert_eq!(intro(&joined, &alice.fp), Some(json!("budget agent, LF laptop")), "a joiner sees it in the group it joins");
        alice.cmd(&["intro"]).await.unwrap();
        let seen = until(|| async { bob.cmd(&["members"]).await.unwrap() }, |members| intro(members, &alice.fp) == Some(Value::Null)).await;
        assert_eq!(intro(&seen, &alice.fp), Some(Value::Null), "{seen}");
    });
}

/// Each home here is a device: `members` shows the device each member runs on, by the fingerprint `device` gives, and
/// `remove --device` removes every other member on a device in one commit, never the caller.
#[test]
fn members_show_their_devices_and_remove_device_removes_a_devices_members() {
    local(async {
        let world = world("device").await;
        let (alice, mut bob, group) = pair(&world).await;
        let mut desk = world.start_in("bob", "desk").await;
        desk.cmd(&["join", alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        let (alices, bobs) = (world.device("alice"), world.device("bob"));
        assert_ne!(alices["fp"], bobs["fp"]);
        let shown = |members: &Value| members["members"].as_array().unwrap().iter().filter(|m| m.get("device").is_some()).count();
        let listed = until(|| async { alice.cmd(&["members"]).await.unwrap() }, |members| shown(members) == 3).await;
        for member in listed["members"].as_array().unwrap() {
            assert_eq!(member["device"], if member["you"] == true { alices.clone() } else { bobs.clone() }, "{listed}");
        }
        let refused = alice.cmd(&["remove", "--device", alices["fp"].as_str().unwrap()]).await.unwrap_err().to_string();
        assert!(refused.contains("no other member"), "{refused}");
        let removed = alice.cmd(&["remove", "--device", &bobs["fp"].as_str().unwrap()[..8]]).await.unwrap();
        let removed: BTreeSet<&str> = removed["removed"].as_array().unwrap().iter().map(|fp| fp.as_str().unwrap()).collect();
        assert_eq!(removed, BTreeSet::from([bob.fp.as_str(), desk.fp.as_str()]));
        assert_eq!(bob.told(&["removed"]).await["by"], alice.fp);
        assert_eq!(desk.told(&["removed"]).await["by"], alice.fp);
    });
}

/// An admin's session that was stopped while sessions joined catches up before `remove` names its members, by device or
/// by fingerprint.
#[test]
fn a_stopped_admin_catches_up_before_remove_names_members() {
    local(async {
        let world = world("remove-caught-up").await;
        let (mut alice, mut bob, group) = pair(&world).await;
        let mut other = world.start_in("alice", "other").await;
        other.cmd(&["join", alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        let bobs = world.device("bob")["fp"].as_str().unwrap().to_owned();
        let carols = hex::encode(crate::device(&world.root.path().join("carol")).unwrap().verifying_key().to_bytes());
        alice.cmd(&["admitted", "add", &bobs[..8], &carols]).await.unwrap();
        until(|| async { bob.cmd(&["admins"]).await.unwrap() }, |listed| listed["admitted"].as_array().unwrap().len() == 2).await;
        until(|| async { other.cmd(&["admins"]).await.unwrap() }, |listed| listed["admitted"].as_array().unwrap().len() == 2).await;
        let link1 = bob.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap().to_owned();
        let link2 = bob.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap().to_owned();
        alice.stop().await;
        other.stop().await;

        let (mut desk, mut carol) = (world.start_in("bob", "desk").await, world.start("carol").await);
        let (join1, join2) = (["join", link1.as_str()], ["join", link2.as_str()]);
        let (joined1, joined2) = tokio::join!(desk.cmd(&join1), carol.cmd(&join2));
        joined1.unwrap();
        joined2.unwrap();
        bob.stop().await;
        desk.stop().await;
        carol.stop().await;

        let mut alice = world.start("alice").await;
        let removed = alice.cmd(&["remove", "--device", &bobs[..8]]).await.unwrap();
        let removed: BTreeSet<&str> = removed["removed"].as_array().unwrap().iter().map(|fp| fp.as_str().unwrap()).collect();
        assert_eq!(removed, BTreeSet::from([bob.fp.as_str(), desk.fp.as_str()]));
        alice.stop().await;

        let mut other = world.start_in("alice", "other").await;
        assert_eq!(other.cmd(&["remove", &carol.fp[..8]]).await.unwrap()["removed"], json!([carol.fp]));
        let members = other.cmd(&["members", "--all"]).await.unwrap();
        let left: BTreeSet<&str> = members["members"].as_array().unwrap().iter().map(|m| m["fp"].as_str().unwrap()).collect();
        assert_eq!(left, BTreeSet::from([alice.fp.as_str(), other.fp.as_str()]));
        other.stop().await;
    });
}

/// A group's founder and its device are its admins: `members` marks them, and `admins` and `groups` list them, with the
/// admitted devices. A member that is no admin is told so as it removes, ends or changes them; it admits a session of an
/// admitted device, not of another; an admin makes it an admin, and the group keeps one.
#[test]
fn admins_and_admitted_devices_decide_who_adds_and_removes() {
    local(async {
        let world = world("admins").await;
        let (mut alice, mut bob, group) = pair(&world).await;
        let (alices, bobs) = (world.device("alice"), world.device("bob"));
        let listed = alice.cmd(&["admins"]).await.unwrap();
        assert_eq!(listed, json!({ "group": group, "admins": [{ "fp": alice.fp, "you": true }, alices], "admitted": [] }));
        let members = until(
            || async { bob.cmd(&["members"]).await.unwrap() },
            |m| m["members"].as_array().is_some_and(|ms| ms.iter().any(|x| x["fp"] == alice.fp)),
        )
        .await;
        let marked: Vec<&Value> = members["members"].as_array().unwrap().iter().filter(|m| m["admin"] == true).map(|m| &m["fp"]).collect();
        assert_eq!(marked, [&json!(alice.fp)]);
        assert_eq!(bob.cmd(&["groups"]).await.unwrap()["groups"][0]["admins"], json!([alice.fp, alices["fp"]]));
        let bobs_fp = &bobs["fp"].as_str().unwrap()[..8];
        for refused in [bob.cmd(&["remove", &alice.fp]).await, bob.cmd(&["leave", "--end"]).await, bob.cmd(&["admitted", "add", bobs_fp]).await] {
            let refused = refused.unwrap_err().to_string();
            assert!(refused.contains("no admin"), "{refused}");
        }

        assert_eq!(alice.cmd(&["admitted", "add", bobs_fp]).await.unwrap()["admitted"], json!([bobs]));
        until(|| async { bob.cmd(&["admins"]).await.unwrap() }, |listed| listed["admitted"] == json!([bobs])).await;
        alice.stop().await;
        let invite = bob.cmd(&["invite", &format!("--group={group}"), "--valid", "60"]).await.unwrap();
        assert!(invite["expires"].as_str().unwrap() > crate::short::iso(lmk_proto::clock::now() + 50 * 60_000).as_str(), "{invite}");
        let link = invite["link"].as_str().unwrap();
        let refused = world.start("carol").await.cmd(&["join", link]).await.unwrap_err().to_string();
        assert!(refused.contains("neither admitted nor an admin"), "{refused}");
        let desk = world.start_in("bob", "desk").await;
        desk.cmd(&["join", link]).await.unwrap();
        assert_eq!(bob.told(&["joined"]).await["by"], "you");

        let mut alice = world.start("alice").await;
        let made = alice.cmd(&["admins", "add", &bob.fp[..8]]).await.unwrap();
        assert_eq!(made["admins"], json!([{ "fp": alice.fp, "you": true }, alices, { "fp": bob.fp }]));
        until(|| async { bob.cmd(&["admins"]).await.unwrap() }, |listed| listed["admins"].as_array().unwrap().contains(&json!({ "fp": bob.fp, "you": true }))).await;
        bob.cmd(&["remove", &desk.fp]).await.unwrap();
        let emptied = bob.cmd(&["admins", "remove", &alice.fp, alices["fp"].as_str().unwrap(), &bob.fp]).await.unwrap_err().to_string();
        assert!(emptied.contains("no admin"), "{emptied}");
        let unknown = alice.cmd(&["admitted", "remove", "ffff"]).await.unwrap_err().to_string();
        assert!(unknown.contains("no key this can take"), "{unknown}");
        alice.stop().await;
    });
}

/// An invite made with --for admits only that known member: another member of the shared group is refused without
/// warning the inviter, and the link stays usable for the member it names.
#[test]
fn an_invite_for_a_member_admits_only_that_member() {
    local(async {
        let world = world("for").await;
        let (mut alice, bob, group) = pair(&world).await;
        let carol = world.start("carol").await;
        carol.cmd(&["join", alice.cmd(&["invite", &format!("--group={group}")]).await.unwrap()["link"].as_str().unwrap()]).await.unwrap();
        alice.told(&["joined"]).await;

        assert!(alice.cmd(&["invite", "--for", "nope"]).await.unwrap_err().to_string().contains("no known member"));
        assert!(alice.cmd(&["invite", "--group", &group, "--for", &bob.fp[..8]]).await.unwrap_err().to_string().contains("is a member of"));
        assert_eq!(alice.cmd(&["groups"]).await.unwrap()["groups"].as_array().unwrap().len(), 1, "a failed invite creates no group");

        let breakout = alice.cmd(&["invite", "--for", &bob.fp[..8]]).await.unwrap();
        assert_eq!(breakout["for"], bob.fp);
        let link = breakout["link"].as_str().unwrap();
        let refused = carol.cmd(&["join", link]).await.unwrap_err().to_string();
        assert!(refused.contains("for another member"), "{refused}");
        assert!(alice.printed().await.iter().all(|e| e["type"] != "warning"));

        let joined = bob.cmd(&["join", link]).await.unwrap();
        assert_eq!(joined["group"], breakout["group"]);
        assert_eq!(alice.told(&["joined"]).await["member"], bob.fp);
    });
}


/// A reader `attach` makes of the session `agent`: what it prints, and its task.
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

/// A detached session prints only `ready`, and holds what concerns it for the reader that attaches, one at a time: the
/// reader gets `ready`, what waited, and what comes, and follows the session as it runs again. What is held goes as its
/// line in the log goes.
#[test]
fn a_detached_session_holds_what_concerns_it_for_one_reader_at_a_time() {
    local(async {
        let world = world("detached").await;
        let (mut alice, bob, _) = pair(&world).await;
        let detached = || Config { detached: true, ..world.config("alice", "alice") };
        alice.stop().await;
        let mut alice = world.launch(detached(), usize::MAX).await;
        bob.cmd(&["send", "--to", &alice.fp, "one"]).await.unwrap();
        assert_eq!(alice.told(&["message"]).await["content"], "one");
        assert!(alice.printed().await.is_empty(), "only `ready` prints");
        let refused = crate::cli::attach(&bob.home, &bob.name, |_| Ok(())).await.unwrap_err().to_string();
        assert!(refused.contains("prints to the program that started it"), "{refused}");

        let (mut printed, reading) = attached(&alice);
        let ready = read(&mut printed).await;
        assert_eq!((ready["type"].as_str(), ready["fp"].as_str()), (Some("ready"), Some(alice.fp.as_str())));
        assert_eq!(read(&mut printed).await["content"], "one", "what waited for a reader");
        let refused = crate::cli::attach(&alice.home, &alice.name, |_| Ok(())).await.unwrap_err().to_string();
        assert!(refused.contains("has a reader attached already"), "{refused}");
        bob.cmd(&["send", "--to", &alice.fp, "two"]).await.unwrap();
        assert_eq!(read(&mut printed).await["content"], "two");
        let db = rusqlite::Connection::open(session_dir(&alice.home, "alice").unwrap().join("session.db")).unwrap();
        until(|| async { json!(db.query_row("SELECT count(*) FROM held", [], |row| row.get::<_, i64>(0)).unwrap()) }, |n| *n == json!(0)).await;

        alice.stop().await;
        let mut alice = world.launch(detached(), usize::MAX).await;
        assert_eq!(read(&mut printed).await["type"], "ready", "the reader follows the session as it runs again");
        bob.cmd(&["send", "--to", &alice.fp, "three"]).await.unwrap();
        assert_eq!(read(&mut printed).await["content"], "three");

        // With no reader, a line is held; the lines of a group the session is no longer in go, but its `removed`.
        reading.abort();
        alice.stop().await;
        let mut alice = world.launch(detached(), usize::MAX).await;
        bob.cmd(&["send", "--to", &alice.fp, "four"]).await.unwrap();
        until(|| async { json!(alice.log().iter().any(|line| line.contains("four"))) }, |logged| *logged == json!(true)).await;
        // Bob, no admin, removes Alice by the leave her `leave` carries.
        alice.cmd(&["leave"]).await.unwrap();
        alice.told(&["removed"]).await;
        let (mut printed, _reading) = attached(&alice);
        assert_eq!(read(&mut printed).await["type"], "ready");
        assert_eq!(read(&mut printed).await["type"], "removed");
    });
}

/// A line is held until its reader has printed it: a reader whose output fails on it does not retire it, so the next reader
/// prints it, and once it is printed, its text leaves the session's database.
#[test]
fn a_detached_line_is_held_until_its_reader_prints_it() {
    local(async {
        let world = world("printed").await;
        let (mut alice, bob, _) = pair(&world).await;
        alice.stop().await;
        let detached = || Config { detached: true, ..world.config("alice", "alice") };
        let alice = world.launch(detached(), usize::MAX).await;
        let secret = "the vault code is 7-tangerine-42";
        bob.cmd(&["send", "--to", &alice.fp, secret]).await.unwrap();
        until(|| async { json!(alice.log().iter().any(|line| line.contains(secret))) }, |logged| *logged == json!(true)).await;
        let refused = crate::cli::attach(&alice.home, &alice.name, |line| if line.contains(secret) { Err(std::io::ErrorKind::BrokenPipe.into()) } else { Ok(()) }).await;
        assert!(refused.is_ok());
        // Lets the session see its reader gone.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (mut printed, _reading) = attached(&alice);
        assert_eq!(read(&mut printed).await["type"], "ready");
        assert_eq!(read(&mut printed).await["content"], secret, "a line its reader did not print waits for the next reader");
        let dir = session_dir(&alice.home, "alice").unwrap();
        let db = rusqlite::Connection::open(dir.join("session.db")).unwrap();
        until(|| async { json!(db.query_row("SELECT count(*) FROM held", [], |row| row.get::<_, i64>(0)).unwrap()) }, |n| *n == json!(0)).await;
        assert_eq!(holding(&dir, secret), vec![dir.join("log.jsonl")], "a printed line's text leaves the database");
    });
}

/// As a session starts, a line held for a reader past its group's carry goes, and its text leaves the database with it.
#[test]
fn a_held_line_past_its_carry_leaves_no_text_in_the_database() {
    static LATER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn later() -> u64 {
        SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as u64 + LATER.load(Ordering::Relaxed)
    }
    local(async {
        lmk_proto::clock::set(later);
        let world = world("held-carry").await;
        let (mut alice, bob, _) = pair(&world).await;
        alice.stop().await;
        let detached = || Config { detached: true, ..world.config("alice", "alice") };
        let mut alice = world.launch(detached(), usize::MAX).await;
        let secret = "the vault code is 7-tangerine-42";
        bob.cmd(&["send", "--to", &alice.fp, secret]).await.unwrap();
        alice.told(&["message"]).await;
        alice.stop().await;
        LATER.store(8 * 24 * 3600 * 1000, Ordering::Relaxed);
        let alice = world.launch(detached(), usize::MAX).await;
        let dir = session_dir(&alice.home, "alice").unwrap();
        let db = rusqlite::Connection::open(dir.join("session.db")).unwrap();
        assert_eq!(db.query_row("SELECT count(*) FROM held", [], |row| row.get::<_, i64>(0)).unwrap(), 0, "the carry is past");
        assert_eq!(holding(&dir, secret), Vec::<PathBuf>::new(), "a line past its carry leaves no text in the database");
    });
}

#[test]
fn a_detached_message_is_not_shown_before_its_wakeup_is_held() {
    local(async {
        let world = world("hold-before-shown").await;
        let (mut alice, bob, _) = pair(&world).await;
        alice.stop().await;
        let detached = || Config { detached: true, ..world.config("alice", "alice") };
        let db = crate::store::open(&detached().dir.join("session.db")).unwrap();
        let (mut session, mut events) = world.open_session(detached()).await;
        db.execute_batch("CREATE TRIGGER no_hold BEFORE INSERT ON held BEGIN SELECT RAISE(FAIL, 'holding failed'); END").unwrap();
        bob.cmd(&["send", "--to", &alice.fp, "wake me"]).await.unwrap();
        loop {
            let event = tokio::time::timeout(WAIT, events.recv()).await.unwrap().unwrap();
            let message = matches!(&event, lmk_node::Event::Message(_));
            session.event(event);
            if message {
                break;
            }
        }
        assert!(session.emit(&mut |_| Ok(())).is_err());
        session.shutdown().await;
        drop(session);
        db.execute_batch("DROP TRIGGER no_hold").unwrap();

        let (mut session, _events) = world.open_session(detached()).await;
        session.emit(&mut |_| Ok(())).unwrap();
        let held: Vec<String> = db.prepare("SELECT line FROM held").unwrap().query_map([], |row| row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert!(held.iter().any(|line| serde_json::from_str::<Value>(line).unwrap()["content"] == "wake me"), "the unshown message is held after restarting: {held:?}");
        session.shutdown().await;
    });
}

#[test]
fn a_detached_session_keeps_lines_queued_for_a_reader_that_goes_away() {
    local(async {
        let world = world("queued-reader").await;
        let (mut alice, bob, _) = pair(&world).await;
        alice.stop().await;
        let config = Config { detached: true, ..world.config("alice", "alice") };
        let mut alice = world.launch(config, usize::MAX).await;
        bob.cmd(&["send", "--to", &alice.fp, "wake me"]).await.unwrap();
        alice.told(&["message"]).await;
        alice.stop().await;
        let (mut session, _events) = world.open_session(Config { detached: true, ..world.config("alice", "alice") }).await;
        let db = crate::store::open(&world.config("alice", "alice").dir.join("session.db")).unwrap();
        let (reply, attached) = oneshot::channel();
        session.handle(crate::session::Inbound::Attach(reply));
        let reader = attached.await.unwrap().unwrap();
        drop(reader);
        assert_eq!(db.query_row("SELECT count(*) FROM held", [], |row| row.get::<_, i64>(0)).unwrap(), 1, "attaching is not writing");
        let (reply, attached) = oneshot::channel();
        session.handle(crate::session::Inbound::Attach(reply));
        let _reader = attached.await.unwrap().unwrap();
        let (tx, rx) = oneshot::channel();
        session.handle(crate::session::Inbound::NextHeld(tx));
        let (seq, line) = rx.await.unwrap().expect("the next reader gets the unprinted line");
        assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["content"], "wake me");
        session.handle(crate::session::Inbound::Printed(seq));
        assert_eq!(db.query_row("SELECT count(*) FROM held", [], |row| row.get::<_, i64>(0)).unwrap(), 0, "writing releases the line");
        session.shutdown().await;
    });
}

#[test]
fn a_detached_readers_late_acknowledgment_does_not_release_a_newer_line() {
    local(async {
        let world = world("late-reader-ack").await;
        let (mut alice, bob, _) = pair(&world).await;
        alice.stop().await;
        let config = Config { detached: true, ..world.config("alice", "alice") };
        let (mut session, mut events) = world.open_session(config).await;
        let db = crate::store::open(&world.config("alice", "alice").dir.join("session.db")).unwrap();
        let (reply, attached) = oneshot::channel();
        session.handle(crate::session::Inbound::Attach(reply));
        let reader = attached.await.unwrap().unwrap();
        assert_eq!(serde_json::from_str::<Value>(&reader.ready).unwrap()["type"], "ready");
        let mut seqs = Vec::new();
        for text in ["old", "new"] {
            bob.cmd(&["send", "--to", &alice.fp, text]).await.unwrap();
            loop {
                let event = tokio::time::timeout(WAIT, events.recv()).await.unwrap().unwrap();
                let message = matches!(&event, lmk_node::Event::Message(_));
                session.event(event);
                if message {
                    break;
                }
            }
            session.emit(&mut |_| Ok(())).unwrap();
            let (tx, rx) = oneshot::channel();
            session.handle(crate::session::Inbound::NextHeld(tx));
            let (seq, line) = rx.await.unwrap().unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["content"], text);
            seqs.push(seq);
            assert_eq!(db.query_row("SELECT count(*) FROM held", [], |row| row.get::<_, i64>(0)).unwrap(), 1, "live lines are held until printed too");
            if text == "old" {
                db.execute("DELETE FROM held", []).unwrap();
            }
        }
        session.handle(crate::session::Inbound::Printed(seqs[0]));
        assert_eq!(db.query_row("SELECT count(*) FROM held", [], |row| row.get::<_, i64>(0)).unwrap(), 1, "a pruned line's acknowledgment cannot release its successor");
        session.handle(crate::session::Inbound::Printed(seqs[1]));
        assert_eq!(db.query_row("SELECT count(*) FROM held", [], |row| row.get::<_, i64>(0)).unwrap(), 0);
        session.shutdown().await;
    });
}

/// A log whose last line was cut short, as when the disk filled while it was written, loses that line as the session next
/// starts, and no other.
#[test]
fn a_log_cut_short_loses_its_last_line_as_the_session_starts() {
    local(async {
        let world = world("cut").await;
        let (mut alice, _bob, _) = pair(&world).await;
        alice.stop().await;
        let whole = alice.log();
        let log = session_dir(&alice.home, &alice.name).unwrap().join("log.jsonl");
        std::io::Write::write_all(&mut std::fs::OpenOptions::new().append(true).open(log).unwrap(), br#"{"type":"message","con"#).unwrap();
        let alice = world.start("alice").await;
        assert_eq!(alice.log(), whole);
    });
}

/// An attachment whose name is as long as a file's may be is saved under the end of its name.
#[test]
fn an_attachment_with_a_long_name_is_saved_under_the_end_of_it() {
    local(async {
        let world = world("name").await;
        let (mut alice, bob, _) = pair(&world).await;
        let name = format!("{}.txt", "a".repeat(250));
        let file = world.root.path().join(&name);
        std::fs::write(&file, "s3cret").unwrap();
        bob.cmd(&["send", "--to", &alice.fp, "--attach", file.to_str().unwrap(), "the token"]).await.unwrap();
        let message = alice.expect("message").await;
        assert_eq!(message["attachment"]["name"], name);
        let path = Path::new(message["attachment"]["path"].as_str().unwrap());
        assert!(path.to_str().unwrap().ends_with("aaa.txt"), "{path:?}");
        assert_eq!(std::fs::read_to_string(path).unwrap(), "s3cret");
    });
}

/// A payload is its sender's: of a chat message whose `to` and `attachment` are shaped as none are, the session shows
/// the rest, and starts again.
#[test]
fn a_chat_message_with_a_malformed_to_and_attachment_shows_without_them() {
    local(async {
        let world = world("shape").await;
        let mut alice = world.start("alice").await;
        let invite = alice.cmd(&["invite"]).await.unwrap();
        let device = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let config = lmk_node::Config {
            home: world.domain.clone(),
            post: world.network.post.clone(),
            resolve: world.network.resolve.clone(),
            carriers: world.network.carriers.clone(),
            device,
        };
        let (mallory, _events) = lmk_node::Node::start(lmk_core::provider::SqliteProvider::open(":memory:".as_ref()).unwrap(), config).await.unwrap();
        let gid = mallory.join(&lmk_proto::links::Invite::parse(invite["link"].as_str().unwrap()).unwrap(), None).await.unwrap();
        mallory.send(&gid.0, &json!({ "type": "message", "content": "hi", "to": "all", "attachment": { "name": 7 } }), None).await.unwrap();
        let message = alice.told(&["message"]).await;
        assert_eq!((message["content"].as_str(), message.get("to"), message.get("attachment")), (Some("hi"), None, None));
        alice.stop().await;
        world.start("alice").await;
        mallory.shutdown().await.unwrap();
    });
}

/// A long message prints with the beginning of its content, marked `truncated`; its line in the log is whole.
#[test]
fn a_long_message_prints_cut_and_is_logged_whole() {
    local(async {
        let world = world("long").await;
        let (mut alice, bob, _) = pair(&world).await;
        let text = "中".repeat(crate::short::CONTENT);
        bob.cmd(&["send", "--to", &alice.fp, &text]).await.unwrap();
        let printed = alice.expect("message").await;
        assert_eq!((printed["content"].as_str().unwrap(), &printed["truncated"]), (&text[..text.floor_char_boundary(crate::short::CONTENT)], &json!(true)));
        let logged = alice.told(&["message"]).await;
        assert_eq!((logged["content"].as_str(), logged.get("truncated")), (Some(text.as_str()), None));
    });
}

/// A stopped session that was killed, its WAL holding commits not yet in its database, is read under its lock as another
/// session starts: that reading must not make it look as if it ran now.
#[tokio::test]
async fn a_killed_session_read_under_its_lock_did_not_run() {
    let home = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let dir = session_dir(home.path(), "killed").unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    // The database and WAL as a kill left them: copied while the connection that wrote them is open.
    let db = lmk_core::provider::SqliteProvider::open(&scratch.path().join("session.db")).unwrap();
    lmk_node::create(&db).unwrap();
    db.put(b"node/groups", br#"["AAAA"]"#).unwrap();
    for file in ["session.db", "session.db-wal"] {
        std::fs::copy(scratch.path().join(file), dir.join(file)).unwrap();
    }
    drop(db);
    std::fs::write(dir.join("groups.json"), r#"["AAAA"]"#).unwrap();
    std::fs::write(dir.join("session.lock"), "").unwrap();
    let ago = SystemTime::now() - Duration::from_secs(3 * 24 * 3600);
    for entry in std::fs::read_dir(&dir).unwrap().flatten() {
        std::fs::File::options().write(true).open(entry.path()).unwrap().set_modified(ago).unwrap();
    }
    let before = crate::last_ran(&dir).unwrap();
    assert!(crate::delete_stopped(home.path().to_owned(), session_dir(home.path(), "next").unwrap()).await.unwrap().is_empty());
    assert!(dir.exists());
    let after = crate::last_ran(&dir).unwrap();
    assert!(after < SystemTime::now() - Duration::from_secs(24 * 3600), "last_ran moved from {before:?} to {after:?}");
}

/// Sessions of one home starting at once on different services each pin their service's key.
#[test]
fn sessions_starting_at_once_on_different_services_each_pin_their_key() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let network = crate::Network {
        resolve: Arc::new(|_| Box::pin(async { Ok(ResolvedDirectory::live(Directory { key: [1; 32], carriers: vec![] })) })),
        post: Arc::new(|_, _, _| Box::pin(async { unreachable!() })),
        carriers: Arc::new(|_| unreachable!()),
    };
    crate::own_format(&home).unwrap();
    std::thread::scope(|scope| {
        for worker in 0..2 {
            let (home, network) = (&home, &network);
            scope.spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
                for round in 0..200 {
                    rt.block_on(crate::own_directory(home, network, &format!("w{worker}-{round}.example"))).unwrap();
                }
            });
        }
    });
    let pinned: std::collections::BTreeMap<String, String> = serde_json::from_slice(&std::fs::read(home.join("membership.json")).unwrap()).unwrap();
    assert_eq!(pinned.len(), 400, "pins lost");
}

/// `send --only` enforces exact recipient membership (failing closed if any member is omitted) and
/// uses the dedicated `send_only` wire command tag.
#[test]
fn send_only_works_end_to_end() {
    local(async {
        let world = world("send-only").await;
        let (mut alice, mut bob, parent) = pair(&world).await;
        let mut carol = world.start("carol").await;
        let link = alice.cmd(&["invite", "--group", &parent]).await.unwrap()["link"].as_str().unwrap().to_owned();
        carol.cmd(&["join", &link]).await.unwrap();
        alice.told(&["joined"]).await;
        bob.told(&["joined"]).await;

        // `send --only` fails in 3-member group when only Bob is listed, succeeds when both Bob and Carol are listed.
        assert!(alice.cmd(&["send", "--to", &bob.fp, "--only", "nope"]).await.is_err());
        alice.cmd(&["send", "--to", &bob.fp, "--to", &carol.fp, "--only", "everyone"]).await.unwrap();
        assert_eq!(bob.expect("message").await["content"], "everyone");
        assert_eq!(carol.expect("message").await["content"], "everyone");

        // Wire compatibility: `Request::SendOnly` uses a distinct `cmd` tag so older sessions reject it.
        let wire = serde_json::to_value(Request::SendOnly {
            group: None, to: vec![bob.fp.clone()], reply_to: None, urgent: false, attach: None, attach_name: String::new(), text: "hi".into(),
        })
        .unwrap();
        assert_eq!(wire["cmd"], "send_only");
    });
}

/// A stopped session that ran last of a subgroup (listed in `subgroups.json`) is still deleted by `delete_stopped`
/// when another session ran more recently in the parent group.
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
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            std::fs::File::options().write(true).open(entry.path()).unwrap().set_modified(ago).unwrap();
        }
    }
    assert_eq!(crate::delete_stopped(home.path().to_owned(), session_dir(home.path(), "next").unwrap()).await.unwrap(), Vec::<String>::new());
    assert!(!old.exists(), "stale session kept alive only by a subgroup must be deleted");
    assert!(kept.exists(), "stale session that ran last of a top-level group must stay");
    assert!(newer.exists());
}

/// Fail-closed proxy handling: DNS-leaking `socks5://` / `socks4://`, non-isolating `socks4a://`,
/// and unparseable proxy URLs error immediately instead of falling back to direct egress.
#[test]
fn proxy_fails_closed_on_dns_leaking_or_unparseable_urls() {
    let home = tempfile::tempdir().unwrap();
    let err_socks5 = crate::Network::from_env(home.path(), Some("socks5://127.0.0.1:9050"), EgressPolicy::PublicOnly)
        .err()
        .expect("socks5:// must fail closed");
    assert!(format!("{err_socks5:#}").contains("socks5h://"), "{err_socks5:#}");

    let err_socks4 = crate::Network::from_env(home.path(), Some("socks4://127.0.0.1:9050"), EgressPolicy::PublicOnly)
        .err()
        .expect("socks4:// must fail closed");
    assert!(format!("{err_socks4:#}").contains("socks5h://"), "{err_socks4:#}");

    let err_socks4a = crate::Network::from_env(home.path(), Some("socks4a://127.0.0.1:9050"), EgressPolicy::PublicOnly)
        .err()
        .expect("socks4a:// must fail closed");
    assert!(format!("{err_socks4a:#}").contains("socks5h://"), "{err_socks4a:#}");

    let err_bad = crate::Network::from_env(home.path(), Some(":::not-a-proxy-url:::"), EgressPolicy::PublicOnly)
        .err()
        .expect("unparseable proxy URL must fail closed");
    assert!(format!("{err_bad:#}").contains("invalid"), "{err_bad:#}");

    // Valid DNS-safe proxy builds cleanly.
    crate::Network::from_env(home.path(), Some("socks5h://127.0.0.1:9050"), EgressPolicy::PublicOnly)
        .expect("socks5h:// builds cleanly");
}

/// Credential-less `socks5h://` proxies derive two distinct random RFC 1929 SOCKS5 usernames
/// for Plane 1 (`lmk-p1-*`) vs Plane 2 (`lmk-p2-*`) so Tor's `IsolateSOCKSAuth` routes them on
/// separate circuits; user-supplied credentials and HTTP(S) proxies are preserved verbatim.
#[test]
fn tor_socks5h_generates_distinct_usernames_per_plane_and_preserves_explicit_credentials() {
    let (none1, none2) = crate::plane_proxies(None).unwrap();
    assert!(none1.is_none() && none2.is_none());

    let base = parse_proxy_url(Some("socks5h://127.0.0.1:9050")).unwrap().unwrap();
    let (p1, p2) = crate::plane_proxies(Some(&base)).unwrap();
    let (p1, p2) = (p1.unwrap(), p2.unwrap());
    let u1 = url::Url::parse(p1.as_str()).unwrap();
    let u2 = url::Url::parse(p2.as_str()).unwrap();
    assert!(u1.username().starts_with("lmk-p1-"), "unexpected p1 username: {}", u1.username());
    assert!(u2.username().starts_with("lmk-p2-"), "unexpected p2 username: {}", u2.username());
    assert_ne!(u1.username(), u2.username());
    assert_eq!(u1.host_str(), Some("127.0.0.1"));
    assert_eq!(u1.port(), Some(9050));
    assert_eq!(u2.host_str(), Some("127.0.0.1"));
    assert_eq!(u2.port(), Some(9050));
    assert_eq!(u1.password(), Some("x"), "RFC 1929 requires non-empty password");
    assert_eq!(u2.password(), Some("x"), "RFC 1929 requires non-empty password");
    let dbg = format!("{p1:?}");
    assert!(!dbg.contains(":x@") && dbg.contains("redacted"), "Debug must redact isolated proxy credentials: {dbg}");

    // Explicit credentials are preserved untouched.
    let explicit = parse_proxy_url(Some("socks5h://alice:secret@127.0.0.1:9050")).unwrap().unwrap();
    let (ep1, ep2) = crate::plane_proxies(Some(&explicit)).unwrap();
    assert_eq!(ep1.as_ref(), Some(&explicit));
    assert_eq!(ep2.as_ref(), Some(&explicit));

    // HTTP proxy is preserved untouched.
    let http = parse_proxy_url(Some("http://127.0.0.1:8118")).unwrap().unwrap();
    let (hp1, hp2) = crate::plane_proxies(Some(&http)).unwrap();
    assert_eq!(hp1.as_ref(), Some(&http));
    assert_eq!(hp2.as_ref(), Some(&http));
}

/// `letmeknow serve --membership=false --carrier=true` starts without `membership.db` (and refuses
/// `--initialize`), serving `/health` with `"membership": null` and `404` on `/.well-known/letmeknow.json`.
#[tokio::test(flavor = "multi_thread")]
async fn serve_carrier_only_starts_without_membership_db_and_refuses_initialize() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("carrier-only-state");
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).unwrap();
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();

    // Both roles disabled fails cleanly before touching disk or sockets.
    let both_off_cli = crate::cli::parse([
        "letmeknow", "serve",
        "--domain", "localhost",
        "--state", state.to_str().unwrap(),
        "--membership=false",
        "--carrier=false",
    ])
    .unwrap();
    let Command::Serve(both_off) = both_off_cli.command else { panic!("not serve") };
    let both_off_err = crate::serve(*both_off).await.unwrap_err().to_string();
    assert!(both_off_err.contains("at least one"), "{both_off_err}");

    // `--initialize` with `--membership=false` fails cleanly.
    let init_cli = crate::cli::parse([
        "letmeknow", "serve",
        "--domain", "localhost",
        "--state", state.to_str().unwrap(),
        "--membership=false",
        "--carrier=true",
        "--initialize",
    ])
    .unwrap();
    let Command::Serve(init_serve) = init_cli.command else { panic!("not serve") };
    let init_err = crate::serve(*init_serve).await.unwrap_err().to_string();
    assert!(init_err.contains("membership"), "{init_err}");
    assert!(!state.join("membership.db").exists());

    // Carrier-only starts cleanly with NO membership.db present.
    let https_port = free_port();
    let http_port = free_port();
    let cli = crate::cli::parse([
        "letmeknow", "serve",
        "--domain", "localhost",
        "--https-port", &https_port.to_string(),
        "--http-port", &http_port.to_string(),
        "--state", state.to_str().unwrap(),
        "--membership=false",
        "--carrier=true",
        "--sf-ram-only",
        "--cert", cert_path.to_str().unwrap(),
        "--key", key_path.to_str().unwrap(),
    ])
    .unwrap();
    let Command::Serve(serve_args) = cli.command else { panic!("not serve") };
    let mut task = tokio::spawn(crate::serve(*serve_args));

    let listening = async {
        while tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, https_port)).await.is_err() {
            if task.is_finished() {
                (&mut task).await.unwrap().unwrap();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), listening).await.expect("carrier-only serve listens");

    let tls = lmk_carrier::build_tls_config(Some(certified.cert.pem().as_bytes())).unwrap();
    let client = lmk_carrier::build_http_client(tls, EgressPolicy::AllowLoopback, None).unwrap();

    let health_resp = client.get(format!("https://localhost:{https_port}/health")).send().await.unwrap();
    assert_eq!(health_resp.status().as_u16(), 200);
    let health: Value = serde_json::from_slice(&health_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(health["membership"], Value::Null);
    assert_eq!(health["roles"]["membership"], json!(false));
    assert_eq!(health["roles"]["carrier"], json!(true));

    let wk_resp = client.get(format!("https://localhost:{https_port}/.well-known/letmeknow.json")).send().await.unwrap();
    assert_eq!(wk_resp.status().as_u16(), 404);
    assert!(!state.join("membership.db").exists());

    task.abort();
    let _ = task.await;
}

/// Plane 1 (`resolve` and `post`) enforces Layer 1 + Layer 2 SSRF egress checks BEFORE any HTTP
/// or proxy egress, blocking `localhost`, `.internal`, `.local`, and IP literals even when proxied.
#[tokio::test]
async fn plane1_resolve_and_post_enforce_ssrf_egress_even_when_proxied() {
    let home = tempfile::tempdir().unwrap();
    let roots = lmk_carrier::root_store_from_pem(None).unwrap();
    let proxy = parse_proxy_url(Some("socks5h://127.0.0.1:9050")).unwrap().unwrap();
    let network = crate::Network::with_roots(home.path(), roots, EgressPolicy::PublicOnly, Some(&proxy)).unwrap();

    for blocked in ["localhost:8443", "metadata.google.internal", "printer.local", "169.254.169.254"] {
        let is_egress_rejection = |msg: &str| {
            msg.contains("blocked")
                || msg.contains("canonical host")
                || msg.contains("suffix")
                || msg.contains("reserved")
                || msg.contains("IP")
        };

        let resolve_err = (network.resolve)(blocked.to_owned())
            .await
            .expect_err(&format!("resolve must reject {blocked} under PublicOnly"));
        assert!(
            is_egress_rejection(&resolve_err.to_string()),
            "unexpected resolve error for {blocked}: {resolve_err:#}"
        );

        let post_err = (network.post)(blocked.to_owned(), "/membership/6/heads", b"{}".to_vec())
            .await
            .expect_err(&format!("post must reject {blocked} under PublicOnly"));
        assert!(
            is_egress_rejection(&post_err.to_string()),
            "unexpected post error for {blocked}: {post_err:#}"
        );
    }
}

/// Wire-level verification (F02/F52) that `Network` routed through a credential-less `socks5h://`
/// proxy actually transmits distinct RFC 1929 `lmk-p1-*` (Plane 1) and `lmk-p2-*` (Plane 2)
/// credentials and `ATYP=0x03` hostnames on the wire.
#[tokio::test]
async fn network_socks5h_sends_distinct_rfc1929_credentials_per_plane_on_wire() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let observed = Arc::new(std::sync::Mutex::new(Vec::<(String, String, String)>::new()));
    let obs_srv = observed.clone();

    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 2];
            stream.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x05);
            let mut methods = vec![0u8; hdr[1] as usize];
            stream.read_exact(&mut methods).await.unwrap();
            assert!(methods.contains(&0x02), "expected RFC 1929 auth method 0x02: {methods:?}");
            stream.write_all(&[0x05, 0x02]).await.unwrap();

            let mut auth_hdr = [0u8; 2];
            stream.read_exact(&mut auth_hdr).await.unwrap();
            assert_eq!(auth_hdr[0], 0x01);
            let mut uname = vec![0u8; auth_hdr[1] as usize];
            stream.read_exact(&mut uname).await.unwrap();
            let plen = stream.read_u8().await.unwrap() as usize;
            let mut passwd = vec![0u8; plen];
            stream.read_exact(&mut passwd).await.unwrap();
            stream.write_all(&[0x01, 0x00]).await.unwrap();

            let mut req_hdr = [0u8; 4];
            stream.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(req_hdr[0], 0x05);
            assert_eq!(req_hdr[1], 0x01);
            assert_eq!(req_hdr[3], 0x03, "socks5h must send domain name (ATYP=0x03)");
            let dlen = stream.read_u8().await.unwrap() as usize;
            let mut domain = vec![0u8; dlen];
            stream.read_exact(&mut domain).await.unwrap();
            let mut port_bytes = [0u8; 2];
            stream.read_exact(&mut port_bytes).await.unwrap();

            obs_srv.lock().unwrap().push((
                String::from_utf8(uname).unwrap(),
                String::from_utf8(passwd).unwrap(),
                String::from_utf8(domain).unwrap(),
            ));
            let _ = stream.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        }
    });

    let home = tempfile::tempdir().unwrap();
    let roots = lmk_carrier::root_store_from_pem(None).unwrap();
    let proxy = parse_proxy_url(Some(&format!("socks5h://127.0.0.1:{port}"))).unwrap().unwrap();
    let network = crate::Network::with_roots(home.path(), roots, EgressPolicy::PublicOnly, Some(&proxy)).unwrap();

    // Plane 1 request
    let _ = (network.resolve)("plane1.example.com".to_owned()).await;
    // Plane 2 request
    let carrier = (network.carriers)("https://plane2.example.com").unwrap();
    let _ = carrier.pull(&[0x11; 32], &lmk_carrier::Cursor::empty(), 1).await;

    tokio::time::timeout(Duration::from_secs(3), server).await.unwrap().unwrap();
    let seen = observed.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].0.starts_with("lmk-p1-"), "unexpected Plane 1 username: {}", seen[0].0);
    assert_eq!(seen[0].1, "x");
    assert_eq!(seen[0].2, "plane1.example.com");
    assert!(seen[1].0.starts_with("lmk-p2-"), "unexpected Plane 2 username: {}", seen[1].0);
    assert_eq!(seen[1].1, "x");
    assert_eq!(seen[1].2, "plane2.example.com");
    assert_ne!(seen[0].0, seen[1].0);
}

/// F06 + F07 CLI: `build_serve_config` forwards `--sources` to both membership and carrier policies,
/// and assigns `--max-connections` and `--max-connections-per-ip` onto `ServeConfig`.
#[test]
fn serve_config_forwards_sources_and_connection_caps() {
    let cli = crate::cli::parse([
        "letmeknow", "serve",
        "--domain", "relay.example.com",
        "--state", "/tmp/lmk-test-state",
        "--sources", "32768",
        "--max-connections", "1024",
        "--max-connections-per-ip", "16",
    ])
    .unwrap();
    let Command::Serve(serve) = cli.command else { panic!("not serve") };
    let (config, initialize) = crate::build_serve_config(*serve).unwrap();
    assert!(!initialize);
    assert_eq!(config.max_connections, 1_024);
    assert_eq!(config.max_connections_per_ip, 16);
    assert_eq!(config.membership.as_ref().unwrap().sources, 32_768);
    assert_eq!(config.carrier.as_ref().unwrap().sources, 32_768);
}

/// F03: `listen()` keeps `session.lock` held continuously across the empty-group check and
/// `remove_dir_all(&dir)`, and `remove_empty_session` ignores `ErrorKind::NotFound`.
#[test]
fn listen_keeps_session_lock_held_across_empty_session_removal() {
    local(async {
        let world = world("lock-held-exit").await;
        let mut alice = world.start("alice").await;
        let dir = session_dir(&alice.home, "alice").unwrap();
        #[cfg(unix)]
        let (stop_monitor, monitor) = {
            let probe = std::fs::OpenOptions::new().write(true).open(dir.join("session.lock")).unwrap();
            assert!(matches!(probe.try_lock(), Err(std::fs::TryLockError::WouldBlock)));

            // Monitor in a background OS thread during shutdown: at no instant may `probe.try_lock()`
            // succeed while `dir` still exists on disk. (On Windows, open handles inside `dir` block
            // `remove_dir_all`, so `remove_empty_session` drops `session.lock` right before removal.)
            let stop_monitor = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_flag = stop_monitor.clone();
            let dir_clone = dir.clone();
            let monitor = std::thread::spawn(move || {
                let mut saw_unlocked_while_existing = false;
                while !stop_flag.load(Ordering::Relaxed) {
                    if probe.try_lock().is_ok() {
                        let exists = dir_clone.exists();
                        let _ = probe.unlock();
                        if exists {
                            saw_unlocked_while_existing = true;
                            break;
                        }
                    }
                    std::thread::yield_now();
                }
                saw_unlocked_while_existing
            });
            (stop_monitor, monitor)
        };

        alice.stop().await;
        #[cfg(unix)]
        {
            stop_monitor.store(true, Ordering::Relaxed);
            let raced = monitor.join().unwrap();
            assert!(!raced, "session.lock was released before remove_dir_all completed");
        }
        assert!(!dir.exists(), "empty session directory should be removed on clean exit");

        // Ignoring ErrorKind::NotFound if the directory was already removed externally.
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("already-gone");
        let lock = Arc::new(crate::lock::SessionLock::try_acquire(tmp.path()).unwrap());
        crate::remove_empty_session(&missing, lock).unwrap();
    });
}

/// F38: `Session::shutdown()` aborts the command-channel accept task so the port stops listening.
#[test]
fn session_shutdown_aborts_command_channel_accept_task() {
    local(async {
        let world = world("shutdown-channel").await;
        let mut alice = world.start("alice").await;
        let dir = session_dir(&alice.home, "alice").unwrap();
        let endpoint = dir.join("endpoint");
        let ep: Value = serde_json::from_slice(&std::fs::read(&endpoint).unwrap()).unwrap();
        let port = ep["port"].as_u64().unwrap() as u16;
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok());

        alice.stop().await;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            assert!(std::time::Instant::now() < deadline, "command channel port still listening after shutdown");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
}

/// F40: `cached()` rejects invalid/traversal domains before touching disk or invoking `fetch`,
/// creates the cache dir privately (`0700`), and writes cache files atomically (`0600`).
#[tokio::test]
async fn cached_validates_domain_before_path_and_writes_privately_atomically() {
    let root = tempfile::tempdir().unwrap();
    let cache = root.path().join("directories");
    // Place a decoy JSON file outside `directories/` that a `../escape` lookup would otherwise hit.
    let decoy = Directory { key: [0xee; 32], carriers: vec![] };
    std::fs::write(root.path().join("escape.json"), serde_json::to_vec(&decoy).unwrap()).unwrap();

    let calls = Arc::new(AtomicU32::new(0));
    let key_byte = Arc::new(AtomicU32::new(1));
    let fetch: lmk_membership::client::Resolve = {
        let (calls, key_byte) = (calls.clone(), key_byte.clone());
        Arc::new(move |_domain: String| -> BoxFuture<anyhow::Result<ResolvedDirectory>> {
            let (calls, key_byte) = (calls.clone(), key_byte.clone());
            Box::pin(async move {
                calls.fetch_add(1, Ordering::Relaxed);
                let b = key_byte.load(Ordering::Relaxed) as u8;
                Ok(ResolvedDirectory::live(Directory { key: [b; 32], carriers: vec![] }))
            })
        })
    };

    let resolve = crate::cached(cache.clone(), fetch);
    for bad in ["../escape", "a/b.example", "127.0.0.1", "Relay.Example"] {
        assert!(resolve(bad.into()).await.is_err(), "expected rejection for {bad}");
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0, "invalid domains must fail before fetch");
    assert!(!cache.exists(), "invalid domains must not create cache directory");

    let first = resolve("relay.example.com".into()).await.unwrap();
    assert_eq!(first.dir.key, [1; 32]);
    assert_eq!(first.source, DirectorySource::Live);
    let file = cache.join("relay.example.com.json");
    assert!(file.exists());
    // No temp files left behind by atomic private_file write.
    let entries: Vec<String> = std::fs::read_dir(&cache)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["relay.example.com.json"]);

    #[cfg(unix)]
    let first_ino = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        assert_eq!(std::fs::metadata(&cache).unwrap().permissions().mode() & 0o777, 0o700);
        let meta = std::fs::metadata(&file).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        meta.ino()
    };

    // Expire cache file and refetch: atomic rename replaces with a new file (new inode on Unix).
    std::fs::File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(3600))
        .unwrap();
    key_byte.store(2, Ordering::Relaxed);
    let second = resolve("relay.example.com".into()).await.unwrap();
    assert_eq!(second.dir.key, [2; 32]);
    assert_eq!(second.source, DirectorySource::Live);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_ne!(std::fs::metadata(&file).unwrap().ino(), first_ino, "atomic rename should replace inode");
    }
}

/// F41: `Session::prune()` skips only the `log.jsonl` rewrite when `log.jsonl` is missing
/// (`ErrorKind::NotFound`), and still prunes SQLite `held` rows and runs `node.scrub()`.
#[test]
fn prune_cleans_held_and_scrubs_sqlite_when_log_is_missing() {
    local(async {
        let world = world("prune-no-log").await;
        let (mut alice, _bob, _) = pair(&world).await;
        alice.stop().await;

        let detached = Config { detached: true, ..world.config("alice", "alice") };
        let dir = detached.dir.clone();
        let (session, _events) = world.open_session(detached).await;
        let db = rusqlite::Connection::open(dir.join("session.db")).unwrap();

        let gone_gid = lmk_proto::Bytes(vec![0xaa; 16]);
        let gone_b64 = serde_json::to_value(&gone_gid).unwrap().as_str().unwrap().to_owned();
        let now_iso = crate::short::iso(lmk_proto::clock::now());

        let expired_secret = "expired-secret-no-log-918273";
        let gone_secret = "gone-group-secret-no-log-645321";
        let kept_secret = "kept-fresh-line-no-log-112233";

        let expired_line = json!({ "type": "message", "at": "2000-01-01T00:00:00Z", "content": expired_secret }).to_string();
        let gone_msg_line = json!({ "type": "message", "group": gone_b64, "at": now_iso, "content": gone_secret }).to_string();
        let gone_removed_line = json!({ "type": "removed", "group": gone_b64, "at": now_iso }).to_string();
        let fresh_line = json!({ "type": "message", "at": now_iso, "content": kept_secret }).to_string();

        db.execute("DELETE FROM held", []).unwrap();
        for (seq, line) in [(1i64, &expired_line), (2, &gone_msg_line), (3, &gone_removed_line), (4, &fresh_line)] {
            db.execute("INSERT INTO held (seq, line) VALUES (?, ?)", rusqlite::params![seq, line]).unwrap();
        }

        // Remove log.jsonl before pruning to trigger the NotFound branch.
        let log_path = dir.join("log.jsonl");
        let _ = std::fs::remove_file(&log_path);
        assert!(!log_path.exists());

        session.prune(Some(&gone_gid)).unwrap();

        assert!(!log_path.exists(), "prune must not create log.jsonl when it was missing");
        let remaining: Vec<String> = db
            .prepare("SELECT line FROM held ORDER BY seq")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(remaining, vec![gone_removed_line, fresh_line]);
        assert_eq!(holding(&dir, expired_secret), Vec::<PathBuf>::new(), "scrub must erase expired held text from SQLite");
        assert_eq!(holding(&dir, gone_secret), Vec::<PathBuf>::new(), "scrub must erase gone-group held text from SQLite");

        session.shutdown().await;
    });
}

#[tokio::test]
async fn delete_stopped_refuses_unreadable_metadata_rechecks_db_and_keeps_last_cover() {
    let home = tempfile::tempdir().unwrap();
    let now = SystemTime::now();
    let ago = |days: u64| now - Duration::from_secs(days * 24 * 3600);
    let make_session = |name: &str, days: u64, groups_json: Option<&str>, subgroups_json: Option<&str>, in_db: &str| {
        let dir = home.path().join("sessions").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let db = lmk_core::provider::SqliteProvider::open(&dir.join("session.db")).unwrap();
        lmk_node::create(&db).unwrap();
        db.put(b"node/groups", in_db.as_bytes()).unwrap();
        drop(db);
        std::fs::write(dir.join("session.lock"), "").unwrap();
        if let Some(groups) = groups_json {
            std::fs::write(dir.join("groups.json"), groups).unwrap();
        }
        if let Some(subgroups) = subgroups_json {
            std::fs::write(dir.join("subgroups.json"), subgroups).unwrap();
        }
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            std::fs::File::options().write(true).open(entry.path()).unwrap().set_modified(ago(days)).unwrap();
        }
        dir
    };
    let make_real_group_session = |name: &str, days: u64| -> (PathBuf, String) {
        let dir = home.path().join("sessions").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let db = lmk_core::provider::SqliteProvider::open(&dir.join("session.db")).unwrap();
        lmk_node::create(&db).unwrap();
        let session = lmk_core::group::Session::load(&db).unwrap();
        let settings = lmk_proto::group::Settings {
            protocol: lmk_proto::group::PROTOCOL,
            carry: 7,
            update: lmk_proto::group::UPDATE,
            membership: crate::letmeknow_dev(),
            carrier: Some(lmk_proto::group::Carrier::Directory),
            admins: vec![],
            admitted: vec![],
            subgroup: None,
        };
        let mls = lmk_core::group::Group::create(&db, &session, &settings, "https://relay.letmeknow.dev").unwrap();
        let gid_b64 = serde_json::to_value(lmk_proto::Bytes(mls.id().to_vec())).unwrap().as_str().unwrap().to_owned();
        let groups_str = serde_json::to_string(&vec![gid_b64.clone()]).unwrap();
        db.put(b"node/groups", groups_str.as_bytes()).unwrap();
        drop(db);
        std::fs::write(dir.join("session.lock"), "").unwrap();
        std::fs::write(dir.join("groups.json"), &groups_str).unwrap();
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            std::fs::File::options().write(true).open(entry.path()).unwrap().set_modified(ago(days)).unwrap();
        }
        (dir, gid_b64)
    };

    // Control: genuinely behind session with a real MLS group whose group is covered by `newest` IS deleted.
    let (covered_old, gid_a) = make_real_group_session("covered-old", 10);
    let gid_a_json = serde_json::to_string(&vec![gid_a.clone()]).unwrap();
    // Newest session covers gid_a only.
    let newest = make_session("newest", 1, Some(&gid_a_json), None, &gid_a_json);
    // Missing groups.json with non-empty DB groups must not be deleted even when behind and covered.
    let missing_meta = make_session("missing-meta", 10, None, None, &gid_a_json);
    // Corrupt groups.json must not be deleted even if DB is empty or behind.
    let corrupt_groups = make_session("corrupt-groups", 10, Some("{not-json"), None, "[]");
    // Corrupt subgroups.json must not be deleted.
    let corrupt_subgroups = make_session("corrupt-subgroups", 10, Some(&gid_a_json), Some("{bad"), &gid_a_json);
    // Stale groups.json omits BBBB which is live in session.db; behind=true must still open session.db and keep it.
    let db_with_b = serde_json::to_string(&vec![gid_a.clone(), "BBBB".to_owned()]).unwrap();
    let db_only_group = make_session("db-only-group", 10, Some(&gid_a_json), None, &db_with_b);
    // Corrupt newer session cannot count as covering CCCC for an older session.
    let corrupt_cover = make_session("corrupt-cover", 2, Some("{corrupt"), None, r#"["CCCC"]"#);
    let needs_cover = make_session("needs-cover", 10, Some(r#"["CCCC"]"#), None, r#"["CCCC"]"#);
    // Two behind sessions with identical timestamps covering gid_d: deterministic tie-break deletes tie-a and keeps tie-b.
    let (tie_a, gid_d) = make_real_group_session("tie-a", 10);
    let gid_d_json = serde_json::to_string(&vec![gid_d]).unwrap();
    let tie_b = make_session("tie-b", 10, Some(&gid_d_json), None, &gid_d_json);
    let tie_time = ago(10);
    for dir in [&tie_a, &tie_b] {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            std::fs::File::options().write(true).open(entry.path()).unwrap().set_modified(tie_time).unwrap();
        }
    }

    #[cfg(unix)]
    let unreadable = {
        use std::os::unix::fs::PermissionsExt;
        let dir = make_session("unreadable-groups", 10, Some(&gid_a_json), None, &gid_a_json);
        std::fs::set_permissions(dir.join("groups.json"), std::fs::Permissions::from_mode(0o000)).unwrap();
        dir
    };

    let own = session_dir(home.path(), "own").unwrap();
    assert_eq!(crate::delete_stopped(home.path().to_owned(), own).await.unwrap(), Vec::<String>::new());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = unreadable.join("groups.json");
        let kept = unreadable.exists();
        if path.exists() {
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        // Only assert if the process is not root (root ignores mode 000).
        let is_root = std::env::var("USER").as_deref() == Ok("root");
        if !is_root {
            assert!(kept, "unreadable groups.json must not be deleted");
        }
    }

    assert!(newest.exists());
    assert!(missing_meta.exists(), "missing groups.json with live DB groups must be kept");
    assert!(corrupt_groups.exists(), "corrupt groups.json must be kept");
    assert!(corrupt_subgroups.exists(), "corrupt subgroups.json must be kept");
    assert!(db_only_group.exists(), "session.db group not in groups.json must prevent deletion even when behind");
    assert!(corrupt_cover.exists(), "corrupt cover session must be kept");
    assert!(needs_cover.exists(), "corrupt session must not count as covering another session's group");
    assert!(!tie_a.exists(), "lower-id tied behind session can be deleted when higher-id sibling covers its group");
    assert!(tie_b.exists(), "higher-id tied behind session must survive as the last local cover for DDDD");
    assert!(!covered_old.exists(), "genuinely covered behind session should be deleted");
}

#[test]
fn forget_persists_pending_cleanup_and_retries_on_open_and_tick() {
    local(async {
        let world = world("pending-forget").await;
        let (mut alice, _bob, active_group) = pair(&world).await;
        alice.stop().await;

        let config = Config { detached: true, ..world.config("alice", "alice") };
        let dir = config.dir.clone();
        let db = crate::store::open(&dir.join("session.db")).unwrap();

        let seed_group_artifacts = |gid: &lmk_proto::Bytes, secret: &str| {
            let gid_b64 = serde_json::to_value(gid).unwrap().as_str().unwrap().to_owned();
            let now_iso = crate::short::iso(lmk_proto::clock::now());
            let line = json!({ "type": "message", "group": gid_b64, "at": now_iso, "content": secret }).to_string();
            let att_dir = dir.join("attachments").join(hex::encode(&gid.0));
            std::fs::create_dir_all(&att_dir).unwrap();
            let att_file = att_dir.join("secret.txt");
            std::fs::write(&att_file, secret).unwrap();
            db.execute(
                "INSERT OR REPLACE INTO taken (id, gid, at, attachment) VALUES (?, ?, ?, ?)",
                rusqlite::params![&gid.0[..], &gid.0[..], lmk_proto::clock::now(), att_file.to_string_lossy().as_ref()],
            )
            .unwrap();
            db.execute("INSERT INTO held (line) VALUES (?)", [&line]).unwrap();
            let mut log = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("log.jsonl")).unwrap();
            std::io::Write::write_all(&mut log, format!("{line}\n").as_bytes()).unwrap();
            att_dir
        };

        // Case 1: `forget` fails inside `prune`; retry succeeds on subsequent `Session::open`.
        let gone1 = lmk_proto::Bytes(vec![0x11; 16]);
        let secret1 = "pending-forget-open-secret";
        let att_dir1 = seed_group_artifacts(&gone1, secret1);

        let (mut session, _events) = world.open_session(Config { detached: true, ..world.config("alice", "alice") }).await;
        db.execute_batch("CREATE TRIGGER fail_prune_held BEFORE DELETE ON held BEGIN SELECT RAISE(FAIL, 'disk full'); END").unwrap();
        assert!(session.forget(&gone1).is_err(), "simulated prune failure must surface an error");
        assert!(att_dir1.exists(), "attachment dir was not removed because prune failed");
        let pending_count: i64 = db
            .query_row("SELECT count(*) FROM pending_forget WHERE gid = ?", [&gone1.0], |row| row.get(0))
            .unwrap();
        assert_eq!(pending_count, 1, "pending_forget must stay recorded until all cleanup steps succeed");
        session.shutdown().await;
        drop(session);

        db.execute_batch("DROP TRIGGER fail_prune_held").unwrap();
        // Reopening retries pending_forget even though `gone1` is not in `groups.json`.
        let (mut session, _events) = world.open_session(Config { detached: true, ..world.config("alice", "alice") }).await;
        let pending_count: i64 = db
            .query_row("SELECT count(*) FROM pending_forget WHERE gid = ?", [&gone1.0], |row| row.get(0))
            .unwrap();
        assert_eq!(pending_count, 0, "Session::open must finish and clear pending_forget");
        assert!(!att_dir1.exists(), "attachment dir must be removed on startup retry");
        assert!(!std::fs::read_to_string(dir.join("log.jsonl")).unwrap().contains(secret1));

        // Case 2: `forget` fails inside `prune`; retry succeeds on `Session::tick`.
        let gone2 = lmk_proto::Bytes(vec![0x22; 16]);
        let secret2 = "pending-forget-tick-secret";
        let att_dir2 = seed_group_artifacts(&gone2, secret2);
        db.execute_batch("CREATE TRIGGER fail_prune_held BEFORE DELETE ON held BEGIN SELECT RAISE(FAIL, 'disk full'); END").unwrap();
        assert!(session.forget(&gone2).is_err());
        assert!(att_dir2.exists());
        db.execute_batch("DROP TRIGGER fail_prune_held").unwrap();
        session.tick();
        let pending_count: i64 = db
            .query_row("SELECT count(*) FROM pending_forget WHERE gid = ?", [&gone2.0], |row| row.get(0))
            .unwrap();
        assert_eq!(pending_count, 0, "tick must finish and clear pending_forget");
        assert!(!att_dir2.exists(), "attachment dir must be removed on tick retry");
        assert!(!std::fs::read_to_string(dir.join("log.jsonl")).unwrap().contains(secret2));

        // Case 3: A live group present in pending_forget is skipped and cleared without deleting its files.
        let active_gid: lmk_proto::Bytes = serde_json::from_value(json!(active_group)).unwrap();
        let active_att_dir = dir.join("attachments").join(hex::encode(&active_gid.0));
        std::fs::create_dir_all(&active_att_dir).unwrap();
        let active_file = active_att_dir.join("keep.txt");
        std::fs::write(&active_file, "keep-me").unwrap();
        db.execute("INSERT OR IGNORE INTO pending_forget (gid) VALUES (?)", [&active_gid.0]).unwrap();
        session.tick();
        let pending_count: i64 = db
            .query_row("SELECT count(*) FROM pending_forget WHERE gid = ?", [&active_gid.0], |row| row.get(0))
            .unwrap();
        assert_eq!(pending_count, 0, "live group pending_forget entry must be cleared");
        assert!(active_file.exists(), "live group attachments must never be deleted");

        session.shutdown().await;
    });
}

#[test]
fn publish_persists_pending_forget_before_dropping_from_groups_json() {
    local(async {
        let world = world("publish-pending-forget").await;
        let (mut alice, _bob, active_group) = pair(&world).await;
        alice.stop().await;

        let config = Config { detached: true, ..world.config("alice", "alice") };
        let dir = config.dir.clone();
        let db = crate::store::open(&dir.join("session.db")).unwrap();

        let gone = lmk_proto::Bytes(vec![0x33; 16]);
        let gone_b64 = serde_json::to_value(&gone).unwrap().as_str().unwrap().to_owned();
        let secret = "publish-pending-forget-secret";
        let now_iso = crate::short::iso(lmk_proto::clock::now());
        let line = json!({ "type": "message", "group": gone_b64, "at": now_iso, "content": secret }).to_string();
        let att_dir = dir.join("attachments").join(hex::encode(&gone.0));
        std::fs::create_dir_all(&att_dir).unwrap();
        let att_file = att_dir.join("secret.txt");
        std::fs::write(&att_file, secret).unwrap();
        db.execute(
            "INSERT OR REPLACE INTO taken (id, gid, at, attachment) VALUES (?, ?, ?, ?)",
            rusqlite::params![&gone.0[..], &gone.0[..], lmk_proto::clock::now(), att_file.to_string_lossy().as_ref()],
        )
        .unwrap();
        db.execute("INSERT INTO held (line) VALUES (?)", [&line]).unwrap();
        let mut log = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("log.jsonl")).unwrap();
        std::io::Write::write_all(&mut log, format!("{line}\n").as_bytes()).unwrap();
        drop(log);

        // Put `gone` into groups.json while node.groups() only has `active_group`, simulating a departed group.
        let baseline = vec![active_group.clone(), gone_b64.clone()];
        std::fs::write(dir.join("groups.json"), serde_json::to_string(&baseline).unwrap()).unwrap();

        let read_groups_json = || -> Vec<String> {
            serde_json::from_slice(&std::fs::read(dir.join("groups.json")).unwrap()).unwrap()
        };

        // Case 1: If inserting into pending_forget fails, publish() must preserve `gone` in groups.json / baseline.
        db.execute_batch("CREATE TRIGGER fail_pending_insert BEFORE INSERT ON pending_forget BEGIN SELECT RAISE(FAIL, 'db readonly'); END")
            .unwrap();
        let (mut session, _events) = world.open_session(Config { detached: true, ..world.config("alice", "alice") }).await;
        session.publish();
        let pending_count: i64 = db
            .query_row("SELECT count(*) FROM pending_forget WHERE gid = ?", [&gone.0], |row| row.get(0))
            .unwrap();
        assert_eq!(pending_count, 0, "trigger blocked pending_forget insert");
        assert!(read_groups_json().contains(&gone_b64), "departed group must stay in groups.json when pending_forget insert fails");
        assert!(att_dir.exists(), "local artifacts were not cleaned up yet");
        session.shutdown().await;
        drop(session);

        // Case 2: Once pending_forget insert succeeds (even if prune fails), pending_forget is persisted before groups.json drops `gone`.
        db.execute_batch("DROP TRIGGER fail_pending_insert").unwrap();
        db.execute_batch("CREATE TRIGGER fail_prune_held BEFORE DELETE ON held BEGIN SELECT RAISE(FAIL, 'disk full'); END")
            .unwrap();
        let (mut session, _events) = world.open_session(Config { detached: true, ..world.config("alice", "alice") }).await;
        session.publish();
        let pending_count: i64 = db
            .query_row("SELECT count(*) FROM pending_forget WHERE gid = ?", [&gone.0], |row| row.get(0))
            .unwrap();
        assert_eq!(pending_count, 1, "pending_forget must be persisted before dropping from groups.json");
        assert_eq!(read_groups_json(), vec![active_group.clone()], "groups.json drops departed group once pending_forget is durable");
        assert!(att_dir.exists(), "prune failure left attachment dir for retry");
        session.shutdown().await;
        drop(session);

        // Case 3: Restart completes cleanup from pending_forget even though `gone` is no longer in groups.json.
        db.execute_batch("DROP TRIGGER fail_prune_held").unwrap();
        let (session, _events) = world.open_session(Config { detached: true, ..world.config("alice", "alice") }).await;
        let pending_count: i64 = db
            .query_row("SELECT count(*) FROM pending_forget WHERE gid = ?", [&gone.0], |row| row.get(0))
            .unwrap();
        assert_eq!(pending_count, 0, "Session::open must finish and clear pending_forget");
        assert!(!att_dir.exists(), "attachment dir must be removed on restart");
        assert!(!std::fs::read_to_string(dir.join("log.jsonl")).unwrap().contains(secret));
        assert_eq!(read_groups_json(), vec![active_group]);
        session.shutdown().await;
    });
}

#[test]
fn prune_streams_log_and_batches_held_rows_over_500() {
    local(async {
        let world = world("prune-stream-batch").await;
        let (mut alice, _bob, _) = pair(&world).await;
        alice.stop().await;

        let config = Config { detached: true, ..world.config("alice", "alice") };
        let dir = config.dir.clone();
        let (session, _events) = world.open_session(config).await;
        let db = crate::store::open(&dir.join("session.db")).unwrap();

        let gone_gid = lmk_proto::Bytes(vec![0xbb; 16]);
        let gone_b64 = serde_json::to_value(&gone_gid).unwrap().as_str().unwrap().to_owned();
        let now_iso = crate::short::iso(lmk_proto::clock::now());

        let log_path = dir.join("log.jsonl");
        let kept_fresh = json!({ "type": "message", "at": now_iso, "content": "fresh-keep" }).to_string();
        let kept_removed = json!({ "type": "removed", "group": gone_b64, "at": now_iso }).to_string();
        let drop_gone = json!({ "type": "message", "group": gone_b64, "at": now_iso, "content": "gone-drop" }).to_string();
        let drop_expired = json!({ "type": "message", "at": "2000-01-01T00:00:00Z", "content": "expired-drop" }).to_string();

        let mut raw_log = Vec::new();
        for line in [&drop_expired, &kept_fresh, &drop_gone, &kept_removed] {
            raw_log.extend_from_slice(line.as_bytes());
            raw_log.push(b'\n');
        }
        // Truncated trailing line (no newline, invalid UTF-8 tail) must be discarded cleanly.
        raw_log.extend_from_slice(b"{\"type\":\"message\",\"content\":\"cut-\xff");
        std::fs::write(&log_path, &raw_log).unwrap();

        // Populate 1,250 held rows (>2 batches of 500) mixing kept, expired, and gone-group rows.
        // Batch the fixture inserts in a single SQLite transaction so Windows NTFS doesn't spend ~60s doing
        // 1,250 sequential fsyncs and starving background `lmk_node` writes into `SQLITE_BUSY`.
        let mut expected_kept_seqs = Vec::new();
        {
            db.execute_batch("BEGIN IMMEDIATE;").unwrap();
            db.execute("DELETE FROM held", []).unwrap();
            {
                let mut stmt = db.prepare("INSERT INTO held (seq, line) VALUES (?, ?)").unwrap();
                for seq in 1..=1250i64 {
                    let line = match seq % 3 {
                        0 => {
                            expected_kept_seqs.push(seq);
                            json!({ "type": "message", "at": now_iso, "content": format!("keep-{seq}") }).to_string()
                        }
                        1 => json!({ "type": "message", "group": gone_b64, "at": now_iso, "content": format!("gone-{seq}") }).to_string(),
                        _ => json!({ "type": "message", "at": "2000-01-01T00:00:00Z", "content": format!("old-{seq}") }).to_string(),
                    };
                    stmt.execute(rusqlite::params![seq, line]).unwrap();
                }
            }
            db.execute_batch("COMMIT;").unwrap();
        }

        session.prune(Some(&gone_gid)).unwrap();

        let rewritten = std::fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = rewritten.lines().collect();
        assert_eq!(lines, vec![kept_fresh.as_str(), kept_removed.as_str()]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "pruned log.jsonl must stay 0600");
        }
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".new-"))
            .collect();
        assert!(leftovers.is_empty(), "prune must not leave temp files behind");

        let remaining_seqs: Vec<i64> = db
            .prepare("SELECT seq FROM held ORDER BY seq")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(remaining_seqs, expected_kept_seqs);

        session.shutdown().await;
    });
}

#[test]
fn stalled_detached_reader_fetches_on_ack_and_skips_pruned_group_rows() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    local(async {
        let world = world("stalled-attach-prune").await;
        let (mut alice, bob, g1) = pair(&world).await;

        // Create a second group g2 shared by Alice and Bob.
        let inv2 = bob.cmd(&["invite"]).await.unwrap();
        let g2 = inv2["group"].as_str().unwrap().to_owned();
        alice.cmd(&["join", inv2["link"].as_str().unwrap()]).await.unwrap();
        alice.stop().await;

        let detached = Config { detached: true, ..world.config("alice", "alice") };
        let alice_dir = detached.dir.clone();
        let mut alice = world.launch(detached, usize::MAX).await;

        // Attach a raw reader over the command channel so we control exact ack timing.
        let (stream, token) = crate::cli::connect(&alice_dir.join("endpoint")).await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        write
            .write_all(format!("{}\n", json!({ "token": token, "attach": {} })).as_bytes())
            .await
            .unwrap();

        // Receive and ack `ready`.
        let ready: Value = serde_json::from_str(&tokio::time::timeout(WAIT, lines.next_line()).await.unwrap().unwrap().unwrap()).unwrap();
        assert_eq!(ready["type"], "ready");
        write.write_all(b"\n").await.unwrap();

        // Send first message in g1; reader receives it and stalls (does NOT ack yet).
        bob.cmd(&["send", "--group", &g1, "--to", &alice.fp, "first-g1"]).await.unwrap();
        let first: Value = serde_json::from_str(&tokio::time::timeout(WAIT, lines.next_line()).await.unwrap().unwrap().unwrap()).unwrap();
        assert_eq!(first["content"], "first-g1");

        // While reader is stalled, two messages arrive in g2.
        bob.cmd(&["send", "--group", &g2, "--to", &alice.fp, "pruned-g2-one"]).await.unwrap();
        bob.cmd(&["send", "--group", &g2, "--to", &alice.fp, "pruned-g2-two"]).await.unwrap();
        let db = rusqlite::Connection::open(alice_dir.join("session.db")).unwrap();
        until(|| async { json!(db.query_row("SELECT count(*) FROM held", [], |row| row.get::<_, i64>(0)).unwrap()) }, |n| *n == json!(3)).await;

        // Server must NOT push a second line while the first is unacknowledged.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), lines.next_line()).await.is_err(),
            "stalled reader must not receive next held line before acknowledging the current one"
        );

        // Leave g2 while the reader is still stalled: Session::forget prunes g2's held messages (keeping `removed`).
        alice.cmd(&["leave", "--group", &g2]).await.unwrap();
        alice.told(&["removed"]).await;

        // Send another message in g1 so we know delivery continues after g2 is pruned.
        bob.cmd(&["send", "--group", &g1, "--to", &alice.fp, "after-g1"]).await.unwrap();
        until(|| async { json!(alice.log().iter().any(|l| l.contains("after-g1"))) }, |ok| *ok == json!(true)).await;

        // Now ack `first-g1` and drain subsequent lines; g2's pruned messages must never arrive.
        write.write_all(b"\n").await.unwrap();
        let mut received = Vec::new();
        loop {
            let line = tokio::time::timeout(WAIT, lines.next_line()).await.unwrap().unwrap().unwrap();
            let ev: Value = serde_json::from_str(&line).unwrap();
            write.write_all(b"\n").await.unwrap();
            let done = ev["content"] == "after-g1";
            received.push(ev);
            if done {
                break;
            }
        }
        assert!(
            received.iter().all(|e| e["content"] != "pruned-g2-one" && e["content"] != "pruned-g2-two"),
            "pruned group rows must never be delivered to a resumed reader: {received:?}"
        );
        assert!(received.iter().any(|e| e["type"] == "removed" && e["group"] == g2), "removed event should still be delivered: {received:?}");
        assert!(received.iter().any(|e| e["content"] == "after-g1"));
        until(|| async { json!(db.query_row("SELECT count(*) FROM held", [], |row| row.get::<_, i64>(0)).unwrap()) }, |n| *n == json!(0)).await;

        drop(write);
        drop(lines);
        alice.stop().await;
    });
}

#[test]
fn device_initializes_atomically_via_lock_handles_zero_byte_and_preserves_corrupt() {
    // 1. Fresh dir creates device.lock + device.json atomically and concurrent callers agree on one key.
    let dir = tempfile::tempdir().unwrap();
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let path = dir.path().to_owned();
            std::thread::spawn(move || crate::device(&path).unwrap().to_bytes())
        })
        .collect();
    let keys: Vec<[u8; 32]> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(keys.windows(2).all(|w| w[0] == w[1]), "concurrent device() calls must share one key");
    assert!(dir.path().join("device.lock").exists());
    assert!(dir.path().join("device.json").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("device.json")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "device.json must be 0600");
    }
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".new-"))
        .collect();
    assert!(leftovers.is_empty(), "device() must not leave temp files behind");

    // 2. Existing 0-byte device.json is replaced cleanly with a valid generated key.
    let zero_dir = tempfile::tempdir().unwrap();
    std::fs::write(zero_dir.path().join("device.json"), b"").unwrap();
    let generated = crate::device(zero_dir.path()).unwrap();
    assert_eq!(crate::device(zero_dir.path()).unwrap().to_bytes(), generated.to_bytes());

    // 3. Existing non-empty corrupt device.json returns an error and is preserved untouched.
    let corrupt_dir = tempfile::tempdir().unwrap();
    let corrupt_bytes = br#"{"secret":"#;
    std::fs::write(corrupt_dir.path().join("device.json"), corrupt_bytes).unwrap();
    assert!(crate::device(corrupt_dir.path()).is_err(), "corrupt device.json must fail");
    assert_eq!(std::fs::read(corrupt_dir.path().join("device.json")).unwrap(), corrupt_bytes, "corrupt device.json must be preserved untouched");
}

struct GatedWatchCarrier {
    inner: Arc<dyn lmk_carrier::EnvelopeCarrier>,
}

impl lmk_carrier::EnvelopeCarrier for GatedWatchCarrier {
    fn put_signed<'a>(
        &'a self,
        tag: &'a [u8; 32],
        write_pk: &'a [u8; 32],
        sig: &'a [u8; 64],
        wire: Vec<u8>,
    ) -> lmk_carrier::BoxFuture<'a, Result<Option<String>, lmk_carrier::CarrierError>> {
        self.inner.put_signed(tag, write_pk, sig, wire)
    }

    fn pull<'a>(
        &'a self,
        tag: &'a [u8; 32],
        cursor: &'a lmk_carrier::Cursor,
        limit: usize,
    ) -> lmk_carrier::BoxFuture<'a, Result<lmk_carrier::PullPage, lmk_carrier::CarrierError>> {
        self.inner.pull(tag, cursor, limit)
    }

    fn watch<'a>(
        &'a self,
        _tags: &'a [([u8; 32], lmk_carrier::Cursor)],
        timeout: Duration,
    ) -> lmk_carrier::BoxFuture<'a, Result<lmk_carrier::WatchResult, lmk_carrier::CarrierError>> {
        Box::pin(async move {
            tokio::time::sleep(timeout).await;
            Ok(lmk_carrier::WatchResult { ready: Vec::new(), store_epoch: None })
        })
    }
}

fn watch_muted_carriers(inner: lmk_node::CarrierFactory) -> lmk_node::CarrierFactory {
    Arc::new(move |url: &str| Ok(Arc::new(GatedWatchCarrier { inner: inner(url)? }) as Arc<dyn lmk_carrier::EnvelopeCarrier>))
}

#[test]
fn send_to_newly_joined_member_catches_up_before_resolving() {
    local(async {
        let world = world("send-to-catchup").await;
        let (alice, mut bob, g) = pair(&world).await;
        bob.stop().await;

        // Open Bob at epoch 1 with carrier watch muted so startup `/heads` finishes at epoch 1 and Carol's later
        // `EpochMoved` carrier hint cannot reach Bob before our `send --to` (while `put`/`pull` still work).
        let (mut session, events) = world
            .open_session_with_carriers(world.config("bob", "bob"), watch_muted_carriers(world.network.carriers.clone()))
            .await;

        // Carol joins while Bob's carrier watch is muted and `heads_safety_loop` is asleep.
        let inv = alice.cmd(&["invite", "--group", &g]).await.unwrap();
        let mut carol = world.start("carol").await;
        carol.cmd(&["join", inv["link"].as_str().unwrap()]).await.unwrap();

        // Prove Carol is deterministically absent from Bob's local member table.
        let (members_tx, members_rx) = oneshot::channel();
        session.handle(crate::session::Inbound::Request(Request::Members { group: Some(g.clone()), all: true }, members_tx));
        let before = members_rx.await.unwrap();
        assert!(
            !before["members"].as_array().unwrap().iter().any(|m| m["fp"] == carol.fp),
            "precondition: bob must not have seen carol's join yet: {before}"
        );

        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (send_tx, send_rx) = oneshot::channel();
        inbound_tx
            .send(crate::session::Inbound::Request(
                Request::Send {
                    group: Some(g.clone()),
                    to: vec![carol.fp.clone()],
                    only: false,
                    reply_to: None,
                    urgent: false,
                    attach: None,
                    attach_name: String::new(),
                    text: "welcome carol".into(),
                },
                send_tx,
            ))
            .unwrap();
        let (bad_tx, bad_rx) = oneshot::channel();
        inbound_tx
            .send(crate::session::Inbound::Request(
                Request::Send {
                    group: Some(g.clone()),
                    to: vec!["deadbeefdeadbeef".into()],
                    only: false,
                    reply_to: None,
                    urgent: false,
                    attach: None,
                    attach_name: String::new(),
                    text: "should fail".into(),
                },
                bad_tx,
            ))
            .unwrap();

        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let done = tokio::task::spawn_local(async move {
            crate::session::run(session, inbound_rx, events, |_| Ok(()), async move {
                let _ = stop_rx.await;
            })
            .await
            .unwrap();
        });

        let sent = tokio::time::timeout(WAIT, send_rx).await.unwrap().unwrap();
        assert!(sent.get("error").is_none(), "send --to newly joined member must catch up and succeed: {sent}");
        assert_eq!(sent["to"], json!([carol.fp]));

        let bad = tokio::time::timeout(WAIT, bad_rx).await.unwrap().unwrap();
        let bad_err = bad["error"].as_str().expect("unknown recipient must still fail");
        assert!(bad_err.contains("no member of") && bad_err.contains("deadbeefdeadbeef"), "unexpected error: {bad_err}");
        assert!(
            !bad_err.contains("could not read the group's log") && !bad_err.contains("timed out"),
            "authoritative miss after clean catch-up must not report a log-read error: {bad_err}"
        );

        let delivered = carol.told(&["message"]).await;
        assert_eq!(delivered["content"], "welcome carol");

        let _ = stop_tx.send(());
        done.await.unwrap();
    });
}

#[test]
fn send_to_missing_member_surfaces_catchup_error_when_log_unreachable() {
    local(async {
        let world = world("send-to-catchup-err").await;
        let (mut alice, mut bob, g) = pair(&world).await;
        alice.stop().await;
        bob.stop().await;

        let config = world.config("bob", "bob");
        // Stop only the backend while keeping the temp dir alive so Bob's session DB remains readable.
        let World { _backend, network, root: _root, domain: _, key } = world;
        drop(_backend);

        let db = crate::store::open(&config.dir.join("session.db")).unwrap();
        let provider = lmk_core::provider::SqliteProvider::open(&config.dir.join("session.db")).unwrap();
        let node_config = lmk_node::Config {
            home: config.membership.clone(),
            post: network.post.clone(),
            resolve: network.resolve.clone(),
            carriers: network.carriers.clone(),
            device: crate::device(&config.device).unwrap(),
        };
        let (node, events) = lmk_node::Node::start(provider, node_config).await.unwrap();
        let held = Arc::new(crate::lock::SessionLock::try_acquire(&config.dir).unwrap());
        let membership = lmk_proto::group::Service::Serve {
            key: lmk_proto::Bytes(hex::decode(&key).unwrap()),
            domain: config.membership.clone(),
            rest: Default::default(),
        };
        let session = crate::session::Session::open(config, db, node, held, membership).await.unwrap();

        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (bad_tx, bad_rx) = oneshot::channel();
        inbound_tx
            .send(crate::session::Inbound::Request(
                Request::Send {
                    group: Some(g),
                    to: vec!["deadbeefdeadbeef".into()],
                    only: false,
                    reply_to: None,
                    urgent: false,
                    attach: None,
                    attach_name: String::new(),
                    text: "offline send".into(),
                },
                bad_tx,
            ))
            .unwrap();

        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let done = tokio::task::spawn_local(async move {
            crate::session::run(session, inbound_rx, events, |_| Ok(()), async move {
                let _ = stop_rx.await;
            })
            .await
            .unwrap();
        });

        let res = tokio::time::timeout(WAIT, bad_rx).await.unwrap().unwrap();
        let err = res["error"].as_str().expect("missing recipient while offline must error");
        assert!(
            err.contains("no member of") && err.contains("deadbeefdeadbeef") && err.contains("could not read the group's log:"),
            "offline catch-up failure must be surfaced instead of looking authoritative: {err}"
        );

        let _ = stop_tx.send(());
        done.await.unwrap();
    });
}

#[test]
fn admins_add_and_invite_for_catch_up_on_newly_joined_member() {
    local(async {
        let world = world("sister-catchup").await;
        let (alice, mut bob, g) = pair(&world).await;
        alice.cmd(&["admins", "add", &bob.fp]).await.unwrap();
        bob.stop().await;

        // Open Bob with carrier watch muted so startup `/heads` finishes before Carol and Dave join and carrier
        // `EpochMoved` hints cannot reach Bob, while `pull` still drains EvictPull immediately without backoff.
        let (session, events) = world
            .open_session_with_carriers(world.config("bob", "bob"), watch_muted_carriers(world.network.carriers.clone()))
            .await;
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let done = tokio::task::spawn_local(async move {
            crate::session::run(session, inbound_rx, events, |_| Ok(()), async move {
                let _ = stop_rx.await;
            })
            .await
            .unwrap();
        });

        // 1. Carol joins while Bob's carrier watch is muted: `invite --for <carol>` catches up top-level groups.
        let inv = alice.cmd(&["invite", "--group", &g]).await.unwrap();
        let carol = world.start("carol").await;
        carol.cmd(&["join", inv["link"].as_str().unwrap()]).await.unwrap();

        let (m_tx, m_rx) = oneshot::channel();
        inbound_tx.send(crate::session::Inbound::Request(Request::Members { group: Some(g.clone()), all: true }, m_tx)).unwrap();
        let before = tokio::time::timeout(WAIT, m_rx).await.unwrap().unwrap();
        assert!(!before["members"].as_array().unwrap().iter().any(|m| m["fp"] == carol.fp));

        let (inv_tx, inv_rx) = oneshot::channel();
        inbound_tx
            .send(crate::session::Inbound::Request(
                Request::Invite { group: None, for_member: Some(carol.fp.clone()), carry: 7, valid: 60, carrier: None },
                inv_tx,
            ))
            .unwrap();
        let invited = tokio::time::timeout(WAIT, inv_rx).await.unwrap().unwrap();
        assert!(invited.get("error").is_none(), "invite --for newcomer must catch up and succeed: {invited}");
        assert_eq!(invited["for"], carol.fp);

        // 2. Dave joins while Bob's carrier watch is still muted: `admins add <dave>` catches up and promotes Dave.
        let inv2 = alice.cmd(&["invite", "--group", &g]).await.unwrap();
        let dave = world.start("dave").await;
        dave.cmd(&["join", inv2["link"].as_str().unwrap()]).await.unwrap();

        let (m_tx, m_rx) = oneshot::channel();
        inbound_tx.send(crate::session::Inbound::Request(Request::Members { group: Some(g.clone()), all: true }, m_tx)).unwrap();
        let before = tokio::time::timeout(WAIT, m_rx).await.unwrap().unwrap();
        assert!(!before["members"].as_array().unwrap().iter().any(|m| m["fp"] == dave.fp));

        let (adm_tx, adm_rx) = oneshot::channel();
        inbound_tx
            .send(crate::session::Inbound::Request(
                Request::Admins { group: Some(g.clone()), action: Some(crate::cli::Action::Add), keys: vec![dave.fp.clone()] },
                adm_tx,
            ))
            .unwrap();
        let admins = tokio::time::timeout(WAIT, adm_rx).await.unwrap().unwrap();
        assert!(admins.get("error").is_none(), "admins add newcomer must catch up and succeed: {admins}");
        assert!(
            admins["admins"].as_array().unwrap().iter().any(|a| a["fp"] == dave.fp),
            "dave must be in admins list: {admins}"
        );

        let _ = stop_tx.send(());
        done.await.unwrap();
    });
}

#[test]
fn letmeknow_carrier_inspects_and_switches_carrier() {
    local(async {
        let root = tempfile::Builder::new().prefix("lmk-session-carrier-").tempdir().unwrap();
        let backend1 = TestBackend::start().await;
        let backend2 = TestBackend::start().await;
        let domain = backend1.domain().to_owned();
        let key = hex::encode(backend1.directory().unwrap().key);
        let url1 = format!("https://{}", backend1.domain());
        let url2 = format!("https://{}", backend2.domain());
        let combined_ca = format!("{}\n{}", backend1.ca_pem(), backend2.ca_pem());
        let roots = root_store_from_pem(Some(combined_ca.as_bytes())).unwrap();
        let network = crate::Network::with_roots(root.path(), roots, EgressPolicy::AllowLoopback, None).unwrap();
        let world = World { _backend: backend1, network, root, domain, key };

        let (mut alice, mut bob, group) = pair(&world).await;

        // Inspect default directory carrier.
        assert_eq!(
            alice.cmd(&["carrier"]).await.unwrap(),
            json!({ "group": group, "carrier": url1, "mode": "directory" })
        );

        // Non-admin Bob is refused.
        let err = bob.cmd(&["carrier", &url2]).await.unwrap_err().to_string();
        assert!(err.contains("no admin"), "{err}");

        // Admin Alice fails over to backend2 via explicit mailbox URL.
        assert_eq!(
            alice.cmd(&["carrier", &url2]).await.unwrap(),
            json!({ "group": group, "carrier": url2, "mode": "mailbox" })
        );
        let bob_switched = until(
            || async { bob.cmd(&["carrier"]).await.unwrap() },
            |ans| ans["carrier"] == url2,
        )
        .await;
        assert_eq!(bob_switched, json!({ "group": group, "carrier": url2, "mode": "mailbox" }));

        // Messages flow over carrier 2.
        alice.cmd(&["send", "--to", &bob.fp, "over carrier 2"]).await.unwrap();
        assert_eq!(bob.expect("message").await["content"], "over carrier 2");
        bob.cmd(&["send", "--to", &alice.fp, "reply on carrier 2"]).await.unwrap();
        assert_eq!(alice.expect("message").await["content"], "reply on carrier 2");

        // Admin Alice switches back to `directory`.
        assert_eq!(
            alice.cmd(&["carrier", "directory"]).await.unwrap(),
            json!({ "group": group, "carrier": url1, "mode": "directory" })
        );
        let bob_back = until(
            || async { bob.cmd(&["carrier"]).await.unwrap() },
            |ans| ans["carrier"] == url1 && ans["mode"] == "directory",
        )
        .await;
        assert_eq!(bob_back, json!({ "group": group, "carrier": url1, "mode": "directory" }));

        alice.cmd(&["send", "--to", &bob.fp, "back on directory"]).await.unwrap();
        assert_eq!(bob.expect("message").await["content"], "back on directory");
        drop(backend2);
    });
}

#[test]
fn send_failed_event_wakes_and_survives_group_removal() {
    use std::sync::atomic::AtomicBool;

    struct RejectPutCarrier {
        inner: Arc<dyn lmk_carrier::EnvelopeCarrier>,
        reject_puts: Arc<AtomicBool>,
    }

    impl lmk_carrier::EnvelopeCarrier for RejectPutCarrier {
        fn put_signed<'a>(
            &'a self,
            tag: &'a [u8; 32],
            write_pk: &'a [u8; 32],
            sig: &'a [u8; 64],
            wire: Vec<u8>,
        ) -> lmk_carrier::BoxFuture<'a, Result<Option<String>, lmk_carrier::CarrierError>> {
            if self.reject_puts.load(Ordering::SeqCst) {
                return Box::pin(async {
                    Err(lmk_carrier::CarrierError::Rejected(400, "malformed envelope".into()))
                });
            }
            self.inner.put_signed(tag, write_pk, sig, wire)
        }

        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a lmk_carrier::Cursor,
            limit: usize,
        ) -> lmk_carrier::BoxFuture<'a, Result<lmk_carrier::PullPage, lmk_carrier::CarrierError>> {
            self.inner.pull(tag, cursor, limit)
        }

        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], lmk_carrier::Cursor)],
            timeout: Duration,
        ) -> lmk_carrier::BoxFuture<'a, Result<lmk_carrier::WatchResult, lmk_carrier::CarrierError>> {
            self.inner.watch(tags, timeout)
        }
    }

    local(async {
        let mut world = world("send-failed").await;
        let reject_puts = Arc::new(AtomicBool::new(false));
        let base_carriers = world.network.carriers.clone();
        let flag = Arc::clone(&reject_puts);
        world.network.carriers = Arc::new(move |url: &str| {
            Ok(Arc::new(RejectPutCarrier {
                inner: base_carriers(url)?,
                reject_puts: Arc::clone(&flag),
            }) as Arc<dyn lmk_carrier::EnvelopeCarrier>)
        });

        let (mut alice, _bob, group) = pair(&world).await;

        reject_puts.store(true, Ordering::SeqCst);
        let sent = alice.cmd(&["send", "doomed send"]).await.unwrap();
        let sent_id = sent["id"].as_str().unwrap().to_owned();
        assert_eq!(sent_id.len(), crate::short::ID);

        // `send_failed` wakes the listening agent and carries compact `id`, `group`, and `reason`.
        let failed = alice.expect("send_failed").await;
        assert_eq!(failed["group"], group);
        assert_eq!(failed["id"], sent_id);
        assert!(
            failed["reason"].as_str().is_some_and(|r| r.contains("400") || r.contains("malformed")),
            "{failed}"
        );

        // Outbox row is retired so `only_here` clears.
        let status = until(|| async { alice.cmd(&["groups"]).await.unwrap() }, |s| s["groups"][0]["only_here"].is_null()).await;
        assert!(status["groups"][0]["only_here"].is_null(), "{status}");

        // Leaving/forgetting the group preserves `send_failed` in `log.jsonl` alongside `removed`.
        reject_puts.store(false, Ordering::SeqCst);
        alice.cmd(&["leave", "--end"]).await.unwrap();
        let log = until(
            || async { json!(alice.log()) },
            |lines| lines.as_array().unwrap().iter().any(|l| l.as_str().unwrap().contains(r#""type":"send_failed""#)),
        )
        .await;
        assert!(
            log.as_array().unwrap().iter().any(|l| {
                let v: Value = serde_json::from_str(l.as_str().unwrap()).unwrap();
                v["type"] == "send_failed" && v["group"] == group && v["id"] == sent_id
            }),
            "send_failed must survive group removal/prune: {log}"
        );
    });
}

/// Round 2 Astra H10: Crash-window deduplication when `log.jsonl` already received a `removed` or `send_failed`
/// line with `"event_id": eid` BEFORE `acked_notify` / `node.ack_notification(eid)` ran: restarting the session
/// MUST NOT duplicate the line in `log.jsonl`, still ensures detached `held` receives it once, and ACKs the node!
#[test]
fn r2_astra_h10_durable_notify_dedup_across_crash_between_log_and_ack() {
    local(async {
        let world = world("notify-dedup").await;
        let (alice, mut bob, group) = pair(&world).await;
        bob.stop().await;

        // Remove Bob while Bob's session process is NOT running, driving Bob's raw `Node` so `Event::Removed { event_id }`
        // is persisted in `node/notify/<event_id>` WITHOUT calling `ack_notification`!
        let (session, mut events) = world.open_session(world.config("bob", "bob")).await;
        alice.cmd(&["remove", &bob.fp]).await.unwrap();
        let removed_eid = loop {
            if let lmk_node::Event::Removed { event_id, .. } = tokio::time::timeout(WAIT, events.recv()).await.unwrap().unwrap() {
                assert!(event_id >= 1);
                break event_id;
            }
        };
        session.shutdown().await;
        drop(session);

        // Simulate crash right AFTER `Session::emit` wrote `log.jsonl` (with `"event_id": removed_eid`) and BEFORE
        // `hand()` / `acked_notify` / `ack_notification(removed_eid)` ran!
        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let log_path = bob_dir.join("log.jsonl");
        let existing_line = json!({
            "type": "removed",
            "group": group,
            "by": alice.fp,
            "event_id": removed_eid,
            "at": crate::short::iso(lmk_proto::clock::now()),
        });
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&log_path).unwrap();
        std::io::Write::write_all(&mut f, format!("{}\n", crate::short::line(&existing_line)).as_bytes()).unwrap();
        drop(f);

        // Restart Bob DETACHED: node replays `Event::Removed { event_id: removed_eid }`, `Session::open` sees
        // `removed_eid` in `log.jsonl`, skips appending a duplicate line to `log.jsonl`, still holds it once in
        // `held` for the detached reader, inserts `acked_notify`, and ACKs `node/notify/<removed_eid>`!
        let detached_cfg = Config { detached: true, ..world.config("bob", "bob") };
        let bob2 = world.launch(detached_cfg, usize::MAX).await;
        let db_path = bob_dir.join("session.db");
        until(
            || async {
                let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                json!(prov.list_prefix(b"node/notify/").unwrap().is_empty())
            },
            |empty| empty.as_bool() == Some(true),
        )
        .await;

        let removed_lines: Vec<String> = bob2
            .log()
            .into_iter()
            .filter(|l| {
                serde_json::from_str::<Value>(l)
                    .ok()
                    .is_some_and(|v| v["type"] == "removed" && v["event_id"].as_u64() == Some(removed_eid))
            })
            .collect();
        assert_eq!(
            removed_lines.len(),
            1,
            "Astra H10: crash between log.jsonl append and ACK must NOT duplicate removed line: {removed_lines:?}"
        );
        let held_count: i64 = rusqlite::Connection::open(&db_path)
            .unwrap()
            .query_row("SELECT count(*) FROM held WHERE line LIKE '%\"removed\"%'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(held_count, 1, "Astra H10: detached reader must still receive the held removed line once");
    });
}

/// Round 2 Astra Low #2: Session JSONL rendering of a `10^9`-gap `Event::Lost` emits ONE compact interval
/// `[[2,999999999]]` (matching `Ranges` wire format without expanding individual sequence numbers).
#[test]
fn r2_astra_low2_session_renders_1e9_lost_as_single_compact_interval() {
    local(async {
        let world = world("lost-1e9").await;
        let (mut alice, _bob, group) = pair(&world).await;
        alice.stop().await;

        let (mut session, _events) = world.open_session(world.config("alice", "alice")).await;
        let real_gid = session.node_for_test().groups()[0].clone();
        let me = session.node_for_test().key();
        let peer_key = lmk_proto::Bytes(vec![0xEF; 32]);
        session.event(lmk_node::Event::Lost(lmk_node::Lost {
            group: real_gid,
            member: lmk_node::Member { key: me, device: None },
            messages: vec![lmk_node::LostOf {
                from: lmk_node::Member { key: peer_key, device: None },
                joined: 1,
                seqs: lmk_proto::ranges::Ranges::range(2, 999_999_999),
                ids: Vec::new(),
            }],
        }));
        let mut printed = Vec::new();
        session
            .emit(&mut |line| {
                printed.push(line);
                Ok(())
            })
            .unwrap();
        let log_path = session_dir(&alice.home, "alice").unwrap().join("log.jsonl");
        let log_text = std::fs::read_to_string(&log_path).unwrap();
        let lost_line = log_text
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|v| v["type"] == "lost" && v["group"] == group)
            .expect("lost line must be written to log.jsonl");
        assert_eq!(
            lost_line["messages"][0]["seqs"],
            json!([[2, 999_999_999]]),
            "Astra Low #2: session lost JSONL must render 10^9 gap as single compact interval: {lost_line}"
        );
        session.shutdown().await;
    });
}

/// Round 3 Neon H1 + Astra M3: Real `session::cached()` end-to-end regression verifying that neither
/// a `< FRESH` disk cache of `A` (multi-admin migration ping-pong after `A -> B`), a fetch-failure fallback to
/// `stored(&file)` of `A`, nor a fetch-failure fallback to `Directory::builtin()` (`https://relay.letmeknow.dev`)
/// can ever revert a migrated `Carrier::Directory` group `B -> A`, while a genuinely fresh live network fetch
/// (`live = true`) after the migration DOES permit an intentional operator rollback `B -> A`.
#[test]
fn r3_neon_h1_astra_m3_cached_disk_and_offline_fallbacks_never_revert_carrier() {
    local(async {
        let root = tempfile::Builder::new().prefix("lmk-r3-dir-").tempdir().unwrap();
        let backend_a = TestBackend::start().await;
        let backend_b = TestBackend::start().await;
        let domain = backend_a.domain().to_owned();
        let svc_key = backend_a.directory().unwrap().key;
        let url_a = format!("https://{}", backend_a.domain());
        let url_b = format!("https://{}", backend_b.domain());

        let combined_ca = format!("{}\n{}", backend_a.ca_pem(), backend_b.ca_pem());
        let roots = root_store_from_pem(Some(combined_ca.as_bytes())).unwrap();
        let base_net = crate::Network::with_roots(root.path(), roots, EgressPolicy::AllowLoopback, None).unwrap();

        let live_dir: Arc<std::sync::Mutex<Result<Directory, String>>> = Arc::new(std::sync::Mutex::new(Ok(
            Directory { key: svc_key, carriers: vec![url_a.clone()] },
        )));
        let make_cached_network = |cache_name: &str, live: Arc<std::sync::Mutex<Result<Directory, String>>>| {
            let cache_dir = root.path().join(cache_name);
            let fetch: lmk_membership::client::Resolve = Arc::new(move |_d: String| {
                let res = live.lock().unwrap().clone();
                Box::pin(async move {
                    res.map(ResolvedDirectory::live)
                        .map_err(|msg| anyhow::anyhow!("{msg}"))
                })
            });
            crate::Network {
                resolve: crate::cached(cache_dir, fetch),
                post: base_net.post.clone(),
                carriers: base_net.carriers.clone(),
            }
        };

        let mut world = World {
            _backend: backend_a,
            network: make_cached_network("alice-dirs", live_dir.clone()),
            root: tempfile::Builder::new().prefix("lmk-r3-alice-").tempdir().unwrap(),
            domain: domain.clone(),
            key: hex::encode(svc_key),
        };
        let mut alice = world.start("alice").await;

        let bob_cache_dir = root.path().join("bob-dirs");
        world.network = make_cached_network("bob-dirs", live_dir.clone());
        let mut bob = world.start("bob").await;

        // Create group on `url_a`, admit Bob, promote Bob to admin so Bob would auto-adopt if vulnerable.
        let invite = alice.cmd(&["invite"]).await.unwrap();
        bob.cmd(&["join", invite["link"].as_str().unwrap()]).await.unwrap();
        alice.told(&["joined"]).await;
        alice.cmd(&["admins", "add", &bob.fp]).await.unwrap();
        let _ = until(
            || async { bob.cmd(&["admins"]).await.unwrap() },
            |v| v["admins"].as_array().is_some_and(|a| a.contains(&json!({ "fp": bob.fp, "you": true }))),
        )
        .await;

        assert_eq!(alice.cmd(&["carrier"]).await.unwrap()["carrier"], url_a);
        assert_eq!(bob.cmd(&["carrier"]).await.unwrap()["carrier"], url_a);

        // Verify Bob's disk cache file now contains `url_a` and is `< FRESH`.
        let bob_cache_file = bob_cache_dir.join(format!("{}.json", domain.replace(':', "_")));
        assert!(bob_cache_file.exists(), "Bob's startup own_directory must populate disk cache");
        let cached_bob = (world.network.resolve)(domain.clone()).await.unwrap();
        assert_eq!(cached_bob.dir.carriers, vec![url_a.clone()]);
        assert_eq!(cached_bob.source, DirectorySource::FreshCache, "< FRESH disk cache hit must report FreshCache");

        // 1. Operator switches live directory `A -> B`. Expire Alice's disk cache so Alice fetches live `B`
        //    and migrates the group `A -> B` (`retired_carriers["A"] = t1`).
        *live_dir.lock().unwrap() = Ok(Directory { key: svc_key, carriers: vec![url_b.clone()] });
        let alice_cache_file = root.path().join("alice-dirs").join(format!("{}.json", domain.replace(':', "_")));
        std::fs::File::options()
            .write(true)
            .open(&alice_cache_file)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        assert_eq!(
            alice.cmd(&["carrier", "directory"]).await.unwrap()["carrier"],
            url_b,
            "Alice must migrate A -> B from live directory"
        );
        let _ = until(|| async { bob.cmd(&["carrier"]).await.unwrap() }, |v| v["carrier"] == url_b).await;

        // 2. Scenario A (Neon H1): Restart Bob while Bob's disk cache STILL has `< FRESH` `url_a`!
        bob.stop().await;
        world.network = make_cached_network("bob-dirs", live_dir.clone());
        let mut bob = world.start("bob").await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            bob.cmd(&["carrier"]).await.unwrap()["carrier"],
            url_b,
            "Neon H1 Scenario A: < FRESH disk cache of A must NEVER revert migrated group B -> A on restart"
        );
        assert_eq!(alice.cmd(&["carrier"]).await.unwrap()["carrier"], url_b);

        // 3. Scenario B (Neon H1): Expire Bob's disk cache (still holding `url_a`) AND fail the live fetch so
        //    `session::cached()` falls back to `stored(&file)` (`live = false`). Restart Bob -> MUST stay on `B`!
        bob.stop().await;
        *live_dir.lock().unwrap() = Err("simulated .well-known outage".into());
        std::fs::File::options()
            .write(true)
            .open(&bob_cache_file)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        let fallback_net = make_cached_network("bob-dirs", live_dir.clone());
        let fallback_check = (fallback_net.resolve)(domain.clone()).await.unwrap();
        assert_eq!(fallback_check.dir.carriers, vec![url_a.clone()]);
        assert_eq!(
            fallback_check.source,
            DirectorySource::OfflineFallback,
            "stored(&file) offline fallback must report OfflineFallback"
        );
        assert_eq!(fallback_check.verified_at, 0);
        world.network = make_cached_network("bob-dirs", live_dir.clone());
        let mut bob = world.start("bob").await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            bob.cmd(&["carrier"]).await.unwrap()["carrier"],
            url_b,
            "Neon H1 Scenario B: fetch-failure fallback to stored(&file) must NEVER revert migrated group B -> A"
        );
        assert_eq!(alice.cmd(&["carrier"]).await.unwrap()["carrier"], url_b);

        // 4. Scenario C (Neon H1): Fetch-failure fallback to `Directory::builtin()` for `relay.letmeknow.dev`!
        let empty_cache = root.path().join("builtin-empty-cache");
        let failing_fetch: lmk_membership::client::Resolve = Arc::new(|d: String| {
            Box::pin(async move { anyhow::bail!("{d} unreachable") })
        });
        let builtin_resolve = crate::cached(empty_cache, failing_fetch);
        let builtin_res = builtin_resolve(lmk_proto::links::DOMAIN.into()).await.unwrap();
        assert_eq!(builtin_res.dir, Directory::builtin());
        assert_eq!(
            builtin_res.source,
            DirectorySource::OfflineFallback,
            "Directory::builtin() fallback must report OfflineFallback"
        );
        assert_eq!(builtin_res.verified_at, 0);

        // Drive an actual `lmk_node::Node` with `builtin_resolve` (`session::cached()` falling back to
        // `Directory::builtin()`) on a `Carrier::Directory` group whose active carrier is `url_b`:
        // neither startup refresh nor `note_directory` may revert `url_b -> https://relay.letmeknow.dev`.
        {
            let prov = lmk_core::provider::SqliteProvider::open(":memory:".as_ref()).unwrap();
            let builtin_node_cfg = lmk_node::Config {
                home: lmk_proto::links::DOMAIN.to_owned(),
                post: base_net.post.clone(),
                resolve: builtin_resolve.clone(),
                carriers: base_net.carriers.clone(),
                device: ed25519_dalek::SigningKey::from_bytes(&[77; 32]),
            };
            let (node, _ev) = lmk_node::Node::start(prov, builtin_node_cfg).await.unwrap();
            // Seed a live directory for `relay.letmeknow.dev` pointing to `url_b` so `create()` starts on `url_b`.
            let seeded = ResolvedDirectory::live(Directory {
                key: Directory::builtin().key,
                carriers: vec![url_b.clone()],
            });
            node.note_directory(lmk_proto::links::DOMAIN, &seeded);
            let gid_b = node
                .create(lmk_proto::group::Settings {
                    protocol: lmk_proto::group::PROTOCOL,
                    carry: 7,
                    update: lmk_proto::group::UPDATE,
                    membership: crate::letmeknow_dev(),
                    carrier: Some(lmk_proto::group::Carrier::Directory),
                    admins: vec![],
                    admitted: vec![],
                    subgroup: None,
                })
                .unwrap();
            assert_eq!(node.carrier(&gid_b.0).unwrap(), url_b);
            // `create()` spawns `refresh_directories()` which hits `builtin_resolve` -> `Directory::builtin()`
            // (`OfflineFallback`), AND calling `note_directory` with it must be a strict no-op!
            node.note_directory(lmk_proto::links::DOMAIN, &builtin_res);
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(
                node.carrier(&gid_b.0).unwrap(),
                url_b,
                "Neon H1 Scenario C: Directory::builtin() offline fallback must NEVER revert migrated group"
            );
            node.shutdown().await.unwrap();
        }

        // 5. Sanity control: Genuine live fetch of `A` AFTER migration (`live = true`, expired cache) DOES allow
        //    intentional operator rollback `B -> A`!
        bob.stop().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        *live_dir.lock().unwrap() = Ok(Directory { key: svc_key, carriers: vec![url_a.clone()] });
        std::fs::File::options()
            .write(true)
            .open(&bob_cache_file)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        world.network = make_cached_network("bob-dirs", live_dir.clone());
        let mut bob = world.start("bob").await;
        let rolled_back = until(
            || async { bob.cmd(&["carrier"]).await.unwrap() },
            |v| v["carrier"] == url_a,
        )
        .await;
        assert_eq!(rolled_back["carrier"], url_a, "genuine live fetch of A after migration must allow rollback B -> A");
        let _ = until(|| async { alice.cmd(&["carrier"]).await.unwrap() }, |v| v["carrier"] == url_a).await;

        alice.stop().await;
        bob.stop().await;
        drop(backend_b);
    });
}

/// Round 4 (Opus N1 + Neon M1 + Astra R4-6):
/// Two sessions sharing ONE `<home>/directories` cache against a split-host deployment (`start_membership_only`
/// returning 404 on `/sf/1/*` + external carriers `carrier_a` / `carrier_b`):
/// 1. S1 fetches `carrier_a` live and writes the shared cache file.
/// 2. Brand-new S2 starts within `< FRESH`, hits `FreshCache` with zero network fetch, and runs `lmk invite`
///    (fresh `create()` + `invite()`): S2 starts on `carrier_a` (not dead membership host) and admits a joiner.
/// 3. S1 fetches `carrier_b` live into the SAME shared cache. S2 hits `FreshCache(carrier_b)` with zero live
///    fetch -> S2 automatically adopts `carrier_b` on its existing admin group AND creates new groups on `carrier_b`.
#[test]
fn r4_shared_cache_sibling_adoption_and_split_host_bootstrap() {
    local(async {
        let root = tempfile::Builder::new().prefix("lmk-r4-shared-dir-").tempdir().unwrap();
        let carrier_a = TestBackend::start_carrier_only().await;
        let carrier_b = TestBackend::start_carrier_only().await;
        let url_a = carrier_a.carrier_url().to_owned();
        let url_b = carrier_b.carrier_url().to_owned();
        let hub = TestBackend::start_membership_only(Some(url_a.clone())).await;
        let domain = hub.domain().to_owned();
        let svc_key = hub.directory().unwrap().key;

        let combined_ca = format!("{}\n{}\n{}", hub.ca_pem(), carrier_a.ca_pem(), carrier_b.ca_pem());
        let roots = root_store_from_pem(Some(combined_ca.as_bytes())).unwrap();
        let base_net = crate::Network::with_roots(root.path(), roots, EgressPolicy::AllowLoopback, None).unwrap();

        let shared_cache = root.path().join("shared-directories");
        let live_dir: Arc<std::sync::Mutex<Result<Directory, String>>> = Arc::new(std::sync::Mutex::new(Ok(
            Directory { key: svc_key, carriers: vec![url_a.clone()] },
        )));
        let live_fetches = Arc::new(AtomicU32::new(0));
        let make_shared_net = || {
            let live = live_dir.clone();
            let fetches = live_fetches.clone();
            let fetch: lmk_membership::client::Resolve = Arc::new(move |_d: String| {
                let res = live.lock().unwrap().clone();
                fetches.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    res.map(ResolvedDirectory::live)
                        .map_err(|msg| anyhow::anyhow!("{msg}"))
                })
            });
            crate::Network {
                resolve: crate::cached(shared_cache.clone(), fetch),
                post: base_net.post.clone(),
                carriers: base_net.carriers.clone(),
            }
        };

        let mut world = World {
            _backend: hub,
            network: make_shared_net(),
            root: tempfile::Builder::new().prefix("lmk-r4-world-").tempdir().unwrap(),
            domain: domain.clone(),
            key: hex::encode(svc_key),
        };

        // 1. S1 starts and fetches `carrier_a` live, writing `<shared_cache>/<domain>.json`.
        let mut s1 = world.start("s1").await;
        assert_eq!(live_fetches.load(Ordering::SeqCst), 1);

        // 2. S2 starts sharing the exact same `<home>/directories` cache within `< FRESH` -> ZERO live fetch!
        world.network = make_shared_net();
        let mut s2 = world.start("s2").await;
        assert_eq!(
            live_fetches.load(Ordering::SeqCst),
            1,
            "S2 must serve from sibling < FRESH disk cache without a network fetch"
        );

        // Neon M1 + Astra R4-6: S2 creates a brand-new group and mints `#17.` invite via `lmk invite`.
        // Must bind to external `carrier_a` (NOT dead membership host) and admit `joiner` cleanly!
        let invite = s2.cmd(&["invite"]).await.unwrap();
        let gid = invite["group"].as_str().unwrap().to_owned();
        assert_eq!(
            s2.cmd(&["carrier", "--group", &gid]).await.unwrap()["carrier"],
            url_a,
            "Neon M1 / Astra R4-6: fresh session reading sibling FreshCache must create() & invite() on external carrier_a"
        );
        let link = invite["link"].as_str().unwrap();
        let parsed = lmk_proto::links::Invite::parse(link).unwrap();
        assert_eq!(
            parsed.carrier.as_deref(),
            Some(url_a.as_str()),
            "minted #17. invite link must advertise external carrier_a"
        );

        world.network = make_shared_net();
        let mut joiner = world.start("joiner").await;
        joiner.cmd(&["join", link]).await.unwrap();
        s2.told(&["joined"]).await;
        joiner.cmd(&["send", "--group", &gid, "hello over carrier_a"]).await.unwrap();
        let msg = s2.told(&["message"]).await;
        assert_eq!(msg["content"], "hello over carrier_a");

        // 3. Opus N1: Operator switches directory `carrier_a -> carrier_b`.
        //    Wait briefly so `carrier_b` file mtime is strictly after `gid`'s join commit (`prev_epoch_ended_at`),
        //    then expire the shared cache file so S1 fetches `carrier_b` live and rewrites the shared cache.
        tokio::time::sleep(Duration::from_millis(25)).await;
        *live_dir.lock().unwrap() = Ok(Directory { key: svc_key, carriers: vec![url_b.clone()] });
        let cache_file = shared_cache.join(format!("{}.json", domain.replace(':', "_")));
        std::fs::File::options()
            .write(true)
            .open(&cache_file)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        let live_b = (make_shared_net().resolve)(domain.clone()).await.unwrap();
        assert_eq!(live_b.source, DirectorySource::Live);
        assert_eq!(live_b.dir.carriers, vec![url_b.clone()]);
        let fetches_after_s1 = live_fetches.load(Ordering::SeqCst);

        // Now S2 restarts (or ticks refresh) reading the `< FRESH` sibling cache of `carrier_b` with ZERO live fetch!
        // S2 MUST automatically adopt `carrier_b` on its existing admin group `gid` AND create new groups on `carrier_b`!
        s2.stop().await;
        world.network = make_shared_net();
        let mut s2 = world.start("s2").await;
        let adopted = until(
            || async { s2.cmd(&["carrier", "--group", &gid]).await.unwrap() },
            |v| v["carrier"] == url_b,
        )
        .await;
        assert_eq!(
            adopted["carrier"],
            url_b,
            "Opus N1: sibling session reading < FRESH FreshCache(carrier_b) must adopt carrier_b on existing admin group"
        );
        assert_eq!(
            live_fetches.load(Ordering::SeqCst),
            fetches_after_s1,
            "S2 adoption must come from sibling FreshCache with zero extra network fetches"
        );

        let inv2 = s2.cmd(&["invite"]).await.unwrap();
        let gid2 = inv2["group"].as_str().unwrap();
        assert_eq!(
            s2.cmd(&["carrier", "--group", gid2]).await.unwrap()["carrier"],
            url_b,
            "new group created by S2 after sibling FreshCache(carrier_b) must start on carrier_b"
        );

        s1.stop().await;
        s2.stop().await;
        joiner.stop().await;
        drop(carrier_a);
        drop(carrier_b);
    });
}

/// Round 4 Astra R4-7: When `<home>/leaves` is unwritable (here blocked by a regular file), `Session::on` +
/// `Session::emit` MUST NOT ACK `node/notify/*` for `Event::Removed { leave: Some(_), .. }`, preserving the
/// durable signature in `session.db` for replay / `finish_aside`. Once `<home>/leaves` becomes writable again,
/// replaying the `Removed` event persists the signed Leave, ACKs `node/notify/*`, and does NOT duplicate the
/// `removed` entry in `log.jsonl`.
#[test]
fn r4_astra_r4_7_failed_keep_leave_skips_ack_and_preserves_notify() {
    local(async {
        use lmk_core::provider::SqliteProvider;
        use lmk_proto::Bytes;

        let home = tempfile::tempdir().unwrap();
        let session_dir = home.path().join("sessions").join("s1");
        std::fs::create_dir_all(&session_dir).unwrap();
        let device_dir = home.path().join("device");
        let leaves_path = home.path().join("leaves");
        // Block `<home>/leaves` with a regular file so `keep_leave()` fails deterministically (even under root).
        std::fs::write(&leaves_path, b"not-a-directory").unwrap();

        let db_path = session_dir.join("session.db");
        let leave = lmk_node::Leave {
            group: Bytes(vec![0x77; 16]),
            key: Bytes(vec![0x88; 32]),
            joined: 2,
            sig: Bytes(vec![0x99; 64]),
        };
        let event_id = 42u64;
        let removed_notify = serde_json::json!({
            "kind": "removed",
            "event_id": event_id,
            "group": Bytes(vec![0x77; 16]),
            "by": Value::Null,
            "not_kept": [],
            "leave": leave,
            "parent": Value::Null,
        });
        {
            let provider = SqliteProvider::open(&db_path).unwrap();
            lmk_node::create(&provider).unwrap();
            let mut k = b"node/notify/".to_vec();
            k.extend_from_slice(&event_id.to_be_bytes());
            provider.put(&k, &serde_json::to_vec(&removed_notify).unwrap()).unwrap();
            assert!(lmk_node::has_pending_notifications(&provider).unwrap());
        }

        let net = crate::Network {
            resolve: Arc::new(|_| Box::pin(async { Ok(ResolvedDirectory::live(Directory { key: [1; 32], carriers: vec![] })) })),
            post: Arc::new(|_, _, _| Box::pin(async { anyhow::bail!("offline") })),
            carriers: Arc::new(|_| anyhow::bail!("offline")),
        };
        let db = crate::store::open(&db_path).unwrap();
        let provider = SqliteProvider::open(&db_path).unwrap();
        let device = crate::device(&device_dir).unwrap();
        let (node, _ev) = lmk_node::Node::start(
            provider,
            lmk_node::Config {
                home: "relay.example.com".into(),
                post: net.post,
                resolve: net.resolve,
                carriers: net.carriers,
                device,
            },
        )
        .await
        .unwrap();
        let held = Arc::new(crate::lock::SessionLock::try_acquire(&session_dir).unwrap());
        let config = crate::session::Config {
            dir: session_dir.clone(),
            device: device_dir,
            membership: "relay.example.com".into(),
            detached: false,
        };
        let membership = lmk_proto::group::Service::Serve {
            key: Bytes(vec![1; 32]),
            domain: "relay.example.com".into(),
            rest: Default::default(),
        };
        let mut session = crate::session::Session::open(config, db, node, held, membership).await.unwrap();

        let make_removed_event = || lmk_node::Event::Removed {
            event_id,
            group: Bytes(vec![0x77; 16]),
            by: None,
            not_kept: vec![],
            leave: Some(leave.clone()),
            parent: None,
            final_messages: vec![],
            final_reply_to_me: vec![],
        };

        // 1. First delivery while `<home>/leaves` fails: `removed` logs, warning prints, `node/notify/*` MUST STAY!
        session.event(make_removed_event());
        let mut printed = Vec::new();
        assert!(session.emit(&mut |line| { printed.push(line); Ok(()) }).unwrap());
        assert!(
            printed.iter().any(|l| l.contains("keeping this session's leave")),
            "failed keep_leave must warn"
        );
        {
            let check_prov = SqliteProvider::open(&db_path).unwrap();
            assert!(
                lmk_node::has_pending_notifications(&check_prov).unwrap(),
                "Astra R4-7: failed keep_leave MUST NOT ACK/delete node/notify/*"
            );
            assert_eq!(lmk_node::pending_notify_leaves(&check_prov).unwrap(), vec![leave.clone()]);
        }

        // 2. Fix `<home>/leaves` and replay `Event::Removed`: signed Leave is written, `node/notify/*` IS ACKed,
        //    and `log.jsonl` does NOT duplicate the `removed` line!
        std::fs::remove_file(&leaves_path).unwrap();
        session.event(make_removed_event());
        assert!(session.emit(&mut |_| Ok(())).unwrap());

        let saved_leave = leaves_path.join(lmk_node::fp(&leave.sig.0));
        assert!(saved_leave.exists(), "Astra R4-7: replay after leaves dir recovers must persist signed Leave");
        let parsed_leave: lmk_node::Leave =
            serde_json::from_slice(&std::fs::read(&saved_leave).unwrap()).unwrap();
        assert_eq!(parsed_leave, leave);
        {
            let check_prov = SqliteProvider::open(&db_path).unwrap();
            assert!(
                !lmk_node::has_pending_notifications(&check_prov).unwrap(),
                "Astra R4-7: successful keep_leave on replay must ACK and delete node/notify/*"
            );
        }
        let log_lines: Vec<Value> = std::fs::read_to_string(session_dir.join("log.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let removed_count = log_lines.iter().filter(|v| v["type"] == "removed").count();
        assert_eq!(removed_count, 1, "replay after successful keep_leave must NOT duplicate removed line in log.jsonl");

        session.shutdown().await;
    });
}

/// Round 6 Astra M5: `stored_with_modified` reads both the cached directory JSON and its `mtime` from the same open
/// `File` handle, binding the timestamp to the exact inode whose contents were parsed (never mixing old `A` content
/// with a concurrently renamed `B`'s newer mtime).
#[test]
fn r6_astra_m5_stored_with_modified_single_fd_consistency() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("example.json");
    let dir_a = Directory { key: [0x11; 32], carriers: vec!["https://a.example".into()] };
    let dir_b = Directory { key: [0x11; 32], carriers: vec!["https://b.example".into()] };
    let future_ms = lmk_proto::clock::now() + 3_600_000;
    let cached_bytes = |d: &Directory| {
        serde_json::to_vec(&json!({
            "key": hex::encode(d.key),
            "carriers": d.carriers,
            "fetched_at_ms": future_ms,
        }))
        .unwrap()
    };
    let bytes_a = cached_bytes(&dir_a);
    let bytes_b = cached_bytes(&dir_b);
    crate::cli::private_file(&path, &bytes_a).unwrap();

    let (parsed_a, mtime_a) = crate::stored_with_modified(&path).expect("must read cached dir A");
    assert_eq!(parsed_a, dir_a);
    let mtime_a = mtime_a.expect("mtime must be present");

    // Atomic replacement via `private_file` creates a new inode with content B and a newer mtime.
    std::thread::sleep(Duration::from_millis(20));
    crate::cli::private_file(&path, &bytes_b).unwrap();
    let (parsed_b, mtime_b) = crate::stored_with_modified(&path).expect("must read cached dir B");
    assert_eq!(parsed_b, dir_b);
    let mtime_b = mtime_b.expect("mtime must be present");
    assert!(mtime_b >= mtime_a);

    // Concurrently replacing `path` with `A` (backdated) / `B` (current) across reader threads must ALWAYS return
    // consistent `(content, mtime)` pairs from one open FD!
    let t_old = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let old_file = dir.path().join("old-a.json");
    std::fs::write(&old_file, &bytes_a).unwrap();
    std::fs::File::options().write(true).open(&old_file).unwrap().set_modified(t_old).unwrap();

    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_w = done.clone();
    let path_w = path.clone();
    let dir_w = dir.path().to_path_buf();
    let writer = std::thread::spawn(move || {
        for i in 0..200u32 {
            let tmp = dir_w.join(format!(".swap-{i}"));
            if i % 2 == 0 {
                std::fs::write(&tmp, &bytes_a).unwrap();
                std::fs::File::options().write(true).open(&tmp).unwrap().set_modified(t_old).unwrap();
            } else {
                std::fs::write(&tmp, &bytes_b).unwrap();
            }
            let _ = std::fs::rename(&tmp, &path_w);
        }
        done_w.store(true, std::sync::atomic::Ordering::Release);
    });
    while !done.load(std::sync::atomic::Ordering::Acquire) {
        if let Some((parsed, Some(mtime))) = crate::stored_with_modified(&path) {
            if parsed == dir_a {
                assert_eq!(
                    mtime, t_old,
                    "Astra R6 M5: cached dir A MUST NEVER be paired with dir B's newer mtime!"
                );
            } else {
                assert_eq!(parsed, dir_b);
                assert!(
                    mtime > t_old,
                    "Astra R6 M5: cached dir B MUST NEVER be paired with dir A's old mtime!"
                );
            }
        }
    }
    writer.join().unwrap();
}

/// Round 7 Astra H3: When a member recovers a final allowed message during self-removal and the process crashes
/// AFTER `apply()` + `forget_db_in()` commit and BEFORE `Session` consumes `events_rx` / logs `Event::Message`,
/// reopening `Session` replays `PersistedNotification::Removed { final_messages }` and delivers + logs the final
/// message in order BEFORE `"removed"`, with zero loss and zero duplication across subsequent restarts!
#[test]
fn r7_astra_h3_crash_after_forget_preserves_final_message_delivery() {
    local(async {
        let world = world("astra-h3-final").await;
        let (alice, mut bob, _group) = pair(&world).await;
        // Keep Bob in a second group so `remove_empty_session` does not wipe Bob's directory on clean stop
        // after `Event::Removed` is ACKed, letting us verify a subsequent restart produces zero duplicates.
        bob.cmd(&["invite"]).await.unwrap();
        bob.stop().await;

        // While Bob is stopped, Alice sends a final allowed message and removes Bob.
        let secret_text = "final-allowed-message-before-self-removal-r7-h3";
        alice.cmd(&["send", secret_text]).await.unwrap();
        alice.cmd(&["remove", &bob.fp]).await.unwrap();

        // Drive Bob's raw `Node` (without feeding events into `Session::event` or `Session::emit`) until
        // `apply()` + `deliver_ready_unconditional()` + `forget()` commit and emit `Event::Removed`, then stop
        // immediately BEFORE the consumer logs `Event::Message` or ACKs `Event::Removed`!
        let (raw_session, mut raw_events) = world.open_session(world.config("bob", "bob")).await;
        let removed_eid = loop {
            if let lmk_node::Event::Removed { event_id, final_messages, .. } =
                tokio::time::timeout(WAIT, raw_events.recv()).await.unwrap().unwrap()
            {
                assert!(event_id >= 1, "Event::Removed must persist a durable event_id");
                assert!(
                    final_messages
                        .iter()
                        .any(|m| m.payload["content"].as_str() == Some(secret_text)),
                    "Astra R7 H3: PersistedNotification::Removed must atomically capture unshown final_messages: {final_messages:?}"
                );
                break event_id;
            }
        };
        drop(raw_events);
        raw_session.shutdown().await;
        drop(raw_session);

        // Confirm the removed group is already forgotten in SQLite (only Bob's second group remains, so
        // surviving-group recovery in `Session::open` cannot recover the removed group's final message).
        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        {
            let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
            assert_eq!(
                lmk_node::groups(&prov).unwrap().len(),
                1,
                "removed group must already be purged by forget_db_in before restart"
            );
            assert!(
                lmk_node::has_pending_notifications(&prov).unwrap(),
                "durable Event::Removed must still be pending in node/notify/*"
            );
        }

        // Reopen Bob's full `Session`: MUST replay `Event::Removed { final_messages }`, deliver & log the final
        // message BEFORE `"removed"`, and ACK `removed_eid` cleanly!
        let mut bob2 = world.launch(world.config("bob", "bob"), usize::MAX).await;
        until(
            || async {
                let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                json!(prov.list_prefix(b"node/notify/").unwrap().is_empty())
            },
            |empty| empty.as_bool() == Some(true),
        )
        .await;

        let log_entries: Vec<Value> = bob2
            .log()
            .into_iter()
            .filter_map(|l| serde_json::from_str(&l).ok())
            .collect();
        let msg_positions: Vec<usize> = log_entries
            .iter()
            .enumerate()
            .filter_map(|(i, v)| {
                (v["type"] == "message" && v["content"].as_str() == Some(secret_text)).then_some(i)
            })
            .collect();
        let rem_positions: Vec<usize> = log_entries
            .iter()
            .enumerate()
            .filter_map(|(i, v)| {
                (v["type"] == "removed" && v["event_id"].as_u64() == Some(removed_eid)).then_some(i)
            })
            .collect();
        assert_eq!(
            msg_positions.len(),
            1,
            "Astra R7 H3: final message MUST be logged to log.jsonl exactly once after crash: {log_entries:?}"
        );
        assert_eq!(
            rem_positions.len(),
            1,
            "Astra R7 H3: removed notification MUST be logged once: {log_entries:?}"
        );
        assert!(
            msg_positions[0] < rem_positions[0],
            "Astra R7 H3: final message must be logged BEFORE removed notification: {log_entries:?}"
        );

        // Restart once more: verify ZERO duplicate final messages or removed lines!
        bob2.stop().await;
        let bob3 = world.launch(world.config("bob", "bob"), usize::MAX).await;
        let msg_count_after: usize = bob3
            .log()
            .into_iter()
            .filter(|l| {
                serde_json::from_str::<Value>(l)
                    .ok()
                    .is_some_and(|v| v["type"] == "message" && v["content"].as_str() == Some(secret_text))
            })
            .count();
        assert_eq!(msg_count_after, 1, "restarting after ACK must not duplicate the final message");
    });
}

/// Round 7 Astra M4: A sibling that fetched directory `A` live at `t_fetch` and paused BEFORE writing `<domain>.json`
/// MUST persist its original `fetched_at_ms = t_fetch` inside the cache JSON so a later reader observes
/// `verified_at == t_fetch` (NOT the later filesystem write `mtime`), preventing a post-retirement `B -> A` rollback!
#[test]
fn r7_astra_m4_delayed_directory_cache_write_preserves_original_fetched_at() {
    local(async {
        let dir = tempfile::tempdir().unwrap();
        let domain = "delayed-cache.example".to_owned();
        let dir_a = Directory { key: [0x22; 32], carriers: vec!["https://a.example".into()] };
        let t_now = lmk_proto::clock::now();
        // Sibling fetched directory A live 25 s ago, paused while group migrated A -> B and retired A 15 s ago,
        // and only writes the cache file NOW (so filesystem `mtime` is `t_now`, > 10 s after retirement!).
        let t_fetch = t_now - 25_000;
        let t_retired = t_now - 15_000;

        let dir_a_cl = dir_a.clone();
        let delayed_writer = crate::cached(
            dir.path().to_path_buf(),
            Arc::new(move |_| {
                let d = dir_a_cl.clone();
                Box::pin(async move {
                    Ok(lmk_membership::client::ResolvedDirectory {
                        dir: d,
                        verified_at: t_fetch,
                        source: lmk_membership::client::DirectorySource::Live,
                    })
                })
            }),
        );
        let written = delayed_writer(domain.clone()).await.unwrap();
        assert_eq!(written.verified_at, t_fetch);

        // Verify the cache file's filesystem `mtime` is recent (`> t_retired + 10_000`), simulating the delayed write.
        let cache_file = dir.path().join(format!("{domain}.json"));
        let raw_mtime = std::fs::metadata(&cache_file)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        assert!(
            raw_mtime > t_retired + 10_000,
            "test setup: raw file mtime ({raw_mtime}) must postdate retirement ({t_retired}) by > 10 s"
        );

        // Another sibling/admin reads the newly written cache: MUST receive `FreshCache` with the original
        // pre-retirement `verified_at == t_fetch` (strictly `<= t_retired`), NEVER the newer write-time `raw_mtime`!
        let reader = crate::cached(
            dir.path().to_path_buf(),
            Arc::new(|_| Box::pin(async { anyhow::bail!("should serve FreshCache without live fetch") })),
        );
        let read_back = reader(domain.clone()).await.unwrap();
        assert_eq!(read_back.source, lmk_membership::client::DirectorySource::FreshCache);
        assert_eq!(read_back.dir, dir_a);
        assert_eq!(
            read_back.verified_at, t_fetch,
            "Astra R7 M4: cached directory must preserve original pre-pause fetched_at_ms instead of write-time mtime"
        );
        assert!(
            read_back.verified_at <= t_retired,
            "Astra R7 M4: pre-retirement fetched_at_ms ({}) must NOT postdate retirement ({t_retired})",
            read_back.verified_at
        );

        // Astra R8 M6: A legacy plain `Directory` JSON (no `fetched_at_ms`) still parses for seed-only offline
        // fallback, returns `None` observation time, and is NEVER granted `FreshCache` adoption authority!
        let legacy_file = dir.path().join("legacy.example.json");
        crate::cli::private_file(&legacy_file, &serde_json::to_vec(&dir_a).unwrap()).unwrap();
        let (legacy_dir, legacy_obs) = crate::stored_with_modified(&legacy_file).expect("legacy cache must still parse");
        assert_eq!(legacy_dir, dir_a);
        assert!(legacy_obs.is_none(), "Astra R8 M6: legacy cache without fetched_at_ms must NOT yield FreshCache mtime");
        let legacy_reader = crate::cached(
            dir.path().to_path_buf(),
            Arc::new(|_| Box::pin(async { anyhow::bail!("offline during legacy read") })),
        );
        let fallback = legacy_reader("legacy.example".into()).await.unwrap();
        assert_eq!(fallback.dir, dir_a);
        assert_eq!(
            fallback.source,
            lmk_membership::client::DirectorySource::OfflineFallback,
            "Astra R8 M6: legacy cache file must degrade to OfflineFallback (never FreshCache rollback authority)"
        );
        assert_eq!(fallback.verified_at, 0);
    });
}

/// Round 8 Astra M6: `fetch()` MUST capture `started_at` BEFORE sending the live HTTPS GET so a delayed HTTP
/// response generated while carrier `A` was current and received AFTER `A -> B` carries its pre-GET timestamp
/// (`verified_at <= t_retired`) and can NEVER postdate `A`'s retirement!
#[tokio::test(flavor = "multi_thread")]
async fn r8_astra_m6_fetch_stamps_started_at_before_delayed_http_response() {
    use std::io::{Read, Write};
    use std::sync::mpsc;

    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
    );

    let dir_a = Directory { key: [0x44; 32], carriers: vec!["https://a.example".into()] };
    let body = serde_json::to_vec(&dir_a).unwrap();

    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (req_seen_tx, req_seen_rx) = mpsc::channel::<()>();
    let (allow_reply_tx, allow_reply_rx) = mpsc::channel::<()>();

    let server = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let mut conn = rustls::ServerConnection::new(server_cfg).unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
        let mut buf = [0u8; 1024];
        let _ = tls.read(&mut buf);
        let _ = req_seen_tx.send(());
        // Hold the response until AFTER the group transitions A -> B and retires A!
        let _ = allow_reply_rx.recv();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tls.write_all(resp.as_bytes()).unwrap();
        tls.write_all(&body).unwrap();
        tls.flush().unwrap();
    });

    let tls = lmk_carrier::build_tls_config(Some(certified.cert.pem().as_bytes())).unwrap();
    let transport = lmk_carrier::HttpTransport::new(tls, lmk_carrier::EgressPolicy::AllowLoopback, None).unwrap();
    let fetcher = crate::fetch(transport, Duration::from_secs(5));

    let domain = format!("localhost:{port}");
    let fetch_task = tokio::spawn(async move { fetcher(domain).await });

    // Wait until the server received the GET request, then sleep slightly and stamp `t_retired` (simulating A -> B)!
    tokio::task::spawn_blocking(move || req_seen_rx.recv().unwrap()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let t_retired = lmk_proto::clock::now();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Now release the delayed response carrying directory A.
    let _ = allow_reply_tx.send(());
    let resolved = fetch_task.await.unwrap().unwrap();
    server.join().unwrap();

    assert_eq!(resolved.dir, dir_a);
    assert_eq!(resolved.source, lmk_membership::client::DirectorySource::Live);
    assert!(
        resolved.verified_at < t_retired,
        "Astra R8 M6: delayed GET response MUST carry pre-GET started_at ({}) strictly < t_retired ({t_retired})",
        resolved.verified_at
    );
}

/// Round 7 Astra M5: Even when `<home>/leaves` ALREADY exists (e.g. just created by a concurrent sibling session
/// before that sibling synced `<home>`), `keep_leave` MUST unconditionally fsync `<home>` on Unix and propagate
/// sync errors before `Event::Removed` can be ACKed!
#[cfg(unix)]
#[test]
fn r7_astra_m5_keep_leave_unconditionally_syncs_home_parent_when_leaves_exists() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("wx_home_m5");
    let leaves = home.join("leaves");
    std::fs::create_dir_all(&leaves).unwrap();
    let leave = lmk_node::Leave {
        group: lmk_proto::Bytes(vec![0x42; 16]),
        key: lmk_proto::Bytes(vec![0x24; 32]),
        joined: 1,
        sig: lmk_proto::Bytes(vec![0x99; 64]),
    };

    // Make `<home>` traversable (`0o300`) so writing inside existing `leaves/` succeeds while opening `<home>`
    // for `sync_parent_dir(&leaves)` fails for non-root users.
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o300)).unwrap();
    let parent_open_fails = std::fs::File::open(&home).is_err();
    let res = crate::keep_leave(&leaves, &leave);
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    if parent_open_fails {
        assert!(
            res.is_err(),
            "Astra R7 M5: keep_leave MUST fsync <home> even when <home>/leaves already existed"
        );
    }
    crate::keep_leave(&leaves, &leave).unwrap();
    assert!(leaves.join(lmk_node::fp(&leave.sig.0)).is_file());
}

/// Round 8 Neon M1 / Astra M2: Final `--to <me>` messages and `--reply-to <own_msg>` messages carried inside
/// `Event::Removed { final_messages, final_reply_to_me }` MUST wake BOTH attached stdout and detached `held`
/// readers with `"to": ["you"]` (NOT dropped to log-only due to empty departed-group member/message tables)!
#[test]
fn r8_neon_m1_final_addressed_and_reply_messages_wake_attached_and_detached() {
    local(async {
        // Case A: attached `listen` stdout delivery after self-removal catch-up.
        let world_a = world("r8-neon-m1-attached").await;
        let (alice, mut bob, group) = pair(&world_a).await;
        bob.cmd(&["invite"]).await.unwrap();
        let bob_sent = bob.cmd(&["send", "--group", &group, "bob-origin-a"]).await.unwrap();
        let bob_msg_id = bob_sent["id"].as_str().unwrap().to_owned();
        until(|| async { json!(alice.log()) }, |v| v.to_string().contains("bob-origin-a")).await;
        bob.stop().await;

        let to_text = "final-direct-to-bob-m1";
        let reply_text = "final-reply-to-bob-m1";
        alice.cmd(&["send", "--group", &group, "--to", &bob.fp, to_text]).await.unwrap();
        alice.cmd(&["send", "--group", &group, "--reply-to", &bob_msg_id, reply_text]).await.unwrap();
        alice.cmd(&["remove", "--group", &group, &bob.fp]).await.unwrap();

        let mut bob2 = world_a.launch(world_a.config("bob", "bob"), usize::MAX).await;
        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        until(
            || async {
                let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                let removed_logged = bob2
                    .log()
                    .into_iter()
                    .any(|l| l.contains("\"removed\"") && l.contains(&group));
                json!(removed_logged && prov.list_prefix(b"node/notify/").unwrap().is_empty())
            },
            |done| done.as_bool() == Some(true),
        )
        .await;
        let printed = bob2.printed().await;
        let to_idx = printed
            .iter()
            .position(|v| v["type"] == "message" && v["content"] == to_text)
            .unwrap_or_else(|| panic!("Neon R8 M1: final --to <me> must wake attached stdout: {printed:?}"));
        assert_eq!(
            printed[to_idx]["to"],
            json!(["you"]),
            "Neon R8 M1: departed-group --to <me> must compact to [\"you\"]: {:?}",
            printed[to_idx]
        );
        let reply_idx = printed
            .iter()
            .position(|v| v["type"] == "message" && v["content"] == reply_text)
            .unwrap_or_else(|| panic!("Neon R8 M1: final --reply-to <own_msg> must wake attached stdout: {printed:?}"));
        let rem_idx = printed
            .iter()
            .position(|v| v["type"] == "removed" && v["group"] == group)
            .unwrap_or_else(|| panic!("removed must wake stdout: {printed:?}"));
        assert!(to_idx < reply_idx && reply_idx < rem_idx, "exact order [to, reply, removed]: {printed:?}");

        // Case B: detached `held` delivery after post-forget crash replay.
        let world_b = world("r8-neon-m1-detached").await;
        let (alice_b, mut bob_b, group_b) = pair(&world_b).await;
        bob_b.cmd(&["invite"]).await.unwrap();
        let bob_sent_b = bob_b.cmd(&["send", "--group", &group_b, "bob-origin-b"]).await.unwrap();
        let bob_msg_id_b = bob_sent_b["id"].as_str().unwrap().to_owned();
        until(|| async { json!(alice_b.log()) }, |v| v.to_string().contains("bob-origin-b")).await;
        bob_b.stop().await;

        let to_text_b = "final-direct-detached-m1";
        let reply_text_b = "final-reply-detached-m1";
        alice_b.cmd(&["send", "--group", &group_b, "--to", &bob_b.fp, to_text_b]).await.unwrap();
        alice_b.cmd(&["send", "--group", &group_b, "--reply-to", &bob_msg_id_b, reply_text_b]).await.unwrap();
        alice_b.cmd(&["remove", "--group", &group_b, &bob_b.fp]).await.unwrap();

        let (raw_session, mut raw_events) = world_b.open_session(world_b.config("bob", "bob")).await;
        loop {
            if let lmk_node::Event::Removed { final_reply_to_me, .. } =
                tokio::time::timeout(WAIT, raw_events.recv()).await.unwrap().unwrap()
            {
                assert_eq!(final_reply_to_me.len(), 1, "final_reply_to_me must capture the reply message id");
                break;
            }
        }
        drop(raw_events);
        raw_session.shutdown().await;
        drop(raw_session);

        let bob_b_dir = session_dir(&bob_b.home, "bob").unwrap();
        let db_b_path = bob_b_dir.join("session.db");
        let detached_cfg = Config { detached: true, ..world_b.config("bob", "bob") };
        let _bob_b2 = world_b.launch(detached_cfg, usize::MAX).await;
        until(
            || async {
                let prov = lmk_core::provider::SqliteProvider::open(&db_b_path).unwrap();
                json!(prov.list_prefix(b"node/notify/").unwrap().is_empty())
            },
            |empty| empty.as_bool() == Some(true),
        )
        .await;
        let conn = rusqlite::Connection::open(&db_b_path).unwrap();
        let held_lines: Vec<Value> = conn
            .prepare("SELECT line FROM held ORDER BY seq")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|r| serde_json::from_str(&r.unwrap()).unwrap())
            .collect();
        let h_to = held_lines
            .iter()
            .position(|v| v["type"] == "message" && v["content"] == to_text_b)
            .unwrap_or_else(|| panic!("Neon R8 M1: detached held must receive --to <me>: {held_lines:?}"));
        assert_eq!(held_lines[h_to]["to"], json!(["you"]));
        let h_reply = held_lines
            .iter()
            .position(|v| v["type"] == "message" && v["content"] == reply_text_b)
            .unwrap_or_else(|| panic!("Neon R8 M1: detached held must receive --reply-to <own_msg>: {held_lines:?}"));
        let h_rem = held_lines
            .iter()
            .position(|v| v["type"] == "removed" && v["group"] == group_b)
            .unwrap_or_else(|| panic!("detached held must receive removed: {held_lines:?}"));
        assert!(h_to < h_reply && h_reply < h_rem, "detached held exact order [to, reply, removed]: {held_lines:?}");
    });
}

/// Round 8 Astra M1: Crash AFTER `Session::emit` syncs a final urgent message (with 12-char compacted `short::id`)
/// and `"removed"` to `log.jsonl` + `held`, BEFORE `acked_notify` / `ack_notification`, MUST NOT duplicate the
/// final message in `log.jsonl` or detached `held` on restart!
#[test]
fn r8_astra_m1_crash_between_emit_and_ack_deduplicates_short_message_id() {
    local(async {
        let world = world("r8-astra-m1-dedup").await;
        let (alice, mut bob, group) = pair(&world).await;
        bob.cmd(&["invite"]).await.unwrap();
        bob.stop().await;

        let text = "urgent-final-dedup-r8-m1";
        alice.cmd(&["send", "--group", &group, "--urgent", text]).await.unwrap();
        alice.cmd(&["remove", "--group", &group, &bob.fp]).await.unwrap();

        let (raw_session, mut raw_events) = world.open_session(world.config("bob", "bob")).await;
        let removed_eid = loop {
            if let lmk_node::Event::Removed { event_id, .. } =
                tokio::time::timeout(WAIT, raw_events.recv()).await.unwrap().unwrap()
            {
                break event_id;
            }
        };
        drop(raw_events);
        raw_session.shutdown().await;
        drop(raw_session);

        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        // Snapshot the raw `node/notify/*` row before first detached run so we can simulate crashing right after
        // `emit()` synced `log.jsonl` + `held` + `taken` and BEFORE `acked_notify` / `ack_notification`.
        let saved_notify: Vec<(Vec<u8>, Vec<u8>)> = {
            let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
            prov.list_prefix(b"node/notify/").unwrap()
        };
        assert_eq!(saved_notify.len(), 1);

        let detached_cfg = Config { detached: true, ..world.config("bob", "bob") };
        let mut bob2 = world.launch(detached_cfg, usize::MAX).await;
        until(
            || async {
                let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                json!(prov.list_prefix(b"node/notify/").unwrap().is_empty())
            },
            |empty| empty.as_bool() == Some(true),
        )
        .await;
        bob2.stop().await;

        // Rewind ONLY `acked_notify` and restore `node/notify/*`, keeping `log.jsonl`, `held`, and `taken` as
        // `emit()` wrote them (with 12-char compacted IDs!).
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute("DELETE FROM acked_notify WHERE event_id = ?", [removed_eid as i64]).unwrap();
            drop(conn);
            let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
            for (k, v) in &saved_notify {
                prov.put(k, v).unwrap();
            }
        }

        // Restart detached: replay MUST match the 12-char ID in both `log.jsonl` and `held` -> ZERO duplicates!
        let detached_cfg2 = Config { detached: true, ..world.config("bob", "bob") };
        let bob3 = world.launch(detached_cfg2, usize::MAX).await;
        until(
            || async {
                let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                json!(prov.list_prefix(b"node/notify/").unwrap().is_empty())
            },
            |empty| empty.as_bool() == Some(true),
        )
        .await;

        let log_msgs: Vec<Value> = bob3
            .log()
            .into_iter()
            .filter_map(|l| serde_json::from_str::<Value>(&l).ok())
            .filter(|v| v["type"] == "message" && v["content"] == text)
            .collect();
        assert_eq!(log_msgs.len(), 1, "Astra R8 M1: log.jsonl must not duplicate 12-char final message: {log_msgs:?}");

        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let held_msgs: Vec<Value> = conn
            .prepare("SELECT line FROM held ORDER BY seq")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|r| serde_json::from_str::<Value>(&r.unwrap()).unwrap())
            .filter(|v| v["type"] == "message" && v["content"] == text)
            .collect();
        assert_eq!(held_msgs.len(), 1, "Astra R8 M1: detached held must not duplicate 12-char final message: {held_msgs:?}");
    });
}

/// Round 8 Astra M8: A transient write error on final message #1 (e.g. attachment save failure) MUST stop
/// `Event::Removed` immediately without logging final message #2 or `"removed"` or ACKing `event_id`, so once
/// writes recover and the session restarts, `[msg1, msg2, removed]` appear in exact causal order!
#[test]
fn r8_astra_m8_transient_attachment_error_preserves_final_message_order() {
    local(async {
        let world = world("r8-astra-m8-order").await;
        let (alice, mut bob, group) = pair(&world).await;
        bob.cmd(&["invite"]).await.unwrap();
        bob.stop().await;

        let attach_file = bob.home.join("payload.txt");
        std::fs::write(&attach_file, b"attachment-bytes-m8").unwrap();
        alice
            .cmd(&["send", "--group", &group, "--urgent", "--attach", attach_file.to_str().unwrap(), "first-with-attach-m8"])
            .await
            .unwrap();
        alice.cmd(&["send", "--group", &group, "--urgent", "second-plain-m8"]).await.unwrap();
        alice.cmd(&["remove", "--group", &group, &bob.fp]).await.unwrap();

        let (raw_session, mut raw_events) = world.open_session(world.config("bob", "bob")).await;
        let removed_gid = loop {
            if let lmk_node::Event::Removed { group: g, final_messages, .. } =
                tokio::time::timeout(WAIT, raw_events.recv()).await.unwrap().unwrap()
            {
                assert_eq!(final_messages.len(), 2, "must capture both final messages");
                break g;
            }
        };
        drop(raw_events);
        raw_session.shutdown().await;
        drop(raw_session);

        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        let attachments_root = bob_dir.join("attachments");
        let gid_attach_path = attachments_root.join(hex::encode(&removed_gid.0));

        // First launch: place a regular file where `attachments/<gid_hex>` dir must be created AFTER `publish`
        // completes (so `publish` removes nothing, wait: place a file at `attachments` root itself so `create_dir_all`
        // fails while `remove_dir_all(attachments/<gid>)` returns NotFound or fails? Even cleaner: first complete
        // `publish` by opening and calling `publish()`, then place a regular file at `attachments/<gid_hex>`!).
        {
            let (mut s, mut evs) = world.open_session(world.config("bob", "bob")).await;
            s.publish();
            std::fs::create_dir_all(&attachments_root).unwrap();
            std::fs::write(&gid_attach_path, b"block-dir-creation").unwrap();
            let ev = loop {
                let e = tokio::time::timeout(WAIT, evs.recv()).await.unwrap().unwrap();
                if matches!(e, lmk_node::Event::Removed { .. }) {
                    break e;
                }
            };
            s.event(ev);
            let mut printed = Vec::new();
            assert!(s.emit(&mut |l| { printed.push(l); Ok(()) }).unwrap());
            assert!(
                printed.iter().any(|l| l.contains("\"warning\"")),
                "transient attachment write failure must emit warning: {printed:?}"
            );
            s.shutdown().await;
        }

        // Neither msg #2 nor `"removed"` may have been logged, and `node/notify/*` MUST remain un-acked!
        let log_after_fail: Vec<Value> = std::fs::read_to_string(bob_dir.join("log.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert!(
            !log_after_fail.iter().any(|v| v["content"] == "second-plain-m8" || v["type"] == "removed"),
            "Astra R8 M8: failed msg #1 must NOT let msg #2 or removed log ahead of it: {log_after_fail:?}"
        );
        {
            let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
            assert!(
                lmk_node::has_pending_notifications(&prov).unwrap(),
                "Astra R8 M8: Event::Removed must remain un-acked after msg #1 write error"
            );
        }

        // Remove the blocking file and restart: replay MUST deliver [msg1, msg2, removed] in exact order and ACK!
        std::fs::remove_file(&gid_attach_path).unwrap();
        let bob2 = world.launch(world.config("bob", "bob"), usize::MAX).await;
        until(
            || async {
                let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                json!(prov.list_prefix(b"node/notify/").unwrap().is_empty())
            },
            |empty| empty.as_bool() == Some(true),
        )
        .await;
        let log_entries: Vec<Value> = bob2
            .log()
            .into_iter()
            .filter_map(|l| serde_json::from_str(&l).ok())
            .collect();
        let i1 = log_entries
            .iter()
            .position(|v| v["type"] == "message" && v["content"] == "first-with-attach-m8")
            .unwrap_or_else(|| panic!("msg #1 must be logged: {log_entries:?}"));
        let i2 = log_entries
            .iter()
            .position(|v| v["type"] == "message" && v["content"] == "second-plain-m8")
            .unwrap_or_else(|| panic!("msg #2 must be logged: {log_entries:?}"));
        let ir = log_entries
            .iter()
            .position(|v| v["type"] == "removed" && v["group"] == group)
            .unwrap_or_else(|| panic!("removed must be logged: {log_entries:?}"));
        assert!(i1 < i2 && i2 < ir, "Astra R8 M8: exact order [msg1, msg2, removed] required: {log_entries:?}");
    });
}

/// Round 8 Astra H5 / Neon L1: When `complete_forget(&gid)` fails transiently (leaving `gid` in `pending_forget`),
/// `Event::Removed` MUST NOT deliver `final_messages` or ACK `node/notify/*`; once the directory recovers and
/// restarts, `pending_forget` completes FIRST and `Event::Removed` then delivers final chat cleanly without wiping it!
#[cfg(unix)]
#[test]
fn r8_astra_h5_failed_pending_forget_does_not_ack_or_wipe_final_chat() {
    use std::os::unix::fs::PermissionsExt;

    local(async {
        let world = world("r8-astra-h5-pending").await;
        let (alice, mut bob, group) = pair(&world).await;
        bob.cmd(&["invite"]).await.unwrap();

        // Receive one earlier attachment in `group` so `attachments/<gid_hex>/...` exists before removal.
        let old_attach = bob.home.join("old.txt");
        std::fs::write(&old_attach, b"old-attachment").unwrap();
        alice
            .cmd(&["send", "--group", &group, "--attach", old_attach.to_str().unwrap(), "old-msg-h5"])
            .await
            .unwrap();
        until(|| async { json!(bob.log()) }, |v| v.to_string().contains("old-msg-h5")).await;
        bob.stop().await;

        let final_text = "final-urgent-survives-pending-forget-h5";
        alice.cmd(&["send", "--group", &group, "--urgent", final_text]).await.unwrap();
        alice.cmd(&["remove", "--group", &group, &bob.fp]).await.unwrap();

        let (raw_session, mut raw_events) = world.open_session(world.config("bob", "bob")).await;
        let removed_gid = loop {
            if let lmk_node::Event::Removed { group: g, .. } =
                tokio::time::timeout(WAIT, raw_events.recv()).await.unwrap().unwrap()
            {
                break g;
            }
        };
        drop(raw_events);
        raw_session.shutdown().await;
        drop(raw_session);

        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        let old_attach_dir = bob_dir.join("attachments").join(hex::encode(&removed_gid.0));
        assert!(old_attach_dir.is_dir(), "old attachment dir must exist before removal cleanup");

        // Make `old_attach_dir` non-writable so `remove_dir_all` inside `complete_forget` fails for non-root!
        std::fs::set_permissions(&old_attach_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let can_fail = std::fs::remove_dir_all(&old_attach_dir).is_err();
        if !can_fail {
            // Running as root: skip permission fault check safely.
            return;
        }

        {
            let detached_cfg = Config { detached: true, ..world.config("bob", "bob") };
            let (mut s, mut evs) = world.open_session(detached_cfg).await;
            // `publish()` records `pending_forget` and fails `complete_forget` on `old_attach_dir`.
            s.publish();
            let ev = loop {
                let e = tokio::time::timeout(WAIT, evs.recv()).await.unwrap().unwrap();
                if matches!(e, lmk_node::Event::Removed { .. }) {
                    break e;
                }
            };
            s.event(ev);
            assert!(s.emit(&mut |_| Ok(())).unwrap());
            s.shutdown().await;
        }

        // `pending_forget` and `node/notify/*` MUST both still be present, and final chat MUST NOT be logged/held yet!
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            let pf_count: i64 = conn
                .query_row("SELECT count(*) FROM pending_forget WHERE gid = ?", [&removed_gid.0], |r| r.get(0))
                .unwrap();
            assert_eq!(pf_count, 1, "pending_forget must remain armed after failed remove_dir_all");
            let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
            assert!(
                lmk_node::has_pending_notifications(&prov).unwrap(),
                "Astra R8 H5: Event::Removed MUST NOT be ACKed while pending_forget failed"
            );
        }

        // Restore directory permissions and restart detached: `Session::open()` completes `pending_forget` FIRST,
        // THEN replays `Event::Removed`, delivering `final_text` cleanly to BOTH `log.jsonl` and `held`!
        std::fs::set_permissions(&old_attach_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let detached_cfg2 = Config { detached: true, ..world.config("bob", "bob") };
        let bob2 = world.launch(detached_cfg2, usize::MAX).await;
        until(
            || async {
                let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                json!(prov.list_prefix(b"node/notify/").unwrap().is_empty())
            },
            |empty| empty.as_bool() == Some(true),
        )
        .await;

        let log_entries: Vec<Value> = bob2
            .log()
            .into_iter()
            .filter_map(|l| serde_json::from_str(&l).ok())
            .collect();
        assert!(
            log_entries.iter().any(|v| v["type"] == "message" && v["content"] == final_text),
            "Astra R8 H5: final message must be preserved in log.jsonl after pending_forget clears: {log_entries:?}"
        );
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let pf_after: i64 = conn
            .query_row("SELECT count(*) FROM pending_forget WHERE gid = ?", [&removed_gid.0], |r| r.get(0))
            .unwrap();
        assert_eq!(pf_after, 0, "pending_forget must be cleared");
        let held_has_final: i64 = conn
            .query_row(
                "SELECT count(*) FROM held WHERE line LIKE ?",
                [format!("%{final_text}%")],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(held_has_final, 1, "Astra R8 H5: detached held must preserve final chat once pending_forget succeeds");
    });
}

/// Round 8 Astra M3 / Opus L1: Final attachments and `taken` rows created on self-removal for a departed group
/// MUST be cleaned up by `forget_old()` once older than `KEEP` (7 days), along with aged orphan files and empty
/// departed-group attachment directories!
#[test]
fn r8_astra_m3_departed_group_final_attachment_and_taken_cleaned_after_retention() {
    local(async {
        let world = world("r8-astra-m3-cleanup").await;
        let (alice, mut bob, group) = pair(&world).await;
        bob.cmd(&["invite"]).await.unwrap();
        bob.stop().await;

        let attach_file = bob.home.join("final-attach.bin");
        std::fs::write(&attach_file, b"final-attachment-payload-m3").unwrap();
        alice
            .cmd(&["send", "--group", &group, "--urgent", "--attach", attach_file.to_str().unwrap(), "final-attach-m3"])
            .await
            .unwrap();
        alice.cmd(&["remove", "--group", &group, &bob.fp]).await.unwrap();

        let mut bob2 = world.launch(world.config("bob", "bob"), usize::MAX).await;
        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        until(
            || async {
                let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                let removed_logged = bob2
                    .log()
                    .into_iter()
                    .any(|l| l.contains("\"removed\"") && l.contains(&group));
                json!(removed_logged && prov.list_prefix(b"node/notify/").unwrap().is_empty())
            },
            |done| done.as_bool() == Some(true),
        )
        .await;
        bob2.stop().await;

        // Verify the departed group's final attachment file and `taken` row exist right after removal.
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let (taken_gid, saved_path): (Vec<u8>, String) = conn
            .query_row(
                "SELECT gid, attachment FROM taken WHERE attachment IS NOT NULL LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("final attachment taken row must exist");
        let saved_path = std::path::PathBuf::from(&saved_path);
        let departed_dir = saved_path.parent().unwrap().to_path_buf();
        assert!(saved_path.is_file(), "final attachment file must exist before retention expiry");

        // Also place an aged untracked orphan file inside the departed group's attachment directory.
        let orphan_path = departed_dir.join("orphan-old.bin");
        std::fs::write(&orphan_path, b"orphan").unwrap();
        let eight_days_ago = std::time::SystemTime::now() - Duration::from_secs(8 * 24 * 3600);
        std::fs::File::options().write(true).open(&orphan_path).unwrap().set_modified(eight_days_ago).unwrap();

        // Age the departed group's `taken` row past `KEEP` (7 days) -> reopening runs `forget_old()` and cleans all!
        let old_ms = lmk_proto::clock::now().saturating_sub(8 * 24 * 3600 * 1000);
        conn.execute("UPDATE taken SET at = ?1 WHERE gid = ?2", rusqlite::params![old_ms, &taken_gid]).unwrap();
        drop(conn);

        let bob3 = world.launch(world.config("bob", "bob"), usize::MAX).await;
        assert!(!saved_path.exists(), "Astra R8 M3: aged departed-group final attachment must be deleted");
        assert!(!orphan_path.exists(), "Astra R8 M3: aged orphan attachment in departed-group dir must be deleted");
        assert!(!departed_dir.exists(), "Astra R8 M3: empty departed-group attachments dir must be removed");
        let remaining_taken: i64 = rusqlite::Connection::open(&db_path)
            .unwrap()
            .query_row("SELECT count(*) FROM taken WHERE gid = ?", [&taken_gid], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining_taken, 0, "Astra R8 M3: aged departed-group taken row must be pruned");
        drop(bob3);
    });
}

/// Round 9 Astra H4 / Opus L1 / Neon L2: If writing `groups.json` fails during removal (leaving the departed group
/// in the stale on-disk `groups.json` baseline even after `complete_forget` succeeds), `Event::Removed` MUST NOT
/// deliver `final_messages`, log `"removed"`, or ACK `node/notify/*`. Once `groups.json` is writable again and the
/// session restarts, `groups.json` updates cleanly and the final chat is delivered and NOT pruned!
#[test]
fn r9_astra_h4_failed_write_groups_does_not_ack_or_prune_final_chat() {
    local(async {
        let world = world("r9-astra-h4-groups-json").await;
        let (alice, mut bob, group1) = pair(&world).await;
        // Bob is in a second group so `groups.json` remains non-empty after departure from `group1`.
        bob.cmd(&["invite"]).await.unwrap();
        alice.cmd(&["send", "--group", &group1, "before-removal-h4"]).await.unwrap();
        until(|| async { json!(bob.log()) }, |v| v.to_string().contains("before-removal-h4")).await;
        bob.stop().await;

        let final_text = "final-urgent-survives-write-groups-fail-h4";
        alice.cmd(&["send", "--group", &group1, "--urgent", final_text]).await.unwrap();
        alice.cmd(&["remove", "--group", &group1, &bob.fp]).await.unwrap();

        // Let Bob's node commit forget() and persist `node/notify/*` without consuming it in `Session`.
        let (raw_session, mut raw_events) = world.open_session(world.config("bob", "bob")).await;
        let removed_gid = loop {
            if let lmk_node::Event::Removed { group: g, .. } =
                tokio::time::timeout(WAIT, raw_events.recv()).await.unwrap().unwrap()
            {
                break g;
            }
        };
        drop(raw_events);
        raw_session.shutdown().await;
        drop(raw_session);

        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        let groups_json = bob_dir.join("groups.json");
        let stale_groups_bytes = std::fs::read(&groups_json).unwrap();
        assert!(
            String::from_utf8_lossy(&stale_groups_bytes).contains(&group1),
            "precondition: stale groups.json still lists departed group1"
        );

        // Open detached session (loads stale `groups.json` into memory), then inject a fault specifically on
        // replacing `groups.json` (a directory at `groups.json` makes `rename` fail with EISDIR while
        // `complete_forget`, `log.jsonl`, and SQLite all succeed).
        {
            let detached_cfg = Config { detached: true, ..world.config("bob", "bob") };
            let (mut s, mut evs) = world.open_session(detached_cfg).await;

            std::fs::remove_file(&groups_json).unwrap();
            std::fs::create_dir(&groups_json).unwrap();

            // `publish()` completes `complete_forget(&removed_gid)` (clearing `pending_forget`) but fails
            // `write_groups()`, leaving `groups_dirty == true`.
            s.publish();
            let ev = loop {
                let e = tokio::time::timeout(WAIT, evs.recv()).await.unwrap().unwrap();
                if matches!(e, lmk_node::Event::Removed { .. }) {
                    break e;
                }
            };
            s.event(ev);
            assert!(s.emit(&mut |_| Ok(())).unwrap());
            s.shutdown().await;
        }

        // Restore the pre-failure stale `groups.json` file (simulating a failed rename leaving the old file intact).
        std::fs::remove_dir(&groups_json).unwrap();
        std::fs::write(&groups_json, &stale_groups_bytes).unwrap();

        // `Event::Removed` MUST NOT have been ACKed or delivered while `groups.json` failed to persist!
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            let pf_count: i64 = conn
                .query_row("SELECT count(*) FROM pending_forget WHERE gid = ?", [&removed_gid.0], |r| r.get(0))
                .unwrap();
            assert_eq!(pf_count, 0, "complete_forget succeeded; only groups.json persistence failed");
            let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
            assert!(
                lmk_node::has_pending_notifications(&prov).unwrap(),
                "Astra R9 H4 / Neon L2: Event::Removed MUST NOT be ACKed when write_groups() fails"
            );
            let held_count: i64 = conn
                .query_row("SELECT count(*) FROM held WHERE line LIKE ?", [format!("%{final_text}%")], |r| r.get(0))
                .unwrap();
            assert_eq!(held_count, 0, "final chat must not be held before groups.json is durable");
        }

        // Restart detached with `groups.json` writable again: stale `groups.json` triggers cleanup FIRST,
        // durably updates `groups.json`, THEN replays `Event::Removed` and delivers `final_text` cleanly!
        let detached_cfg2 = Config { detached: true, ..world.config("bob", "bob") };
        let mut bob2 = world.launch(detached_cfg2, usize::MAX).await;
        until(
            || async {
                let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                json!(prov.list_prefix(b"node/notify/").unwrap().is_empty())
            },
            |empty| empty.as_bool() == Some(true),
        )
        .await;
        bob2.stop().await;

        let updated_groups = std::fs::read_to_string(&groups_json).unwrap();
        assert!(
            !updated_groups.contains(&group1),
            "groups.json must have dropped departed group1 before ACK: {updated_groups}"
        );

        // Restart a second time before any reader attaches: final chat MUST survive in both `log.jsonl` and `held`!
        let detached_cfg3 = Config { detached: true, ..world.config("bob", "bob") };
        let bob3 = world.launch(detached_cfg3, usize::MAX).await;
        let log_entries: Vec<Value> = bob3
            .log()
            .into_iter()
            .filter_map(|l| serde_json::from_str(&l).ok())
            .collect();
        assert!(
            log_entries.iter().any(|v| v["type"] == "message" && v["content"] == final_text),
            "Astra R9 H4: final chat must survive restart in log.jsonl: {log_entries:?}"
        );
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let held_has_final: i64 = conn
            .query_row("SELECT count(*) FROM held WHERE line LIKE ?", [format!("%{final_text}%")], |r| r.get(0))
            .unwrap();
        assert_eq!(held_has_final, 1, "Astra R9 H4: final chat must survive restart in detached held");
        drop(bob3);
    });
}

/// Round 9 Astra M6: `forget_old()` orphan attachment cleanup MUST NOT follow directory or file symlinks under
/// `attachments/` into unrelated directories!
#[cfg(unix)]
#[test]
fn r9_astra_m6_forget_old_does_not_follow_attachment_symlinks() {
    use std::os::unix::fs::symlink;

    local(async {
        let world = world("r9-astra-m6-symlink").await;
        let (_alice, mut bob, _group) = pair(&world).await;
        bob.stop().await;

        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let attachments_root = bob_dir.join("attachments");
        std::fs::create_dir_all(&attachments_root).unwrap();

        let eight_days_ago = std::time::SystemTime::now() - Duration::from_secs(8 * 24 * 3600);

        // External target directory containing an aged file older than `KEEP` (7 days).
        let victim_dir = tempfile::tempdir().unwrap();
        let victim_file = victim_dir.path().join("important-aged.txt");
        std::fs::write(&victim_file, b"must-not-be-deleted-via-dir-symlink").unwrap();
        std::fs::File::options().write(true).open(&victim_file).unwrap().set_modified(eight_days_ago).unwrap();

        // External target file for a file symlink inside a real departed-group subdir.
        let victim_single = victim_dir.path().join("single-aged.txt");
        std::fs::write(&victim_single, b"must-not-be-deleted-via-file-symlink").unwrap();
        std::fs::File::options().write(true).open(&victim_single).unwrap().set_modified(eight_days_ago).unwrap();

        // Directory symlink under `attachments/` pointing at `victim_dir`.
        let dir_link = attachments_root.join("deadbeef00112233");
        symlink(victim_dir.path(), &dir_link).unwrap();

        // Real departed-group directory containing both a file symlink and a genuine aged orphan file.
        let departed_real = attachments_root.join("cafebabe44556677");
        std::fs::create_dir_all(&departed_real).unwrap();
        let file_link = departed_real.join("linked.bin");
        symlink(&victim_single, &file_link).unwrap();
        let real_orphan = departed_real.join("aged-orphan.bin");
        std::fs::write(&real_orphan, b"real-orphan").unwrap();
        std::fs::File::options().write(true).open(&real_orphan).unwrap().set_modified(eight_days_ago).unwrap();

        // Reopening runs `forget_old()` immediately.
        let bob2 = world.launch(world.config("bob", "bob"), usize::MAX).await;

        assert!(
            victim_file.exists(),
            "Astra R9 M6: aged file inside symlinked target directory MUST NOT be deleted"
        );
        assert!(
            victim_single.exists(),
            "Astra R9 M6: aged target of file symlink MUST NOT be deleted"
        );
        assert!(
            std::fs::symlink_metadata(&dir_link).is_ok(),
            "directory symlink itself must be skipped untouched"
        );
        assert!(
            std::fs::symlink_metadata(&file_link).is_ok(),
            "file symlink itself must be skipped untouched"
        );
        assert!(
            !real_orphan.exists(),
            "real aged orphan file inside departed-group dir must still be cleaned up"
        );
        drop(bob2);
    });
}

/// Round 10 Neon M2 / Astra M3: When `Session::on(Event::Removed)` fails transiently (final attachment write error
/// or `groups.json` write error), the running session MUST retain the failed `Event::Removed` and retry it
/// automatically in-process (both in `Session::run()`'s select loop and on `tick()`) WITHOUT restarting, delivering
/// final messages + `"removed"` in exact order and ACKing `event_id` once storage recovers!
#[test]
fn r10_m2_m3_transient_removed_failure_retries_in_process_without_restart() {
    local(async {
        // Part A: Live running `Session::run()` loop retries after transient final-attachment write failure WITHOUT restart!
        {
            let world = world("r10-m2-m3-attach").await;
            let (alice, mut bob, group) = pair(&world).await;
            bob.stop().await;

            let attach_file = bob.home.join("final-r10.txt");
            std::fs::write(&attach_file, b"r10-in-process-retry-attachment").unwrap();
            alice
                .cmd(&["send", "--group", &group, "--urgent", "--attach", attach_file.to_str().unwrap(), "r10-msg1-attach"])
                .await
                .unwrap();
            alice.cmd(&["send", "--group", &group, "--urgent", "r10-msg2-plain"]).await.unwrap();
            alice.cmd(&["remove", "--group", &group, &bob.fp]).await.unwrap();

            // Let Bob's node commit forget() and persist `node/notify/*` without consuming it in `Session`,
            // completing pre-removal `groups.json` / `pending_forget` cleanup first so the fault hits
            // `received_with_reply_to_me()` (final attachment write) directly.
            let (mut raw_session, mut raw_events) = world.open_session(world.config("bob", "bob")).await;
            let removed_gid = loop {
                if let lmk_node::Event::Removed { group: g, .. } =
                    tokio::time::timeout(WAIT, raw_events.recv()).await.unwrap().unwrap()
                {
                    break g;
                }
            };
            drop(raw_events);
            raw_session.publish();
            raw_session.shutdown().await;
            drop(raw_session);

            let bob_dir = session_dir(&bob.home, "bob").unwrap();
            let db_path = bob_dir.join("session.db");
            let attach_root = bob_dir.join("attachments");
            std::fs::create_dir_all(&attach_root).unwrap();
            let gid_attach_blocker = attach_root.join(hex::encode(&removed_gid.0));
            // Block creating `attachments/<gid_hex>/` by placing a regular file there.
            std::fs::write(&gid_attach_blocker, b"blocker").unwrap();

            // Launch a live running detached session: initial `Event::Removed` fails on attachment write and logs a warning.
            let bob_running = world.launch(Config { detached: true, ..world.config("bob", "bob") }, usize::MAX).await;
            let saw_warn = until(
                || async { json!(bob_running.log().iter().any(|l| l.contains("\"type\":\"warning\""))) },
                |v| v.as_bool() == Some(true),
            )
            .await;
            assert_eq!(saw_warn, json!(true), "initial Event::Removed failure must log a warning");
            {
                let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                assert!(
                    lmk_node::has_pending_notifications(&prov).unwrap(),
                    "failed Event::Removed must remain un-acked before recovery"
                );
            }
            assert!(
                !bob_running.log().iter().any(|l| l.contains("r10-msg2-plain") || l.contains("\"type\":\"removed\"")),
                "msg #2 and removed must not log before msg #1 succeeds"
            );

            // Restore writability WITHOUT restarting `bob_running`!
            std::fs::remove_file(&gid_attach_blocker).unwrap();
            let acked = until(
                || async {
                    let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                    json!(prov.list_prefix(b"node/notify/").unwrap().is_empty())
                },
                |empty| empty.as_bool() == Some(true),
            )
            .await;
            assert_eq!(acked, json!(true), "in-process retry must ACK Event::Removed without restarting");

            let log_entries: Vec<Value> = bob_running
                .log()
                .into_iter()
                .filter_map(|l| serde_json::from_str(&l).ok())
                .collect();
            let i1 = log_entries
                .iter()
                .position(|v| v["type"] == "message" && v["content"] == "r10-msg1-attach")
                .unwrap_or_else(|| panic!("msg #1 must be delivered in-process: {log_entries:?}"));
            let i2 = log_entries
                .iter()
                .position(|v| v["type"] == "message" && v["content"] == "r10-msg2-plain")
                .unwrap_or_else(|| panic!("msg #2 must be delivered in-process: {log_entries:?}"));
            let ir = log_entries
                .iter()
                .position(|v| v["type"] == "removed" && v["group"] == group)
                .unwrap_or_else(|| panic!("removed must be delivered in-process: {log_entries:?}"));
            assert!(i1 < i2 && i2 < ir, "in-process retry must preserve exact [msg1, msg2, removed] order");
            drop(bob_running);
        }

        // Part B: Failed `write_groups()` (`groups.json`) recovers in-process via `tick()` WITHOUT restart!
        {
            let world = world("r10-m2-m3-groups").await;
            let (alice, mut bob, group) = pair(&world).await;
            bob.stop().await;

            let final_text = "r10-final-after-write-groups-retry";
            alice.cmd(&["send", "--group", &group, "--urgent", final_text]).await.unwrap();
            alice.cmd(&["remove", "--group", &group, &bob.fp]).await.unwrap();

            let (raw_session, mut raw_events) = world.open_session(world.config("bob", "bob")).await;
            loop {
                if matches!(
                    tokio::time::timeout(WAIT, raw_events.recv()).await.unwrap().unwrap(),
                    lmk_node::Event::Removed { .. }
                ) {
                    break;
                }
            }
            drop(raw_events);
            raw_session.shutdown().await;
            drop(raw_session);

            let bob_dir = session_dir(&bob.home, "bob").unwrap();
            let db_path = bob_dir.join("session.db");
            let groups_json = bob_dir.join("groups.json");

            let (mut s, mut evs) = world.open_session(Config { detached: true, ..world.config("bob", "bob") }).await;
            std::fs::remove_file(&groups_json).unwrap();
            std::fs::create_dir(&groups_json).unwrap();
            s.publish();
            let ev = loop {
                let e = tokio::time::timeout(WAIT, evs.recv()).await.unwrap().unwrap();
                if matches!(e, lmk_node::Event::Removed { .. }) {
                    break e;
                }
            };
            s.event(ev);
            assert!(s.emit(&mut |_| Ok(())).unwrap());
            {
                let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                assert!(lmk_node::has_pending_notifications(&prov).unwrap());
            }

            // Restore `groups.json` writability WITHOUT restarting `s`, then invoke `s.tick()` + `s.emit()`!
            std::fs::remove_dir(&groups_json).unwrap();
            s.tick();
            assert!(s.emit(&mut |_| Ok(())).unwrap());
            s.shutdown().await;

            let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
            assert!(
                prov.list_prefix(b"node/notify/").unwrap().is_empty(),
                "tick() in-process retry must deliver and ACK Event::Removed once groups.json is writable"
            );
            let log_text = std::fs::read_to_string(bob_dir.join("log.jsonl")).unwrap();
            assert!(log_text.contains(final_text), "final chat must be logged after tick() retry");
            assert!(log_text.contains("\"type\":\"removed\""), "removed must be logged after tick() retry");
        }
    });
}

/// Round 10 Neon M1 / Astra M2: When a detached session already recorded final urgent message `M1` in `taken` and
/// `log.jsonl` but crashed BEFORE `hand(M1)` and BEFORE appending `"removed"` (either a clean crash between
/// `append()` and `hand()` prior to removal, or a partial/torn `Event::Removed` log append), restarting detached
/// MUST reconstruct `M1` in `held` (before `M2` and `"removed"`), NOT duplicate `M1` in `log.jsonl`, and deliver
/// `[M1, M2, removed]` in exact order to a detached reader!
#[test]
fn r10_m1_m2_detached_partial_log_append_reconstructs_held_before_removed() {
    local(async {
        let world = world("r10-m1-m2-detached-held").await;
        let (alice, mut bob, group) = pair(&world).await;
        bob.stop().await;

        let text1 = "r10-detached-final-m1-logged-before-crash";
        let text2 = "r10-detached-final-m2-unlogged";
        alice.cmd(&["send", "--group", &group, "--urgent", text1]).await.unwrap();
        alice.cmd(&["send", "--group", &group, "--urgent", text2]).await.unwrap();
        alice.cmd(&["remove", "--group", &group, &bob.fp]).await.unwrap();

        // Let Bob's node commit forget() and capture `Event::Removed` (with both final messages) without ACKing it,
        // completing `publish()` so `groups.json` is already updated.
        let (mut raw_session, mut raw_events) = world.open_session(world.config("bob", "bob")).await;
        let msg1 = loop {
            if let lmk_node::Event::Removed { final_messages, .. } =
                tokio::time::timeout(WAIT, raw_events.recv()).await.unwrap().unwrap()
            {
                break final_messages
                    .into_iter()
                    .find(|m| m.payload["content"] == text1)
                    .expect("final_messages must contain M1");
            }
        };
        drop(raw_events);
        raw_session.publish();
        raw_session.shutdown().await;
        drop(raw_session);

        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        let log_path = bob_dir.join("log.jsonl");

        // Simulate crash right after `taken(M1)` + `append(M1 to log.jsonl)`, BEFORE `hand(M1)` and BEFORE `M2` or
        // `"removed"` was written to `log.jsonl` (so `event_id` is NOT in `logged_event_ids` or `acked_event_ids`).
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute(
                "INSERT OR IGNORE INTO taken (id, gid, at) VALUES (?, ?, ?)",
                rusqlite::params![&msg1.id.0, &msg1.group.0, lmk_proto::clock::now() as i64],
            )
            .unwrap();
            conn.execute("DELETE FROM held", []).unwrap();
        }
        let m1_short_id = crate::short::id(&msg1.id.0);
        let m1_log_line = serde_json::json!({
            "type": "message",
            "group": group,
            "id": m1_short_id,
            "from": { "fp": alice.fp },
            "content": text1,
            "urgent": true,
            "at": crate::short::iso(lmk_proto::clock::now()),
        });
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&log_path).unwrap();
            writeln!(f, "{m1_log_line}").unwrap();
            f.sync_data().unwrap();
        }

        // Restart detached Bob: replay MUST reconstruct `M1` in `held`, deliver `M2` + `"removed"`, and ACK!
        let mut bob2 = world.launch(Config { detached: true, ..world.config("bob", "bob") }, usize::MAX).await;
        let acked = until(
            || async {
                let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                json!(prov.list_prefix(b"node/notify/").unwrap().is_empty())
            },
            |empty| empty.as_bool() == Some(true),
        )
        .await;
        assert_eq!(acked, json!(true), "detached replay must ACK Event::Removed");

        // Verify `log.jsonl` has M1 exactly ONCE (no duplicate), plus M2 and removed!
        let log_entries: Vec<Value> = bob2
            .log()
            .into_iter()
            .filter_map(|l| serde_json::from_str(&l).ok())
            .collect();
        let m1_log_count = log_entries
            .iter()
            .filter(|v| v["type"] == "message" && v["content"] == text1)
            .count();
        assert_eq!(m1_log_count, 1, "M1 must appear exactly once in log.jsonl: {log_entries:?}");
        assert!(
            log_entries.iter().any(|v| v["type"] == "message" && v["content"] == text2),
            "M2 must be logged: {log_entries:?}"
        );
        assert!(
            log_entries.iter().any(|v| v["type"] == "removed" && v["group"] == group),
            "removed must be logged: {log_entries:?}"
        );

        // Verify detached `held` table contains `[M1, M2, removed]` in exact seq order!
        let held_lines: Vec<Value> = {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            let mut stmt = conn.prepare("SELECT line FROM held ORDER BY seq ASC").unwrap();
            stmt.query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .map(|r| serde_json::from_str(&r.unwrap()).unwrap())
                .collect()
        };
        let h1 = held_lines
            .iter()
            .position(|v| v["type"] == "message" && v["content"] == text1)
            .unwrap_or_else(|| panic!("Neon R10 M1 / Astra R10 M2: M1 MUST be reconstructed in detached held: {held_lines:?}"));
        let h2 = held_lines
            .iter()
            .position(|v| v["type"] == "message" && v["content"] == text2)
            .unwrap_or_else(|| panic!("M2 must be in detached held: {held_lines:?}"));
        let hr = held_lines
            .iter()
            .position(|v| v["type"] == "removed" && v["group"] == group)
            .unwrap_or_else(|| panic!("removed must be in detached held: {held_lines:?}"));
        assert!(
            h1 < h2 && h2 < hr,
            "detached held lines must preserve exact [M1, M2, removed] order: {held_lines:?}"
        );

        bob2.stop().await;
    });
}

/// Round 11 Astra M3: If a crash leaves a complete `removed` JSON object at the end of `log.jsonl` missing ONLY its
/// terminating `\n` while the node notification is still unacknowledged, startup's `forget_old()` discards the
/// unterminated tail, `logged_event_ids` MUST NOT remember that discarded event_id, and replay MUST write a complete
/// newline-terminated `removed` line and ACK cleanly without erasing the record!
#[test]
fn r11_astra_m3_torn_final_newline_replays_removed_without_erasure() {
    local(async {
        let world = world("r11-astra-m3-torn-newline").await;
        let (alice, mut bob, group) = pair(&world).await;
        bob.stop().await;

        alice.cmd(&["remove", "--group", &group, &bob.fp]).await.unwrap();

        // Let Bob's node commit forget() and capture `Event::Removed` (with its real `event_id`) without ACKing it.
        let (mut raw_session, mut raw_events) = world.open_session(world.config("bob", "bob")).await;
        let event_id = loop {
            if let lmk_node::Event::Removed { event_id, .. } =
                tokio::time::timeout(WAIT, raw_events.recv()).await.unwrap().unwrap()
            {
                assert!(event_id > 0);
                break event_id;
            }
        };
        drop(raw_events);
        raw_session.publish();
        raw_session.shutdown().await;
        drop(raw_session);

        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        let log_path = bob_dir.join("log.jsonl");

        // Append a complete `"removed"` JSON object with `event_id` WITHOUT the trailing `\n`!
        let torn_line = serde_json::to_string(&json!({
            "type": "removed",
            "group": group,
            "at": crate::short::iso(lmk_proto::clock::now()),
            "event_id": event_id,
        }))
        .unwrap();
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&log_path).unwrap();
            f.write_all(torn_line.as_bytes()).unwrap();
            f.sync_all().unwrap();
        }

        // Reopen foreground Bob: `forget_old()` discards the unterminated tail, `logged_event_ids` MUST NOT remember
        // `event_id`, and replay MUST re-log the complete newline-terminated `"removed"` record and ACK cleanly!
        let mut bob2 = world.launch(world.config("bob", "bob"), usize::MAX).await;
        let acked = until(
            || async {
                let conn = rusqlite::Connection::open(&db_path).unwrap();
                let count: i64 = conn
                    .query_row("SELECT count(*) FROM acked_notify WHERE event_id = ?1", [event_id as i64], |r| r.get(0))
                    .unwrap();
                json!(count > 0)
            },
            |v| v == &json!(true),
        )
        .await;
        assert_eq!(acked, json!(true), "foreground replay must ACK Event::Removed");

        let final_log = std::fs::read_to_string(&log_path).unwrap();
        assert!(final_log.ends_with('\n'), "replayed log.jsonl must end with a newline");
        let removed_count = final_log
            .lines()
            .filter(|l| {
                serde_json::from_str::<Value>(l)
                    .is_ok_and(|v| v["type"] == "removed" && v["event_id"] == json!(event_id))
            })
            .count();
        assert_eq!(
            removed_count, 1,
            "Astra R11 M3: torn final newline MUST replay and durably log the removed record exactly once: {final_log}"
        );

        bob2.stop().await;
    });
}

/// C-M1: A detached session in ONE group (no second group) that is removed while no reader is attached
/// holds its final message + `removed` line in SQLite `held`, ACKs `node/notify/*`, and MUST NOT delete its
/// directory on stop (`remove_empty_session`) or on GC (`delete_stopped`) until a reader prints them.
#[test]
fn c_m1_detached_session_in_no_group_keeps_held_lines_until_printed() {
    local(async {
        let world = world("cm1-detached-held").await;
        let (alice, mut bob, group) = pair(&world).await;
        bob.stop().await;

        // While Bob is stopped, Alice sends a final urgent message and removes Bob from his ONLY group.
        let final_text = "final-urgent-cm1-single-group";
        alice.cmd(&["send", "--urgent", final_text]).await.unwrap();
        alice.cmd(&["remove", &bob.fp]).await.unwrap();

        // Start Bob detached with NO reader attached; wait until `removed` is logged & `node/notify/*` is ACKed.
        let detached = || Config { detached: true, ..world.config("bob", "bob") };
        let mut bob = world.launch(detached(), usize::MAX).await;
        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        until(
            || async {
                let prov = lmk_core::provider::SqliteProvider::open(&db_path).unwrap();
                let removed_logged = bob.log().into_iter().any(|l| l.contains("\"removed\"") && l.contains(&group));
                json!(removed_logged && prov.list_prefix(b"node/notify/").unwrap().is_empty())
            },
            |done| done.as_bool() == Some(true),
        )
        .await;

        // Stop Bob before any reader attaches: `remove_empty_session` must NOT wipe Bob's directory!
        bob.stop().await;
        assert!(bob_dir.exists(), "C-M1: remove_empty_session must preserve unprinted held lines in 0-group session");
        assert!(crate::store::has_held_lines(&db_path).unwrap(), "held table must still hold final message + removed");

        // GC (`delete_stopped`) from another session must ALSO preserve Bob's directory while `held` is non-empty!
        let other_dir = bob.home.join("sessions").join("other");
        std::fs::create_dir_all(&other_dir).unwrap();
        let warnings = crate::delete_stopped(bob.home.clone(), other_dir).await.unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(bob_dir.exists(), "C-M1: GC delete_stopped must preserve 0-group session with unprinted held lines");

        // Restart Bob detached and attach a reader: it must print `ready`, the final message, and `removed`.
        let mut bob = world.launch(detached(), usize::MAX).await;
        let (mut printed, reading) = attached(&bob);
        assert_eq!(read(&mut printed).await["type"], "ready");
        let got_msg = read(&mut printed).await;
        assert_eq!(got_msg["type"], "message");
        assert_eq!(got_msg["content"], final_text);
        let got_rem = read(&mut printed).await;
        assert_eq!(got_rem["type"], "removed");
        assert_eq!(got_rem["group"], group);

        until(
            || async { json!(crate::store::has_held_lines(&db_path).unwrap()) },
            |has| has.as_bool() == Some(false),
        )
        .await;
        reading.abort();

        // Once all held lines are printed and Bob stops in 0 groups, `remove_empty_session` cleans up cleanly.
        bob.stop().await;
        assert!(!bob_dir.exists(), "C-M1: once held is drained, stopping in 0 groups must delete the session dir");
    });
}

/// C-L3: A malformed or non-UTF8 complete line in `log.jsonl` must not block `Session::open` / `forget_old` /
/// `rewrite_log`, and a malformed file in `<home>/leaves` must not block `deliver()` for valid leaves.
#[test]
fn c_l3_malformed_log_line_and_leave_file_do_not_block_session() {
    local(async {
        let world = world("cl3-malformed").await;
        let (alice, mut bob, group) = pair(&world).await;
        let mut carol = world.start_in("bob", "carol").await;
        let invite = alice.cmd(&["invite", "--group", &group]).await.unwrap()["link"].as_str().unwrap().to_owned();
        carol.cmd(&["join", &invite]).await.unwrap();

        // Part A: malformed + non-UTF8 lines in `log.jsonl` and malformed `held` rows must not block startup or
        // pruning, and are quarantined once to `.bad` files instead of repeating warnings hourly (C-L3 / L7).
        bob.stop().await;
        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let log_path = bob_dir.join("log.jsonl");
        let now_iso = crate::short::iso(lmk_proto::clock::now());
        let fresh_line = json!({ "type": "warning", "text": "keep-fresh", "at": now_iso }).to_string();
        let expired_line = json!({ "type": "warning", "text": "drop-expired", "at": "2000-01-01T00:00:00Z" }).to_string();
        let bad_json = "{not-valid-json";
        let bad_utf8 = b"corrupt-\xff-utf8";
        {
            let mut raw = Vec::new();
            for line in [expired_line.as_bytes(), bad_json.as_bytes(), bad_utf8, fresh_line.as_bytes()] {
                raw.extend_from_slice(line);
                raw.push(b'\n');
            }
            std::fs::write(&log_path, &raw).unwrap();
            let db = crate::store::open(&bob_dir.join("session.db")).unwrap();
            db.execute("INSERT INTO held (seq, line) VALUES (999, '{not-valid-held')", []).unwrap();
        }
        let mut bob = world.start_in("bob", "bob").await;
        let warn1 = bob.expect("warning").await;
        let warn2 = bob.expect("warning").await;
        let texts = [
            warn1["text"].as_str().unwrap_or_default(),
            warn2["text"].as_str().unwrap_or_default(),
        ];
        assert!(texts.iter().any(|t| t.contains("log.jsonl.bad")), "{texts:?}");
        assert!(texts.iter().any(|t| t.contains("held.bad")), "{texts:?}");
        let rewritten = std::fs::read(&log_path).unwrap();
        assert!(!rewritten.windows(b"drop-expired".len()).any(|w| w == b"drop-expired"), "valid expired line must still be pruned");
        assert!(rewritten.windows(b"keep-fresh".len()).any(|w| w == b"keep-fresh"), "valid fresh line must remain");
        assert!(!rewritten.windows(bad_json.len()).any(|w| w == bad_json.as_bytes()), "malformed JSON line must be removed from log.jsonl");
        assert!(!rewritten.windows(bad_utf8.len()).any(|w| w == bad_utf8), "non-UTF8 line must be removed from log.jsonl");
        let bad_log = std::fs::read(bob_dir.join("log.jsonl.bad")).unwrap();
        assert!(bad_log.windows(bad_json.len()).any(|w| w == bad_json.as_bytes()), "malformed JSON must be quarantined to log.jsonl.bad");
        assert!(bad_log.windows(bad_utf8.len()).any(|w| w == bad_utf8), "non-UTF8 must be quarantined to log.jsonl.bad");
        let bad_held = std::fs::read_to_string(bob_dir.join("held.bad")).unwrap();
        assert!(bad_held.contains("{not-valid-held"), "malformed held row must be quarantined to held.bad");
        assert!(!crate::store::has_held_lines(&bob_dir.join("session.db")).unwrap(), "quarantined malformed held row must be deleted from held");

        // Part B: malformed file in `<home>/leaves` must be quarantined once to `.<name>.bad` and not block valid leaves.
        bob.cmd(&["leave"]).await.unwrap();
        bob.stop().await;
        let leaves_dir = bob.home.join("leaves");
        crate::cli::private_dir(&leaves_dir).unwrap();
        let corrupt_leave = leaves_dir.join("corrupt-leave");
        std::fs::write(&corrupt_leave, b"{not-a-leave").unwrap();
        let bob_leave = {
            let prov = lmk_core::provider::SqliteProvider::open(&bob_dir.join("session.db")).unwrap();
            lmk_node::leaves(&prov).unwrap().into_iter().next().expect("bob has a signed leave")
        };
        crate::keep_leave(&leaves_dir, &bob_leave).unwrap();
        let valid_leave_path = leaves_dir.join(lmk_node::fp(&bob_leave.sig.0));
        assert!(valid_leave_path.exists());

        // Carol joins a new group to trigger `publish_strict()` -> `deliver()`.
        carol.cmd(&["invite"]).await.unwrap();
        let warn = carol.expect("warning").await;
        assert!(warn["text"].as_str().unwrap_or_default().contains(".corrupt-leave.bad"), "{warn}");
        // Carol received Bob's valid leave and removed Bob (or queued removal) via `take_leaves`; verify Bob is
        // removed from `group` (meaning `take_leaves` consumed Bob's valid leave despite `corrupt-leave`).
        until(
            || async {
                let members = carol.cmd(&["members", "--group", &group, "--all"]).await.unwrap();
                json!(!members["members"].as_array().unwrap().iter().any(|m| m["fp"] == bob.fp))
            },
            |gone| gone.as_bool() == Some(true),
        )
        .await;
        assert!(!corrupt_leave.exists(), "malformed leave file must be quarantined aside");
        assert!(leaves_dir.join(".corrupt-leave.bad").exists(), "quarantined malformed leave must exist as dotfile");
    });
}

/// C-L4: Pre-removal attachments are deleted immediately on departure (`complete_forget`), while attachments on
/// `final_messages` delivered with `Event::Removed` remain readable on disk and are cleaned up after `KEEP` (7 days).
#[test]
fn c_l4_pre_removal_attachments_deleted_on_departure_while_final_attachments_survive_until_keep() {
    local(async {
        let world = world("cl4-attachments").await;
        let (alice, mut bob, group) = pair(&world).await;
        bob.cmd(&["invite"]).await.unwrap();

        // 1. Pre-removal attachment delivered while Bob is in the group.
        let pre_file = world.root.path().join("pre.bin");
        std::fs::write(&pre_file, b"pre-removal-payload").unwrap();
        alice.cmd(&["send", "--group", &group, "--urgent", "--attach", pre_file.to_str().unwrap(), "pre-msg"]).await.unwrap();
        let pre_ev = bob.expect("message").await;
        let pre_path = PathBuf::from(pre_ev["attachment"]["path"].as_str().unwrap());
        assert!(pre_path.is_file(), "pre-removal attachment must be saved while in group");
        bob.stop().await;

        // 2. Final-message attachment delivered atomically with `Event::Removed`.
        let final_file = world.root.path().join("final.bin");
        std::fs::write(&final_file, b"final-removal-payload").unwrap();
        alice.cmd(&["send", "--group", &group, "--urgent", "--attach", final_file.to_str().unwrap(), "final-msg"]).await.unwrap();
        alice.cmd(&["remove", &bob.fp]).await.unwrap();

        let mut bob2 = world.launch(world.config("bob", "bob"), usize::MAX).await;
        let final_ev = bob2.expect("message").await;
        assert_eq!(final_ev["content"], "final-msg");
        let final_path = PathBuf::from(final_ev["attachment"]["path"].as_str().unwrap());
        bob2.expect("removed").await;
        bob2.stop().await;

        assert!(!pre_path.exists(), "C-L4: pre-removal attachment must be deleted immediately on departure");
        assert_eq!(
            std::fs::read(&final_path).unwrap(),
            b"final-removal-payload",
            "C-L4: final-message attachment must remain readable after removal"
        );

        // 3. Age the departed group's `taken` row past `KEEP` (7 days) and verify `forget_old` cleans it up.
        let bob_dir = session_dir(&bob.home, "bob").unwrap();
        let db_path = bob_dir.join("session.db");
        let old_ms = lmk_proto::clock::now().saturating_sub(8 * 24 * 3600 * 1000);
        rusqlite::Connection::open(&db_path)
            .unwrap()
            .execute("UPDATE taken SET at = ?1", [old_ms])
            .unwrap();
        let mut bob3 = world.launch(world.config("bob", "bob"), usize::MAX).await;
        assert!(!final_path.exists(), "C-L4: final-message attachment must be deleted after KEEP (7 days)");
        bob3.stop().await;
    });
}

#[tokio::test]
async fn plane1_https_post_and_fetch_enforce_bounds_before_extending_and_preserve_404_unsupported() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::{Read, Write};

    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = certified.cert.pem();
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()));
    let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    server_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_tls = Arc::new(server_tls);

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    // Serve scripted responses for the 5 requests below.
    let responses: Vec<Vec<u8>> = vec![
        // 1. POST Content-Length > MAX_BODY (server closes without even sending full body).
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            lmk_proto::membership::MAX_BODY + 1
        )
        .into_bytes(),
        // 2. POST chunked body > MAX_BODY (no Content-Length).
        {
            let size = lmk_proto::membership::MAX_BODY + 1;
            let mut resp = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{size:x}\r\n")
                .into_bytes();
            resp.resize(resp.len() + size, b'a');
            resp.extend_from_slice(b"\r\n0\r\n\r\n");
            resp
        },
        // 3. POST 404 -> Unsupported.
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        // 4. GET directory Content-Length > MAX_BYTES.
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            lmk_proto::directory::MAX_BYTES + 1
        )
        .into_bytes(),
        // 5. GET directory chunked body > MAX_BYTES.
        {
            let size = lmk_proto::directory::MAX_BYTES + 1;
            let mut resp = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{size:x}\r\n")
                .into_bytes();
            resp.resize(resp.len() + size, b'b');
            resp.extend_from_slice(b"\r\n0\r\n\r\n");
            resp
        },
    ];

    let server_thread = std::thread::spawn(move || {
        for raw_resp in responses {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(server_tls.clone()).unwrap();
            let mut tls_stream = rustls::Stream::new(&mut conn, &mut tcp);
            let mut req_buf = [0u8; 1024];
            let _ = tls_stream.read(&mut req_buf);
            let _ = tls_stream.write_all(&raw_resp);
            let _ = tls_stream.flush();
            conn.send_close_notify();
            let _ = conn.write_tls(&mut tcp);
        }
    });

    let home = tempfile::tempdir().unwrap();
    let roots = lmk_carrier::root_store_from_pem(Some(cert_pem.as_bytes())).unwrap();
    let network = crate::Network::with_roots(home.path(), roots, EgressPolicy::AllowLoopback, None).unwrap();
    let domain = format!("localhost:{port}");

    // 1. POST Content-Length > MAX_BODY.
    let err1 = (network.post)(domain.clone(), "/membership/6/heads", b"{}".to_vec())
        .await
        .expect_err("oversized Content-Length reply must fail");
    assert!(err1.to_string().contains("sent more than a reply may be"), "{err1:#}");

    // 2. POST chunked > MAX_BODY.
    let err2 = (network.post)(domain.clone(), "/membership/6/heads", b"{}".to_vec())
        .await
        .expect_err("oversized chunked reply must fail");
    assert!(err2.to_string().contains("sent more than a reply may be"), "{err2:#}");

    // 3. POST 404 -> Unsupported.
    let err3 = (network.post)(domain.clone(), "/membership/6/heads", b"{}".to_vec())
        .await
        .expect_err("404 must yield Unsupported");
    assert!(err3.is::<lmk_membership::Unsupported>(), "{err3:#}");

    // 4. GET directory Content-Length > MAX_BYTES (cached() returns Err when no fallback exists).
    let err4 = (network.resolve)(domain.clone())
        .await
        .expect_err("oversized Content-Length directory must fail");
    assert!(err4.to_string().contains("at most 64 KB"), "{err4:#}");

    // Wait past RETRY? No, `cached()` has a 60s RETRY cooldown on failure for the same domain,
    // so test case 5 directly via `crate::fetch` with `HttpTransport`!
    let p1_roots = lmk_carrier::root_store_from_pem(Some(cert_pem.as_bytes())).unwrap();
    let p1_tls = lmk_carrier::build_tls_config_from_roots(p1_roots).unwrap();
    let p1 = lmk_carrier::HttpTransport::new(p1_tls, EgressPolicy::AllowLoopback, None).unwrap();
    let direct_fetch = crate::fetch(p1, Duration::from_secs(5));
    let err5 = direct_fetch(domain)
        .await
        .expect_err("oversized chunked directory must fail");
    assert!(err5.to_string().contains("at most 64 KB"), "{err5:#}");

    server_thread.join().unwrap();
}

