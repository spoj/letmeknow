//! The session process: this session's node, the requests it answers, and what it delivers: every event goes to its log,
//! and what concerns the agent is printed too, or, detached, goes to the reader attached, or waits for the next one.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use lmk_node::{Event, Member, Message, Node, RECENT, Seen, fp};
use lmk_proto::Bytes;
use lmk_proto::group::{Attachment, Carrier, ChatMessage, PROTOCOL, RouteHeader, Service, Settings, UPDATE, fingerprint};
use lmk_proto::links::Invite;
use lmk_proto::peer::MAX_INTRO;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::cli::{Action, Channel, Rejection, Request, private_file, sync_parent_dir};
use crate::lock::SessionLock;
use crate::{policy, routing, short, store};

/// How often a session forgets the messages it took in more than H ago, and hands its node the machine's leaves.
const FORGET: Duration = Duration::from_secs(3600);
/// How long the log keeps a line of no group the session is in, in days.
const KEEP: u64 = 7;
/// Upper bound on catching up a group's membership log when a command names a member not yet in local state.
const CATCHUP: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct Config {
    pub dir: PathBuf,
    /// The domain of the membership service for groups this session creates.
    pub membership: String,
    pub transport: String,
    /// Whether it runs without a reader of its own: what concerns the agent goes to the reader attached, or waits for one.
    pub detached: bool,
}

/// Handle given to an attached detached-session reader.
///
/// The session uses SQLite `held` as the sole backlog: `wake` notifies the reader when new rows are
/// inserted, `closed` resolves when the session shuts down, and `_alive` keeps the reader's
/// attachment slot active until dropped.
pub struct AttachedReader {
    pub ready: String,
    pub wake: Arc<Notify>,
    closed: watch::Receiver<bool>,
    _alive: Arc<()>,
}

impl AttachedReader {
    /// Resolves once the session shuts down or is dropped.
    pub async fn closed(&mut self) {
        if *self.closed.borrow() {
            return;
        }
        while self.closed.changed().await.is_ok() {
            if *self.closed.borrow() {
                return;
            }
        }
    }
}

struct ReaderSlot {
    alive: Weak<()>,
    wake: Arc<Notify>,
}

/// What arrives on a command channel: a request, and where its answer goes; or a reader attaching, fetching the next
/// held line, or acknowledging one it printed.
pub enum Inbound {
    Request(String, Request, oneshot::Sender<Value>),
    /// A reader attaches; receives its handle or an error explaining why attachment was refused.
    Attach(String, Option<String>, oneshot::Sender<Result<AttachedReader, String>>),
    /// Fetch the lowest-`seq` held line from SQLite, one at a time.
    NextHeld(String, oneshot::Sender<Option<(i64, String)>>),
    /// The held line of this seq was printed by a reader.
    Printed(i64),
    /// A route was retired on disk; clear its queued wakes and withdraw its intro if inactive.
    Retire(String, oneshot::Sender<Value>),
    /// Check transport settings and fetch the driver's `ready` payload without attaching a reader.
    Probe(Option<String>, oneshot::Sender<Result<String, String>>),
}

/// What work the session loop started gave: a request's answer, and where it goes; or, with no request, warnings to
/// print.
enum Answered {
    Request(Result<Value>, oneshot::Sender<Value>),
    Sent(Result<(Value, Bytes)>, Bytes, oneshot::Sender<Value>),
}

/// Output format is independent of the durable work to finish after logging.
type PendingOut = (Value, Wake, Receipt);
enum Receipt {
    None,
    Message { group: Bytes, id: Bytes },
    Notification { event_id: u64, ack_allowed: bool },
}
enum Wake {
    All,
    Targets(BTreeSet<String>),
}

pub struct Session {
    db: Connection,
    node: Node,
    /// The membership service of the groups it creates.
    membership: Service,
    /// The invite secrets it is joining by.
    joining: Rc<RefCell<HashSet<Vec<u8>>>>,
    /// The session's lock, held while this process runs it.
    _held: Arc<SessionLock>,
    /// The localhost command-channel accept task, aborted on shutdown.
    channel: Option<Channel>,
    /// When the session next forgets the messages it took in more than H ago.
    forget_at: Instant,
    /// The groups last mirrored to `groups.json`.
    groups: Vec<Bytes>,
    /// The machine's leaves, which its sessions hand their nodes, and bring as they join a group they left by themselves:
    /// `leaves` in the home this session's directory is in.
    leaves: PathBuf,
    config: Config,
    out: Vec<PendingOut>,
    /// The reader attached to this detached session, while one is.
    readers: HashMap<String, ReaderSlot>,
    /// Signals attached readers that the session is shutting down.
    closed: watch::Sender<bool>,
    /// The last held line's seq, never one again while this process runs: SQLite gives a deleted last row's again, and a
    /// reader's word that it printed a line would then let a later one go.
    held_seq: i64,
    /// Work in flight: the loop takes each as it finishes, and never waits on one.
    running: JoinSet<Answered>,
}

fn in_immediate_tx(db: &Connection, f: impl FnOnce() -> rusqlite::Result<()>) -> Result<()> {
    db.execute_batch("BEGIN IMMEDIATE")?;
    match f() {
        Ok(()) => Ok(db.execute_batch("COMMIT")?),
        Err(err) => {
            let _ = db.execute_batch("ROLLBACK");
            Err(err.into())
        }
    }
}

fn b64(bytes: &[u8]) -> String {
    serde_json::to_value(Bytes(bytes.to_vec())).expect("JSON").as_str().expect("a string").to_owned()
}

/// Snapshot of per-group retention cutoffs and an optional removed group for one [`Session::prune`]
/// pass, shared by log rewriting and held-backlog pruning.
struct RetentionPolicy {
    cutoffs: std::collections::HashMap<String, String>,
    default_cutoff: String,
    gone: Option<String>,
}

impl RetentionPolicy {
    fn snapshot(node: &Node, gone: Option<&Bytes>, now: u64) -> Result<Self> {
        let cutoff = |days: u64| short::iso(now.saturating_sub(days * 24 * 3600 * 1000));
        let mut cutoffs = std::collections::HashMap::new();
        for gid in node.groups() {
            let Ok(settings) = node.settings(&gid.0) else { continue };
            cutoffs.insert(b64(&gid.0), cutoff(settings.carry as u64));
        }
        Ok(Self {
            cutoffs,
            default_cutoff: cutoff(KEEP),
            gone: gone.map(|gid| b64(&gid.0)),
        })
    }

    fn keeps(&self, line: &str) -> Result<bool> {
        let item: Value = serde_json::from_str(line)?;
        let group = item["group"].as_str();
        if group.is_some()
            && group == self.gone.as_deref()
            && item["type"].as_str() != Some("send_failed")
        {
            return Ok(false);
        }
        Ok(item["at"].as_str().unwrap_or_default() >= group.and_then(|group| self.cutoffs.get(group)).unwrap_or(&self.default_cutoff).as_str())
    }
}

impl Session {
    pub async fn open(config: Config, db: Connection, node: Node, held: Arc<SessionLock>, membership: Service) -> Result<Self> {
        let held_seq = db.query_row("SELECT coalesce(max(seq), 0) FROM held", [], |row| row.get(0))?;
        let (closed, _) = watch::channel(false);
        let groups = node.groups();
        let mut session = Self {
            db,
            groups,
            leaves: config.dir.parent().and_then(Path::parent).expect("a session's directory is in its home's sessions").join("leaves"),
            node,
            membership,
            joining: Rc::default(),
            _held: held,
            channel: None,
            forget_at: Instant::now() + FORGET,
            config,
            out: Vec::new(),
            readers: HashMap::new(),
            closed,
            held_seq,
            running: JoinSet::new(),
        };
        // A crash after the node's acknowledgement can leave a local snapshot behind.
        for event in store::saved_removals(&session.db)? {
            if !session.node.notification_pending(event)? { session.release_final_routes(event)?; }
        }
        routing::prune_abandoned(&session.config.dir)?;
        session.retire_routes()?;
        session.deliver();
        session.forget_old()?;
        if let Err(error) = session.write_groups() {
            session.warn(format!("writing this session's groups: {error:#}"));
        }
        for gid in session.node.groups() {
            // What was delivered and not shown, as when the session stopped before logging it or could not save its file.
            // Only skip if the group was concurrently forgotten during startup (its unshown finals are carried in
            // `Event::Removed`); propagate genuine SQLite/storage read errors for active groups.
            let messages = match session.node.messages(&gid.0) {
                Ok(messages) => messages,
                Err(_) if !session.node.groups().contains(&gid) => continue,
                Err(err) => return Err(err),
            };
            for message in messages {
                if message.payload["type"] == "message" {
                    let shown = match session.node.shown(&gid.0, &message.id.0) {
                        Ok(shown) => shown,
                        Err(_) if !session.node.groups().contains(&gid) => break,
                        Err(err) => return Err(err),
                    };
                    if shown {
                        continue;
                    }
                    // If dispatch already committed to `taken` and `held` before a crash, finish
                    // marking the node record shown without re-logging or re-waking local inboxes.
                    if session.dispatched(&message.id.0)? {
                        match session.show(&gid, &message.id.0) {
                            Ok(()) => {}
                            Err(_) if !session.node.groups().contains(&gid) => break,
                            Err(err) => return Err(err),
                        }
                        continue;
                    }
                    session.received(&message)?;
                }
            }
        }
        Ok(session)
    }

    /// Mirrors `node.groups()` to write-only `groups.json` when changed, and hands the node the
    /// machine's leaves once it joins a new group. Departed-group cleanup is triggered solely by
    /// `Event::Removed`.
    pub(crate) fn publish(&mut self) {
        let groups = self.node.groups();
        if groups == self.groups {
            return;
        }
        let joined = groups.iter().any(|gid| !self.groups.contains(gid));
        let prev = std::mem::replace(&mut self.groups, groups);
        if let Err(error) = self.write_groups() {
            self.groups = prev;
            self.warn(format!("writing this session's groups: {error:#}"));
        }
        if joined {
            self.deliver();
        }
    }

    /// Hands the node the machine's leaves (`crate::keep_leave`), and deletes those of its groups that name a membership
    /// that ended.
    fn deliver(&mut self) {
        let delivered = || -> Result<()> {
            let mut leaves = Vec::new();
            // One is deleted meanwhile as another session found its membership ended; a file whose name begins with a dot is
            // being written.
            for entry in std::fs::read_dir(&self.leaves).into_iter().flatten().flatten() {
                if !entry.file_name().to_string_lossy().starts_with('.')
                    && let Ok(bytes) = std::fs::read(entry.path())
                    && let Ok(leave) = serde_json::from_slice(&bytes)
                {
                    leaves.push(leave);
                }
            }
            for ended in self.node.take_leaves(leaves)? {
                match std::fs::remove_file(self.leaves.join(fp(&ended.sig.0))) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
                    _ => {}
                }
            }
            Ok(())
        };
        if let Err(error) = delivered() {
            self.warn(format!("handing the node this machine's leaves: {error:#}"));
        }
    }

    fn write_groups(&self) -> Result<()> {
        let groups: Vec<String> = self.groups.iter().map(|gid| b64(&gid.0)).collect();
        private_file(&self.config.dir.join("groups.json"), serde_json::to_string(&groups).expect("JSON").as_bytes())
    }

    fn touch_groups(&mut self) -> Result<()> {
        let path = self.config.dir.join("groups.json");
        match std::fs::File::options().write(true).open(&path) {
            Ok(file) => Ok(file.set_modified(SystemTime::now())?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => self.write_groups(),
            Err(error) => Err(error.into()),
        }
    }

    pub fn tick(&mut self) {
        self.forget_at = Instant::now() + FORGET;
        if let Err(error) = self.touch_groups() {
            self.warn(format!("marking that this session runs: {error:#}"));
        }
        if let Err(error) = self.forget_old() {
            self.warn(format!("forgetting old messages: {error:#}"));
        }
        if let Err(error) = routing::prune_abandoned(&self.config.dir) {
            self.warn(format!("pruning abandoned terminal routes: {error:#}"));
        }
        self.deliver();
    }

    fn retire_route(&mut self, route: &str) -> Result<()> {
        if route.is_empty() {
            return Ok(());
        }
        let dir = &self.config.dir;
        if !routing::live(dir, route) {
            for gid in self.node.groups() {
                self.node.edit_routes(&gid.0, |listed| { listed.remove(route); })?;
            }
        }
        if !routing::addressable(dir, route)?
            && self.db.execute("DELETE FROM held WHERE route=?", [route])? > 0
        {
            self.node.scrub()?;
        }
        self.readers.retain(|_, slot| slot.alive.strong_count() > 0);
        Ok(())
    }

    fn retire_routes(&mut self) -> Result<()> {
        // Only advertised or queued addresses have state to retire. Empty parked
        // inboxes need no filesystem probes when an unrelated reader exits.
        let dir = &self.config.dir;
        for gid in self.node.groups() {
            self.node.edit_routes(&gid.0, |listed| listed.retain(|id, _| routing::live(dir, id)))?;
        }
        let mut stmt = self.db.prepare("SELECT DISTINCT route FROM held WHERE route != ''")?;
        let queued = stmt.query_map([], |row| row.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        for route in queued {
            if !routing::addressable(dir, &route)? {
                self.db.execute("DELETE FROM held WHERE route=?", [&route])?;
            }
        }
        self.readers.retain(|_, slot| slot.alive.strong_count() > 0);
        Ok(())
    }

    fn log_path(&self) -> PathBuf {
        self.config.dir.join("log.jsonl")
    }

    /// Include current group IDs on each attach so launchers need not enumerate other terminals.
    fn ready(&self) -> Result<Value> {
        // Termux may run a program through Android's linker, which /proc/self/exe then names; it names the program in
        // TERMUX_EXEC__PROC_SELF_EXE.
        let bin = std::env::var_os("TERMUX_EXEC__PROC_SELF_EXE").map_or_else(std::env::current_exe, |exe| Ok(exe.into()))?;
        Ok(json!({
            "type": "ready", "fp": fp(&self.node.key().0), "bin": bin, "membership": self.config.membership,
            "log": self.log_path(), "groups": self.node.groups()
        }))
    }

    /// Logs what is waiting, made short and stamped with when, and prints what wakes the agent, a message's content cut
    /// (`short::cut`): detached, it holds them for its reader. A message is delivered, and marked shown, once its line is
    /// synced to the log, whether or not it prints. Answers false once a line cannot be printed.
    pub fn emit(&mut self, print: &mut impl FnMut(String) -> std::io::Result<()>) -> Result<bool> {
        let out = std::mem::take(&mut self.out);
        if out.is_empty() {
            return Ok(true);
        }
        let at = short::iso(lmk_proto::clock::now());
        let items: Vec<Value> = out
            .iter()
            .map(|(item, _, receipt)| {
                let mut item = item.clone();
                item["at"] = json!(at);
                if let Receipt::Notification { event_id, .. } = receipt {
                    item["event_id"] = json!(event_id);
                }
                short::compact(&mut item);
                item
            })
            .collect();
        append(&self.log_path(), items.iter().map(|item| format!("{}\n", short::line(item))).collect::<String>().as_bytes()).context("writing the log")?;
        let mut lines = Vec::new();
        let mut active = BTreeSet::from([String::new()]);
        let mut routes = active.clone();
        // Most events have zero or one local target. Probe just that inbox. Enumerate
        // once for batches and fan-out so peer-supplied lists cannot force unbounded probes.
        if let [(_, Wake::Targets(targets), _)] = out.as_slice() && targets.len() <= 1 {
            if let Some(id) = targets.first() && routing::addressable(&self.config.dir, id)? {
                routes.insert(id.clone());
            }
        } else {
            for (id, live, _) in routing::routes(&self.config.dir)? {
                if live { active.insert(id.clone()); }
                routes.insert(id);
            }
        }
        for ((_, wake, receipt), mut item) in out.iter().zip(items) {
            let targets = match wake { Wake::All => &active, Wake::Targets(set) => set };
            short::cut(&mut item);
            let line = short::line(&item);
            // The dispatch marker and all applicable inbox inserts commit together. The
            // node's shown bit may lag this transaction across a process crash.
            let tx = self.db.unchecked_transaction()?;
            if let Receipt::Message { id, .. } = receipt
                && tx.execute("UPDATE taken SET dispatched=1 WHERE id=? AND dispatched=0", [&id.0])? == 0 {
                continue;
            }
            for route in targets.intersection(&routes) {
                if route.is_empty() && !self.config.detached {
                    lines.push(line.clone());
                } else {
                    self.held_seq += 1;
                    tx.execute("INSERT INTO held (seq, line, route) VALUES (?, ?, ?)", params![self.held_seq, line, route])?;
                }
            }
            tx.commit()?;
            for route in targets.intersection(&routes) {
                if let Some(reader) = self.readers.get(route) { reader.wake.notify_one(); }
            }
        }
        for (_, _, receipt) in &out {
            if let Receipt::Message { group, id } = receipt && let Err(error) = self.show(group, &id.0) {
                self.warn(format!("marking a message shown: {error:#}"));
            }
            if let Receipt::Notification { event_id, ack_allowed: true } = *receipt
                && let Err(error) = self.node.ack_notification(event_id).and_then(|_| self.release_final_routes(event_id))
            {
                self.warn(format!("acknowledging notification: {error:#}"));
            }
        }
        for line in lines {
            if print(line).is_err() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn release_final_routes(&self, event: u64) -> Result<()> {
        if store::clear_final_routes(&self.db, event)? { self.node.scrub()?; }
        Ok(())
    }

    fn attach(&mut self, route: String, reply: oneshot::Sender<Result<AttachedReader, String>>) -> Result<()> {
        let device = fp(&self.node.key().0);
        let address = routing::address(&device, &route);
        if self.readers.values().any(|r| r.alive.strong_count() == 0) {
            self.retire_routes()?;
        }
        let refused = if !route.is_empty() && !routing::live(&self.config.dir, &route) {
            Some("unknown or inactive terminal".into())
        } else if route.is_empty() && !self.config.detached {
            Some(format!("session {address} prints to the program that started it; one started with `listen --detached` takes a reader"))
        } else if self.readers.contains_key(&route) {
            Some(format!("session {address} has a reader attached already"))
        } else {
            None
        };
        if let Some(error) = refused {
            let _ = reply.send(Err(error));
            return Ok(());
        }
        let mut ready = self.ready()?;
        if !route.is_empty() {
            ready["device"] = json!(device);
            ready["fp"] = json!(address);
        }
        let wake = Arc::new(Notify::new());
        let alive = Arc::new(());
        let slot = ReaderSlot { alive: Arc::downgrade(&alive), wake: Arc::clone(&wake) };
        let handle = AttachedReader { ready: short::line(&ready), wake, closed: self.closed.subscribe(), _alive: alive };
        self.readers.insert(route, slot);
        let _ = reply.send(Ok(handle));
        Ok(())
    }

    fn next_held(&self, route: &str) -> Result<Option<(i64, String)>> {
        Ok(self.db.query_row("SELECT seq, line FROM held WHERE route=? ORDER BY seq LIMIT 1", [route], |row| Ok((row.get(0)?, row.get(1)?))).optional()?)
    }

    /// Rewrites the log without the lines of `gone` (except `send_failed`), and those older than their
    /// group's H, or than `KEEP` days where the session is in no such group; the lines held for a reader go as theirs in
    /// the log go.
    pub(crate) fn prune(&self, gone: Option<&Bytes>) -> Result<()> {
        let policy = RetentionPolicy::snapshot(&self.node, gone, lmk_proto::clock::now())?;
        self.rewrite_log(&policy)?;
        self.prune_held_batched(&policy)?;
        self.node.scrub()
    }

    fn rewrite_log(&self, policy: &RetentionPolicy) -> Result<()> {
        let path = self.log_path();
        let src = match std::fs::File::open(&path) {
            Ok(src) => src,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let tmp = path.with_file_name(format!(".new-{:016x}", rand::random::<u64>()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let stream_res = (|| -> Result<()> {
            let dst = opts.open(&tmp)?;
            let mut reader = BufReader::new(src);
            let mut writer = BufWriter::new(dst);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                let n = reader.read_until(b'\n', &mut buf)?;
                if n == 0 || !buf.ends_with(b"\n") {
                    // EOF or a last line cut short, as when the disk filled while it was written.
                    break;
                }
                buf.pop();
                if buf.ends_with(b"\r") {
                    buf.pop();
                }
                if std::str::from_utf8(&buf).ok().and_then(|line| policy.keeps(line).ok()) == Some(true) {
                    writer.write_all(&buf)?;
                    writer.write_all(b"\n")?;
                }
            }
            writer.flush()?;
            writer.into_inner().map_err(|err| err.into_error())?.sync_all()?;
            Ok(())
        })();
        if let Err(err) = stream_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        if let Err(err) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err.into());
        }
        sync_parent_dir(&path)?;
        Ok(())
    }

    fn prune_held_batched(&self, policy: &RetentionPolicy) -> Result<()> {
        const HELD_PRUNE_BATCH: i64 = 500;
        let mut cursor = i64::MIN;
        let mut select = self.db.prepare("SELECT seq, line FROM held WHERE seq > ?1 ORDER BY seq LIMIT ?2")?;
        let mut delete = self.db.prepare("DELETE FROM held WHERE seq = ?1")?;
        loop {
            let batch: Vec<(i64, String)> = select
                .query_map(params![cursor, HELD_PRUNE_BATCH], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let count = batch.len();
            let mut drop_seqs = Vec::new();
            for (seq, line) in batch {
                cursor = seq;
                if !policy.keeps(&line).unwrap_or(false) {
                    drop_seqs.push(seq);
                }
            }
            if !drop_seqs.is_empty() {
                in_immediate_tx(&self.db, || {
                    for seq in drop_seqs {
                        delete.execute([seq])?;
                    }
                    Ok(())
                })?;
            }
            if count < HELD_PRUNE_BATCH as usize {
                break;
            }
        }
        Ok(())
    }

    /// Takes a reader attaching, or a request: what may wait on the network goes on in `running`, and is answered once done.
    pub fn handle(&mut self, inbound: Inbound) {
        let (route, request, reply) = match inbound {
            Inbound::Request(route, request, reply) => (route, request, reply),
            Inbound::Attach(route, transport, reader) => {
                if transport.is_some_and(|id| id != self.config.transport) {
                    let _ = reader.send(Err("device is running with different proxy, egress or trust settings; use a separate --home".into()));
                    return;
                }
                if let Err(error) = self.attach(route, reader) {
                    self.warn(format!("attaching a reader: {error:#}"));
                }
                return;
            }
            Inbound::NextHeld(route, reply) => {
                match self.next_held(&route) {
                    Ok(item) => {
                        let _ = reply.send(item);
                    }
                    Err(error) => {
                        self.warn(format!("reading a held line for its reader: {error:#}"));
                    }
                }
                return;
            }
            Inbound::Printed(seq) => {
                let let_go = self.db.execute("DELETE FROM held WHERE seq = ?", [seq]).map_err(anyhow::Error::from).and_then(|_| self.node.scrub());
                if let Err(error) = let_go {
                    self.warn(format!("letting go a line its reader printed: {error:#}"));
                }
                return;
            }
            Inbound::Retire(route, reply) => {
                let result = self.retire_route(&route).map(|()| json!({ "ok": true }));
                self.answer(result, reply);
                return;
            }
            Inbound::Probe(transport, reply) => {
                if transport.is_some_and(|id| id != self.config.transport) {
                    let _ = reply.send(Err("device is running with different proxy, egress or trust settings; use a separate --home".into()));
                    return;
                }
                let _ = reply.send(self.ready().map(|r| short::line(&r)).map_err(|e| format!("{e:#}")));
                return;
            }
        };
        let node = self.node.clone();
        if !route.is_empty() && !routing::live(&self.config.dir, &route) {
            return self.answer(Err(anyhow::anyhow!("unknown or inactive terminal")), reply);
        }
        let answer = match request {
            Request::Members { group, all } => self.resolve(group).and_then(|gid| listed_members(&node, &gid, all)),
            Request::Groups { group } => self.list_groups(group),
            Request::Routes { group } => self.resolve(group).and_then(|gid| {
                let routes = node.routes(&gid.0)?.into_iter().flat_map(|(key, entries)| {
                    entries.into_iter().map(move |(id, intro)| json!({"fp": routing::address(&fp(&key.0), &id), "intro": intro}))
                }).collect::<Vec<_>>();
                Ok(json!({"group": gid, "routes": routes}))
            }),
            Request::Intro { group, text } => self.resolve(group).and_then(|gid| {
                let intro = text.filter(|text| !text.is_empty());
                ensure!(intro.as_ref().is_none_or(|text| text.len() <= MAX_INTRO), "an intro is at most {MAX_INTRO} bytes");
                if route.is_empty() {
                    node.set_intro(&gid.0, intro.clone())?;
                } else {
                    node.edit_routes(&gid.0, |routes| {
                        if let Some(text) = &intro { routes.insert(route, text.clone()); }
                        else { routes.remove(&route); }
                    })?;
                }
                Ok(json!({ "group": b64(&gid.0), "intro": intro }))
            }),
            Request::Send { group, to, only, reply_to, urgent, attach, attach_name, text } => {
                match self.prepare_send(group, to, only, reply_to, urgent, attach.map(|data| (data, attach_name)), text) {
                    Ok(prepared) => {
                        let gid = prepared.gid.clone();
                        _ = self.running.spawn_local(async move { Answered::Sent(send(&node, prepared, route).await, gid, reply) });
                        return;
                    }
                    Err(error) => Err(error),
                }
            }
            Request::Invite { group, for_member, carry, valid, carrier } => {
                let existing_gid = group.map(|group| self.resolve(Some(group))).transpose();
                let membership = self.membership.clone();
                let invite = async move {
                    let existing_gid = existing_gid?;
                    let carrier = if existing_gid.is_none() {
                        match carrier {
                            None => Carrier::Directory,
                            Some(url) => {
                                lmk_proto::carrier::check_carrier_url(&url)?;
                                Carrier::Mailbox { url, rest: Default::default() }
                            }
                        }
                    } else {
                        Carrier::Directory
                    };
                    let target = match for_member {
                        Some(fp) => Some(resolve_known_member(&node, &fp).await?),
                        None => None,
                    };
                    let gid = match existing_gid {
                        Some(gid) => {
                            if let Some(member) = &target {
                                ensure!(!node.members(&gid.0)?.iter().any(|m| m.key == member.key), "{} is a member of {} already", fp(&member.key.0), b64(&gid.0));
                            }
                            gid
                        }
                        None => node.create(Settings {
                            protocol: PROTOCOL,
                            carry,
                            update: UPDATE,
                            membership,
                            carrier,
                            admins: vec![],
                            admitted: vec![],
                        })?,
                    };
                    if !node.admin(&gid.0, &node.key().0)? {
                        ensure!(!node.settings(&gid.0)?.admitted.is_empty(), "only an admin can invite new devices to this group");
                    }
                    if !route.is_empty() {
                        node.advertise_route(&gid.0, route)?;
                    }
                    let valid = valid.saturating_mul(60_000);
                    let (invite, expires) = node.invite_with_expiry(&gid.0, valid, target.as_ref().map(|m| &m.key.0[..])).await?;
                    ensure!(invite.hybrid, "invite creation did not produce a hybrid link");
                    Ok(json!({ "group": b64(&gid.0), "link": invite.link(), "expires": short::iso(expires), "for": target.map(|m| fp(&m.key.0)) }))
                };
                _ = self.running.spawn_local(async move { Answered::Request(invite.await, reply) });
                return;
            }
            Request::Join { link } => {
                let (joining, leaves) = (self.joining.clone(), self.leaves.clone());
                _ = self.running.spawn_local(async move { Answered::Request(join(&node, &joining, &leaves, &link, route).await, reply) });
                return;
            }
            Request::Remove { group, device, members } => {
                let gid = self.resolve(group);
                let remove = async move {
                    let gid = gid?;
                    node.caught_up(&gid.0).await?;
                    let keys = match device {
                        Some(device) => vec![member_by_fp(&node, &gid, &device)?.key],
                        None => members.iter().map(|m| Ok(member_by_fp(&node, &gid, m)?.key)).collect::<Result<Vec<_>>>()?,
                    };
                    ensure!(!keys.contains(&node.key()), "to leave a group, use `leave`");
                    node.remove(&gid.0, &keys).await?;
                    Ok(json!({ "group": b64(&gid.0), "removed": keys.iter().map(|key| fp(&key.0)).collect::<Vec<_>>() }))
                };
                _ = self.running.spawn_local(async move { Answered::Request(remove.await, reply) });
                return;
            }
            Request::Admins { group, action, keys } => return self.lists(group, false, action, keys, reply),
            Request::Admitted { group, action, keys } => return self.lists(group, true, action, keys, reply),
            Request::Carrier { group, target } => {
                let gid = self.resolve(group);
                let carrier_req = async move {
                    let gid = gid?;
                    if let Some(target) = target {
                        let next = if target == "directory" {
                            Carrier::Directory
                        } else {
                            let canonical = lmk_proto::carrier::check_carrier_url(&target)?;
                            Carrier::Mailbox { url: canonical, rest: Default::default() }
                        };
                        node.set_carrier(&gid.0, next).await?;
                    }
                    let mode = match node.settings(&gid.0)?.carrier {
                        Carrier::Directory => "directory",
                        Carrier::Mailbox { .. } => "mailbox",
                        _ => "unknown",
                    };
                    Ok(json!({ "group": b64(&gid.0), "carrier": node.carrier(&gid.0)?, "mode": mode }))
                };
                _ = self.running.spawn_local(async move { Answered::Request(carrier_req.await, reply) });
                return;
            }
            Request::Leave { group, end } => {
                let gid = self.resolve(group);
                let leave = async move {
                    let gid = gid?;
                    if end {
                        node.remove_others(&gid.0).await?;
                    }
                    let mut answer = match node.leave(&gid.0)? {
                        None => json!({ "group": b64(&gid.0), "left": true }),
                        Some(_) => json!({ "group": b64(&gid.0), "pending": true }),
                    };
                    if end {
                        answer["ended"] = json!(true);
                    }
                    Ok(answer)
                };
                _ = self.running.spawn_local(async move { Answered::Request(leave.await, reply) });
                return;
            }
        };
        self.answer(answer, reply);
    }

    /// Answers with the group's admins and admitted devices, after it changes, with `action`, its admins, or its admitted
    /// devices, as it says, in one commit: by `keys`, each a whole key in hex, or a unique beginning of the fingerprint of a
    /// member or its device to add (a device's only, to the admitted devices), or of a key to remove.
    fn lists(&mut self, group: Option<String>, admitted: bool, action: Option<Action>, keys: Vec<String>, reply: oneshot::Sender<Value>) {
        let (node, gid) = (self.node.clone(), self.resolve(group));
        let lists = async move {
            let gid = gid?;
            if let Some(action) = action {
                node.caught_up(&gid.0).await?;
                let (settings, members) = (node.settings(&gid.0)?, node.members(&gid.0)?);
                let known: Vec<Bytes> = match (action, admitted) {
                    (Action::Add, _) => members.iter().map(|m| m.key.clone()).collect(),
                    (Action::Remove, false) => settings.admins,
                    (Action::Remove, true) => settings.admitted,
                };
                let named = keys_named(&keys, &known)?;
                node.change_settings(&gid.0, |settings| {
                    let list = if admitted { &mut settings.admitted } else { &mut settings.admins };
                    list.retain(|key| action == Action::Add || !named.contains(key));
                    list.extend(named.iter().filter(|key| action == Action::Add && !list.contains(key)).cloned().collect::<Vec<_>>());
                })
                .await?;
            }
            listed_lists(&node, &gid)
        };
        _ = self.running.spawn_local(async move { Answered::Request(lists.await, reply) });
    }

    /// This session's groups, or only `group`: each one's settings, active carrier URL, size, the members seen in the
    /// last `RECENT`, its admins and admitted devices, and the sends still pending carrier confirmation (`only_here`).
    fn list_groups(&self, group: Option<String>) -> Result<Value> {
        let now = lmk_node::now();
        let gids = match group {
            Some(group) => vec![self.resolve(Some(group))?],
            None => self.node.groups(),
        };
        let mut groups = Vec::new();
        for gid in gids {
            let settings = self.node.settings(&gid.0)?;
            let presence = self.node.presence(&gid.0)?;
            let only_here: Vec<Value> =
                self.node.only_here(&gid.0)?.iter().map(|(id, payload)| json!({ "what": payload["type"], "id": hex::encode(&id.0) })).collect();
            let lists = listed_lists(&self.node, &gid)?;
            let item = json!({
                "group": b64(&gid.0), "size": presence.len(), "recent": 1 + presence.iter().filter(|(_, seen)| seen.is_some_and(|seen| now.saturating_sub(seen.at) < RECENT)).count(),
                "carry": settings.carry, "membership": settings.membership, "carrier": self.node.carrier(&gid.0)?, "epoch": self.node.epoch(&gid.0)?, "only_here": only_here,
                "admins": lists["admins"], "admitted": lists["admitted"],
            });
            groups.push(item);
        }
        Ok(json!({ "groups": groups }))
    }

    /// The group a request acts on: the one it names by id, or any unique beginning of it, or else the session's one
    /// group.
    fn resolve(&self, group: Option<String>) -> Result<Bytes> {
        let gids = self.node.groups();
        match group {
            Some(group) => {
                let mut found: Vec<Bytes> = gids.into_iter().filter(|gid| !group.is_empty() && b64(&gid.0).starts_with(&group)).collect();
                match found.len() {
                    1 => Ok(found.remove(0)),
                    0 => bail!("unknown group {group}"),
                    _ => bail!("several groups have ids that begin {group}; give more of it"),
                }
            }
            None => match &gids[..] {
                [gid] => Ok(gid.clone()),
                [] => bail!("this session is in no group; create one with `invite`, or join one with `join`"),
                _ => bail!("this session is in several groups; pass --group"),
            },
        }
    }

    fn answer(&mut self, answer: Result<Value>, reply: oneshot::Sender<Value>) {
        // Before the answer, so that `sessions` shows what the request changed.
        self.publish();
        let _ = reply.send(answer.unwrap_or_else(|e| crate::cli::error_response(&e)));
    }

    /// Takes an event of the node.
    pub fn event(&mut self, event: Event) {
        let group = event.group().cloned();
        // The node may tell of a group after the session let go of it, its log lines too: only its `removed` and
        // `send_failed` are logged so a failure right before removal is never dropped.
        if group.as_ref().is_some_and(|gid| !self.node.groups().contains(gid))
            && !matches!(event, Event::Removed { .. } | Event::SendFailed { .. })
        {
            return;
        }
        if let Err(error) = self.on(&event) {
            self.out.push((json!({ "type": "warning", "group": group, "text": format!("{error:#}") }), Wake::All, Receipt::None));
        }
    }

    fn on(&mut self, event: &Event) -> Result<()> {
        let node = self.node.clone();
        let me = node.key();
        let mut receipt = Receipt::None;
        let item = match event {
            Event::Joined { group, member, by } => json!({ "type": "joined", "group": group, "member": describe(&me, member), "by": describe(&me, by) }),
            Event::Left { group, member, by } => json!({ "type": "left", "group": group, "member": describe(&me, member), "by": describe(&me, by) }),
            Event::Removed { event_id, group, by, not_kept, leave, final_messages, final_reply_to_me, .. } => {
                let event_id = *event_id;
                let mut replies = store::final_routes(&self.db, event_id, group, final_messages)?;
                // Mandatory ordering: complete_forget(gid) -> write_groups() -> keep_leave ->
                // emit final_messages + "removed" -> only then node.ack_notification(event_id).
                if !self.node.groups().contains(group) {
                    self.complete_forget(group)?;
                    self.groups = self.node.groups();
                    self.write_groups()?;
                }
                let mut ack_allowed = true;
                if let Some(leave) = leave
                    && let Err(error) = crate::keep_leave(&self.leaves, leave)
                {
                    ack_allowed = false;
                    self.warn(format!("keeping this session's leave: {error:#}"));
                }
                let out_before_finals = self.out.len();
                let reply_to_me_ids: HashSet<&[u8]> = final_reply_to_me.iter().map(|id| id.0.as_slice()).collect();
                for message in final_messages {
                    if message.payload["type"] != "message" || message.sender.key == me {
                        continue;
                    }
                    let reply = replies.remove(&message.id)
                        .or_else(|| reply_to_me_ids.contains(message.id.0.as_slice()).then(String::new));
                    if let Err(err) = self.received_with_reply(message, reply) {
                        self.out.truncate(out_before_finals);
                        return Err(err);
                    }
                }
                if event_id > 0 {
                    receipt = Receipt::Notification { event_id, ack_allowed };
                }
                let not_kept: Vec<String> = not_kept.iter().map(|id| hex::encode(&id.0)).collect();
                json!({ "type": "removed", "group": group, "by": by.as_ref().map(|by| describe(&me, by)), "not_kept": not_kept })
            }
            Event::Message(message) if message.payload["type"] == "message" => {
                if !self.taken(&message.id.0)? {
                    self.received(message)?;
                }
                return Ok(());
            }
            // The others are the node's: invites and leaves.
            Event::Message(_) => return Ok(()),
            Event::Lost(lost) => {
                let members = node.members(&lost.group.0).unwrap_or_default();
                let member = describe_key(&me, &members, &lost.member.key);
                if lost.member.key == me {
                    let messages: Vec<Value> = lost.messages.iter().map(|of| json!({ "from": describe(&me, &of.from), "seqs": of.seqs })).collect();
                    json!({ "type": "lost", "group": lost.group, "member": member, "messages": messages })
                } else {
                    // The others' loss of this session's messages: only those it knows the ids of can be sent again.
                    let ids: Vec<String> = lost.messages.iter().flat_map(|of| &of.ids).map(|id| hex::encode(&id.0)).collect();
                    if ids.is_empty() {
                        return Ok(());
                    }
                    json!({ "type": "lost", "group": lost.group, "member": member, "ids": ids })
                }
            }
            Event::SendFailed { event_id, group, id, reason } => {
                let event_id = *event_id;
                if event_id > 0 {
                    receipt = Receipt::Notification { event_id, ack_allowed: true };
                }
                json!({
                    "type": "send_failed",
                    "group": group,
                    "id": hex::encode(&id.0),
                    "reason": reason,
                })
            }
            Event::Warning { group, text } => json!({ "type": "warning", "group": group, "text": text }),
        };
        let wake = if let Event::SendFailed { group, id, .. } = event
            && let Some(route) = self.source(group, id)?
        {
            Wake::Targets(BTreeSet::from([route]))
        } else if policy::wakes_all(event, &me) {
            Wake::All
        } else {
            Wake::Targets(BTreeSet::new())
        };
        self.out.push((item, wake, receipt));
        Ok(())
    }

    fn complete_forget(&mut self, gid: &Bytes) -> Result<()> {
        let group = json!(gid);
        self.out.retain(|(item, _, _)| item["group"] != group || item["type"] == "send_failed");
        self.db.execute("DELETE FROM taken WHERE gid = ?", [&gid.0])?;
        self.prune(Some(gid))?;
        match std::fs::remove_dir_all(self.attachments_dir(gid)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        self.node.scrub()
    }

    // Messages.

    /// Validates the local parts of a chat send (`group`, `reply_to`, `attach`, `--only`).
    /// Recipient resolution happens asynchronously in [`send`] so an unrecognized `--to` can catch up first.
    #[allow(clippy::too_many_arguments)]
    fn prepare_send(
        &mut self,
        group: Option<String>,
        to: Vec<String>,
        only: bool,
        reply_to: Option<String>,
        urgent: bool,
        attach: Option<(String, String)>,
        text: String,
    ) -> Result<Prepared> {
        let gid = self.resolve(group)?;
        let reply_to = match reply_to {
            Some(id) => {
                let (group, target) = self.find(&id)?;
                ensure!(group == gid, Rejection::InvalidReplyReference(format!("{id} is a message of another group")));
                Some(target)
            }
            None => None,
        };
        let attachment = match attach {
            Some((data, name)) => Some(Attachment { name, data: Bytes(B64.decode(data)?) }),
            None => None,
        };
        if only {
            ensure!(!to.is_empty(), "--only requires at least one --to recipient");
        }
        Ok(Prepared { gid, to, only, reply_to, urgent, attachment, text })
    }

    /// Takes in a chat message, in delivery order: printed, with its attachment saved into a file only this user can read.
    fn local_send(&mut self, gid: &Bytes, id: &Bytes) -> Result<()> {
        if let Some(message) = self.node.message(&gid.0, &id.0)? && !self.dispatched(&id.0)? {
            self.received(&message)?;
        }
        Ok(())
    }

    fn dispatched(&self, id: &[u8]) -> Result<bool> {
        Ok(self.db.query_row("SELECT dispatched FROM taken WHERE id=?", [id], |r| r.get(0)).optional()?.unwrap_or(false))
    }

    fn received(&mut self, message: &Message) -> Result<()> {
        self.received_with_reply(message, None)
    }

    fn received_with_reply(&mut self, message: &Message, final_reply: Option<String>) -> Result<()> {
        let (gid, id, payload) = (&message.group, &message.id, &message.payload);
        ensure!(id.0.len() == 32, "invalid message id");
        let me = self.node.key();
        let header = RouteHeader::decode(&payload["route"]).unwrap_or_default();
        let to: Vec<Bytes> = payload.get("to").and_then(|v| serde::Deserialize::deserialize(v).ok()).unwrap_or_default();
        let urgent = payload["urgent"] == true;
        let active = if urgent { routing::routes(&self.config.dir)? } else { Vec::new() };
        let reply = match &message.reply_to {
            Some(parent) => self.source(gid, parent)?.or(final_reply),
            None => None,
        };
        let targets = policy::targets(&me, &message.sender.key, &to, &header, reply, urgent,
            active.into_iter().filter_map(|(id, live, _)| live.then_some(id)));

        // A malformed optional attachment leaves the text readable. Save valid files
        // before marking the message taken, including files sent between local terminals.
        let attachment = payload.get("attachment").and_then(|v| Attachment::deserialize(v).ok());
        let saved = if let Some(attachment) = attachment {
            let name = attachment.name.replace(|c: char| !c.is_ascii_alphanumeric() && !"._-".contains(c), "-");
            let file = format!("{}-{}", hex::encode(&id.0[..8]), &name[name.len().saturating_sub(200)..]);
            let dir = self.attachments_dir(gid);
            std::fs::create_dir_all(&dir)?;
            let path = dir.join(file);
            private_file(&path, &attachment.data.0)?;
            Some((attachment.name, path))
        } else { None };
        let path = saved.as_ref().map(|(_, path)| path.to_str().context("invalid attachment path")).transpose()?;
        let own = message.sender.key == me;
        self.db.execute("INSERT OR IGNORE INTO taken (id, gid, at, attachment, source) VALUES (?, ?, ?, ?, ?)",
            params![id.0, gid.0, lmk_proto::clock::now(), path, own.then_some(&header.src)])?;
        let item = self.message_item(message, &header, &to, saved);
        self.out.push((item, Wake::Targets(targets), Receipt::Message { group: gid.clone(), id: id.clone() }));
        Ok(())
    }

    fn source(&self, gid: &Bytes, id: &Bytes) -> Result<Option<String>> {
        let stored = self.db.query_row("SELECT source FROM taken WHERE gid=? AND id=? AND source IS NOT NULL",
            params![gid.0, id.0], |r| r.get::<_, String>(0)).optional()?;
        if stored.is_some() { return Ok(stored); }
        Ok(self.node.message(&gid.0, &id.0)?.filter(|m| m.sender.key == self.node.key()).map(|m| RouteHeader::decode(&m.payload["route"]).unwrap_or_default().src))
    }

    /// Forgets the messages taken in more than the group's H ago (or `KEEP` days for departed groups), with the copies
    /// of their attachments and their lines in the log: no member can send them again by then.
    fn forget_old(&self) -> Result<()> {
        self.prune(None)?;
        let now_ms = lmk_proto::clock::now();
        let day_ms = 24 * 3600 * 1000;
        let default_cutoff = now_ms.saturating_sub(KEEP * day_ms);
        let mut cutoffs = std::collections::HashMap::new();
        let mut max_cutoff = default_cutoff;
        for gid in self.node.groups() {
            let Ok(settings) = self.node.settings(&gid.0) else { continue };
            let cutoff = now_ms.saturating_sub(settings.carry as u64 * day_ms);
            max_cutoff = max_cutoff.max(cutoff);
            cutoffs.insert(gid.0, cutoff);
        }
        struct TakenRow {
            id: Vec<u8>,
            gid: Vec<u8>,
            at: u64,
            attachment: Option<String>,
        }
        let rows: Vec<TakenRow> = self
            .db
            .prepare("SELECT id, gid, at, attachment FROM taken WHERE at < ?1")?
            .query_map(params![max_cutoff], |row| {
                Ok(TakenRow { id: row.get(0)?, gid: row.get(1)?, at: row.get(2)?, attachment: row.get(3)? })
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut expired_ids = Vec::new();
        let mut empty_dirs = HashSet::new();
        for TakenRow { id, gid, at, attachment } in rows {
            let cutoff = cutoffs.get(&gid).copied().unwrap_or(default_cutoff);
            if at < cutoff {
                if let Some(path) = attachment {
                    match std::fs::remove_file(&path) {
                        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
                        _ => {}
                    }
                    if !cutoffs.contains_key(&gid)
                        && let Some(parent) = Path::new(&path).parent()
                    {
                        empty_dirs.insert(parent.to_path_buf());
                    }
                }
                expired_ids.push(id);
            }
        }
        if !expired_ids.is_empty() {
            in_immediate_tx(&self.db, || {
                let mut del = self.db.prepare("DELETE FROM taken WHERE id = ?1")?;
                for id in expired_ids {
                    del.execute([id])?;
                }
                Ok(())
            })?;
        }
        for dir in empty_dirs {
            let _ = std::fs::remove_dir(dir);
        }
        Ok(())
    }

    fn taken(&self, id: &[u8]) -> Result<bool> {
        Ok(self.db.query_row("SELECT 1 FROM taken WHERE id = ?", [id], |_| Ok(())).optional()?.is_some())
    }

    /// A chat message as the agent reads it: in delivery order, with what it needed and this session gave up on
    /// (`missing`), and whether messages that needed those were delivered without them (`late`).
    fn message_item(&self, message: &Message, header: &RouteHeader, to: &[Bytes], attachment: Option<(String, PathBuf)>) -> Value {
        let (gid, payload, me) = (&message.group, &message.payload, self.node.key());
        let members = self.node.members(&gid.0).unwrap_or_default();
        let missing: Vec<Value> = message.missing.iter().map(|seqs| json!({ "from": describe_key(&me, &members, &seqs.key), "seqs": seqs.seqs })).collect();
        let id = hex::encode(&message.id.0);
        let mut item = json!({ "type": "message", "group": gid, "id": id, "from": describe(&me, &message.sender), "seq": message.seq });
        if !header.src.is_empty() || message.sender.key == me {
            item["from"] = json!({"fp": routing::address(&fp(&message.sender.key.0), &header.src)});
        }
        if !missing.is_empty() {
            item["missing"] = json!(missing);
        }
        if message.late {
            item["late"] = json!(true);
        }
        if let Some(reply_to) = &message.reply_to {
            item["reply_to"] = json!(hex::encode(&reply_to.0));
        }
        let to: Vec<String> = to.iter().map(|fp| hex::encode(&fp.0)).collect();
        item["content"] = json!(payload["content"].as_str());
        if !to.is_empty() {
            let my_fp = fp(&me.0);
            let described: Vec<Value> = members.iter().map(|m| describe(&me, m)).collect();
            item["to"] = to
                .iter()
                .map(|target_fp| {
                    described
                        .iter()
                        .find(|m| m["fp"] == target_fp.as_str())
                        .cloned()
                        .unwrap_or_else(|| {
                            if target_fp == &my_fp {
                                json!({ "fp": target_fp, "you": true })
                            } else {
                                json!(target_fp)
                            }
                        })
                })
                .collect();
        }
        for (key, route) in &header.dst {
            if item["to"].is_null() { item["to"] = json!([]); }
            item["to"].as_array_mut().unwrap().push(json!({"fp": routing::address(&fp(&key.0), route)}));
        }
        if payload["urgent"] == true {
            item["urgent"] = json!(true);
        }
        if let Some(sent_at) = payload["sent_at"].as_u64() {
            item["sent_at"] = json!(short::iso(sent_at));
        }
        if let Some((name, path)) = attachment {
            item["attachment"] = json!({ "name": name, "path": path });
        }
        item
    }

    /// Marks a delivered message shown, as logged. Its text and attachment are then deleted from the node, unless it is
    /// this session's own, which it keeps to send again.
    fn show(&self, gid: &Bytes, id: &[u8]) -> Result<()> {
        let node = &self.node;
        // Gone when the session left the group meanwhile, with what was waiting to print.
        let Some(message) = node.message(&gid.0, id)? else { return Ok(()) };
        node.mark_shown(&gid.0, &[Bytes(id.to_vec())])?;
        if message.payload["type"] == "message" && message.sender.key != node.key() {
            let mut payload = message.payload;
            payload["content"] = json!("");
            payload.as_object_mut().expect("an object").remove("attachment");
            node.redact(&gid.0, id, payload)?;
        }
        Ok(())
    }

    /// The chat message of this session's groups whose id begins with `id`.
    fn find(&self, id: &str) -> Result<(Bytes, Bytes)> {
        ensure!(
            !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
            Rejection::InvalidReplyReference(format!("no message has an id that begins {id}"))
        );
        // Seek by whole bytes. Check the exact spelling, including a possible final half-byte.
        let prefix = hex::decode(&id[..id.len() / 2 * 2])?;
        let mut found = None;
        for gid in self.node.groups() {
            for candidate in self.node.message_ids_by_prefix(&gid.0, &prefix, "message")? {
                if hex::encode(&candidate.0).starts_with(id) {
                    ensure!(
                        found.is_none(),
                        Rejection::InvalidReplyReference(format!("several messages have ids that begin {id}; give more of it"))
                    );
                    found = Some((gid.clone(), candidate));
                }
            }
        }
        found.ok_or_else(|| Rejection::InvalidReplyReference(format!("no message has an id that begins {id}")).into())
    }

    // Files.

    fn attachments_dir(&self, gid: &Bytes) -> PathBuf {
        self.config.dir.join("attachments").join(hex::encode(&gid.0))
    }

    fn warn(&mut self, text: String) {
        self.out.push((json!({ "type": "warning", "text": text }), Wake::All, Receipt::None));
    }

    /// Registers the command-channel accept task so [`Session::shutdown`] aborts it.
    pub fn set_channel(&mut self, channel: Channel) {
        self.channel = Some(channel);
    }

    pub async fn shutdown(&self) {
        let _ = self.closed.send(true);
        if let Some(channel) = &self.channel {
            channel.abort();
        }
        let _ = std::fs::remove_file(self.config.dir.join("endpoint"));
        let _ = self.node.shutdown().await;
    }

    #[cfg(test)]
    pub(crate) fn node_for_test(&self) -> &Node {
        &self.node
    }
}

/// Joins a group through an invite link, unless a join by the same link is under way: the node shares one KeyPackage
/// per invite. It brings its latest leave of the group in the machine's `leaves`, kept as it left the group by itself.
async fn join(node: &Node, joining: &RefCell<HashSet<Vec<u8>>>, leaves: &Path, link: &str, route: String) -> Result<Value> {
    let invite = Invite::parse(link.trim())?;
    let key = invite.secret.to_vec();
    ensure!(joining.borrow_mut().insert(key.clone()), "this session is joining that already: wait for that join to end");
    // One is deleted meanwhile as another session found its membership ended, or is being written.
    let leave = std::fs::read_dir(leaves)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| serde_json::from_slice::<lmk_node::Leave>(&std::fs::read(entry.path()).ok()?).ok())
        .filter(|leave| leave.group.0 == invite.group && leave.key == node.key())
        .max_by_key(|leave| leave.joined);
    let joined = node.join(&invite, leave.map(|leave| leave.sig)).await;
    joining.borrow_mut().remove(&key);
    let gid = joined?;
    if !route.is_empty() {
        // Enrollment has already succeeded. A directory failure cannot undo the membership.
        let _ = node.advertise_route(&gid.0, route);
    }
    let mut answer = listed_members(node, &gid, false)?;
    if !invite.hybrid {
        answer["classical"] = json!(true);
    }
    Ok(answer)
}

struct Prepared {
    gid: Bytes,
    to: Vec<String>,
    only: bool,
    reply_to: Option<Bytes>,
    urgent: bool,
    attachment: Option<Attachment>,
    text: String,
}

fn member_by_fp_in(gid: &Bytes, members: &[Member], prefix: &str) -> Result<Member> {
    let mut found: Vec<Member> = members.iter().filter(|m| !prefix.is_empty() && fp(&m.key.0).starts_with(prefix)).cloned().collect();
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => bail!(Rejection::UnknownMember(format!("no member of {} has a fingerprint that begins {prefix}", b64(&gid.0)))),
        _ => bail!("several members of {} have fingerprints that begin {prefix}; give more of it", b64(&gid.0)),
    }
}

/// Resolves `fps` in `gid`, catching up once on a `--to <fp>` miss so a send
/// right after a join does not race background sync.
async fn members_by_fp(node: &Node, gid: &Bytes, fps: &[String]) -> Result<Vec<Member>> {
    let members = node.members(&gid.0)?;
    if fps.iter().any(|t| !t.is_empty() && !members.iter().any(|m| fp(&m.key.0).starts_with(t))) {
        let _ = tokio::time::timeout(CATCHUP, node.caught_up_verified(&gid.0)).await;
    }
    let members = node.members(&gid.0)?;
    let mut addressed = Vec::new();
    for target in fps {
        let member = member_by_fp_in(gid, &members, target)?;
        if !addressed.contains(&member) {
            addressed.push(member);
        }
    }
    Ok(addressed)
}

/// Resolves recipients (catching up on the group's membership log once if a `--to` fingerprint is not
/// yet in local state) and sends a chat message, stamped with the time it is sent.
async fn send(node: &Node, prepared: Prepared, src: String) -> Result<(Value, Bytes)> {
    let Prepared { gid, to, only, reply_to, urgent, attachment, text } = prepared;
    let targets = to.iter().map(|t| routing::split(t)).collect::<Result<Vec<_>>>()?;
    ensure!(!only || targets.iter().all(|(_, r)| r.is_empty()), "--only checks device membership and cannot restrict terminal routes");
    let prefixes = targets.iter().map(|(p, _)| (*p).to_owned()).collect::<Vec<_>>();
    let addressed = members_by_fp(node, &gid, &prefixes).await?;
    let pinned: Option<Vec<Bytes>> = only.then(|| addressed.iter().map(|m| m.key.clone()).collect());
    let mut header = RouteHeader { v: 1, src, dst: Vec::new() };
    let mut to_hashes = Vec::new();
    let mut to_hex = Vec::new();
    for (prefix, route) in targets {
        let member = member_by_fp_in(&gid, &addressed, prefix)?;
        let address = routing::address(&fp(&member.key.0), route);
        if to_hex.contains(&address) { continue; }
        to_hex.push(address);
        if route.is_empty() {
            to_hashes.push(Bytes::from(fingerprint(&member.key.0)));
        } else {
            header.dst.push((member.key, route.to_owned()));
        }
    }
    let payload = serde_json::to_value(ChatMessage {
        content: text, to: to_hashes, urgent, attachment, sent_at: Some(lmk_proto::clock::corrected()), route: Some(header),
    })?;
    let id = node.send_pinned(&gid.0, &payload, reply_to.as_ref().map(|id| &id.0[..]), pinned.as_deref()).await?;
    let mut answer = json!({ "id": hex::encode(&id.0) });
    if !to_hex.is_empty() {
        answer["to"] = json!(to_hex);
    }
    Ok((answer, id))
}

/// The member of a group whose fingerprint begins with `prefix`.
fn member_by_fp(node: &Node, gid: &Bytes, prefix: &str) -> Result<Member> {
    member_by_fp_in(gid, &node.members(&gid.0)?, prefix)
}

/// The keys `args` name: each a whole key in hex, or a unique beginning of the fingerprint of one of `known`.
fn keys_named(args: &[String], known: &[Bytes]) -> Result<Vec<Bytes>> {
    args.iter()
        .map(|arg| {
            if arg.len() > 16 {
                return Ok(Bytes(hex::decode(arg).with_context(|| format!("{arg} is neither a fingerprint nor a key in hex"))?));
            }
            let mut found: Vec<&Bytes> = known.iter().filter(|key| !arg.is_empty() && fp(&key.0).starts_with(arg.as_str())).collect::<BTreeSet<_>>().into_iter().collect();
            match found.len() {
                1 => Ok(found.remove(0).clone()),
                0 => bail!("no key this can take has a fingerprint that begins {arg}: give a member's or its device's, or a device's whole key in hex"),
                _ => bail!("several keys have fingerprints that begin {arg}; give more of it"),
            }
        })
        .collect()
}

/// A group's admins and admitted devices, each key by its fingerprint, and as this session where it is.
fn listed_lists(node: &Node, gid: &Bytes) -> Result<Value> {
    let (settings, me) = (node.settings(&gid.0)?, node.key());
    let describe = |key: &Bytes| describe_key(&me, &[], key);
    let (admins, admitted): (Vec<Value>, Vec<Value>) = (settings.admins.iter().map(describe).collect(), settings.admitted.iter().map(describe).collect());
    Ok(json!({ "group": b64(&gid.0), "admins": admins, "admitted": admitted }))
}

/// The member of any of this session's groups, other than this session, whose fingerprint begins with `prefix`.
fn find_known_member(node: &Node, prefix: &str) -> Result<Vec<Member>> {
    let me = node.key();
    let mut found = Vec::new();
    for gid in node.groups() {
        for member in node.members(&gid.0)? {
            if member.key != me && !prefix.is_empty() && fp(&member.key.0).starts_with(prefix) && !found.iter().any(|m: &Member| m.key == member.key) {
                found.push(member);
            }
        }
    }
    Ok(found)
}

/// Resolves `--for <prefix>` against known members of this session's groups, catching up all groups once on a
/// zero-match miss.
async fn resolve_known_member(node: &Node, prefix: &str) -> Result<Member> {
    let mut found = find_known_member(node, prefix)?;
    if found.is_empty() && !prefix.is_empty() {
        let _ = tokio::time::timeout(CATCHUP, async {
            let mut set = JoinSet::new();
            for gid in node.groups() {
                let node = node.clone();
                set.spawn_local(async move { let _ = node.caught_up(&gid.0).await; });
            }
            while set.join_next().await.is_some() {}
        })
        .await;
        found = find_known_member(node, prefix)?;
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => bail!("no known member has a fingerprint that begins {prefix}"),
        _ => bail!("several members have fingerprints that begin {prefix}; give more of it"),
    }
}

/// A member as the agent sees it: by its fingerprint, and whether it is this session.
fn describe(me: &Bytes, member: &Member) -> Value {
    describe_key(me, &[], &member.key)
}

/// The member with this key, or else its fingerprint: a former member's, or this session's before it is one.
fn describe_key(me: &Bytes, members: &[Member], key: &Bytes) -> Value {
    match members.iter().find(|m| &m.key == key) {
        Some(member) => describe(me, member),
        None if key == me => json!({ "fp": fp(&key.0), "you": true }),
        None => json!({ "fp": fp(&key.0) }),
    }
}

/// A group's members as `members` and `join` list them: this session, and those seen in the last `RECENT`, with how long
/// ago, each with its intro and device, and whether it is an admin; only a count of the others, unless `all`.
fn listed_members(node: &Node, gid: &Bytes, all: bool) -> Result<Value> {
    let (me, now) = (node.key(), lmk_node::now());
    let (mut members, mut offline) = (Vec::new(), 0);
    let intros = node.intros(&gid.0)?;
    let mut directory = node.routes(&gid.0)?;
    for (member, seen) in node.presence(&gid.0)? {
        let mut item = describe(&me, &member);
        if let Some(intro) = intros.get(&member.key) {
            item["intro"] = json!(intro);
        }
        item["device"] = json!({ "fp": fp(&member.key.0) });
        if let Some(routes) = directory.remove(&member.key) && !routes.is_empty() {
            item["routes"] = json!(routes.into_iter().map(|(id, intro)| json!({
                "fp": routing::address(&fp(&member.key.0), &id), "intro": intro,
            })).collect::<Vec<_>>());
        }
        if node.admin(&gid.0, &member.key.0)? {
            item["admin"] = json!(true);
        }
        if let Some(Seen { at, .. }) = seen {
            let minutes = now.saturating_sub(at) / 60_000;
            item["last_seen"] = json!(match minutes {
                0..60 => format!("{minutes}m"),
                60..1440 => format!("{}h", minutes / 60),
                _ => format!("{}d", minutes / 1440),
            });
        }
        match all || item["you"] == true || seen.is_some_and(|seen| now.saturating_sub(seen.at) < RECENT) {
            true => members.push(item),
            false => offline += 1,
        }
    }
    let mut listed = json!({ "group": b64(&gid.0), "members": members });
    if offline > 0 {
        listed["offline"] = json!(offline);
    }
    Ok(listed)
}

/// Appends `bytes` to a file only this user can read, and syncs it.
fn append(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    Ok(file.sync_data()?)
}

/// Runs a session until `shutdown` or a line it prints that cannot be written: prints `ready`, then handles what arrives,
/// logs it and prints what concerns the agent, one JSON object per line.
pub async fn run(
    mut session: Session,
    mut inbound: mpsc::UnboundedReceiver<Inbound>,
    mut events: mpsc::UnboundedReceiver<Event>,
    mut print: impl FnMut(String) -> std::io::Result<()>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let ready = session.ready()?;
    let mut shutdown = std::pin::pin!(shutdown);
    let mut stopped = Ok(());
    let mut cleanup = tokio::time::interval(Duration::from_secs(3));
    if print(short::line(&ready)).is_ok() {
        loop {
            session.publish();
            match session.emit(&mut print) {
                Ok(true) => {}
                Ok(false) => break,
                Err(error) => {
                    stopped = Err(error);
                    break;
                }
            }
            tokio::select! {
                Some(item) = inbound.recv() => session.handle(item),
                Some(done) = session.running.join_next() => {
                    match done.expect("work in flight runs until shutdown") {
                        Answered::Request(answer, reply) => session.answer(answer, reply),
                        Answered::Sent(result, gid, reply) => {
                            let answer = result.map(|(answer, id)| {
                                // Own sends are durable in the node before it answers. They do not generate
                                // an incoming event. Feed this copy through the same delivery path once.
                                if let Err(error) = session.local_send(&gid, &id) {
                                    session.warn(format!("delivering a local copy: {error:#}"));
                                }
                                answer
                            });
                            session.answer(answer, reply);
                        }
                    }
                }
                Some(event) = events.recv() => session.event(event),
                _ = cleanup.tick() => {
                    if session.readers.values().any(|r| r.alive.strong_count() == 0)
                        && let Err(error) = session.retire_routes() {
                        session.warn(format!("retiring terminal routes: {error:#}"));
                    }
                }
                _ = tokio::time::sleep_until(session.forget_at) => session.tick(),
                _ = &mut shutdown => break,
            }
        }
    }
    session.running.shutdown().await;
    // Its groups as it stops, which `listen` reads.
    session.publish();
    session.shutdown().await;
    stopped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shown;

    #[test]
    fn a_member_shows_by_its_fingerprint() {
        let member = |key: u8| Member { key: Bytes(vec![key]) };
        let me = Bytes(vec![1]);
        assert_eq!(describe(&me, &member(1)), json!({ "fp": fp(&[1]), "you": true }));
        assert_eq!(describe(&me, &member(2)), json!({ "fp": fp(&[2]) }));
        assert_eq!(shown(&describe(&me, &member(1))), "you");
        assert_eq!(shown(&describe(&me, &member(2))), fp(&[2]));
        assert_eq!(describe_key(&me, &[], &Bytes(vec![3])), json!({ "fp": fp(&[3]) }), "a former member");
    }

    #[test]
    fn retention_policy_filters_gone_and_aged_lines() {
        let mut cutoffs = std::collections::HashMap::new();
        cutoffs.insert("active".to_owned(), "2026-06-10T00:00:00Z".to_owned());
        let policy = RetentionPolicy {
            cutoffs,
            default_cutoff: "2026-06-05T00:00:00Z".to_owned(),
            gone: Some("gone".to_owned()),
        };

        // Active group: kept at or after its own cutoff, dropped before.
        assert!(policy.keeps(r#"{"type":"message","group":"active","at":"2026-06-10T00:00:00Z"}"#).unwrap());
        assert!(!policy.keeps(r#"{"type":"message","group":"active","at":"2026-06-09T23:59:59Z"}"#).unwrap());

        // Unknown / no group uses default_cutoff.
        assert!(policy.keeps(r#"{"type":"warning","at":"2026-06-05T00:00:00Z"}"#).unwrap());
        assert!(!policy.keeps(r#"{"type":"warning","at":"2026-06-04T23:59:59Z"}"#).unwrap());
        assert!(policy.keeps(r#"{"type":"message","group":"other","at":"2026-06-05T00:00:00Z"}"#).unwrap());

        // Gone group: non-send_failed lines dropped regardless of age (complete_forget runs before emitting removed);
        // send_failed lines still checked against cutoff.
        assert!(!policy.keeps(r#"{"type":"message","group":"gone","at":"2026-06-20T00:00:00Z"}"#).unwrap());
        assert!(!policy.keeps(r#"{"type":"removed","group":"gone","at":"2026-06-05T00:00:00Z"}"#).unwrap());
        assert!(policy.keeps(r#"{"type":"send_failed","group":"gone","id":"abcd","reason":"closed","at":"2026-06-05T00:00:00Z"}"#).unwrap());
        assert!(!policy.keeps(r#"{"type":"send_failed","group":"gone","id":"abcd","reason":"closed","at":"2026-06-04T23:59:59Z"}"#).unwrap());

        // Without gone (hourly forget_old), departed-group removed lines stay until default_cutoff.
        let hourly = RetentionPolicy { gone: None, ..policy };
        assert!(hourly.keeps(r#"{"type":"removed","group":"gone","at":"2026-06-05T00:00:00Z"}"#).unwrap());
        assert!(!hourly.keeps(r#"{"type":"removed","group":"gone","at":"2026-06-04T23:59:59Z"}"#).unwrap());

        // Malformed complete line errors instead of silently dropping.
        assert!(hourly.keeps("{not valid json").is_err());
    }

    #[test]
    fn huge_ranges_serialize_compactly_without_oom() {
        let huge = lmk_proto::ranges::Ranges::range(1, i64::MAX as u64);
        let lost_entry = json!({ "from": "peer", "seqs": huge });
        assert_eq!(lost_entry["seqs"], json!([[1, i64::MAX]]));
        let seqs = lmk_proto::peer::Seqs { key: Bytes(vec![1; 32]), joined: 0, seqs: lmk_proto::ranges::Ranges::range(2, i64::MAX as u64) };
        let missing_entry = json!({ "from": "peer", "seqs": seqs.seqs });
        assert_eq!(missing_entry["seqs"], json!([[2, i64::MAX]]));
    }
}
