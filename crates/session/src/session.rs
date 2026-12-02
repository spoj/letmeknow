//! The session process: this session's node, the requests it answers, and what it delivers: every event goes to its log,
//! and what concerns the agent is printed too, or, detached, goes to the reader attached, or waits for the next one.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use lmk_node::{Event, Member, Message, Node, RECENT, Seen, fp};
use lmk_proto::Bytes;
use lmk_proto::group::{Attachment, Carrier, ChatMessage, PROTOCOL, Service, Settings, UPDATE};
use lmk_proto::links::Invite;
use lmk_proto::peer::MAX_INTRO;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashSet};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::cli::{Action, Channel, Request, private_file, sync_parent_dir};
use crate::lock::SessionLock;
use crate::policy::wakes;
use crate::{message_id, short};

/// How often a session forgets the messages it took in more than H ago, and hands its node the machine's leaves.
const FORGET: Duration = Duration::from_secs(3600);
/// How long the log keeps a line of no group the session is in, in days.
const KEEP: u64 = 7;
/// Upper bound on catching up a group's membership log when a command names a member not yet in local state.
const CATCHUP: Duration = Duration::from_secs(30);
/// Retry interval for transiently aborted `Event::Removed` notifications so a running session recovers without
/// restarting once local storage (`groups.json`, `pending_forget`, or attachments) becomes writable again
/// (Neon R10 M2 / Astra R10 M3).
const REMOVED_RETRY: Duration = Duration::from_secs(5);

pub struct Config {
    pub dir: PathBuf,
    /// Where the key of the device it runs on is kept (`cli::device_dir`).
    pub device: PathBuf,
    /// The domain of the membership service for groups this session creates.
    pub membership: String,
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
    Request(Request, oneshot::Sender<Value>),
    /// A reader attaches; receives its handle or an error explaining why attachment was refused.
    Attach(oneshot::Sender<Result<AttachedReader, String>>),
    /// Fetch the lowest-`seq` held line from SQLite, one at a time.
    NextHeld(oneshot::Sender<Option<(i64, String)>>),
    /// The held line of this seq was printed by a reader.
    Printed(i64),
}

/// What work the session loop started gave: a request's answer, and where it goes; or, with no request, warnings to
/// print.
pub struct Answered(Result<Value>, Option<oneshot::Sender<Value>>);

/// Queued session output: JSON line, whether it wakes an attached reader, and optional `(event_id, ack_allowed)`
/// for durable node notifications (`ack_allowed == false` keeps `node/notify/*` durable when `keep_leave` failed).
type PendingOut = (Value, bool, Option<(u64, bool)>);

pub struct Session {
    db: Connection,
    node: Node,
    /// The membership service of the groups it creates.
    membership: Service,
    /// The invite secrets it is joining by.
    joining: Rc<RefCell<HashSet<Vec<u8>>>>,
    /// The session's lock, held while this process runs it. Its time, moved each hour, tells that the session ran.
    held: Arc<SessionLock>,
    /// The localhost command-channel accept task, aborted on shutdown.
    channel: Option<Channel>,
    /// When the session next forgets the messages it took in more than H ago.
    forget_at: Instant,
    /// The groups as last written to `groups.json`.
    groups: Vec<Bytes>,
    /// Whether `self.groups` has not yet been durably written to `groups.json` on disk.
    groups_dirty: bool,
    /// The machine's leaves, which its sessions hand their nodes, and bring as they join a group they left by themselves:
    /// `leaves` in the home this session's directory is in.
    leaves: PathBuf,
    config: Config,
    out: Vec<PendingOut>,
    /// Durable node `event_id`s already recorded in SQLite `acked_notify` (preventing duplicate `log.jsonl`/`held` on replay).
    acked_event_ids: HashSet<u64>,
    /// Durable node `event_id`s already present in `log.jsonl` (deduplicating crash between `log.jsonl` write and `acked_notify`).
    logged_event_ids: HashSet<u64>,
    /// Transiently aborted `Event::Removed` notifications awaiting in-process retry (deduped by `event_id`).
    pending_removed: Vec<Event>,
    /// Earliest instant to retry `pending_removed` inside `Session::run()`.
    removed_retry_at: Option<Instant>,
    /// The reader attached to this detached session, while one is.
    reader: Option<ReaderSlot>,
    /// Signals attached readers that the session is shutting down.
    closed: watch::Sender<bool>,
    /// The last held line's seq, never one again while this process runs: SQLite gives a deleted last row's again, and a
    /// reader's word that it printed a line would then let a later one go.
    held_seq: i64,
    /// Work in flight: the loop takes each as it finishes, and never waits on one.
    running: JoinSet<Answered>,
}

fn b64(bytes: &[u8]) -> String {
    serde_json::to_value(Bytes(bytes.to_vec())).expect("JSON").as_str().expect("a string").to_owned()
}

/// Iterates over complete newline-terminated lines in `log.jsonl`, discarding any unterminated trailing line so
/// scanners match `rewrite_log()`'s committed-line boundary byte-for-byte (Astra R11 M3).
fn for_each_committed_log_line(path: &Path, mut f: impl FnMut(&str)) {
    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let Ok(n) = reader.read_until(b'\n', &mut buf) else {
            break;
        };
        if n == 0 || !buf.ends_with(b"\n") {
            break;
        }
        buf.pop();
        if buf.ends_with(b"\r") {
            buf.pop();
        }
        if let Ok(line) = std::str::from_utf8(&buf) {
            f(line);
        }
    }
}

/// Scans `log.jsonl` for durable `event_id`s already appended to disk on `removed` / `send_failed` lines so a crash
/// between `log.jsonl` append and `acked_notify` / `ack_notification` never produces duplicate log entries on replay.
fn scan_logged_event_ids(path: &Path) -> HashSet<u64> {
    let mut ids = HashSet::new();
    for_each_committed_log_line(path, |line| {
        if let Ok(v) = serde_json::from_str::<Value>(line)
            && matches!(v["type"].as_str(), Some("removed" | "send_failed"))
            && let Some(eid) = v["event_id"].as_u64()
            && eid > 0
        {
            ids.insert(eid);
        }
    });
    ids
}

/// Scans `log.jsonl` ONCE for `"message"` line IDs belonging to `group_b64` (12-char compacted IDs written by
/// `emit()`, Astra R8 M1 / Opus R8 L2).
fn scan_logged_message_ids(path: &Path, group_b64: &str) -> HashSet<String> {
    let mut ids = HashSet::new();
    for_each_committed_log_line(path, |line| {
        if let Ok(v) = serde_json::from_str::<Value>(line)
            && v["type"] == "message"
            && v["group"].as_str() == Some(group_b64)
            && let Some(id) = v["id"].as_str()
        {
            ids.insert(id.to_owned());
        }
    });
    ids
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
            && !matches!(item["type"].as_str(), Some("removed" | "send_failed"))
        {
            return Ok(false);
        }
        Ok(item["at"].as_str().unwrap_or_default() >= group.and_then(|group| self.cutoffs.get(group)).unwrap_or(&self.default_cutoff).as_str())
    }
}

impl Session {
    pub async fn open(config: Config, db: Connection, node: Node, held: Arc<SessionLock>, membership: Service) -> Result<Self> {
        let held_seq = db.query_row("SELECT coalesce(max(seq), 0) FROM held", [], |row| row.get(0))?;
        let acked_event_ids: HashSet<u64> = db
            .prepare("SELECT event_id FROM acked_notify")?
            .query_map([], |row| row.get::<_, i64>(0))?
            .filter_map(|r| r.ok().and_then(|v| u64::try_from(v).ok()))
            .collect();
        let (closed, _) = watch::channel(false);
        let mut session = Self {
            db,
            groups: Vec::new(),
            groups_dirty: false,
            leaves: config.dir.parent().and_then(Path::parent).expect("a session's directory is in its home's sessions").join("leaves"),
            node,
            membership,
            joining: Rc::default(),
            held,
            channel: None,
            forget_at: Instant::now() + FORGET,
            config,
            out: Vec::new(),
            acked_event_ids,
            logged_event_ids: HashSet::new(),
            pending_removed: Vec::new(),
            removed_retry_at: None,
            reader: None,
            closed,
            held_seq,
            running: JoinSet::new(),
        };
        session.forget_old()?;
        session.logged_event_ids = scan_logged_event_ids(&session.log_path());
        session.held.heartbeat()?;
        match std::fs::read(session.config.dir.join("groups.json")) {
            Ok(groups) => session.groups = serde_json::from_slice(&groups)?,
            Err(_) => {
                session.groups_dirty = true;
                if let Err(error) = session.write_groups() {
                    session.warn(format!("writing this session's groups: {error:#}"));
                }
            }
        }
        let me = session.node.key();
        for gid in session.node.groups() {
            // What was delivered and not shown, as when the session stopped before logging it or could not save its file.
            // Only skip if the group was concurrently forgotten during startup (its unshown finals are carried in
            // `Event::Removed`); propagate genuine SQLite/storage read errors for active groups (Opus R12 L1 / Astra R12 M1).
            let messages = match session.node.messages(&gid.0) {
                Ok(messages) => messages,
                Err(_) if !session.node.groups().contains(&gid) => continue,
                Err(err) => return Err(err),
            };
            for message in messages {
                if message.payload["type"] == "message" && message.sender.key != me {
                    let shown = match session.node.shown(&gid.0, &message.id.0) {
                        Ok(shown) => shown,
                        Err(_) if !session.node.groups().contains(&gid) => break,
                        Err(err) => return Err(err),
                    };
                    if !shown {
                        session.received(&message)?;
                    }
                }
            }
        }
        Ok(session)
    }

    /// Lets go of the groups this session is no longer in, removed or left, hands its node the machine's leaves once it is
    /// in a group it was not, and writes its groups, by id, to `groups.json` in its directory, for `sessions`, when they
    /// changed.
    pub(crate) fn publish(&mut self) {
        if let Err(error) = self.publish_strict() {
            self.warn(format!("writing this session's groups: {error:#}"));
        }
    }

    fn publish_strict(&mut self) -> Result<()> {
        let groups = self.node.groups();
        if groups == self.groups {
            if self.groups_dirty {
                self.write_groups()?;
            }
            return Ok(());
        }
        let joined = groups.iter().any(|gid| !self.groups.contains(gid));
        let gone: Vec<Bytes> = self.groups.iter().filter(|gid| !groups.contains(gid)).cloned().collect();
        let mut recorded_gone = Vec::new();
        let mut kept_gone = Vec::new();
        for gid in gone {
            match self.record_pending_forget(&gid) {
                Ok(()) => recorded_gone.push(gid),
                Err(error) => {
                    self.warn(format!("letting go of a group: {error:#}"));
                    kept_gone.push(gid);
                }
            }
        }
        let mut next_groups = groups.clone();
        next_groups.extend(kept_gone);
        let baseline_changed = next_groups != self.groups;
        self.groups = next_groups;
        if baseline_changed {
            self.groups_dirty = true;
        }
        for gid in recorded_gone {
            if let Err(error) = self.forget(&gid) {
                self.warn(format!("letting go of a group: {error:#}"));
            }
        }
        if joined {
            for gid in &groups {
                let _ = self.db.execute("DELETE FROM pending_forget WHERE gid = ?", [&gid.0]);
            }
            self.deliver();
        }
        if self.groups_dirty {
            self.write_groups()?;
        }
        Ok(())
    }

    /// Hands the node the machine's leaves (`crate::keep_leave`), and deletes those of its groups that name a membership
    /// that ended.
    fn deliver(&mut self) {
        let mut warnings = Vec::new();
        let mut delivered = || -> Result<()> {
            let mut leaves = Vec::new();
            // One is deleted meanwhile as another session found its membership ended; a file whose name begins with a dot is
            // being written.
            for entry in std::fs::read_dir(&self.leaves).into_iter().flatten().flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if !name_str.starts_with('.')
                    && let Ok(leave) = std::fs::read(entry.path())
                {
                    match serde_json::from_slice(&leave) {
                        Ok(leave) => leaves.push(leave),
                        Err(error) => {
                            let bad_name = format!(".{name_str}.bad");
                            match std::fs::rename(entry.path(), self.leaves.join(&bad_name)) {
                                Ok(()) => warnings.push(format!(
                                    "quarantined malformed leave file {name_str} to {bad_name}: {error:#}"
                                )),
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                                Err(err) => warnings.push(format!(
                                    "ignoring malformed leave file {name_str} (quarantine failed: {err:#}): {error:#}"
                                )),
                            }
                        }
                    }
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
        let res = delivered();
        for warning in warnings {
            self.warn(warning);
        }
        if let Err(error) = res {
            self.warn(format!("handing the node this machine's leaves: {error:#}"));
        }
    }

    fn write_groups(&mut self) -> Result<()> {
        let groups: Vec<String> = self.groups.iter().map(|gid| b64(&gid.0)).collect();
        private_file(&self.config.dir.join("groups.json"), serde_json::to_string(&groups).expect("JSON").as_bytes())?;
        self.groups_dirty = false;
        // Track subgroups separately so `groups.json` keeps the full restart baseline while `delete_stopped` ignores
        // subgroups when checking whether a stopped session ran last of a group.
        let subgroups: Vec<String> = self
            .groups
            .iter()
            .filter(|gid| self.node.settings(&gid.0).ok().and_then(|s| s.subgroup).is_some())
            .map(|gid| b64(&gid.0))
            .collect();
        let path = self.config.dir.join("subgroups.json");
        if subgroups.is_empty() {
            let _ = std::fs::remove_file(&path);
        } else if let Err(error) = private_file(&path, serde_json::to_string(&subgroups).expect("JSON").as_bytes()) {
            self.warn(format!("writing this session's subgroups: {error:#}"));
        }
        Ok(())
    }

    pub fn tick(&mut self) {
        self.forget_at = Instant::now() + FORGET;
        if let Err(error) = self.held.heartbeat() {
            self.warn(format!("marking that this session runs: {error}"));
        }
        if let Err(error) = self.forget_old() {
            self.warn(format!("forgetting old messages: {error:#}"));
        }
        self.deliver();
        self.retry_pending_removed();
    }

    fn queue_pending_removed(&mut self, event: Event) {
        let Event::Removed { event_id, ref group, .. } = event else {
            return;
        };
        let duplicate = self.pending_removed.iter().any(|existing| match existing {
            Event::Removed { event_id: eid, group: g, .. } => {
                (event_id > 0 && *eid == event_id) || (event_id == 0 && *eid == 0 && g == group)
            }
            _ => false,
        });
        if !duplicate {
            self.pending_removed.push(event);
        }
        self.removed_retry_at.get_or_insert_with(|| Instant::now() + REMOVED_RETRY);
    }

    /// Retries any transiently aborted `Event::Removed` notifications in-process, clearing each once it succeeds.
    pub fn retry_pending_removed(&mut self) {
        if self.pending_removed.is_empty() {
            self.removed_retry_at = None;
            return;
        }
        let pending = std::mem::take(&mut self.pending_removed);
        let mut remaining = Vec::new();
        for event in pending {
            let group = event.group().cloned();
            if let Err(error) = self.on(&event) {
                self.out.push((json!({ "type": "warning", "group": group, "text": format!("{error:#}") }), true, None));
                remaining.push(event);
            }
        }
        self.pending_removed = remaining;
        self.removed_retry_at = (!self.pending_removed.is_empty()).then(|| Instant::now() + REMOVED_RETRY);
    }

    fn log_path(&self) -> PathBuf {
        self.config.dir.join("log.jsonl")
    }

    /// `ready`: the session's fingerprint, its program, which runs the agent's other commands, the domain of its membership
    /// service, and its log.
    fn ready(&self) -> Result<Value> {
        // Termux may run a program through Android's linker, which /proc/self/exe then names; it names the program in
        // TERMUX_EXEC__PROC_SELF_EXE.
        let bin = std::env::var_os("TERMUX_EXEC__PROC_SELF_EXE").map_or_else(std::env::current_exe, |exe| Ok(exe.into()))?;
        Ok(json!({ "type": "ready", "fp": fp(&self.node.key().0), "bin": bin, "membership": self.config.membership, "log": self.log_path() }))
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
            .map(|(item, _, event_id)| {
                let mut item = item.clone();
                item["at"] = json!(at);
                if let Some((eid, _)) = event_id
                    && item["type"] != "message"
                {
                    item["event_id"] = json!(eid);
                }
                short::compact(&mut item);
                item
            })
            .collect();
        append(&self.log_path(), items.iter().map(|item| format!("{}\n", short::line(item))).collect::<String>().as_bytes()).context("writing the log")?;
        for (_, _, event_id) in &out {
            if let Some((eid, _)) = *event_id {
                self.logged_event_ids.insert(eid);
            }
        }
        let mut lines: Vec<String> = out.iter().zip(items).filter(|((_, wake, _), _)| *wake).map(|(_, mut item)| {
            short::cut(&mut item);
            short::line(&item)
        }).collect();
        // A line is held before its message is marked shown or durable notification ACKed: a session that stops in
        // between recovers cleanly without losing detached reader delivery.
        if self.config.detached {
            for line in lines.drain(..) {
                self.hand(line).context("holding a line for a reader")?;
            }
        }
        for (item, _, event_id) in &out {
            if item["type"] == "message" {
                let shown = || -> Result<()> {
                    let gid: Bytes = serde_json::from_value(item["group"].clone())?;
                    self.show(&gid, &message_id(item["id"].as_str().context("a message has an id")?)?)
                };
                if let Err(error) = shown() {
                    self.warn(format!("marking a message shown: {error:#}"));
                }
            }
            if let Some((eid, true)) = *event_id {
                let mut acked = || -> Result<()> {
                    self.db.execute("INSERT OR IGNORE INTO acked_notify (event_id) VALUES (?)", [eid as i64])?;
                    self.acked_event_ids.insert(eid);
                    self.logged_event_ids.insert(eid);
                    self.node.ack_notification(eid)
                };
                if let Err(error) = acked() {
                    self.warn(format!("acknowledging notification: {error:#}"));
                }
            }
        }
        for line in lines {
            if print(line).is_err() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Holds a line that wakes the agent in SQLite until a reader prints it, and wakes the attached reader if any.
    fn hand(&mut self, line: String) -> Result<()> {
        self.held_seq += 1;
        self.db.execute("INSERT INTO held (seq, line) VALUES (?, ?)", params![self.held_seq, line])?;
        if let Some(reader) = &self.reader {
            if reader.alive.strong_count() == 0 {
                self.reader = None;
            } else {
                reader.wake.notify_one();
            }
        }
        Ok(())
    }

    /// Makes a new reader the reader of this detached session, unless it already has an active one.
    fn attach(&mut self, reply: oneshot::Sender<Result<AttachedReader, String>>) -> Result<()> {
        let fp = fp(&self.node.key().0);
        let refused = if !self.config.detached {
            Some(format!("session {fp} prints to the program that started it; one started with `listen --detached` takes a reader"))
        } else if self.reader.as_ref().is_some_and(|reader| reader.alive.strong_count() > 0) {
            Some(format!("session {fp} has a reader attached already"))
        } else {
            None
        };
        if let Some(error) = refused {
            let _ = reply.send(Err(error));
            return Ok(());
        }
        let ready = short::line(&self.ready()?);
        let wake = Arc::new(Notify::new());
        let alive = Arc::new(());
        let slot = ReaderSlot { alive: Arc::downgrade(&alive), wake: Arc::clone(&wake) };
        let handle = AttachedReader { ready, wake, closed: self.closed.subscribe(), _alive: alive };
        self.reader = Some(slot);
        let _ = reply.send(Ok(handle));
        Ok(())
    }

    /// Fetches the single lowest-`seq` held line waiting for a detached reader.
    fn next_held(&self) -> Result<Option<(i64, String)>> {
        Ok(self.db.query_row("SELECT seq, line FROM held ORDER BY seq LIMIT 1", [], |row| Ok((row.get(0)?, row.get(1)?))).optional()?)
    }

    /// Rewrites the log without the lines of `gone` except its `removed` and `send_failed`, and those older than their
    /// group's H, or than `KEEP` days where the session is in no such group; the lines held for a reader go as theirs in
    /// the log go.
    pub(crate) fn prune(&self, gone: Option<&Bytes>) -> Result<()> {
        let _ = self.prune_counting_malformed(gone)?;
        Ok(())
    }

    fn prune_counting_malformed(&self, gone: Option<&Bytes>) -> Result<(usize, usize)> {
        let policy = RetentionPolicy::snapshot(&self.node, gone, lmk_proto::clock::now())?;
        let bad_log = self.rewrite_log(&policy)?;
        let bad_held = self.prune_held_batched(&policy)?;
        self.node.scrub()?;
        Ok((bad_log, bad_held))
    }

    fn rewrite_log(&self, policy: &RetentionPolicy) -> Result<usize> {
        let path = self.log_path();
        let src = match std::fs::File::open(&path) {
            Ok(src) => src,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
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
        let stream_res = (|| -> Result<Vec<Vec<u8>>> {
            let dst = opts.open(&tmp)?;
            let mut reader = BufReader::new(src);
            let mut writer = BufWriter::new(dst);
            let mut buf = Vec::new();
            let mut bad_lines: Vec<Vec<u8>> = Vec::new();
            loop {
                buf.clear();
                let n = reader.read_until(b'\n', &mut buf)?;
                if n == 0 {
                    break;
                }
                // A last line cut short, as when the disk filled while it was written, goes.
                if !buf.ends_with(b"\n") {
                    break;
                }
                buf.pop();
                if buf.ends_with(b"\r") {
                    buf.pop();
                }
                let keep = match std::str::from_utf8(&buf) {
                    Ok(line) => match policy.keeps(line) {
                        Ok(keep) => keep,
                        Err(_) => {
                            bad_lines.push(buf.clone());
                            false
                        }
                    },
                    Err(_) => {
                        bad_lines.push(buf.clone());
                        false
                    }
                };
                if keep {
                    writer.write_all(&buf)?;
                    writer.write_all(b"\n")?;
                }
            }
            writer.flush()?;
            let dst = writer.into_inner().map_err(|err| err.into_error())?;
            dst.sync_all()?;
            Ok(bad_lines)
        })();
        let bad_lines = match stream_res {
            Ok(bad_lines) => bad_lines,
            Err(err) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(err);
            }
        };
        if !bad_lines.is_empty()
            && let Err(err) = append_quarantine(&path.with_file_name("log.jsonl.bad"), &bad_lines)
        {
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        if let Err(err) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err.into());
        }
        sync_parent_dir(&path)?;
        Ok(bad_lines.len())
    }

    fn prune_held_batched(&self, policy: &RetentionPolicy) -> Result<usize> {
        const HELD_PRUNE_BATCH: i64 = 500;
        let mut cursor = i64::MIN;
        let mut select = self.db.prepare("SELECT seq, line FROM held WHERE seq > ?1 ORDER BY seq LIMIT ?2")?;
        let mut delete = self.db.prepare("DELETE FROM held WHERE seq = ?1")?;
        let mut malformed = 0usize;
        loop {
            let batch: Vec<(i64, String)> = select
                .query_map(params![cursor, HELD_PRUNE_BATCH], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let count = batch.len();
            let mut bad_seqs: Vec<i64> = Vec::new();
            let mut bad_lines: Vec<Vec<u8>> = Vec::new();
            for (seq, line) in batch {
                cursor = seq;
                match policy.keeps(&line) {
                    Ok(true) => {}
                    Ok(false) => {
                        delete.execute([seq])?;
                    }
                    Err(_) => {
                        bad_seqs.push(seq);
                        bad_lines.push(line.into_bytes());
                    }
                }
            }
            if !bad_lines.is_empty() {
                append_quarantine(&self.config.dir.join("held.bad"), &bad_lines)?;
                for seq in bad_seqs {
                    delete.execute([seq])?;
                }
                malformed += bad_lines.len();
            }
            if count < HELD_PRUNE_BATCH as usize {
                break;
            }
        }
        Ok(malformed)
    }

    /// Takes a reader attaching, or a request: what may wait on the network goes on in `running`, and is answered once done.
    pub fn handle(&mut self, inbound: Inbound) {
        let (request, reply) = match inbound {
            Inbound::Request(request, reply) => (request, reply),
            Inbound::Attach(reader) => {
                if let Err(error) = self.attach(reader) {
                    self.warn(format!("attaching a reader: {error:#}"));
                }
                return;
            }
            Inbound::NextHeld(reply) => {
                match self.next_held() {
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
        };
        let node = self.node.clone();
        let answer = match request {
            Request::Members { group, all } => self.resolve(group).and_then(|gid| listed_members(&node, &gid, all)),
            Request::Groups { group } => self.list_groups(group),
            Request::Intro { group, text } => self.resolve(group).and_then(|gid| {
                let intro = text.filter(|text| !text.is_empty());
                ensure!(intro.as_ref().is_none_or(|text| text.len() <= MAX_INTRO), "an intro is at most {MAX_INTRO} bytes");
                node.set_intro(&gid.0, intro.clone())?;
                Ok(json!({ "group": b64(&gid.0), "intro": intro }))
            }),
            Request::Send { group, to, only, reply_to, urgent, attach, attach_name, text } => {
                match self.prepare_send(group, to, only, reply_to, urgent, attach.map(|data| (data, attach_name)), text) {
                    Ok(prepared) => {
                        _ = self.running.spawn_local(async move { Answered(send(&node, prepared).await, Some(reply)) });
                        return;
                    }
                    Err(error) => Err(error),
                }
            }
            Request::SendOnly { group, to, reply_to, urgent, attach, attach_name, text } => {
                match self.prepare_send(group, to, true, reply_to, urgent, attach.map(|data| (data, attach_name)), text) {
                    Ok(prepared) => {
                        _ = self.running.spawn_local(async move { Answered(send(&node, prepared).await, Some(reply)) });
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
                            None => Some(Carrier::Directory),
                            Some(url) => {
                                lmk_proto::carrier::check_carrier_url(&url)?;
                                Some(Carrier::Mailbox { url, rest: Default::default() })
                            }
                        }
                    } else {
                        None
                    };
                    let target = match for_member {
                        Some(fp) => Some(resolve_known_member(&node, &fp, existing_gid.as_ref()).await?),
                        None => None,
                    };
                    let gid = match existing_gid {
                        Some(gid) => {
                            if let Some(sub) = node.settings(&gid.0)?.subgroup {
                                let member = target.as_ref().context("inviting into a subgroup requires --for naming one of its declared members")?;
                                ensure!(sub.members.contains(&member.key), "{} is not a declared member of this subgroup", fp(&member.key.0));
                            }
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
                            subgroup: None,
                        })?,
                    };
                    let valid = valid.saturating_mul(60_000);
                    let expires = short::iso(lmk_proto::clock::corrected().saturating_add(valid));
                    let invite = node.invite(&gid.0, valid, target.as_ref().map(|m| &m.key.0[..])).await?;
                    Ok(json!({ "group": b64(&gid.0), "link": invite.link(), "expires": expires, "for": target.map(|m| fp(&m.key.0)) }))
                };
                _ = self.running.spawn_local(async move { Answered(invite.await, Some(reply)) });
                return;
            }
            Request::Join { link } => {
                let (joining, leaves) = (self.joining.clone(), self.leaves.clone());
                _ = self.running.spawn_local(async move { Answered(join(&node, &joining, &leaves, &link).await, Some(reply)) });
                return;
            }
            Request::Remove { group, device, members } => {
                let gid = self.resolve(group);
                let remove = async move {
                    let gid = gid?;
                    node.caught_up(&gid.0).await?;
                    let keys = match device {
                        Some(device) => on_device(&node, &gid, &device)?,
                        None => members.iter().map(|m| Ok(member_by_fp(&node, &gid, m)?.key)).collect::<Result<Vec<_>>>()?,
                    };
                    ensure!(!keys.contains(&node.key()), "to leave a group, use `leave`");
                    node.remove(&gid.0, &keys).await?;
                    Ok(json!({ "group": b64(&gid.0), "removed": keys.iter().map(|key| fp(&key.0)).collect::<Vec<_>>() }))
                };
                _ = self.running.spawn_local(async move { Answered(remove.await, Some(reply)) });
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
                    let settings = node.settings(&gid.0)?;
                    let mode = if settings.subgroup.is_some() {
                        "subgroup"
                    } else {
                        match settings.carrier {
                            Some(Carrier::Directory) => "directory",
                            Some(Carrier::Mailbox { .. }) => "mailbox",
                            _ => "unknown",
                        }
                    };
                    Ok(json!({ "group": b64(&gid.0), "carrier": node.carrier(&gid.0)?, "mode": mode }))
                };
                _ = self.running.spawn_local(async move { Answered(carrier_req.await, Some(reply)) });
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
                _ = self.running.spawn_local(async move { Answered(leave.await, Some(reply)) });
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
                let devices = members.iter().filter_map(|m| Some(m.device.as_ref()?.key.clone()));
                let known: Vec<Bytes> = match (action, admitted) {
                    (Action::Add, false) => members.iter().map(|m| m.key.clone()).chain(devices).collect(),
                    (Action::Add, true) => devices.collect(),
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
        _ = self.running.spawn_local(async move { Answered(lists.await, Some(reply)) });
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
            let mut item = json!({
                "group": b64(&gid.0), "size": presence.len(), "recent": 1 + presence.iter().filter(|(_, seen)| seen.is_some_and(|seen| now.saturating_sub(seen.at) < RECENT)).count(),
                "carry": settings.carry, "membership": settings.membership, "carrier": self.node.carrier(&gid.0)?, "epoch": self.node.epoch(&gid.0)?, "only_here": only_here,
                "admins": lists["admins"], "admitted": lists["admitted"],
            });
            if let Some(sub) = settings.subgroup {
                item["via_group"] = json!(b64(&sub.parent.0));
            }
            groups.push(item);
        }
        Ok(json!({ "groups": groups }))
    }

    /// The group a request acts on: the one it names by id, or any unique beginning of it, or else the session's one
    /// top-level group (subgroups are excluded from the default so a co-member opening a subgroup never breaks
    /// commands run without `--group`).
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
            None => {
                let top: Vec<Bytes> = gids.into_iter().filter(|gid| self.node.settings(&gid.0).ok().and_then(|s| s.subgroup).is_none()).collect();
                match &top[..] {
                    [gid] => Ok(gid.clone()),
                    [] => bail!("this session is in no group; create one with `invite`, or join one with `join`"),
                    _ => bail!("this session is in several groups; pass --group"),
                }
            }
        }
    }

    fn answer(&mut self, answer: Result<Value>, reply: oneshot::Sender<Value>) {
        // Before the answer, so that `sessions` shows what the request changed.
        self.publish();
        let _ = reply.send(answer.unwrap_or_else(|e| json!({ "error": format!("{e:#}") })));
    }

    /// Runs work of the session's own, as requests run: what it warns of prints.
    pub fn start(&mut self, work: impl Future<Output = Result<Vec<String>>> + 'static) {
        self.running.spawn_local(async move { Answered(work.await.map(|warnings| json!(warnings)), None) });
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
            self.out.push((json!({ "type": "warning", "group": group, "text": format!("{error:#}") }), true, None));
            if matches!(event, Event::Removed { .. }) {
                self.queue_pending_removed(event);
            }
        }
    }

    fn on(&mut self, event: &Event) -> Result<()> {
        let node = self.node.clone();
        let me = node.key();
        let mut durable_event_id: Option<(u64, bool)> = None;
        let mut delivered_new_final = false;
        let mut removed_group_b64: Option<String> = None;
        let mut detached_replay_finals: Vec<(String, Value)> = Vec::new();
        let mut item = match event {
            Event::Joined { group, member, by } => json!({ "type": "joined", "group": group, "member": describe(&me, member), "by": describe(&me, by) }),
            Event::Left { group, member, by } => json!({ "type": "left", "group": group, "member": describe(&me, member), "by": describe(&me, by) }),
            Event::Removed { event_id, group, by, not_kept, leave, parent, final_messages, final_reply_to_me } => {
                let event_id = *event_id;
                if event_id > 0 && self.acked_event_ids.contains(&event_id) {
                    if let Err(error) = self.node.ack_notification(event_id) {
                        self.warn(format!("acknowledging notification: {error:#}"));
                    }
                    return Ok(());
                }
                let group_b64 = b64(&group.0);
                removed_group_b64 = Some(group_b64.clone());
                let has_final_chat = final_messages
                    .iter()
                    .any(|m| m.payload["type"] == "message" && m.sender.key != me);
                // Astra R8 H5 / Neon R8 L1 / Astra R9 H4 / Opus R9 L1 / Neon R9 L2: complete any pre-removal cleanup
                // (`publish_strict` / `pending_forget` / durable `groups.json` update) BEFORE delivering
                // `final_messages`. If cleanup or `groups.json` persistence fails, abort `Event::Removed` WITHOUT
                // delivering any final message, logging `"removed"`, or ACKing `event_id` so neither
                // `retry_pending_forgets()` nor a stale `groups.json` on restart can prune delivered final chat!
                if has_final_chat && !self.node.groups().contains(group) {
                    if self.groups.contains(group) || self.groups_dirty {
                        self.publish_strict()?;
                    }
                    ensure!(
                        !self.groups.contains(group),
                        "departed group cleanup must be recorded before delivering final messages"
                    );
                    let has_pending_forget = self
                        .db
                        .query_row("SELECT 1 FROM pending_forget WHERE gid = ?", [&group.0], |_| Ok(()))
                        .optional()?
                        .is_some();
                    if has_pending_forget {
                        let group_json = json!(group);
                        self.out.retain(|(item, _, _)| {
                            item["group"] != group_json || matches!(item["type"].as_str(), Some("removed" | "send_failed"))
                        });
                        self.complete_forget(group)?;
                    }
                    ensure!(
                        !self.groups_dirty,
                        "departed group baseline must be written to groups.json before delivering final messages"
                    );
                }
                // Astra R7 H3 / R8 M1 / R8 M8 / Neon R8 M1 / Opus R8 L2: deliver any unshown final incoming user chat
                // messages carried atomically inside `PersistedNotification::Removed` BEFORE emitting `"removed"` or
                // ACKing `event_id`, scanning `log.jsonl` ONCE with 12-char `short::id` dedup and stopping immediately
                // on any error so message ordering is never reversed!
                let logged_message_ids = if has_final_chat {
                    scan_logged_message_ids(&self.log_path(), &group_b64)
                } else {
                    HashSet::new()
                };
                let reply_to_me_ids: HashSet<&[u8]> = final_reply_to_me.iter().map(|id| id.0.as_slice()).collect();
                let mut ack_allowed = true;
                for message in final_messages {
                    if message.payload["type"] != "message" || message.sender.key == me {
                        continue;
                    }
                    let id_hex = hex::encode(&message.id.0);
                    let short_id = short::id(&message.id.0);
                    let already_queued = self
                        .out
                        .iter()
                        .any(|(it, _, _)| it["type"] == "message" && it["id"] == id_hex);
                    let already_delivered = if already_queued {
                        true
                    } else if self.taken(&message.id.0)? {
                        logged_message_ids.contains(&short_id) || logged_message_ids.contains(&id_hex)
                    } else {
                        false
                    };
                    let reply_is_mine = reply_to_me_ids.contains(message.id.0.as_slice());
                    if !already_delivered {
                        let out_before = self.out.len();
                        self.received_with_reply_to_me(message, reply_is_mine)?;
                        if let Some(parent) = parent
                            && let Some((pushed, _, _)) = self.out.get_mut(out_before)
                            && pushed.get("via_group").is_none()
                        {
                            pushed["via_group"] = json!(b64(&parent.0));
                        }
                        delivered_new_final = true;
                    } else if !already_queued && self.config.detached {
                        let attachment: Option<Attachment> = message
                            .payload
                            .get("attachment")
                            .and_then(|a| serde_json::from_value(a.clone()).ok());
                        let mut msg_item = self.message_item(message, attachment.as_ref().map(|a| a.name.as_str()));
                        if let Some(parent) = parent
                            && msg_item.get("via_group").is_none()
                        {
                            msg_item["via_group"] = json!(b64(&parent.0));
                        }
                        if wakes(&msg_item, |id| reply_is_mine || self.mine(id)) {
                            detached_replay_finals.push((short_id, msg_item));
                        }
                    }
                }
                // Astra R4-7: successful signed-Leave persistence is a precondition of ACKing `node/notify/*` so an
                // unwritable `<home>/leaves` directory never deletes the only durable copy of the signature.
                if let Some(leave) = leave
                    && let Err(error) = crate::keep_leave(&self.leaves, leave)
                {
                    ack_allowed = false;
                    self.warn(format!("keeping this session's leave: {error:#}"));
                }
                if event_id > 0 {
                    durable_event_id = Some((event_id, ack_allowed));
                }
                let not_kept: Vec<String> = not_kept.iter().map(|id| hex::encode(&id.0)).collect();
                let mut item = json!({ "type": "removed", "group": group, "by": by.as_ref().map(|by| describe(&me, by)), "not_kept": not_kept });
                if let Some(parent) = parent {
                    item["via_group"] = json!(b64(&parent.0));
                }
                item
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
                if member["you"] == true {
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
                if event_id > 0 && self.acked_event_ids.contains(&event_id) {
                    if let Err(error) = self.node.ack_notification(event_id) {
                        self.warn(format!("acknowledging notification: {error:#}"));
                    }
                    return Ok(());
                }
                if event_id > 0 {
                    durable_event_id = Some((event_id, true));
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
        if item.get("via_group").is_none()
            && let Some(gid_val) = item.get("group").cloned()
            && let Ok(gid) = serde_json::from_value::<Bytes>(gid_val)
            && let Some(sub) = node.settings(&gid.0).ok().and_then(|s| s.subgroup)
        {
            item["via_group"] = json!(b64(&sub.parent.0));
        }
        let wake = wakes(&item, |id| self.mine(id));
        // Neon R10 M1 / Astra R10 M2: reconstruct detached `held` lines for waking final messages already in
        // `taken` + `log.jsonl` (e.g. crash between `append(log.jsonl)` and `hand()`, or partial/torn `Removed` log
        // append before `"removed"` was written), BEFORE `emit()` holds any remaining new finals and `"removed"`.
        if self.config.detached && !detached_replay_finals.is_empty() {
            let group_b64 = removed_group_b64.as_deref().unwrap_or("");
            let mut held_ids = self.held_message_ids(group_b64)?;
            for (short_id, mut msg_item) in detached_replay_finals {
                if !held_ids.contains(&short_id) {
                    msg_item["at"] = json!(short::iso(lmk_proto::clock::now()));
                    short::compact(&mut msg_item);
                    short::cut(&mut msg_item);
                    self.hand(short::line(&msg_item)).context("holding a line for a reader")?;
                    held_ids.insert(short_id);
                }
            }
        }
        // Crash recovery between `log.jsonl` append and `acked_notify`/`ack_notification`: do not duplicate the
        // `log.jsonl` line, still ensure `held` has it once when detached, then record `acked_notify` and ACK node
        // (only when `can_ack == true`, preserving `node/notify/*` if final delivery or `keep_leave` failed).
        if let Some((eid, can_ack)) = durable_event_id
            && self.logged_event_ids.contains(&eid)
        {
            if self.config.detached
                && wake
                && !self.held_has_event_id(eid)?
            {
                let mut held_item = item;
                held_item["at"] = json!(short::iso(lmk_proto::clock::now()));
                held_item["event_id"] = json!(eid);
                short::compact(&mut held_item);
                short::cut(&mut held_item);
                self.hand(short::line(&held_item)).context("holding a line for a reader")?;
            }
            if delivered_new_final {
                if let Some((_, _, slot)) = self.out.last_mut() {
                    *slot = Some((eid, can_ack));
                }
            } else if can_ack {
                self.db.execute("INSERT OR IGNORE INTO acked_notify (event_id) VALUES (?)", [eid as i64])?;
                self.acked_event_ids.insert(eid);
                if let Err(error) = self.node.ack_notification(eid) {
                    self.warn(format!("acknowledging notification: {error:#}"));
                }
            }
            return Ok(());
        }
        self.out.push((item, wake, durable_event_id));
        Ok(())
    }

    fn held_message_ids(&self, group_b64: &str) -> Result<HashSet<String>> {
        let mut ids = HashSet::new();
        let mut stmt = self.db.prepare("SELECT line FROM held")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let line: String = row.get(0)?;
            if let Ok(v) = serde_json::from_str::<Value>(&line)
                && v["type"] == "message"
                && v["group"].as_str() == Some(group_b64)
                && let Some(id) = v["id"].as_str()
            {
                ids.insert(id.to_owned());
            }
        }
        Ok(ids)
    }

    fn held_has_event_id(&self, event_id: u64) -> Result<bool> {
        let mut stmt = self.db.prepare("SELECT line FROM held")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let line: String = row.get(0)?;
            if serde_json::from_str::<Value>(&line).ok().and_then(|v| v["event_id"].as_u64()) == Some(event_id) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Persists a `pending_forget` record for a departed group before local cleanup or advancing `groups.json`.
    fn record_pending_forget(&self, gid: &Bytes) -> Result<()> {
        self.db.execute("INSERT OR IGNORE INTO pending_forget (gid) VALUES (?)", [&gid.0])?;
        Ok(())
    }

    /// Clears what the session kept of a group it is no longer in, its lines in the log too.
    ///
    /// Persists a `pending_forget` record before deleting anything so partial failures (e.g. full disk during `prune`)
    /// are retried on startup and periodic ticks until all local artifacts are removed.
    pub(crate) fn forget(&mut self, gid: &Bytes) -> Result<()> {
        if self.node.groups().contains(gid) {
            self.db.execute("DELETE FROM pending_forget WHERE gid = ?", [&gid.0])?;
            return Ok(());
        }
        self.record_pending_forget(gid)?;
        let group = json!(gid);
        self.out.retain(|(item, _, _)| {
            item["group"] != group || matches!(item["type"].as_str(), Some("removed" | "send_failed"))
        });
        self.complete_forget(gid)
    }

    fn complete_forget(&self, gid: &Bytes) -> Result<()> {
        if self.node.groups().contains(gid) {
            self.db.execute("DELETE FROM pending_forget WHERE gid = ?", [&gid.0])?;
            return Ok(());
        }
        self.db.execute("DELETE FROM taken WHERE gid = ?", [&gid.0])?;
        self.prune(Some(gid))?;
        let attachments = self.attachments_dir(gid);
        match std::fs::remove_dir_all(&attachments) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        self.db.execute("DELETE FROM pending_forget WHERE gid = ?", [&gid.0])?;
        self.node.scrub()
    }

    fn retry_pending_forgets(&self) -> Result<()> {
        let pending: Vec<Vec<u8>> = self
            .db
            .prepare("SELECT gid FROM pending_forget")?
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut first_err: Option<anyhow::Error> = None;
        for gid in pending {
            if let Err(error) = self.complete_forget(&Bytes(gid))
                && first_err.is_none()
            {
                first_err = Some(error);
            }
        }
        match first_err {
            Some(error) => Err(error),
            None => Ok(()),
        }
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
                let target = self.find(&id)?;
                ensure!(target.group == gid, "{id} is a message of another group");
                Some(target.id)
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
    fn received(&mut self, message: &Message) -> Result<()> {
        self.received_with_reply_to_me(message, false)
    }

    fn received_with_reply_to_me(&mut self, message: &Message, reply_to_me: bool) -> Result<()> {
        // A payload is its sender's: an attachment that is not shaped as one shows as none.
        let attachment: Option<Attachment> = message.payload.get("attachment").and_then(|a| serde_json::from_value(a.clone()).ok());
        let item = self.message_item(message, attachment.as_ref().map(|attachment| attachment.name.as_str()));
        let gid: Bytes = serde_json::from_value(item["group"].clone())?;
        let id = message_id(item["id"].as_str().context("a message has an id")?)?;
        let path = item["attachment"]["path"].as_str();
        // Its file is saved before the message counts as taken in: one whose file could not be saved is taken in again
        // as the session next starts.
        if let (Some(attachment), Some(path)) = (attachment, path) {
            std::fs::create_dir_all(self.attachments_dir(&gid))?;
            private_file(Path::new(path), &attachment.data.0)?;
        }
        self.db.execute("INSERT OR IGNORE INTO taken (id, gid, at, attachment) VALUES (?, ?, ?, ?)", params![id, gid.0, lmk_proto::clock::now(), path])?;
        let wakes = wakes(&item, |id| reply_to_me || self.mine(id));
        self.out.push((item, wakes, None));
        Ok(())
    }

    /// Forgets the messages taken in more than the group's H ago (or `KEEP` days for departed groups), with the copies
    /// of their attachments and their lines in the log: no member can send them again by then. Also retries any
    /// previously incomplete group cleanups and removes aged orphan attachment files in departed-group directories.
    fn forget_old(&mut self) -> Result<()> {
        self.retry_pending_forgets()?;
        let (bad_log, bad_held) = self.prune_counting_malformed(None)?;
        if bad_log > 0 {
            self.warn(format!("quarantined {bad_log} malformed line(s) from log.jsonl to log.jsonl.bad"));
        }
        if bad_held > 0 {
            self.warn(format!("quarantined {bad_held} malformed row(s) from held backlog to held.bad"));
        }
        let node = &self.node;
        let now_ms = lmk_proto::clock::now();
        let active_groups = node.groups();
        let mut active_gids = HashSet::with_capacity(active_groups.len());
        let mut active_hex_dirs = HashSet::with_capacity(active_groups.len());
        for gid in &active_groups {
            let Ok(settings) = node.settings(&gid.0) else { continue };
            active_gids.insert(gid.0.clone());
            active_hex_dirs.insert(hex::encode(&gid.0));
            let before = now_ms.saturating_sub(settings.carry as u64 * 24 * 3600 * 1000);
            let old = "SELECT attachment FROM taken WHERE gid = ?1 AND at < ?2 AND attachment IS NOT NULL";
            let paths: Vec<String> = self.db.prepare(old)?.query_map(params![gid.0, before], |row| row.get(0))?.collect::<rusqlite::Result<_>>()?;
            for path in paths {
                match std::fs::remove_file(&path) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
                    _ => {}
                }
            }
            self.db.execute("DELETE FROM taken WHERE gid = ?1 AND at < ?2", params![gid.0, before])?;
        }
        // Astra R8 M3 / Opus R8 L1: prune aged `taken` rows and final/orphan attachment files for departed groups.
        let keep_ms = KEEP * 24 * 3600 * 1000;
        let departed_before = now_ms.saturating_sub(keep_ms);
        let departed_rows: Vec<(Vec<u8>, Vec<u8>, Option<String>)> = self
            .db
            .prepare("SELECT id, gid, attachment FROM taken WHERE at < ?1")?
            .query_map(params![departed_before], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (id, gid, attachment) in departed_rows {
            if active_gids.contains(&gid) {
                continue;
            }
            if let Some(path) = attachment {
                match std::fs::remove_file(&path) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
                    _ => {}
                }
            }
            self.db.execute("DELETE FROM taken WHERE id = ?1", params![id])?;
        }
        let attachments_root = self.config.dir.join("attachments");
        if std::fs::symlink_metadata(&attachments_root).is_ok_and(|m| m.file_type().is_dir())
            && let Ok(dirs) = std::fs::read_dir(&attachments_root)
        {
            let keep_dur = Duration::from_millis(keep_ms);
            for entry in dirs.flatten() {
                let name = entry.file_name();
                if active_hex_dirs.contains(name.to_string_lossy().as_ref()) {
                    continue;
                }
                // Astra R9 M6: never follow directory or file symlinks under `attachments/`.
                if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                    continue;
                }
                let subdir = entry.path();
                if let Ok(files) = std::fs::read_dir(&subdir) {
                    for file in files.flatten() {
                        if !file.file_type().is_ok_and(|ft| ft.is_file()) {
                            continue;
                        }
                        let path = file.path();
                        if std::fs::symlink_metadata(&path)
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .and_then(|t| t.elapsed().ok())
                            .is_some_and(|age| age >= keep_dur)
                        {
                            match std::fs::remove_file(&path) {
                                Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
                                _ => {}
                            }
                        }
                    }
                }
                let _ = std::fs::remove_dir(&subdir);
            }
        }
        Ok(())
    }

    fn taken(&self, id: &[u8]) -> Result<bool> {
        Ok(self.db.query_row("SELECT 1 FROM taken WHERE id = ?", [id], |_| Ok(())).optional()?.is_some())
    }

    /// Whether a message of this session's, in any of its groups, has this id.
    fn mine(&self, id: &str) -> bool {
        let node = &self.node;
        message_id(id).is_ok_and(|id| node.groups().iter().any(|gid| node.message(&gid.0, &id).ok().flatten().is_some_and(|m| m.sender.key == node.key())))
    }

    /// A chat message as the agent reads it: in delivery order, with what it needed and this session gave up on
    /// (`missing`), and whether messages that needed those were delivered without them (`late`).
    fn message_item(&self, message: &Message, attachment: Option<&str>) -> Value {
        let (gid, payload, me) = (&message.group, &message.payload, self.node.key());
        let members = self.node.members(&gid.0).unwrap_or_default();
        let missing: Vec<Value> = message.missing.iter().map(|seqs| json!({ "from": describe_key(&me, &members, &seqs.key), "seqs": seqs.seqs })).collect();
        let id = hex::encode(&message.id.0);
        let mut item = json!({ "type": "message", "group": gid, "id": id, "from": describe(&me, &message.sender), "seq": message.seq });
        if let Some(sub) = self.node.settings(&gid.0).ok().and_then(|s| s.subgroup) {
            item["via_group"] = json!(b64(&sub.parent.0));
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
        let to: Vec<Bytes> = payload.get("to").and_then(|to| serde_json::from_value(to.clone()).ok()).unwrap_or_default();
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
        if payload["urgent"] == true {
            item["urgent"] = json!(true);
        }
        if let Some(sent_at) = payload["sent_at"].as_u64() {
            item["sent_at"] = json!(short::iso(sent_at));
        }
        // An attachment shows as the file another member's attached is saved in, named by the end of its name: a file's
        // name is at most 255 bytes on most file systems.
        if let Some(name) = attachment {
            item["attachment"] = json!({ "name": name });
            if item["from"]["you"] != true {
                let name = name.replace(|c: char| !c.is_ascii_alphanumeric() && !"._-".contains(c), "-");
                let file = format!("{}-{}", &id[..16], &name[name.len().saturating_sub(200)..]);
                item["attachment"]["path"] = json!(self.attachments_dir(gid).join(file));
            }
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
    fn find(&self, id: &str) -> Result<Message> {
        let node = &self.node;
        let mut found = Vec::new();
        for gid in node.groups() {
            found.extend(node.messages(&gid.0)?.into_iter().filter(|m| m.payload["type"] == "message" && !id.is_empty() && hex::encode(&m.id.0).starts_with(id)));
        }
        match found.len() {
            1 => Ok(found.remove(0)),
            0 => bail!("no message has an id that begins {id}"),
            _ => bail!("several messages have ids that begin {id}; give more of it"),
        }
    }

    // Files.

    fn attachments_dir(&self, gid: &Bytes) -> PathBuf {
        self.config.dir.join("attachments").join(hex::encode(&gid.0))
    }

    fn warn(&mut self, text: String) {
        self.out.push((json!({ "type": "warning", "text": text }), true, None));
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
async fn join(node: &Node, joining: &RefCell<HashSet<Vec<u8>>>, leaves: &Path, link: &str) -> Result<Value> {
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
    listed_members(node, &joined?, false)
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

type CatchupOutcome = Result<Result<()>, tokio::time::error::Elapsed>;

enum Lookup<T> {
    Found(T),
    Missing(anyhow::Error),
    Ambiguous(anyhow::Error),
}

fn annotate_miss(miss: anyhow::Error, caught: Option<&CatchupOutcome>) -> anyhow::Error {
    match caught {
        Some(Ok(Err(err))) => anyhow::anyhow!("{miss:#} (could not read the group's log: {err:#})"),
        Some(Err(_)) => anyhow::anyhow!("{miss:#} (timed out reading the group's log)"),
        _ => miss,
    }
}

fn lookup_member_in(gid: &Bytes, members: &[Member], prefix: &str) -> Lookup<Member> {
    let mut found: Vec<Member> = members.iter().filter(|m| !prefix.is_empty() && fp(&m.key.0).starts_with(prefix)).cloned().collect();
    match found.len() {
        1 => Lookup::Found(found.remove(0)),
        0 => Lookup::Missing(anyhow::anyhow!("no member of {} has a fingerprint that begins {prefix}", b64(&gid.0))),
        _ => Lookup::Ambiguous(anyhow::anyhow!("several members of {} have fingerprints that begin {prefix}; give more of it", b64(&gid.0))),
    }
}

/// Resolves `fps` in `gid`, reading the group's log once (with verified cache stamping) when any non-empty prefix
/// matches no local member yet (or when `require_peer` is true and only this session is present). Ambiguous prefixes
/// and already-known members incur no extra round trip.
async fn members_by_fp(node: &Node, gid: &Bytes, fps: &[String], require_peer: bool) -> Result<Vec<Member>> {
    let needs_catchup = {
        let members = node.members(&gid.0)?;
        (require_peer && members.len() <= 1)
            || fps.iter().any(|target| !target.is_empty() && matches!(lookup_member_in(gid, &members, target), Lookup::Missing(_)))
    };
    let caught = if needs_catchup {
        Some(tokio::time::timeout(CATCHUP, node.caught_up_verified(&gid.0)).await)
    } else {
        None
    };
    let members = node.members(&gid.0)?;
    if require_peer && members.len() <= 1 {
        return Err(annotate_miss(anyhow::anyhow!("no other member is in this subgroup"), caught.as_ref()));
    }
    let mut addressed = Vec::new();
    for target in fps {
        let member = match lookup_member_in(gid, &members, target) {
            Lookup::Found(member) => member,
            Lookup::Missing(err) => return Err(annotate_miss(err, caught.as_ref())),
            Lookup::Ambiguous(err) => return Err(err),
        };
        if !addressed.contains(&member) {
            addressed.push(member);
        }
    }
    if addressed.is_empty() && require_peer {
        let me = node.key();
        addressed = members.into_iter().filter(|m| m.key != me).collect();
    }
    Ok(addressed)
}

/// Resolves recipients (catching up on the group's membership log once if a `--to` fingerprint or subgroup peer is not
/// yet in local state) and sends a chat message, stamped with the time it is sent.
async fn send(node: &Node, prepared: Prepared) -> Result<Value> {
    let Prepared { gid, to, only, reply_to, urgent, attachment, text } = prepared;
    let is_subgroup = node.settings(&gid.0)?.subgroup.is_some();
    let addressed = members_by_fp(node, &gid, &to, is_subgroup).await?;
    let pinned: Option<Vec<Bytes>> = only.then(|| addressed.iter().map(|m| m.key.clone()).collect());
    let to_hashes: Vec<Bytes> = addressed.iter().map(|m| Bytes(Sha256::digest(&m.key.0)[..8].to_vec())).collect();
    let to_hex: Vec<String> = to_hashes.iter().map(|to| hex::encode(&to.0)).collect();
    let payload = ChatMessage { content: text, to: to_hashes, urgent, attachment, sent_at: Some(lmk_proto::clock::corrected()) };
    let id = node.send_pinned(&gid.0, &serde_json::to_value(payload)?, reply_to.as_ref().map(|id| &id.0[..]), pinned.as_deref()).await?;
    let mut answer = json!({ "id": hex::encode(&id.0) });
    if !to_hex.is_empty() {
        answer["to"] = json!(to_hex);
    }
    Ok(answer)
}

/// The member of a group whose fingerprint begins with `prefix`.
fn member_by_fp(node: &Node, gid: &Bytes, prefix: &str) -> Result<Member> {
    match lookup_member_in(gid, &node.members(&gid.0)?, prefix) {
        Lookup::Found(member) => Ok(member),
        Lookup::Missing(err) | Lookup::Ambiguous(err) => Err(err),
    }
}

/// The members of a group, but this session, whose leaves name the device whose fingerprint begins with `fp`.
fn on_device(node: &Node, gid: &Bytes, fp: &str) -> Result<Vec<Bytes>> {
    let members = node.members(&gid.0)?;
    let devices = || members.iter().filter_map(|m| Some((&m.key, m.device.as_ref()?)));
    let named: BTreeSet<&Bytes> = devices().map(|(_, device)| &device.key).filter(|key| !fp.is_empty() && lmk_node::fp(&key.0).starts_with(fp)).collect();
    ensure!(named.len() < 2, "several devices have fingerprints that begin {fp}; give more of it");
    let me = node.key();
    let on: Vec<Bytes> = devices().filter(|(key, device)| **key != me && named.contains(&device.key)).map(|(key, _)| key.clone()).collect();
    ensure!(!on.is_empty(), "no other member of {} runs on a device whose fingerprint begins {fp}", b64(&gid.0));
    Ok(on)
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
fn lookup_known_member(node: &Node, prefix: &str) -> Result<Lookup<Member>> {
    let me = node.key();
    let mut found: Vec<Member> = Vec::new();
    for gid in node.groups() {
        for member in node.members(&gid.0)? {
            if member.key != me && !prefix.is_empty() && fp(&member.key.0).starts_with(prefix) && !found.iter().any(|m| m.key == member.key) {
                found.push(member);
            }
        }
    }
    Ok(match found.len() {
        1 => Lookup::Found(found.remove(0)),
        0 => Lookup::Missing(anyhow::anyhow!("no known member has a fingerprint that begins {prefix}")),
        _ => Lookup::Ambiguous(anyhow::anyhow!("several members have fingerprints that begin {prefix}; give more of it")),
    })
}

/// Resolves `--for <prefix>` against known members of this session's groups, catching up candidate groups once on a
/// zero-match miss (the parent group when `target_gid` names a subgroup, otherwise all top-level groups).
async fn resolve_known_member(node: &Node, prefix: &str, target_gid: Option<&Bytes>) -> Result<Member> {
    match lookup_known_member(node, prefix)? {
        Lookup::Found(member) => return Ok(member),
        Lookup::Ambiguous(err) => return Err(err),
        Lookup::Missing(err) if prefix.is_empty() => return Err(err),
        Lookup::Missing(_) => {}
    }
    let candidates: Vec<Bytes> = match target_gid.and_then(|gid| node.settings(&gid.0).ok()).and_then(|s| s.subgroup) {
        Some(sub) => vec![sub.parent],
        None => node
            .groups()
            .into_iter()
            .filter(|gid| node.settings(&gid.0).ok().and_then(|s| s.subgroup).is_none())
            .collect(),
    };
    let caught = if candidates.is_empty() {
        None
    } else {
        Some(
            tokio::time::timeout(CATCHUP, async {
                let mut set = JoinSet::new();
                for gid in candidates {
                    let node = node.clone();
                    set.spawn_local(async move { node.caught_up(&gid.0).await });
                }
                let mut first_err: Option<anyhow::Error> = None;
                while let Some(res) = set.join_next().await {
                    match res {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) if first_err.is_none() => first_err = Some(err),
                        Ok(Err(_)) => {}
                        Err(err) if first_err.is_none() => first_err = Some(err.into()),
                        Err(_) => {}
                    }
                }
                match first_err {
                    Some(err) => Err(err),
                    None => Ok(()),
                }
            })
            .await,
        )
    };
    match lookup_known_member(node, prefix)? {
        Lookup::Found(member) => Ok(member),
        Lookup::Missing(err) => Err(annotate_miss(err, caught.as_ref())),
        Lookup::Ambiguous(err) => Err(err),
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
    for (member, seen) in node.presence(&gid.0)? {
        let mut item = describe(&me, &member);
        if let Some(intro) = intros.get(&member.key) {
            item["intro"] = json!(intro);
        }
        if let Some(device) = &member.device {
            item["device"] = json!({ "fp": fp(&device.key.0) });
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
    if let Some(sub) = node.settings(&gid.0).ok().and_then(|s| s.subgroup) {
        listed["via_group"] = json!(b64(&sub.parent.0));
    }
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

/// Appends malformed raw lines (one per newline) to a private quarantine file (`0600`) and syncs parent dir.
fn append_quarantine(path: &Path, lines: &[Vec<u8>]) -> Result<()> {
    let mut buf = Vec::new();
    for line in lines {
        buf.extend_from_slice(line);
        buf.push(b'\n');
    }
    append(path, &buf)?;
    sync_parent_dir(path)?;
    Ok(())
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
            let due = session
                .removed_retry_at
                .map_or(session.forget_at, |retry_at| session.forget_at.min(retry_at));
            tokio::select! {
                Some(item) = inbound.recv() => session.handle(item),
                Some(done) = session.running.join_next() => {
                    match done.expect("work in flight runs until shutdown") {
                        Answered(answer, Some(reply)) => session.answer(answer, reply),
                        Answered(warnings, None) => {
                            session.publish();
                            // As it starts, once `delete_stopped` kept the leaves of the sessions it deleted.
                            session.deliver();
                            match warnings {
                                Ok(Value::Array(warnings)) => warnings.into_iter().for_each(|text| session.out.push((json!({ "type": "warning", "text": text }), true, None))),
                                Ok(_) => {}
                                Err(error) => session.warn(format!("{error:#}")),
                            }
                        }
                    }
                }
                Some(event) = events.recv() => session.event(event),
                _ = tokio::time::sleep_until(due) => {
                    let now = Instant::now();
                    if now >= session.forget_at {
                        session.tick();
                    }
                    if session.removed_retry_at.is_some_and(|at| now >= at) {
                        session.retry_pending_removed();
                    }
                }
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
        let member = |key: u8| Member { key: Bytes(vec![key]), device: None };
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

        // Gone group: non-removed/non-send_failed lines dropped regardless of age; removed and send_failed lines still
        // checked against cutoff.
        assert!(!policy.keeps(r#"{"type":"message","group":"gone","at":"2026-06-20T00:00:00Z"}"#).unwrap());
        assert!(policy.keeps(r#"{"type":"removed","group":"gone","at":"2026-06-05T00:00:00Z"}"#).unwrap());
        assert!(!policy.keeps(r#"{"type":"removed","group":"gone","at":"2026-06-04T23:59:59Z"}"#).unwrap());
        assert!(policy.keeps(r#"{"type":"send_failed","group":"gone","id":"abcd","reason":"closed","at":"2026-06-05T00:00:00Z"}"#).unwrap());
        assert!(!policy.keeps(r#"{"type":"send_failed","group":"gone","id":"abcd","reason":"closed","at":"2026-06-04T23:59:59Z"}"#).unwrap());

        // Malformed complete line errors instead of silently dropping.
        assert!(policy.keeps("{not valid json").is_err());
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
