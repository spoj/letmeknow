//! Starting a session and its background tasks: what steps produced goes out in order (`send_out`), the work the
//! group logic hands on runs one item at a time (`drive`), and the session catches up as it starts (`resume`) and runs
//! each group's duties, S&F carrier watchers, SQLite-authoritative outbox workers, directory refresh, and unbatched
//! `/heads` safety timer.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use lmk_core::group::{Group, Session};
use lmk_core::provider::SqliteProvider;
use lmk_proto::Bytes;
use lmk_proto::group::{Device, Leaf};
use tokio::sync::mpsc;

use crate::admission::{MAX_JOIN_REFUSALS_PER_MIN, MAX_JOIN_REQUESTS_PER_MIN};
use crate::carrier::{
    CarrierManager, CarrierOp, SlidingWindowLimiter, notify_prefix, outbox_meta_all_prefix,
    parse_outbox_meta_key, terminal_outbox_prefix,
};
use crate::sending::{OutboxMeta, PersistedNotification, TerminalOutboxMeta};
use crate::{Config, Event, G, Inner, Leave, Node, Rec, State, Work, get, hex, logs, now, rec_key};

impl Node {
    /// Opens the session in `provider`, creating it on first use, synchronously seeds persisted directory carriers and
    /// durable outbox workers, and starts its S&F carrier tasks.
    pub async fn start(provider: SqliteProvider, config: Config) -> Result<(Self, mpsc::UnboundedReceiver<Event>)> {
        let started_at = now();
        let clients = logs::Clients::new(config.post.clone(), config.home.clone());
        let state = State::open(provider, &config.device, started_at)?;
        let (events, events_rx) = mpsc::unbounded_channel();
        let (work, work_rx) = mpsc::unbounded_channel();
        let (outbox, outbox_rx) = mpsc::unbounded_channel();
        let carrier = Arc::new(CarrierManager::new(config.carriers));
        let inner = Arc::new(Inner {
            started_at,
            state: Mutex::new(state),
            carrier,
            clients,
            resolve: config.resolve,
            events,
            work,
            outbox,
            committing: Mutex::default(),
            fast_commits: Mutex::default(),
            advanced: tokio::sync::Notify::new(),
            join_notify: tokio::sync::Notify::new(),
            join_refusals: Mutex::default(),
            admitting_inflight: Mutex::default(),
            join_req_times: Mutex::new(SlidingWindowLimiter::new(60_000, MAX_JOIN_REQUESTS_PER_MIN)),
            join_refusal_times: Mutex::new(SlidingWindowLimiter::new(60_000, MAX_JOIN_REFUSALS_PER_MIN)),
            poke: tokio::sync::Notify::new(),
            passing: Mutex::default(),
            timers: Mutex::default(),
            tasks: Mutex::default(),
            contradictions: Mutex::default(),
            warned: Mutex::default(),
        });
        inner.run(work_rx, outbox_rx);
        Ok((Node { inner }, events_rx))
    }
}

/// Makes a new session in `provider`, which `Node::start` opens: answers its MLS session key.
pub fn create(provider: &SqliteProvider) -> Result<Bytes> {
    let leaf = |_: &[u8]| Leaf { device: None };
    Ok(Bytes(Session::create(provider, leaf)?.key().to_vec()))
}

/// The groups the session in `provider` is in, as its node saved them.
pub fn groups(provider: &SqliteProvider) -> Result<Vec<Bytes>> {
    Ok(get::<Vec<Bytes>>(provider, b"node/groups")?.unwrap_or_default())
}

/// The leaves of the session in `provider` of the groups it is a member of (`Group::leave`), as it goes for good.
pub fn leaves(provider: &SqliteProvider) -> Result<Vec<Leave>> {
    let mut leaves = Vec::new();
    for gid in groups(provider)? {
        let (session, mls) = (Session::load(provider)?, Group::load(provider, &gid.0)?);
        // None once a commit it applied removed it.
        let Some(joined) = mls.joined(session.key()) else { continue };
        leaves.push(Leave { key: Bytes(session.key().to_vec()), joined, sig: mls.leave(&session)?, group: gid });
    }
    Ok(leaves)
}

/// Returns `true` if `provider` still holds any unexpired `node/terminal_outbox/*` row (used by `lmk-session` GC to
/// avoid deleting a stopped session whose terminal `Control::Leave` has not finished uploading).
pub fn has_pending_terminal_outbox(provider: &SqliteProvider) -> Result<bool> {
    let now_ms = now();
    for (_, value) in provider.list_prefix(terminal_outbox_prefix())? {
        if let Ok(meta) = serde_json::from_slice::<TerminalOutboxMeta>(&value)
            && now_ms < meta.expires_at
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns `true` if `provider` still holds any fresh ordinary `node/outbox_meta/*` row (created within
/// `SF_TTL + 1 day`, i.e. 8 days) OR any unexpired `node/terminal_outbox/*` row (used by `lmk-session` GC so a
/// stopped session with live queued outbound messages is never deleted, while stale abandoned rows do not retain
/// MLS secrets forever).
pub fn has_pending_outbox(provider: &SqliteProvider) -> Result<bool> {
    if has_pending_terminal_outbox(provider)? {
        return Ok(true);
    }
    const OUTBOX_GC_MAX_AGE_MS: u64 = (lmk_proto::sf::SF_TTL_SECS + 86_400) * 1000;
    #[derive(serde::Deserialize)]
    struct OutboxCreatedAt {
        created_at: u64,
    }
    let now_ms = now();
    for (_, value) in provider.list_prefix(outbox_meta_all_prefix())? {
        if let Ok(meta) = serde_json::from_slice::<OutboxCreatedAt>(&value)
            && now_ms.saturating_sub(meta.created_at) < OUTBOX_GC_MAX_AGE_MS
        {
            return Ok(true);
        }
    }
    Ok(false)
}

impl State {
    /// The session in `provider`, created on first use, with its leaf certified by `device`; its logs, groups,
    /// persisted `dir_carrier` URLs, epoch carrier keys, unopened queue metadata, durable outbox workers, invite
    /// secrets, and pending joins.
    fn open(provider: SqliteProvider, device: &ed25519_dalek::SigningKey, started_at: u64) -> Result<Self> {
        if provider.get(b"session")?.is_none() {
            create(&provider)?;
        }
        let mut session = Session::load(&provider)?;
        let leaf = Leaf { device: Some(Device::sign(device, session.key())) };
        if session.leaf != leaf {
            session.set_leaf(&provider, leaf)?;
        }
        let logs = State::load_logs(&provider)?;
        let mut groups = BTreeMap::new();
        for gid in get::<Vec<Bytes>>(&provider, b"node/groups")?.unwrap_or_default() {
            let mls = Group::load(&provider, &gid.0)?;
            let rec: Rec = get(&provider, &rec_key(&gid.0))?.context("a group without its record")?;
            groups.insert(gid.0, G::new(mls, rec));
        }
        let mut state = State {
            provider,
            carrier_out: Vec::new(),
            scrub: false,
            events: Vec::new(),
            session,
            groups,
            logs,
            dir_carriers: HashMap::new(),
            invite_sks: BTreeMap::new(),
            pending_joins: BTreeMap::new(),
            admitting_retry: HashMap::new(),
            joining_retry: HashMap::new(),
            startup_outbox_workers: Vec::new(),
            pre_startup_outbox: HashSet::new(),
            has_startup_terminal_outbox: false,
            notifications_replayed: false,
            quiet: false,
            time: started_at,
        };
        state.load_dir_carriers()?;
        let gids: Vec<Vec<u8>> = state.groups.keys().cloned().collect();
        for gid in gids {
            state.load_epoch_keys(&gid)?;
            state.ensure_epoch_keys(&gid)?;
            state.load_unopened_meta(&gid)?;
            state.load_epoch_quotas(&gid)?;
        }
        state.load_invite_sks()?;
        state.load_pending_joins()?;
        // Synchronously discover persisted `(gid, carrier_url)` outbox queues before `Node::start()` returns.
        let mut seen_workers: HashSet<(Vec<u8>, String)> = HashSet::new();
        for (raw_key, value) in state.provider.list_prefix(outbox_meta_all_prefix())? {
            let Some((gid, epoch, seq)) = parse_outbox_meta_key(&raw_key) else { continue };
            if !state.groups.contains_key(&gid) {
                continue;
            }
            state.pre_startup_outbox.insert((gid.clone(), epoch, seq));
            if let Ok(meta) = serde_json::from_slice::<OutboxMeta>(&value)
                && seen_workers.insert((gid.clone(), meta.carrier_url.clone()))
            {
                state.startup_outbox_workers.push((gid, meta.carrier_url));
            }
        }
        state.has_startup_terminal_outbox = !state.provider.list_prefix(terminal_outbox_prefix())?.is_empty();
        Ok(state)
    }

    /// Replays all durable un-acked group-independent notifications (`node/notify/<event_id_be>`) in ascending
    /// `event_id` order, deduplicating against `self.events` by `event_id`. Marks `notifications_replayed = true`
    /// ONLY on a clean scan so transient SQLite errors retry from `polling()` (Astra H10 / M2).
    pub(crate) fn replay_pending_notifications(&mut self) -> Result<()> {
        let rows = self.provider.list_prefix(notify_prefix())?;
        for (_, val) in rows {
            let Ok(entry) = serde_json::from_slice::<PersistedNotification>(&val) else { continue };
            let eid = entry.event_id();
            let already_queued = self.events.iter().any(|ev| match ev {
                Event::SendFailed { event_id, .. } | Event::Removed { event_id, .. } => *event_id == eid,
                _ => false,
            });
            if !already_queued {
                self.events.push(entry.into_event());
            }
        }
        self.notifications_replayed = true;
        Ok(())
    }
}

impl Inner {
    /// Starts the tasks, seeds persisted outbox workers synchronously, opens the logs, and picks up where the session
    /// stopped: its groups it was removed from told.
    fn run(
        self: &Arc<Self>,
        work: mpsc::UnboundedReceiver<Work>,
        outbox: mpsc::UnboundedReceiver<(Vec<CarrierOp>, Vec<Event>)>,
    ) {
        self.spawn(self.clone().drive(work));
        self.spawn(self.clone().send_out(outbox));
        let (startup_workers, has_terminal, group_works) = {
            let mut st = self.state.lock().unwrap();
            let workers = std::mem::take(&mut st.startup_outbox_workers);
            let terminal = std::mem::take(&mut st.has_startup_terminal_outbox);
            let works: Vec<Work> = st
                .groups
                .iter()
                .filter(|(_, g)| !g.mls.active())
                .map(|(gid, _)| Work::Gone(gid.clone()))
                .collect();
            (workers, terminal, works)
        };
        for work_item in group_works {
            self.work.send(work_item).ok();
        }
        for (gid, carrier_url) in startup_workers {
            self.carrier.ensure_outbox_worker(self, gid, carrier_url);
        }
        if has_terminal {
            self.carrier.drain_terminal_outbox(self);
        }
        self.spawn(self.clone().resume());
        self.spawn(self.clone().polling());
        self.spawn(self.clone().directory_refresh_loop());
        self.spawn(self.clone().heads_safety_loop());
    }

    /// Sends what steps produced, in order.
    async fn send_out(self: Arc<Self>, mut outbox: mpsc::UnboundedReceiver<(Vec<CarrierOp>, Vec<Event>)>) {
        while let Some((ops, events)) = outbox.recv().await {
            for event in events {
                self.events.send(event).ok();
            }
            for op in ops {
                self.carrier.dispatch(&self, op);
            }
        }
    }

    /// Catches up as this session starts: applies stored logs, runs one unbatched `/heads` check per active group
    /// (verifying heads BEFORE startup-resumed outbox rows upload, so a node waking up 2+ epochs behind fails closed
    /// with `Event::SendFailed` instead of uploading to an evicted tag), resumes pending EpochMoved hints, committed
    /// admissions, pending joins, and durable terminal outbox rows, and kicks off background directory refresh.
    async fn resume(self: Arc<Self>) {
        let gids: Vec<Vec<u8>> = self.read_state().groups.keys().cloned().collect();
        for gid in &gids {
            if let Err(error) = self.advance(&mut self.lock(), gid) {
                tracing::debug!("applying the stored log of {}: {error:#}", hex(gid));
            }
        }
        // One unbatched `/heads` check per active group on startup so offline nodes catch up even if `EpochMoved`
        // was wiped or expired from the dropbox, and startup-resumed outbox workers see fresh `known_head_epoch`.
        for gid in &gids {
            self.check_group_head_once(gid).await;
        }
        // Scan durable state for startup recovery.
        {
            let mut st = self.lock();
            let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
            for gid in &gids {
                if !st.groups.get(gid).is_some_and(|g| g.mls.active()) {
                    continue;
                }
                if let Err(error) = st.evict_stale_outbox(gid) {
                    tracing::debug!("evicting stale outbox for {}: {error:#}", hex(gid));
                }
                if let Err(error) = st.enqueue_pending_epoch_moved(gid) {
                    tracing::debug!("resuming pending EpochMoved for {}: {error:#}", hex(gid));
                }
                self.work.send(Work::Duties(gid.clone())).ok();
            }
            // Replay durable group-independent notifications (`Event::Removed` and `Event::SendFailed`) from before
            // crash/restart; on transient SQLite scan failure, `notifications_replayed` stays `false` so `polling()`
            // retries until it succeeds (Astra H10 / M2).
            if let Err(error) = st.replay_pending_notifications() {
                tracing::warn!("replaying pending notifications: {error:#}");
            }
            if let Err(error) = st.resume_committed_admissions() {
                tracing::debug!("resuming committed admissions: {error:#}");
            }
            if let Err(error) = st.resume_pending_joins() {
                tracing::debug!("resuming pending joins: {error:#}");
            }
            if st.provider.list_prefix(terminal_outbox_prefix()).is_ok_and(|rows| !rows.is_empty()) {
                st.carrier_out.push(CarrierOp::DrainTerminalOutbox);
            }
            st.carrier_out.push(CarrierOp::SyncSubscriptions);
        }
        // Refresh directories without stalling startup `/heads` & outbox recovery (`dir_carrier` is already persisted).
        self.refresh_directories().await;
    }

    /// Periodically refreshes `Directory` single-carrier URLs for domains used by `Carrier::Directory` groups.
    async fn directory_refresh_loop(self: Arc<Self>) {
        const DIR_REFRESH_INTERVAL: Duration = Duration::from_secs(15 * 60);
        loop {
            tokio::time::sleep(DIR_REFRESH_INTERVAL).await;
            self.refresh_directories().await;
        }
    }

    /// Handles what the group logic hands on, one at a time.
    async fn drive(self: Arc<Self>, mut work: mpsc::UnboundedReceiver<Work>) {
        while let Some(item) = work.recv().await {
            match item {
                Work::Duties(gid) => self.duties(&gid),
                Work::Gone(group) => self.gone(&mut self.lock(), &group, None),
            }
        }
    }
}
