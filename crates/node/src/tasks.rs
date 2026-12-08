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
    parse_outbox_meta_key, parse_store_epoch_key, store_epoch_prefix, terminal_outbox_prefix,
};
use crate::sending::{OutboxMeta, PersistedNotification, TerminalOutboxMeta};
use crate::{Config, Event, G, Inner, Leave, MonoClock, Node, Rec, State, Work, get, hex, logs, now, rec_key};

impl Node {
    /// Opens the session in `provider`, creating it on first use, synchronously seeds persisted directory carriers and
    /// durable outbox workers, and starts its S&F carrier tasks.
    pub async fn start(provider: SqliteProvider, config: Config) -> Result<(Self, mpsc::UnboundedReceiver<Event>)> {
        let started_at = now();
        let mono = MonoClock::new();
        let clients = logs::Clients::new(config.post.clone(), config.home.clone());
        let (state, preloaded_store_epochs) = State::open(provider, &config.device, mono.clone())?;
        let (events, events_rx) = mpsc::unbounded_channel();
        let (work, work_rx) = mpsc::unbounded_channel();
        let (outbox, outbox_rx) = mpsc::unbounded_channel();
        let carrier = Arc::new(CarrierManager::new(config.carriers, mono.clone(), preloaded_store_epochs));
        let inner = Arc::new(Inner {
            started_at,
            mono,
            state: Mutex::new(state),
            carrier,
            clients,
            resolve: config.resolve,
            events,
            work,
            outbox,
            committing: Mutex::default(),
            evict_wait_ms: std::sync::atomic::AtomicU64::new(crate::reading::EVICT_WAIT_MS),
            advanced: tokio::sync::Notify::new(),
            join_notify: tokio::sync::Notify::new(),
            join_refusals: Mutex::default(),
            admitting_inflight: Mutex::default(),
            join_req_times: Mutex::new(SlidingWindowLimiter::new(60_000, MAX_JOIN_REQUESTS_PER_MIN)),
            join_refusal_times: Mutex::new(SlidingWindowLimiter::new(60_000, MAX_JOIN_REFUSALS_PER_MIN)),
            poke: tokio::sync::Notify::new(),
            passing: Mutex::default(),
            timers: Mutex::default(),
            shutdown: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            resumed: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_next_advance: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            block_spawns: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            poll_last_park: Mutex::new((0, None)),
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

/// Returns `true` if `provider` still holds any durable un-acked `node/notify/*` notification
/// (`Event::Removed` or `Event::SendFailed`) waiting for replay and `Node::ack_notification`.
pub fn has_pending_notifications(provider: &SqliteProvider) -> Result<bool> {
    for (_, value) in provider.list_prefix(notify_prefix())? {
        if serde_json::from_slice::<PersistedNotification>(&value).is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Local wall-clock GC retention window for `PendingJoin` (`JOIN_PENDING_TTL_MS + 10 min` safety margin),
/// immune to cross-process `clock::READING` offset differences (Astra R5 Med #6).
const JOIN_GC_GRACE_MS: u64 = crate::admission::JOIN_PENDING_TTL_MS + 600_000;
/// Fallback safety margin above `pending.expires` for legacy `PendingJoin` rows lacking `created_local_ms`:
/// `clock::MAX_OFFSET` (7 days) + 1 hour compared against machine-local `clock::now()` so no supported owner or
/// collector clock offset (`±MAX_OFFSET`) can prematurely defeat legacy GC protection (Astra R6 M3).
const LEGACY_JOIN_GC_GRACE_MS: u64 = lmk_proto::clock::MAX_OFFSET + 3_600_000;

/// Returns `true` if `provider` still holds any unexpired `node/joining/*` pending join waiting for Welcome
/// admission or local retry (Astra R4-8 / R5 Med #6 / R6 M3), so teardown and stopped-session GC preserve the
/// joiner's private KeyPackage while expired abandoned joins still GC cleanly regardless of clock offset.
pub fn has_pending_joins(provider: &SqliteProvider) -> Result<bool> {
    let now_local = lmk_proto::clock::now();
    for (_, value) in provider.list_prefix(crate::admission::joining_prefix())? {
        if let Ok(pending) = serde_json::from_slice::<crate::admission::PendingJoin>(&value) {
            let unexpired = if pending.created_local_ms > 0 {
                now_local < pending.created_local_ms.saturating_add(JOIN_GC_GRACE_MS)
            } else {
                now_local < pending.expires.saturating_add(LEGACY_JOIN_GC_GRACE_MS)
            };
            if unexpired {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Extracts any `Leave` artifacts carried inside un-acked `node/notify/*` `Removed` rows so stopped-session GC
/// (`finish_aside`) can rescue them into `<home>/leaves` even after `node/groups` becomes empty.
pub fn pending_notify_leaves(provider: &SqliteProvider) -> Result<Vec<Leave>> {
    let mut out = Vec::new();
    for (_, value) in provider.list_prefix(notify_prefix())? {
        if let Ok(PersistedNotification::Removed { leave: Some(leave), .. }) =
            serde_json::from_slice::<PersistedNotification>(&value)
        {
            out.push(leave);
        }
    }
    Ok(out)
}

/// Returns `true` if `provider` still holds any unexpired `node/terminal_outbox/*` row OR any ordinary
/// `node/outbox_meta/<gid>/<epoch>/<seq>` row belonging to a still-active group in `node/groups` (used by
/// `lmk-session` GC and teardown so a stopped session with still-sendable queued outbound messages is never
/// deleted before explicit retirement — carrier TTL begins at PUT, not local creation — while orphan rows from
/// already-forgotten groups and expired terminal outbox rows do not retain secrets forever).
pub fn has_pending_outbox(provider: &SqliteProvider) -> Result<bool> {
    if has_pending_terminal_outbox(provider)? {
        return Ok(true);
    }
    let active_groups: HashSet<Vec<u8>> = groups(provider)?.into_iter().map(|g| g.0).collect();
    if active_groups.is_empty() {
        return Ok(false);
    }
    for (raw_key, _) in provider.list_prefix(outbox_meta_all_prefix())? {
        if let Some((gid, _, _)) = parse_outbox_meta_key(&raw_key)
            && active_groups.contains(&gid)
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
    fn open(
        provider: SqliteProvider,
        device: &ed25519_dalek::SigningKey,
        mono: MonoClock,
    ) -> Result<(Self, HashMap<[u8; 32], String>)> {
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
            pending_welcomes: HashMap::new(),
            startup_outbox_workers: Vec::new(),
            pre_startup_outbox: HashSet::new(),
            has_startup_terminal_outbox: false,
            notifications_replayed: false,
            emitted_notify_ids: HashSet::new(),
            quiet: false,
            mono,
        };
        state.load_dir_carriers()?;
        let gids: Vec<Vec<u8>> = state.groups.keys().cloned().collect();
        for gid in gids {
            state.load_epoch_keys(&gid)?;
            // Astra R6 H3: an inactive (`!mls.active()`) group pending final delivery / `forget()` has already been
            // evicted from MLS and MUST NOT call `export_secret` (`UseAfterEviction`), or `Node::start()` would fail
            // before `Work::Gone` / `poll_group` can finish recovery and would block every other group in this DB.
            if state.groups.get(&gid).is_some_and(|g| g.mls.active()) {
                state.ensure_epoch_keys(&gid)?;
            }
            state.load_unopened_meta(&gid)?;
            state.load_epoch_quotas(&gid)?;
        }
        state.load_invite_sks()?;
        state.load_pending_joins()?;
        // Synchronously discover persisted `(gid, carrier_url)` outbox queues before `Node::start()` returns.
        let mut seen_workers: HashSet<(Vec<u8>, String)> = HashSet::new();
        for (raw_key, value) in state.provider.list_prefix(outbox_meta_all_prefix())? {
            let Some((gid, epoch, seq)) = parse_outbox_meta_key(&raw_key) else { continue };
            if !state.groups.get(&gid).is_some_and(|g| g.mls.active()) {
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
        // Eagerly preload persisted `node/carrier/store_epoch/<sha256(url)>` rows so carrier URLs skip lazy hydration.
        let mut preloaded_store_epochs = HashMap::new();
        for (raw_key, value) in state.provider.list_prefix(store_epoch_prefix())? {
            if let Some(hash) = parse_store_epoch_key(&raw_key)
                && let Ok(ep) = serde_json::from_slice::<String>(&value)
            {
                preloaded_store_epochs.insert(hash, ep);
            }
        }
        Ok((state, preloaded_store_epochs))
    }

    /// Replays all durable un-acked group-independent notifications (`node/notify/<event_id_be>`) in ascending
    /// `event_id` order, deduplicating against `self.events` by `event_id`. Marks `notifications_replayed = true`
    /// ONLY on a clean scan so transient SQLite errors retry from `polling()` (Astra H10 / M2).
    pub(crate) fn replay_pending_notifications(&mut self) -> Result<()> {
        let rows = self.provider.list_prefix(notify_prefix())?;
        for (_, val) in rows {
            let Ok(entry) = serde_json::from_slice::<PersistedNotification>(&val) else { continue };
            let eid = entry.event_id();
            let already_queued = self.emitted_notify_ids.contains(&eid)
                || self.events.iter().any(|ev| match ev {
                    Event::SendFailed { event_id, .. } | Event::Removed { event_id, .. } => *event_id == eid,
                    _ => false,
                });
            if !already_queued {
                self.events.push(entry.into_event(&self.provider)?);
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
            let mut st = self.lock_state();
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
            // crash/restart; guard with `!st.notifications_replayed` so `resume()` never double-emits after
            // `polling()` already replayed them (Neon L1), while transient SQLite errors retry from `polling()`.
            if !st.notifications_replayed
                && let Err(error) = st.replay_pending_notifications()
            {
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
        #[cfg(test)]
        self.resumed.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) async fn wait_resumed(&self) {
        while !self.resumed.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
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
                Work::Gone(group) => {
                    let mut st = self.lock();
                    let by = st.groups.get(&group).and_then(|g| g.rec.removed_by.clone());
                    self.gone(&mut st, &group, by);
                }
            }
        }
    }
}
